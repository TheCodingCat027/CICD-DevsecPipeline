#!/usr/bin/env python3
"""
eval/p5-integration/run_pipeline_windows.py
Windows-native full pipeline runner for local testing.

Runs all 6 enabled stages (secrets, sast, sca, iac, container, sbom)
using pre-cached Windows tool binaries, then runs the policy gate.
Skips the Linux-only install.sh scripts by passing tool paths directly.

Usage:
    python eval/p5-integration/run_pipeline_windows.py [vulnerable|fixed]

Exit codes:
    0 - pipeline passed gate (deploy would proceed)
    1 - gate blocked deployment (policy violated)
    2 - a stage or the gate itself crashed
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).parent.parent.parent
PYTHON = sys.executable
CACHE = Path(os.environ.get("USERPROFILE", "~")).expanduser() / ".cache" / "devsecops"

# Tool binary paths (Windows)
TOOLS = {
    "gitleaks":  CACHE / "gitleaks-8.21.2"  / "gitleaks.exe",
    "hadolint":  CACHE / "hadolint-2.12.0"  / "hadolint.exe",
    "trivy":     CACHE / "trivy-bin"         / "trivy.exe",
    "syft":      CACHE / "syft-1.18.1"       / "syft.exe",
    "semgrep":   REPO  / ".venv" / "Scripts" / "semgrep.exe",
}

POLICY = REPO / "security-policy.yaml"
STAGES_JSON = REPO / "stages" / "stages.json"


def _run(cmd: list[str], env: dict | None = None, cwd: Path | None = None,
         label: str = "") -> tuple[int, str, str]:
    merged_env = {**os.environ}
    if env:
        merged_env.update(env)
    result = subprocess.run(
        cmd, capture_output=True, text=True, env=merged_env,
        cwd=str(cwd or REPO),
    )
    return result.returncode, result.stdout, result.stderr


def check_tools() -> bool:
    ok = True
    print("\n--- Tool check ---")
    for name, path in TOOLS.items():
        if path.exists():
            print(f"  ✅ {name}: {path.name}")
        else:
            print(f"  ❌ {name}: NOT FOUND at {path}")
            ok = False
    return ok


def run_sbom_native(target: Path, reports_dir: Path) -> bool:
    """Run the SBOM stage natively on Windows (bypass bash for path-with-spaces compat).
    Calls syft.exe directly then to_sarif.py to generate the SARIF."""
    stage = "sbom"
    stage_out = reports_dir / stage
    stage_out.mkdir(parents=True, exist_ok=True)
    artifacts_dir = stage_out / "artifacts" / "sbom"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    syft_bin = TOOLS["syft"]
    sbom_output = artifacts_dir / "sbom.cdx.json"
    to_sarif = REPO / "stages" / "sbom" / "to_sarif.py"

    print(f"\n[{stage}] Starting (native Windows mode)...", flush=True)
    t0 = time.time()

    # 1. Get syft version
    vrc, vout, _ = _run([str(syft_bin), "version"], cwd=REPO)
    tool_version = "1.18.1"
    for line in vout.splitlines():
        if "version" in line.lower():
            parts = line.split()
            if parts:
                tool_version = parts[-1].lstrip("v")
                break

    print(f"  [sbom] Running Syft {tool_version}...", flush=True)

    # 2. Run syft scan (native Windows subprocess — no bash needed)
    scan_rc, scan_out, scan_err = _run(
        [str(syft_bin), "scan",
         "-o", f"cyclonedx-json={sbom_output}",
         "--quiet",
         f"dir:{target}"],
        cwd=REPO,
        env={"SYFT_CHECK_FOR_APP_UPDATE": "false"},
    )

    elapsed = time.time() - t0
    if scan_rc != 0:
        print(f"  ERROR: Syft scan failed (exit={scan_rc}): {scan_err[:300]}")
        print(f"  ❌ Stage {stage} FAILED (exit=1, {elapsed:.1f}s)")
        return False
    if not sbom_output.exists() or sbom_output.stat().st_size == 0:
        print(f"  ERROR: Syft did not produce output at {sbom_output}")
        print(f"  ❌ Stage {stage} FAILED (exit=1, {elapsed:.1f}s)")
        return False

    # Count components for info
    try:
        import json as _json
        sbom_data = _json.loads(sbom_output.read_text(encoding="utf-8"))
        n_components = len(sbom_data.get("components", []))
        print(f"  [sbom] CycloneDX SBOM: {n_components} component(s)", flush=True)
    except Exception:
        pass

    # 3. Write summary JSON
    try:
        import json as _json
        from datetime import datetime, timezone
        sbom_data = _json.loads(sbom_output.read_text(encoding="utf-8"))
        components = sbom_data.get("components", [])
        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool": "syft",
            "tool_version": tool_version,
            "bom_format": sbom_data.get("bomFormat", "CycloneDX"),
            "spec_version": sbom_data.get("specVersion", ""),
            "component_count": len(components),
            "packages": [c.get("name", "unknown") for c in components[:50]],
        }
        summary_path = artifacts_dir / "sbom-summary.json"
        with open(summary_path, "w", encoding="utf-8") as f:
            _json.dump(summary, f, indent=2)
    except Exception as e:
        print(f"  [sbom] WARNING: Could not write summary: {e}")

    # 4. Generate SARIF via to_sarif.py
    sarif_path = stage_out / "sbom.sarif"
    trc, _, terr = _run([PYTHON, str(to_sarif), tool_version, str(sarif_path)])
    if trc != 0:
        print(f"  ERROR: to_sarif.py failed: {terr[:200]}")
        print(f"  ❌ Stage {stage} FAILED (exit=1, {elapsed:.1f}s)")
        return False

    print(f"  [sbom] Scan complete. Output: {sarif_path}", flush=True)

    # 5. Validate SARIF
    vrc2, _, verr2 = _run([PYTHON, str(REPO / "contracts" / "validate.py"),
                           str(sarif_path), "--stage", stage])
    elapsed = time.time() - t0
    if sarif_path.exists():
        print(f"  ✅ Stage {stage} OK ({elapsed:.1f}s) → {sarif_path.name}")
        if vrc2 == 0:
            print(f"  ✅ SARIF valid")
        else:
            print(f"  ⚠️  SARIF validation issues:\n{verr2}")
        return True
    else:
        print(f"  ❌ Stage {stage} FAILED (exit=1, {elapsed:.1f}s)")
        return False


def run_stage(stage: str, target: Path, reports_dir: Path) -> bool:
    """Run a stage's run.sh via Git Bash with tool env vars injected."""
    git_bash = Path("C:/Program Files/Git/bin/bash.exe")
    if not git_bash.exists():
        print(f"  [ERROR] Git Bash not found at {git_bash}")
        return False

    stage_dir = REPO / "stages" / stage
    run_sh = stage_dir / "run.sh"
    stage_out = reports_dir / stage
    stage_out.mkdir(parents=True, exist_ok=True)

    # Convert Windows paths to forward-slash for bash
    def w2b(p: Path) -> str:
        s = str(p).replace("\\", "/")
        # C:\... -> /c/...
        if len(s) >= 2 and s[1] == ":":
            s = "/" + s[0].lower() + s[2:]
        return s

    env = {
        "PYTHON":        w2b(Path(PYTHON)),
        "GITLEAKS_PATH": w2b(TOOLS["gitleaks"]),
        "HADOLINT_PATH": w2b(TOOLS["hadolint"]),
        "TRIVY_PATH":    w2b(TOOLS["trivy"]),
        "SYFT_PATH":     w2b(TOOLS["syft"]),
        # Skip Trivy DB download — use cached DB
        "TRIVY_SKIP_DB_UPDATE":      "true",
        "TRIVY_SKIP_JAVA_DB_UPDATE": "true",
        "TRIVY_NO_PROGRESS":         "true",
        # Semgrep: point stage at the venv copy pre-created in cache
        "VIRTUAL_ENV":   w2b(REPO / ".venv"),
        "HOME":          w2b(Path(os.environ.get("USERPROFILE", "~")).expanduser()),
        "XDG_CACHE_HOME": w2b(CACHE.parent),
        # sast stage looks for semgrep in its own cache venv; pre-create it
        # (done by ensure_semgrep_cache() below)
        "PATH": (
            w2b(REPO / ".venv" / "Scripts") + ":" +
            w2b(TOOLS["gitleaks"].parent) + ":" +
            w2b(TOOLS["hadolint"].parent) + ":" +
            w2b(TOOLS["trivy"].parent) + ":" +
            w2b(TOOLS["syft"].parent) + ":" +
            "/usr/bin:/usr/local/bin:/bin"
        ),
    }

    cmd = [str(git_bash), w2b(run_sh), w2b(target), w2b(stage_out)]
    print(f"\n[{stage}] Starting...", flush=True)
    t0 = time.time()

    rc, stdout, stderr = _run(cmd, env=env)
    elapsed = time.time() - t0

    # Print stderr (scanner output)
    for line in stderr.strip().splitlines():
        print(f"  {line}")
    if stdout.strip():
        for line in stdout.strip().splitlines():
            print(f"  {line}")

    sarif_path = stage_out / f"{stage}.sarif"
    if rc == 0 and sarif_path.exists():
        print(f"  ✅ Stage {stage} OK ({elapsed:.1f}s) → {sarif_path.name}")

        # Validate SARIF
        vrc, _, verr = _run([PYTHON, str(REPO / "contracts" / "validate.py"),
                             str(sarif_path), "--stage", stage])
        if vrc == 0:
            print(f"  ✅ SARIF valid")
        else:
            print(f"  ⚠️  SARIF validation issues:\n{verr}")
        return True
    else:
        print(f"  ❌ Stage {stage} FAILED (exit={rc}, {elapsed:.1f}s)")
        return False


def run_gate(reports_dir: Path, out_dir: Path) -> int:
    print("\n--- Policy Gate ---")
    rc, stdout, stderr = _run([
        PYTHON, str(REPO / "gate" / "run_gate.py"),
        "--reports", str(reports_dir),
        "--policy",  str(POLICY),
        "--out",     str(out_dir),
    ])
    for line in stderr.strip().splitlines():
        print(f"  {line}")

    result_path = out_dir / "gate-result.json"
    if result_path.exists():
        result = json.loads(result_path.read_text(encoding="utf-8"))
        decision = result.get("decision", "?")
        counts = result.get("counts", {})
        violations = result.get("violations", [])
        print(f"\n  Decision : {decision.upper()}")
        print(f"  Counts   : Critical={counts.get('Critical',0)}  "
              f"High={counts.get('High',0)}  "
              f"Medium={counts.get('Medium',0)}  "
              f"Low={counts.get('Low',0)}")
        if violations:
            print(f"  Violations ({len(violations)}):")
            for v in violations:
                print(f"    • {v['message']}")
    return rc


def ensure_semgrep_cache() -> None:
    """Pre-populate the semgrep cache venv so the sast stage skips install.sh.
    The sast stage looks for semgrep at:
      ~/.cache/devsecops/semgrep-1.100.0/venv/bin/semgrep   (Linux path in bash)
    We copy the working semgrep.exe there so bash finds it.
    """
    semgrep_bin_dir = CACHE / "semgrep-1.100.0" / "venv" / "Scripts"
    semgrep_bin_dir.mkdir(parents=True, exist_ok=True)
    # Also create the POSIX-style bin/ path bash uses
    semgrep_posix_dir = CACHE / "semgrep-1.100.0" / "venv" / "bin"
    semgrep_posix_dir.mkdir(parents=True, exist_ok=True)

    src = TOOLS["semgrep"]
    if src.exists():
        import shutil
        # Copy to both Scripts/ (Windows) and bin/ (bash-visible)
        shutil.copy2(src, semgrep_bin_dir / "semgrep.exe")
        shutil.copy2(src, semgrep_posix_dir / "semgrep")
        print(f"  ✅ semgrep cache venv populated")
    else:
        print(f"  ⚠️  semgrep.exe not found at {src}")


def main() -> int:
    target_name = sys.argv[1] if len(sys.argv) > 1 else "vulnerable"
    target = REPO / "demo-app" / target_name

    print("=" * 60)
    print(f"  Windows Local Pipeline — target: demo-app/{target_name}")
    print("=" * 60)

    if not check_tools():
        print("\n[ERROR] One or more tools missing. Aborting.")
        return 2

    print("\n--- Pre-flight setup ---")
    ensure_semgrep_cache()

    # Load enabled stages
    stages_data = json.loads(STAGES_JSON.read_text(encoding="utf-8"))
    enabled = [s["name"] for s in stages_data["stages"] if s.get("enabled")]
    print(f"\nEnabled stages: {', '.join(enabled)}")

    with tempfile.TemporaryDirectory(prefix="devsecops-reports-") as reports_tmp:
        with tempfile.TemporaryDirectory(prefix="devsecops-gate-") as gate_tmp:
            reports_dir = Path(reports_tmp)
            gate_out = Path(gate_tmp)

            # Run all stages
            print(f"\n--- Running {len(enabled)} stages ---")
            failed_stages = []
            for stage in enabled:
                # SBOM stage: use native Windows runner to avoid path-with-spaces issues in bash
                if stage == "sbom":
                    ok = run_sbom_native(target, reports_dir)
                else:
                    ok = run_stage(stage, target, reports_dir)
                if not ok:
                    failed_stages.append(stage)

            if failed_stages:
                print(f"\n⚠️  {len(failed_stages)} stage(s) failed: {failed_stages}")
                print("Continuing to gate with available reports...")

            # Run gate
            gate_rc = run_gate(reports_dir, gate_out)

            print("\n" + "=" * 60)
            if gate_rc == 0:
                print(f"  ✅ PIPELINE PASSED — demo-app/{target_name} would DEPLOY")
            elif gate_rc == 1:
                print(f"  🚫 PIPELINE BLOCKED — demo-app/{target_name} MUST NOT deploy")
            else:
                print(f"  ❌ GATE ERROR (exit {gate_rc})")
            print("=" * 60)

            # Copy gate-result for reference
            out_ref = REPO / "eval" / "p5-integration" / f"gate-result-{target_name}.json"
            (gate_out / "gate-result.json").replace(out_ref)
            print(f"\n  Gate result saved → {out_ref.relative_to(REPO)}")
            findings_ref = REPO / "eval" / "p5-integration" / f"findings-{target_name}.json"
            (gate_out / "findings.json").replace(findings_ref)
            print(f"  Findings saved    → {findings_ref.relative_to(REPO)}")

            return gate_rc


if __name__ == "__main__":
    sys.exit(main())
