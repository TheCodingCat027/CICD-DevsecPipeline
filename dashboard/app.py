#!/usr/bin/env python3
"""
dashboard/app.py - Local Web Presentation Dashboard for the DevSecOps Pipeline.

Provides endpoints for:
  - Pipeline overview, stages, policy, seeded flaws, SBOM, and code diffs
  - Live Policy Gate evaluation (gate/run_gate.py) with stage toggles & waivers
  - Individual stage execution on Windows (secrets, sast, sca, iac, container, sbom)
  - Individual test suite verification (pytest, validate.py, integration, converters)

Usage:
    python dashboard/app.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, jsonify, render_template, request

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON = sys.executable

# Import contracts/validate.py for extract_findings and validation
_CONTRACTS_DIR = REPO_ROOT / "contracts"
if str(_CONTRACTS_DIR) not in sys.path:
    sys.path.insert(0, str(_CONTRACTS_DIR))
import validate as _validate  # noqa: E402

app = Flask(
    __name__,
    template_folder=str(Path(__file__).parent / "templates"),
    static_folder=str(Path(__file__).parent / "static"),
)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0


@app.after_request
def _disable_cache(response: Any) -> Any:
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    return response

STAGE_TOOL_META: dict[str, dict[str, str]] = {
    "secrets": {
        "tool": "Gitleaks 8.21.2",
        "purpose": "Scans code and Git history for hardcoded secrets and API keys.",
        "catches": "V1 (Hardcoded AWS Access Key)",
    },
    "sast": {
        "tool": "Semgrep 1.100.0",
        "purpose": "Static Application Security Testing on Python/Flask source code.",
        "catches": "V2 (SQLi), V6 (MD5 hash), V7 (debug=True)",
    },
    "sca": {
        "tool": "Trivy 0.58.1 (fs)",
        "purpose": "Software Composition Analysis on dependencies in requirements.txt.",
        "catches": "V3a, V3b, V3c (Flask/Jinja2/PyYAML CVEs)",
    },
    "iac": {
        "tool": "Hadolint 2.12.0 + Checkov 3.2.405",
        "purpose": "Lints Dockerfiles and IaC manifests for misconfigurations.",
        "catches": "V4 (Root user), V8 (Missing HEALTHCHECK)",
    },
    "container": {
        "tool": "Trivy (image) + Posture Checks",
        "purpose": "Scans container packages and checks DSP-IMG-001/002 posture rules.",
        "catches": "V4 (DSP-IMG-001), V5 (DSP-IMG-002), Image CVEs",
    },
    "sbom": {
        "tool": "Syft 1.18.1",
        "purpose": "Generates CycloneDX Software Bill of Materials inventory.",
        "catches": "Full package inventory (7 components)",
    },
    "dast": {
        "tool": "OWASP ZAP 2.15.0",
        "purpose": "Dynamic runtime scan against a live HTTP container (disabled stretch).",
        "catches": "Runtime HTTP alerts",
    },
}


def _read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _read_text(path: Path) -> str:
    if not path.is_file():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _load_gate_bundle(bundle_dir: Path) -> dict[str, Any]:
    return {
        "gate_result": _read_json(bundle_dir / "gate-result.json", {}),
        "findings": _read_json(bundle_dir / "findings.json", []),
    }


def _load_windows_runner() -> Any:
    runner_path = REPO_ROOT / "eval" / "p5-integration" / "run_pipeline_windows.py"
    spec = importlib.util.spec_from_file_location("run_pipeline_windows", runner_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {runner_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@app.route("/")
def index() -> str:
    return render_template("index.html")


@app.route("/api/overview", methods=["GET"])
def api_overview() -> Any:
    stages_raw = _read_json(REPO_ROOT / "stages" / "stages.json", {"stages": []})
    stages = []
    for s in stages_raw.get("stages", []):
        meta = STAGE_TOOL_META.get(s["name"], {})
        stages.append({**s, **meta})

    policy = yaml.safe_load(_read_text(REPO_ROOT / "security-policy.yaml")) or {}
    seeded = _read_json(REPO_ROOT / "demo-app" / "seeded-vulnerabilities.json", {})

    vuln_bundle = _load_gate_bundle(REPO_ROOT / "eval" / "p4-policy" / "gate-out-vulnerable")
    fixed_bundle = _load_gate_bundle(REPO_ROOT / "eval" / "p4-policy" / "gate-out-fixed")

    sbom_raw = _read_json(REPO_ROOT / "eval" / "p3-container" / "sbom.cdx.json", {})
    sbom_components = [
        {
            "name": c.get("name", ""),
            "version": c.get("version", ""),
            "type": c.get("type", ""),
            "purl": c.get("purl", ""),
        }
        for c in sbom_raw.get("components", [])
    ]

    return jsonify({
        "stages": stages,
        "policy": policy,
        "seeded_vulnerabilities": seeded.get("vulnerabilities", []),
        "canonical": {
            "vulnerable": vuln_bundle,
            "fixed": fixed_bundle,
        },
        "sbom": {
            "format": sbom_raw.get("bomFormat", "CycloneDX"),
            "spec_version": sbom_raw.get("specVersion", ""),
            "components": sbom_components,
        },
    })


@app.route("/api/code-diff", methods=["GET"])
def api_code_diff() -> Any:
    files = [
        ("config.py", "Secrets (V1)", [10, 11, 15, 16], [8, 9, 12, 13]),
        ("app.py", "SAST: SQLi, MD5, Debug (V2, V6, V7)", [51, 52, 69, 95, 114], [41, 68, 69, 70, 106, 124]),
        ("requirements.txt", "SCA: Vulnerable Dependencies (V3)", [7, 8, 9, 10], [2, 3, 4, 5]),
        ("Dockerfile", "IaC & Container Posture (V4, V5, V8)", [7, 16, 17, 18], [14, 27, 33, 47, 50, 51]),
    ]
    pairs = []
    for filename, label, v_lines, f_lines in files:
        pairs.append({
            "filename": filename,
            "label": label,
            "vulnerable": _read_text(REPO_ROOT / "demo-app" / "vulnerable" / filename),
            "fixed": _read_text(REPO_ROOT / "demo-app" / "fixed" / filename),
            "vuln_lines": v_lines,
            "fixed_lines": f_lines,
        })
    return jsonify({"files": pairs})


@app.route("/api/evaluate", methods=["POST"])
def api_evaluate() -> Any:
    """Run gate/run_gate.py with custom policy settings, stage selection, and waivers."""
    body = request.get_json(silent=True) or {}
    dataset = body.get("dataset", "vulnerable")
    if dataset not in ("vulnerable", "fixed"):
        return jsonify({"error": "dataset must be 'vulnerable' or 'fixed'"}), 400

    reports_src = REPO_ROOT / "eval" / "p4-policy" / f"reports-{dataset}"
    if not reports_src.is_dir():
        return jsonify({"error": f"Missing reports directory: {reports_src}"}), 500

    mode = body.get("mode", "enforce")
    if mode not in ("enforce", "audit"):
        return jsonify({"error": "mode must be 'enforce' or 'audit'"}), 400

    def _opt_int(val: Any) -> int | None:
        if val is None or val == "":
            return None
        return max(0, int(val))

    try:
        policy_obj = {
            "version": 1,
            "mode": mode,
            "secrets": {"max_allowed": max(0, int(body.get("secrets_max", 0)))},
            "vulnerabilities": {
                "critical": _opt_int(body.get("vuln_critical", 0)),
                "high": _opt_int(body.get("vuln_high", 3)),
                "medium": _opt_int(body.get("vuln_medium", None)),
                "low": _opt_int(body.get("vuln_low", None)),
            },
            "container": {
                "must_run_as_non_root": bool(body.get("must_run_as_non_root", True)),
                "banned_base_tags": list(body.get("banned_base_tags", ["latest"])),
            },
            "waivers": [],
        }
        for w in body.get("waivers", []):
            if isinstance(w, dict) and w.get("id"):
                policy_obj["waivers"].append({
                    "id": str(w["id"]).strip(),
                    "reason": str(w.get("reason") or "Interactive presentation waiver").strip(),
                    "expires": str(w.get("expires") or "2027-12-31").strip(),
                    "approved_by": str(w.get("approved_by") or "dashboard").strip(),
                })
    except (ValueError, TypeError) as exc:
        return jsonify({"error": f"Invalid policy parameter: {exc}"}), 400

    with tempfile.TemporaryDirectory(prefix="dash-gate-") as tmp:
        tmp_path = Path(tmp)
        reports_dir = tmp_path / "reports"
        out_dir = tmp_path / "gate-out"
        policy_path = tmp_path / "policy.yaml"

        enabled_stages = body.get("enabled_stages")
        if isinstance(enabled_stages, list):
            reports_dir.mkdir(parents=True, exist_ok=True)
            allowed = {str(s) for s in enabled_stages}
            for sarif_file in reports_src.glob("*.sarif"):
                if sarif_file.stem in allowed:
                    shutil.copy2(sarif_file, reports_dir / sarif_file.name)
        else:
            shutil.copytree(reports_src, reports_dir)

        policy_path.write_text(yaml.safe_dump(policy_obj, sort_keys=False), encoding="utf-8")

        t0 = time.time()
        proc = subprocess.run(
            [
                PYTHON,
                str(REPO_ROOT / "gate" / "run_gate.py"),
                "--reports", str(reports_dir),
                "--policy", str(policy_path),
                "--out", str(out_dir),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        duration_s = round(time.time() - t0, 3)

        gate_result = _read_json(out_dir / "gate-result.json", {})
        findings = _read_json(out_dir / "findings.json", [])

    return jsonify({
        "exit_code": proc.returncode,
        "deploy_allowed": proc.returncode == 0,
        "duration_s": duration_s,
        "policy": policy_obj,
        "gate_result": gate_result,
        "findings": findings,
        "stderr": proc.stderr,
    })


RUNNABLE_STAGES = ("secrets", "sast", "sca", "iac", "container", "sbom")


@app.route("/api/run-stage", methods=["POST"])
def api_run_stage() -> Any:
    """Run a single security stage live against vulnerable or fixed demo-app."""
    body = request.get_json(silent=True) or {}
    stage = str(body.get("stage", "")).strip()
    dataset = str(body.get("target", "vulnerable")).strip()

    if stage not in RUNNABLE_STAGES:
        return jsonify({"error": f"Stage must be one of {RUNNABLE_STAGES}"}), 400
    if dataset not in ("vulnerable", "fixed"):
        return jsonify({"error": "target must be 'vulnerable' or 'fixed'"}), 400

    target_dir = REPO_ROOT / "demo-app" / dataset

    try:
        runner = _load_windows_runner()
    except Exception as exc:
        return jsonify({"error": f"Failed to load runner: {exc}"}), 500

    if not runner.check_tools():
        return jsonify({"error": "One or more cached Windows scanner tools are missing."}), 500

    if stage == "sast":
        runner.ensure_semgrep_cache()

    with tempfile.TemporaryDirectory(prefix=f"dash-stage-{stage}-") as tmp:
        reports_dir = Path(tmp)
        t0 = time.time()
        # Redirect runner print output during execution
        if stage == "sbom":
            ok = runner.run_sbom_native(target_dir, reports_dir)
        else:
            ok = runner.run_stage(stage, target_dir, reports_dir)
        duration_s = round(time.time() - t0, 2)

        sarif_path = reports_dir / stage / f"{stage}.sarif"
        sarif_data = _read_json(sarif_path, {})
        valid_sarif = False
        val_errors: list[str] = []
        findings: list[dict[str, Any]] = []

        if sarif_path.is_file():
            valid_sarif, val_errors = _validate.validate_sarif_file(sarif_path, stage=stage)
            if valid_sarif:
                findings = _validate.extract_findings(sarif_data)
                for f in findings:
                    f["stage"] = stage

        sbom_summary = None
        if stage == "sbom":
            sbom_summary = _read_json(
                reports_dir / "sbom" / "artifacts" / "sbom" / "sbom-summary.json", None
            )

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        sev = f.get("severity", "Low")
        if sev in counts:
            counts[sev] += 1

    return jsonify({
        "stage": stage,
        "target": f"demo-app/{dataset}",
        "tool": STAGE_TOOL_META.get(stage, {}).get("tool", stage),
        "ok": ok,
        "valid_sarif": valid_sarif,
        "validation_errors": val_errors,
        "duration_s": duration_s,
        "counts": counts,
        "findings": findings,
        "sbom_summary": sbom_summary,
        "sarif_preview": sarif_data,
    })


ALLOWED_CHECKS: dict[str, tuple[list[str], str, int]] = {
    "pytest": (
        [PYTHON, "-m", "pytest", "contracts/tests/", "demo-app/", "-v"],
        "pytest contracts/tests/ demo-app/ -v",
        60,
    ),
    "validate": (
        [PYTHON, "contracts/validate.py", "contracts/samples"],
        "python contracts/validate.py contracts/samples",
        30,
    ),
    "converter_tests": (
        [PYTHON, "scripts/test_stage_sarif.py"],
        "python scripts/test_stage_sarif.py",
        30,
    ),
    "integration": (
        [PYTHON, "eval/p5-integration/run_integration.py"],
        "python eval/p5-integration/run_integration.py",
        60,
    ),
}


@app.route("/api/run-check", methods=["POST"])
def api_run_check() -> Any:
    """Execute one of the allowlisted verification suites."""
    body = request.get_json(silent=True) or {}
    target = body.get("target", "")
    if target not in ALLOWED_CHECKS:
        return jsonify({
            "error": f"Unknown target '{target}'. Allowed: {sorted(ALLOWED_CHECKS)}"
        }), 400

    cmd, label, timeout_s = ALLOWED_CHECKS[target]
    t0 = time.time()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        duration_s = round(time.time() - t0, 2)
        return jsonify({
            "target": target,
            "command": label,
            "exit_code": proc.returncode,
            "duration_s": duration_s,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        })
    except subprocess.TimeoutExpired:
        return jsonify({
            "target": target,
            "command": label,
            "exit_code": 124,
            "duration_s": timeout_s,
            "stdout": "",
            "stderr": f"Command timed out after {timeout_s}s",
        }), 504


if __name__ == "__main__":
    port = int(os.environ.get("DASHBOARD_PORT", "8080"))
    print(f"DevSecOps Dashboard running at http://127.0.0.1:{port}", file=sys.stderr)
    app.run(host="127.0.0.1", port=port, debug=False)
