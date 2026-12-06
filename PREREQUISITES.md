# Prerequisites & Safe Execution Guide

This guide explains everything teammates (`@samiksha-mittewad`, `@suyog2694`, `@TheCodingCat027`, `@mastudcodes`) and evaluators need to **safely** install, verify, and run `devsecops-pipeline` on their own machines before and after cloning from GitHub.

---

## 1. Critical Safety Rules (Read First)

1. **Never deploy `demo-app/vulnerable/`**
   - `demo-app/vulnerable/` contains **10 intentional vulnerabilities (`V1–V8`)**, including SQL injection, MD5 password hashing, Flask `debug=True` (interactive debugger RCE risk), outdated dependencies, and a root-user Dockerfile.
   - **Never** expose it to any public or campus network, and **never** reuse its code in real applications.
2. **Never install `demo-app/vulnerable/requirements.txt` into your Python environment**
   - That file intentionally pins outdated packages (`Flask==1.0.2`, `Jinja2==2.10`, `PyYAML==5.1`, `Werkzeug==0.15.4`) with known CVEs so Trivy and Syft can detect them.
   - Always install dependencies from `contracts/requirements.txt` and `demo-app/fixed/requirements.txt` instead.
3. **Fake AWS Credentials & GitHub Push Protection**
   - `demo-app/vulnerable/config.py` intentionally contains AWS's standard dummy example keys (`AKIAIOSFODNN7EXAMPLE` / `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`) to test Gitleaks (`V1`).
   - These keys are non-functional, but **GitHub Push Protection** may block `git push`. If prompted by GitHub, follow the bypass link and select **"It's used in tests"** / **"Allow secret"** (`Test credential - known fake value`).
   - Never commit real secrets or `.env` files (`.env`, `.venv/`, `reports/`, and `gate-out/` are excluded by `.gitignore`).
4. **Local Dashboard Networking**
   - `dashboard/app.py` binds only to loopback (`127.0.0.1:8080`, `debug=False`). Because it can execute local test/scanner subprocesses on your machine, keep it bound to `127.0.0.1` and do not expose port `8080` externally.

---

## 2. Software Prerequisites

### Required for Core Tests, Gate, & Web Dashboard (Offline-Ready)
| Requirement | Version | Purpose |
|---|---|---|
| **Python** | `3.11+` (tested on `3.11` & `3.13.2`) | Contracts validator, Policy Gate, Flask demo app, Web Dashboard, Pytest |
| **Git** | Any recent version | Cloning repo and Gitleaks repository history scan |
| **Git Bash** *(Windows only)* | Standard Git for Windows (`C:\Program Files\Git\bin\bash.exe`) | Needed only if running `.sh` stage scripts or individual live stages on Windows |

### Optional (For Full Container / Live Tool Runs)
| Requirement | Purpose |
|---|---|
| **GNU Make** | Convenience targets (`make setup`, `make test`, `make validate`) |
| **Docker** | Building container images in CI (`build-image`) and running the disabled `dast` (OWASP ZAP `2.15.0`) stage. Locally, `container` falls back to Trivy filesystem mode if Docker is absent. |

---

## 3. Clean Environment Setup

Clone the repository and create an isolated virtual environment inside `devsecops-pipeline/`:

### Windows (PowerShell)
```powershell
cd devsecops-pipeline
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install -r contracts/requirements.txt
.\.venv\Scripts\pip.exe install -r demo-app/fixed/requirements.txt
```

### Linux / macOS (bash)
```bash
cd devsecops-pipeline
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r contracts/requirements.txt
.venv/bin/pip install -r demo-app/fixed/requirements.txt
```

> **Note:** `contracts/requirements.txt` installs `jsonschema==4.23.0`, `PyYAML==6.0.2`, and `pytest==8.3.4`. `demo-app/fixed/requirements.txt` installs `Flask==3.1.0` and its safe dependencies, which also power `dashboard/app.py`.

---

## 4. Safe Verification Without Installing External Scanners

Everything below runs **100% locally and offline** using only the Python `.venv` created above:

```powershell
# 1. Run unit tests (contracts + demo-app + dashboard)
.\.venv\Scripts\python.exe -m pytest contracts/tests/ demo-app/ dashboard/tests/ -v

# 2. Validate SARIF samples and baseline policy
.\.venv\Scripts\python.exe contracts/validate.py contracts/samples
.\.venv\Scripts\python.exe contracts/validate.py --policy security-policy.yaml

# 3. Run P2 SARIF converter unit tests (23 checks)
.\.venv\Scripts\python.exe scripts/test_stage_sarif.py

# 4. Run Phase 5 end-to-end gate integration (4 scenarios)
.\.venv\Scripts\python.exe eval/p5-integration/run_integration.py
```

*(On Linux/macOS, replace `.\.venv\Scripts\python.exe` with `.venv/bin/python`.)*

---

## 5. Launching the Interactive Web Dashboard

From `devsecops-pipeline/`:

```powershell
# Windows
.\.venv\Scripts\python.exe dashboard\app.py
```
```bash
# Linux / macOS
.venv/bin/python dashboard/app.py
```

Then open **http://127.0.0.1:8080** in your browser. *(Use `DASHBOARD_PORT=8081` if port `8080` is already in use.)*

---

## 6. Installing Live Security Scanners (Optional for Live Stage Execution)

Each stage pins a specific scanner version. You only need these if you want to run live scans (`run-local-pipeline.sh`, `run_pipeline_windows.py`, or the dashboard's **Individual Stage Runner**):

| Stage | Tool | Pinned Version | Notes |
|---|---|---|---|
| `secrets` | Gitleaks | `8.21.2` | Scans working tree + Git history |
| `sast` | Semgrep | `1.100.0` (installed in `.venv` / cache) | Registry packs require internet unless `SAST_ALLOW_OFFLINE=1` |
| `sca` | Trivy (fs) | `0.76.2` | First run downloads vulnerability DB (`trivy-db`) |
| `iac` | Hadolint + Checkov | `2.12.0` / `3.2.405` | Checkov is a Python package (`pip install checkov==3.2.405`) |
| `container` | Trivy (image/fs) + Posture | `0.76.2` | Uses `run_posture.py` (`DSP-IMG-001/002`) |
| `sbom` | Syft | `1.18.1` | Generates CycloneDX SBOM (`sbom.cdx.json`) |
| `dast` | OWASP ZAP *(disabled)* | `2.15.0` | Disabled in `stages/stages.json`; requires Docker |

### Linux / macOS
Each stage's `stages/<name>/install.sh` automatically downloads and caches its binary into `~/.cache/devsecops/` when you run `bash scripts/run-local-pipeline.sh demo-app/vulnerable`.

### Windows
The `install.sh` scripts target Linux/macOS tarballs. To run live stages on Windows via `eval/p5-integration/run_pipeline_windows.py` or the Dashboard's **Individual Stage Runner**:
1. Install Python-based scanners into `.venv`:
   ```powershell
   .\.venv\Scripts\pip.exe install semgrep==1.100.0 checkov==3.2.405
   ```
   *(If using another Semgrep version already installed in `.venv`, ensure `semgrep.exe` is present in `.venv\Scripts\`.)*
2. Place the Windows `.exe` binaries in `%USERPROFILE%\.cache\devsecops\`:
   - `%USERPROFILE%\.cache\devsecops\gitleaks-8.21.2\gitleaks.exe`
   - `%USERPROFILE%\.cache\devsecops\hadolint-2.12.0\hadolint.exe`
   - `%USERPROFILE%\.cache\devsecops\trivy-bin\trivy.exe`
   - `%USERPROFILE%\.cache\devsecops\syft-1.18.1\syft.exe`
3. Run the Windows pipeline against `demo-app/vulnerable`:
   ```powershell
   .\.venv\Scripts\python.exe eval/p5-integration/run_pipeline_windows.py vulnerable
   ```
   > **Expected Git-History Behavior on `demo-app/fixed`:** Running the live `secrets` stage via `run_pipeline_windows.py fixed` still flags secrets because Gitleaks scans the repository's full Git commit history (`--log-opts "--all"`), where `demo-app/vulnerable/config.py` exists. Use `eval/p5-integration/run_integration.py` (or the Dashboard Simulator) for clean Before vs. After comparisons.

---

## 7. Team Ownership & GitHub Push Checklist

Per `CODEOWNERS` and `docs/branch-protection.md`:
- **P1 (`@samiksha-mittewad`)**: `.github/`, `demo-app/`, `scripts/`, `Makefile`, `README.md`, `eval/p1-performance/`, `docs/p1-*`
- **P2 (`@suyog2694`)**: `stages/secrets/`, `stages/sast/`, `stages/sca/`, `eval/p2-code/`, `docs/p2-*`
- **P3 (`@TheCodingCat027`)**: `stages/iac/`, `stages/container/`, `stages/sbom/`, `stages/dast/`, `eval/p3-container/`, `docs/p3-*`, `demo-app/fixed/Dockerfile`
- **P4 (`@mastudcodes`)**: `security-policy.yaml`, `gate/`, `eval/p4-policy/`, `docs/p4-*`
- **Shared Frozen Contracts (`/contracts/`)**: Requires approval from **all four** members (`docs/team-signoff.md`).

Before pushing to GitHub:
1. Run `git status` and confirm `.venv/`, `reports/`, `gate-out/`, `.pytest_cache/`, and `.env` are **not** staged.
2. Run `pytest contracts/tests/ demo-app/ dashboard/tests/ -v` to confirm all tests pass.
3. If GitHub Push Protection flags `demo-app/vulnerable/config.py`, allow the known fake test credential via the URL GitHub prints in your terminal.
