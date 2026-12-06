"""Unit tests for the DevSecOps Pipeline Web Dashboard."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_DASH_DIR = Path(__file__).resolve().parent.parent
if str(_DASH_DIR) not in sys.path:
    sys.path.insert(0, str(_DASH_DIR))

from app import app  # noqa: E402


@pytest.fixture()
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_index_and_favicon(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"DevSecOps Security Pipeline" in resp.data
    assert b"favicon.svg" in resp.data

    fav = client.get("/static/favicon.svg")
    assert fav.status_code == 200
    assert b"#0B3048" in fav.data and b"#B9F12F" in fav.data


def test_overview_endpoint(client):
    resp = client.get("/api/overview")
    assert resp.status_code == 200
    data = resp.get_json()
    assert len(data["stages"]) == 7
    assert len(data["seeded_vulnerabilities"]) == 10
    assert data["canonical"]["vulnerable"]["gate_result"]["decision"] == "fail"
    assert data["canonical"]["fixed"]["gate_result"]["decision"] == "pass"
    assert len(data["sbom"]["components"]) == 7


def test_code_diff_endpoint(client):
    resp = client.get("/api/code-diff")
    assert resp.status_code == 200
    files = resp.get_json()["files"]
    assert [f["filename"] for f in files] == ["config.py", "app.py", "requirements.txt", "Dockerfile"]
    assert all(len(f["vuln_lines"]) > 0 and len(f["fixed_lines"]) > 0 for f in files)


def test_evaluate_scenarios(client):
    # Vulnerable enforce blocks
    r1 = client.post("/api/evaluate", json={"dataset": "vulnerable", "mode": "enforce"}).get_json()
    assert r1["exit_code"] == 1 and r1["deploy_allowed"] is False

    # Fixed enforce allows
    r2 = client.post("/api/evaluate", json={"dataset": "fixed", "mode": "enforce"}).get_json()
    assert r2["exit_code"] == 0 and r2["deploy_allowed"] is True

    # Audit allows despite fail
    r3 = client.post("/api/evaluate", json={"dataset": "vulnerable", "mode": "audit"}).get_json()
    assert r3["exit_code"] == 0 and r3["gate_result"]["decision"] == "fail"

    # Stage filter works
    r4 = client.post(
        "/api/evaluate",
        json={"dataset": "vulnerable", "mode": "enforce", "enabled_stages": ["iac"]},
    ).get_json()
    assert r4["exit_code"] == 0
    assert all(f["stage"] == "iac" for f in r4["findings"])


def test_run_stage_validation_and_sbom(client):
    bad = client.post("/api/run-stage", json={"stage": "invalid", "target": "vulnerable"})
    assert bad.status_code == 400

    resp = client.post("/api/run-stage", json={"stage": "sbom", "target": "vulnerable"})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ok"] is True
    assert data["valid_sarif"] is True
    assert data["sbom_summary"]["component_count"] >= 7


def test_run_check_endpoints(client):
    bad = client.post("/api/run-check", json={"target": "rm -rf /"})
    assert bad.status_code == 400

    ok = client.post("/api/run-check", json={"target": "validate"})
    assert ok.status_code == 200
    assert ok.get_json()["exit_code"] == 0
