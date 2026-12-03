"""Phase 3 API: run analysis on uploaded evidence, list and inspect findings, review them."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples"))
from generate_auth_log import generate  # noqa: E402

SAMPLE = ("\n".join(generate(7)) + "\n").encode()


@pytest.fixture(scope="module")
def analyzed(client, investigator):
    case_id = client.post("/cases", json={"name": "analysis"}, headers=investigator).json()["case_id"]
    client.post(f"/cases/{case_id}/evidence", files={"file": ("auth.log", SAMPLE, "text/plain")},
                headers=investigator)
    r = client.post(f"/cases/{case_id}/analysis", headers=investigator)
    assert r.status_code == 202, r.text
    run = client.get(f"/analysis/{r.json()['run_id']}", headers=investigator).json()
    assert run["status"] == "completed", run
    return case_id, run


def test_run_summary(analyzed):
    _, run = analyzed
    s = run["summary"]
    assert s["events_analyzed"] == 227
    assert s["anomaly"]["status"] == "completed"
    assert s["by_kind"]["rule"] >= 5 and s["by_kind"]["correlation"] >= 1
    assert run["params"]["brute_force_threshold"] == 10  # stored for reproducibility


def test_findings_sorted_by_severity(client, analyst, analyzed):
    case_id, run = analyzed
    page = client.get(f"/cases/{case_id}/findings", headers=analyst).json()
    assert page["run_id"] == run["run_id"]
    order = ["info", "low", "medium", "high", "critical"]
    ranks = [order.index(f["severity"]) for f in page["items"]]
    assert ranks == sorted(ranks, reverse=True)
    assert page["items"][0]["severity"] == "critical"

    high = client.get(f"/cases/{case_id}/findings", params={"min_severity": "high"}, headers=analyst).json()
    assert all(f["severity"] in ("high", "critical") for f in high["items"])


def test_finding_detail_links_to_source_events(client, analyst, analyzed):
    case_id, _ = analyzed
    bf = client.get(f"/cases/{case_id}/findings", params={"detector": "brute_force_success"},
                    headers=analyst).json()["items"][0]
    d = client.get(f"/findings/{bf['finding_id']}", headers=analyst).json()
    assert d["explanation"]["threshold"] == 10
    roles = {e["role"] for e in d["events"]}
    assert roles == {"trigger", "context"}
    trigger = next(e for e in d["events"] if e["role"] == "trigger")
    assert trigger["event_type"] == "auth_success" and trigger["source_ip"] == "203.0.113.45"
    assert trigger["raw_record_reference"].startswith("line:")  # traceable to the original file


def test_correlation_lists_members_in_order(client, analyst, analyzed):
    case_id, _ = analyzed
    corr = client.get(f"/cases/{case_id}/findings", params={"kind": "correlation"}, headers=analyst).json()
    chain = max(corr["items"], key=lambda f: f["event_count"])
    d = client.get(f"/findings/{chain['finding_id']}", headers=analyst).json()
    detectors = [m["detector"] for m in d["members"]]
    assert detectors.index("brute_force") < detectors.index("account_created")
    assert d["explanation"]["links"] and "limitation" in d["explanation"]


def test_review_workflow_and_audit(client, analyst, investigator, admin, analyzed):
    case_id, _ = analyzed
    f = client.get(f"/cases/{case_id}/findings", params={"detector": "off_hours_login"},
                   headers=analyst).json()["items"][0]
    url = f"/findings/{f['finding_id']}/review"
    assert client.patch(url, json={"status": "dismissed"}, headers=analyst).status_code == 403
    r = client.patch(url, json={"status": "dismissed", "note": "Known night shift"}, headers=investigator)
    assert r.status_code == 200
    assert r.json()["review_status"] == "dismissed" and r.json()["reviewed_by"]

    dismissed = client.get(f"/cases/{case_id}/findings", params={"review_status": "dismissed"},
                           headers=analyst).json()
    assert [i["finding_id"] for i in dismissed["items"]] == [f["finding_id"]]

    log = client.get("/audit", params={"action": "finding_review"}, headers=admin).json()
    assert log["items"][0]["details"] == {"from": "open", "to": "dismissed", "note": "Known night shift"}


def test_custom_params_change_results(client, investigator, analyzed):
    case_id, _ = analyzed
    r = client.post(f"/cases/{case_id}/analysis", json={"brute_force_threshold": 50, "anomaly_enabled": False},
                    headers=investigator)
    run = client.get(f"/analysis/{r.json()['run_id']}", headers=investigator).json()
    assert "brute_force" not in run["summary"]["by_detector"]
    assert run["summary"]["anomaly"]["status"] == "disabled"
    # the newest run is now the default for the findings list
    page = client.get(f"/cases/{case_id}/findings", headers=investigator).json()
    assert page["run_id"] == run["run_id"]
    assert len(client.get(f"/cases/{case_id}/analysis", headers=investigator).json()) == 2


def test_rules_endpoint_and_permissions(client, analyst):
    r = client.get("/analysis/rules", headers=analyst).json()
    assert "brute_force" in [x["id"] for x in r["rules"]]
    assert r["default_params"]["anomaly_contamination"] == 0.05
    assert client.post("/cases/x/analysis", headers=analyst).status_code == 403


def test_analysis_waits_for_parsing(client, investigator):
    from app import models
    from app.database import SessionLocal

    case_id = client.post("/cases", json={"name": "busy"}, headers=investigator).json()["case_id"]
    db = SessionLocal()
    db.add(models.Evidence(case_id=case_id, original_filename="x.log", stored_path="/nonexistent",
                           size_bytes=1, sha256="0" * 64, log_type="unknown", status="processing"))
    db.commit()
    db.close()
    assert client.post(f"/cases/{case_id}/analysis", headers=investigator).status_code == 409


def test_empty_case_completes_with_no_findings(client, investigator):
    case_id = client.post("/cases", json={"name": "empty"}, headers=investigator).json()["case_id"]
    run_id = client.post(f"/cases/{case_id}/analysis", headers=investigator).json()["run_id"]
    run = client.get(f"/analysis/{run_id}", headers=investigator).json()
    assert run["status"] == "completed" and run["summary"]["findings"] == 0
