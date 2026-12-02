import hashlib
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "samples"))
from generate_auth_log import generate  # noqa: E402

SAMPLE = ("\n".join(generate(7)) + "\n").encode()


def _new_case(client, headers, name="Test case"):
    r = client.post("/cases", json={"name": name, "description": "pytest"}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["case_id"]


def _upload(client, headers, case_id, name="auth.log", data=SAMPLE):
    return client.post(f"/cases/{case_id}/evidence", files={"file": (name, data, "text/plain")}, headers=headers)


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_upload_parse_hash_and_search(client, investigator, analyst):
    case_id = _new_case(client, investigator)

    r = _upload(client, investigator, case_id)
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "pending"  # parsing happens in the background
    evidence_id = r.json()["evidence_id"]

    # TestClient runs background tasks before returning, so parsing is done now
    ev = client.get(f"/evidence/{evidence_id}", headers=analyst).json()
    assert ev["status"] == "parsed"
    assert ev["log_type"] == "syslog"
    assert ev["sha256"] == hashlib.sha256(SAMPLE).hexdigest()
    assert ev["event_count"] == 227
    assert ev["parse_errors"] == 1
    assert ev["uploaded_by"] is not None

    v = client.get(f"/evidence/{evidence_id}/verify", headers=analyst).json()
    assert v["match"] is True
    stored = next(Path(os.environ["EVIDENCE_DIR"], case_id).iterdir())
    assert not stored.stat().st_mode & stat.S_IWUSR

    r = client.get(f"/cases/{case_id}/events", params={"ip": "203.0.113.45", "event_type": "auth_failure"},
                   headers=analyst)
    page = r.json()
    assert page["total"] == 25
    times = [i["timestamp_utc"] for i in page["items"]]
    assert times == sorted(times)

    eid = page["items"][0]["event_id"]
    d = client.get(f"/events/{eid}", headers=analyst).json()
    assert d["raw_record"].startswith("Nov 29")

    facets = client.get(f"/cases/{case_id}/events/facets", headers=analyst).json()
    assert any(f["value"] == "auth_failure" for f in facets["event_type"])


def test_provenance_history(client, investigator, analyst):
    case_id = _new_case(client, investigator, "provenance")
    evidence_id = _upload(client, investigator, case_id).json()["evidence_id"]
    client.get(f"/evidence/{evidence_id}/verify", headers=analyst)

    steps = client.get(f"/evidence/{evidence_id}/history", headers=analyst).json()
    assert [s["step"] for s in steps] == ["uploaded", "parse_started", "parse_completed", "verified"]
    assert steps[0]["details"]["sha256"] == hashlib.sha256(SAMPLE).hexdigest()
    assert steps[2]["details"]["parser"] == "syslog"
    assert steps[2]["details"]["parser_version"] == "1.0.0"
    assert steps[2]["details"]["events"] == 227


def test_tamper_detected_and_audited(client, investigator, admin):
    case_id = _new_case(client, investigator, "tamper")
    ev = _upload(client, investigator, case_id, "a.log").json()
    stored = Path(os.environ["EVIDENCE_DIR"], case_id, f"{ev['evidence_id']}.log")
    os.chmod(stored, stat.S_IRUSR | stat.S_IWUSR)
    stored.write_bytes(SAMPLE + b"tampered\n")
    assert client.get(f"/evidence/{ev['evidence_id']}/verify", headers=investigator).json()["match"] is False

    log = client.get("/audit", params={"action": "evidence_verify", "success": False}, headers=admin).json()
    assert any(i["resource_id"] == ev["evidence_id"] for i in log["items"])


def test_rejects_bad_uploads(client, investigator):
    case_id = _new_case(client, investigator, "bad")
    assert _upload(client, investigator, case_id, "x.exe", b"MZ").status_code == 415
    assert _upload(client, investigator, case_id, "x.log", b"").status_code == 400
    r = _upload(client, investigator, case_id, "x.log", b"not a log at all\n")
    assert client.get(f"/evidence/{r.json()['evidence_id']}", headers=investigator).json()["status"] == "failed"
    assert _upload(client, investigator, "nope", "x.log").status_code == 404
