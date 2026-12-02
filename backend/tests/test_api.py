import hashlib
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "samples"))
from generate_auth_log import generate  # noqa: E402

SAMPLE = ("\n".join(generate(7)) + "\n").encode()


def _new_case(client, name="Test case"):
    r = client.post("/cases", json={"name": name, "description": "pytest"})
    assert r.status_code == 201
    return r.json()["case_id"]


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_upload_parse_hash_and_search(client):
    case_id = _new_case(client)

    r = client.post(f"/cases/{case_id}/evidence", files={"file": ("auth.log", SAMPLE, "text/plain")})
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["status"] == "parsed"
    assert ev["log_type"] == "syslog"
    assert ev["sha256"] == hashlib.sha256(SAMPLE).hexdigest()
    assert ev["event_count"] > 100
    assert ev["parse_errors"] == 1  # the deliberate garbage line

    # Integrity check passes and the stored original is read-only
    v = client.get(f"/evidence/{ev['evidence_id']}/verify").json()
    assert v["match"] is True
    stored = next(Path(os.environ["EVIDENCE_DIR"], case_id).iterdir())
    assert not stored.stat().st_mode & stat.S_IWUSR

    # Filter: attacker IP, failed logins
    r = client.get(f"/cases/{case_id}/events", params={"ip": "203.0.113.45", "event_type": "auth_failure"})
    page = r.json()
    assert page["total"] == 25
    times = [i["timestamp_utc"] for i in page["items"]]
    assert times == sorted(times)  # chronological

    # Time window filter
    r = client.get(f"/cases/{case_id}/events",
                   params={"start": "2026-11-29T02:00:00Z", "end": "2026-11-29T03:00:00Z"})
    assert r.json()["total"] >= 28

    # Event detail exposes the original record
    eid = page["items"][0]["event_id"]
    d = client.get(f"/events/{eid}").json()
    assert d["raw_record"].startswith("Nov 29")
    assert d["raw_record_reference"].startswith("line:")

    facets = client.get(f"/cases/{case_id}/events/facets").json()
    assert any(f["value"] == "auth_failure" for f in facets["event_type"])


def test_tamper_detected(client):
    case_id = _new_case(client, "tamper")
    ev = client.post(f"/cases/{case_id}/evidence", files={"file": ("a.log", SAMPLE, "text/plain")}).json()
    stored = Path(os.environ["EVIDENCE_DIR"], case_id, f"{ev['evidence_id']}.log")
    os.chmod(stored, stat.S_IRUSR | stat.S_IWUSR)
    stored.write_bytes(SAMPLE + b"tampered\n")
    assert client.get(f"/evidence/{ev['evidence_id']}/verify").json()["match"] is False


def test_rejects_bad_uploads(client):
    case_id = _new_case(client, "bad")
    assert client.post(f"/cases/{case_id}/evidence", files={"file": ("x.exe", b"MZ", "application/octet-stream")}).status_code == 415
    assert client.post(f"/cases/{case_id}/evidence", files={"file": ("x.log", b"", "text/plain")}).status_code == 400
    r = client.post(f"/cases/{case_id}/evidence", files={"file": ("x.log", b"not a log at all\n", "text/plain")})
    assert r.json()["status"] == "failed"
    assert client.post("/cases/nope/evidence", files={"file": ("x.log", SAMPLE, "text/plain")}).status_code == 404
