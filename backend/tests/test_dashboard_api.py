"""Phase 4: dashboard endpoints."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples"))
from generate_auth_log import generate  # noqa: E402

SAMPLE = ("\n".join(generate(7)) + "\n").encode()


@pytest.fixture(scope="module")
def case_id(client, investigator):
    cid = client.post("/cases", json={"name": "dashboard"}, headers=investigator).json()["case_id"]
    client.post(f"/cases/{cid}/evidence", files={"file": ("auth.log", SAMPLE, "text/plain")}, headers=investigator)
    client.post(f"/cases/{cid}/analysis", headers=investigator)
    return cid


def test_summary(client, analyst, case_id):
    s = client.get(f"/cases/{case_id}/summary", headers=analyst).json()
    assert s["events"] == 227
    assert s["bucket"] == "hour"  # ~1.5 days of logs
    assert sum(b["count"] for b in s["histogram"]) == 227
    hours = [b["t"] for b in s["histogram"]]
    assert hours == sorted(hours) and len(hours) == len(set(hours))
    # one bucket for every hour between first and last event, even empty ones, so gaps in the logs show
    from datetime import datetime
    first = datetime.fromisoformat(s["first_event"]).replace(minute=0, second=0, microsecond=0)
    last = datetime.fromisoformat(s["last_event"])
    assert len(hours) == int((last - first).total_seconds() // 3600) + 1
    assert s["by_source_ip"][0]["value"] == "203.0.113.45"  # attacker IP is the most frequent
    assert s["evidence_by_status"] == {"parsed": 1}
    assert s["findings"]["by_severity"]["critical"] >= 1
    assert s["findings"]["by_review_status"]["open"] >= 1


def test_summary_empty_case(client, investigator):
    cid = client.post("/cases", json={"name": "empty-dash"}, headers=investigator).json()["case_id"]
    s = client.get(f"/cases/{cid}/summary", headers=investigator).json()
    assert s["events"] == 0 and s["histogram"] == [] and s["findings"] is None


def test_timeline(client, analyst, case_id):
    t = client.get(f"/cases/{case_id}/timeline", headers=analyst).json()
    assert t["total"] == 227 and t["returned"] == 227 and not t["truncated"]
    times = [e["t"] for e in t["events"]]
    assert times == sorted(times)
    assert all(f["kind"] != "correlation" for f in t["findings"])
    assert any(f["detector"] == "brute_force_success" for f in t["findings"])

    small = client.get(f"/cases/{case_id}/timeline", params={"limit": 10}, headers=analyst).json()
    assert small["returned"] == 10 and small["truncated"]

    win = client.get(f"/cases/{case_id}/timeline", headers=analyst,
                     params={"start": "2026-11-29T02:00:00Z", "end": "2026-11-29T02:30:00Z",
                             "min_finding_severity": "high"}).json()
    assert win["total"] >= 28
    assert all(f["severity"] in ("high", "critical") for f in win["findings"])


def test_dashboard_requires_login(client, case_id):
    assert client.get(f"/cases/{case_id}/summary").status_code == 401
    assert client.get(f"/cases/{case_id}/timeline").status_code == 401
