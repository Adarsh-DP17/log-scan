"""Unit tests for the analysis engine. They run on plain Ev objects: no database, no API."""
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.analysis.anomaly import detect_anomalies
from app.analysis.base import AnalysisParams, Ev, as_utc
from app.analysis.correlate import correlate
from app.analysis.rules import brute_force, file_activity_burst, off_hours_login, run_rules
from app.analysis.runner import analyze
from app.parsers.syslog_parser import SyslogParser

T0 = datetime(2026, 11, 29, 2, 0, tzinfo=timezone.utc)
P = AnalysisParams()


def ev(minutes=0.0, event_type="generic", *, user=None, ip=None, host="h1", process=None, path=None,
       command=None, conf="exact", seconds=None):
    ts = T0 + (timedelta(seconds=seconds) if seconds is not None else timedelta(minutes=minutes))
    return Ev(str(uuid.uuid4()), ts, host, user, event_type, "info", ip, process, None, path, conf,
              {"command": command} if command else None)


def fails(n, ip="203.0.113.9", user="admin", start=0.0, step_s=5):
    return [ev(seconds=start * 60 + i * step_s, event_type="auth_failure", user=user, ip=ip) for i in range(n)]


# ---------- rules ----------

def test_brute_force_threshold_boundary():
    assert brute_force(fails(9), P) == []
    out = brute_force(fails(10), P)
    assert [d.detector for d in out] == ["brute_force"]
    assert out[0].explanation["failed_attempts"] == 10
    assert out[0].explanation["threshold"] == 10


def test_brute_force_spread_out_does_not_fire():
    slow = fails(20, step_s=60)  # one failure per minute: never 10 inside 5 minutes
    assert brute_force(slow, P) == []


def test_brute_force_followed_by_success_is_critical():
    evs = fails(12) + [ev(minutes=2, event_type="auth_success", user="admin", ip="203.0.113.9")]
    out = {d.detector: d for d in brute_force(evs, P)}
    assert out["brute_force_success"].severity == "critical"
    roles = dict((r, 0) for _, r in out["brute_force_success"].events)
    assert set(roles) == {"trigger", "context"}  # success = trigger, failures = context


def test_success_from_other_ip_does_not_escalate():
    evs = fails(12) + [ev(minutes=2, event_type="auth_success", user="admin", ip="198.51.100.1")]
    assert [d.detector for d in brute_force(evs, P)] == ["brute_force"]


def test_sensitive_command_and_benign_command():
    evs = [ev(event_type="privilege_escalation", user="admin", command="/bin/cat /etc/shadow"),
           ev(event_type="privilege_escalation", user="bob", command="/usr/bin/systemctl status nginx")]
    out = [d for d in run_rules(evs, P) if d.detector == "sensitive_privileged_command"]
    assert len(out) == 1 and out[0].explanation["why"] == ["reads or edits password hashes"]


def test_file_burst_ransomware_indicator():
    burst = [ev(seconds=i * 0.5, event_type="file_create", process="C:\\Users\\x\\locker.exe",
                path=f"C:\\Users\\x\\Documents\\f{i}.docx.locked") for i in range(60)]
    out = file_activity_burst(burst, P)
    assert len(out) == 1 and out[0].severity == "high"
    assert "locked" in out[0].explanation["extensions"]
    assert file_activity_burst(burst[:40], P) == []  # below threshold


def test_off_hours_grouped_per_user_per_day_and_flags_uncertain_time():
    evs = [ev(minutes=m, event_type="auth_success", user="alice", conf="inferred") for m in (0, 30, 60)]
    out = off_hours_login(evs, P)
    assert len(out) == 1
    assert out[0].explanation["timestamp_confidence"] == ["inferred"]
    assert "UTC" in out[0].explanation["limitation"]


def test_usb_has_limitation_note():
    out = [d for d in run_rules([ev(event_type="device_connected")], P) if d.detector == "usb_device_connected"]
    assert "does not prove" in out[0].explanation["limitation"]


# ---------- correlation ----------

def test_correlation_identifier_link_is_high_confidence():
    evs = fails(12) + [ev(minutes=2, event_type="auth_success", user="admin", ip="203.0.113.9"),
                       ev(minutes=4, event_type="privilege_escalation", user="admin", command="cat /etc/shadow")]
    rules = run_rules(evs, P)
    corr = correlate(rules, P, evs)
    assert len(corr) == 1
    assert corr[0].confidence == "high"
    assert {l["type"] for l in corr[0].explanation["links"]} == {"identifier"}


def test_correlation_host_only_is_low_and_respects_gap():
    a = run_rules([ev(minutes=0, event_type="user_created", user="new1")], P)
    b = run_rules([ev(minutes=5, event_type="device_connected")], P)
    corr = correlate(a + b, P)
    assert len(corr) == 1 and corr[0].confidence == "low"
    far = run_rules([ev(minutes=30, event_type="device_connected")], P)
    assert correlate(a + far, P) == []  # beyond the 10-minute heuristic gap


def test_shared_office_ip_is_not_an_identifier():
    evs = [ev(minutes=0, event_type="auth_success", user=u, ip="10.0.0.1") for u in ("a", "b", "c")]
    d1 = run_rules([evs[0]], P)  # off-hours login for a
    d2 = run_rules([ev(minutes=40, event_type="auth_success", user="b", ip="10.0.0.1")], P)
    corr = correlate(d1 + d2, P, evs)
    assert corr == []  # same IP, different users, 40 min apart: no link
    assert correlate(d1 + d2, P, []) != []  # without the shared-IP rule they would be linked


# ---------- anomaly ----------

def test_anomaly_skips_small_datasets():
    drafts, summary = detect_anomalies([ev(minutes=m) for m in range(5)], P)
    assert drafts == [] and summary["status"] == "skipped"


def _synthetic_events():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "samples"))
    from generate_auth_log import generate

    path = Path(__file__).parent / "_synthetic_tmp.log"
    path.write_text("\n".join(generate(7)) + "\n")
    try:
        out = []
        for d in SyslogParser().parse(path):
            if isinstance(d, dict):
                out.append(Ev(str(uuid.uuid4()), as_utc(d["timestamp_utc"]), d.get("host"), d.get("user"),
                              d["event_type"], d.get("severity"), d.get("source_ip"), d.get("process"),
                              d.get("process_id"), d.get("file_path"), d["timestamp_confidence"], d.get("extra")))
        return out
    finally:
        path.unlink()


def test_anomaly_ranks_attack_window_highest():
    drafts, summary = detect_anomalies(_synthetic_events(), P)
    assert summary["status"] == "completed"
    top = max(drafts, key=lambda d: d.score)
    assert top.explanation["window"]["user"] == "admin"
    assert top.explanation["top_features"][0]["feature"] in ("events", "failed_logins")


def test_full_pipeline_on_synthetic_incident():
    drafts, _ = analyze(_synthetic_events(), P)
    detectors = {d.detector for d in drafts}
    assert {"brute_force", "brute_force_success", "sensitive_privileged_command", "account_created",
            "usb_device_connected", "isolation_forest", "correlator"} <= detectors
    chain = max((d for d in drafts if d.kind == "correlation"), key=lambda d: len(d.members))
    steps = [s["detector"] for s in chain.explanation["sequence"]]
    assert steps.index("brute_force") < steps.index("sensitive_privileged_command") < steps.index("account_created")
    assert chain.severity == "critical"
    assert chain.confidence in ("high", "medium")
