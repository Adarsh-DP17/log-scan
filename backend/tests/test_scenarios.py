"""Phase 5: Windows JSON parser, username normalization, new rules, synthetic scenarios."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.analysis.base import AnalysisParams, Ev, as_utc
from app.analysis.rules import removable_media_copy, suspicious_process_execution
from app.analysis.runner import analyze
from app.parsers import ParseError, detect_parser
from app.parsers.evtx_parser import normalize_user
from app.parsers.winjson_parser import WinJsonParser
from app.synthetic import SCENARIOS

P = AnalysisParams()
T0 = datetime(2026, 11, 25, 9, 0, tzinfo=timezone.utc)


def _line(**kw):
    base = {"EventID": 4624, "TimeCreated": "2026-11-25T09:02:11.123Z", "Computer": "WS-1",
            "Channel": "Security", "Provider": "Microsoft-Windows-Security-Auditing", "Level": 0,
            "EventData": {"TargetUserName": "jdoe", "IpAddress": "10.0.0.5", "LogonType": "10"}}
    base.update(kw)
    return json.dumps(base)


def test_winjson_parser(tmp_path):
    p = tmp_path / "x.jsonl"
    alias = json.dumps({"Id": 4688, "TimeCreated": "2026-11-25T09:05:00Z", "MachineName": "WS-2",
                        "LogName": "Security", "ProviderName": "Microsoft-Windows-Security-Auditing",
                        "EventData": {"SubjectUserName": "CORP\\asmith", "NewProcessName": "C:\\x.exe"}})
    p.write_text(_line() + "\n" + alias + "\n{broken\n")
    parser = detect_parser(p)
    assert isinstance(parser, WinJsonParser)
    out = list(parser.parse(p))
    logon, proc, bad = out
    assert logon["event_type"] == "logon_success" and logon["user"] == "jdoe"
    assert logon["source_ip"] == "10.0.0.5" and logon["timestamp_confidence"] == "exact"
    assert logon["timestamp_utc"] == datetime(2026, 11, 25, 9, 2, 11, 123000, tzinfo=timezone.utc)
    assert "Logon for jdoe from 10.0.0.5" in logon["message"]
    assert proc["host"] == "WS-2" and proc["user"] == "asmith" and proc["process"] == "C:\\x.exe"
    assert isinstance(bad, ParseError) and bad.reference == "line:3"


def test_winjson_not_detected_for_other_json(tmp_path):
    p = tmp_path / "config.json"
    p.write_text('{"name": "not an event"}\n')
    assert detect_parser(p) is None


@pytest.mark.parametrize("raw,expected", [
    ("CORP\\jdoe", "jdoe"), ("jdoe@corp.local", "jdoe"), ("jdoe", "jdoe"), ("-", None), (None, None),
    ("NT AUTHORITY\\SYSTEM", "SYSTEM"),
])
def test_normalize_user(raw, expected):
    assert normalize_user(raw) == expected


def ev(sec, event_type, *, host="WS-1", user="jdoe", process=None, path=None, data=None):
    return Ev(str(uuid.uuid4()), T0 + timedelta(seconds=sec), host, user, event_type, "info", None,
              process, None, path, "exact", {"data": data or {}})


def test_suspicious_processes():
    office = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
    events = [
        ev(0, "process_creation", process="C:\\Windows\\System32\\vssadmin.exe",
           data={"CommandLine": "vssadmin.exe delete shadows /all /quiet"}),
        ev(1, "process_creation", process="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
           data={"CommandLine": "powershell.exe -nop -enc SQBFAFgA", "ParentImage": office}),
        ev(2, "process_creation", process="C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE",
           data={"CommandLine": '"EXCEL.EXE" /e', "ParentImage": "C:\\Windows\\explorer.exe"}),
    ]
    out = suspicious_process_execution(events, P)
    assert [d.severity for d in out] == ["critical", "high"]
    assert len(out[1].explanation["why"]) == 2  # encoded PowerShell + Office spawned a shell


def test_removable_media_copy_needs_corroboration():
    device = ev(0, "device_connected", user="SYSTEM")
    copies = [ev(60 + i, "file_create", path=f"E:\\out\\f{i}.xlsx") for i in range(5)]
    found = removable_media_copy([device, *copies], P)
    assert len(found) == 1 and found[0].explanation["files"] == 5
    assert "limitation" in found[0].explanation
    assert removable_media_copy([device, *copies[:4]], P) == []  # below threshold
    assert removable_media_copy(copies, P) == []  # files without a device connection
    local = [ev(60 + i, "file_create", path=f"C:\\Users\\jdoe\\f{i}.xlsx") for i in range(9)]
    assert removable_media_copy([device, *local], P) == []  # system drive, not removable
    other_host = [ev(60 + i, "file_create", host="WS-9", path=f"E:\\f{i}.xlsx") for i in range(9)]
    assert removable_media_copy([device, *other_host], P) == []


def _parse_scenario(s, tmp_path):
    path = tmp_path / s.filename
    path.write_text(s.content)
    if s.file_mtime:
        os.utime(path, (s.file_mtime.timestamp(),) * 2)
    return [e for e in detect_parser(path).parse(path) if isinstance(e, dict)]


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario_parses_exactly_to_ground_truth(name, tmp_path):
    s = SCENARIOS[name](7)
    parsed = _parse_scenario(s, tmp_path)
    assert len(parsed) == len(s.truth)
    for e in parsed:
        truth = s.truth[int(e["raw_record_reference"].split(":")[1])]
        assert {k: e.get(k) for k in truth} == truth


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_scenario_expected_detectors_fire(name, tmp_path):
    s = SCENARIOS[name](7)
    evs = [Ev(e["raw_record_reference"], as_utc(e["timestamp_utc"]), e.get("host"), e.get("user"), e["event_type"],
              e.get("severity"), e.get("source_ip"), e.get("process"), e.get("process_id"), e.get("file_path"),
              e["timestamp_confidence"], e.get("extra")) for e in _parse_scenario(s, tmp_path)]
    drafts, _ = analyze(evs, P)
    assert set(s.expected_detectors) <= {d.detector for d in drafts}


def test_scenarios_are_reproducible():
    for make in SCENARIOS.values():
        assert make(3).lines == make(3).lines
        assert make(3).lines != make(4).lines
