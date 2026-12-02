from datetime import timezone

from app.parsers.evtx_parser import xml_to_event
from app.parsers.syslog_parser import SyslogParser

EVTX_4625 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><Level>0</Level>
<TimeCreated SystemTime="2026-11-29 02:13:05.123456"/><EventRecordID>42</EventRecordID>
<Execution ProcessID="704" ThreadID="1"/><Channel>Security</Channel><Computer>WS-07.corp.local</Computer></System>
<EventData><Data Name="TargetUserName">jdoe</Data><Data Name="IpAddress">203.0.113.45</Data>
<Data Name="ProcessName">C:\\Windows\\System32\\svchost.exe</Data></EventData></Event>"""

SYSMON_1 = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><Level>4</Level>
<TimeCreated SystemTime="2026-11-29T02:20:00.1234567Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel>
<Computer>WS-07</Computer></System>
<EventData><Data Name="ProcessId">0x1a2b</Data><Data Name="Image">C:\\Users\\jdoe\\AppData\\x.exe</Data>
<Data Name="User">CORP\\jdoe</Data></EventData></Event>"""


def test_evtx_failed_logon():
    ev = xml_to_event(EVTX_4625, "record:42")
    assert ev["event_type"] == "logon_failure"
    assert ev["severity"] == "warning"
    assert ev["user"] == "jdoe"
    assert ev["source_ip"] == "203.0.113.45"
    assert ev["host"] == "WS-07.corp.local"
    assert ev["process_id"] == 704
    assert ev["timestamp_confidence"] == "exact"
    assert ev["timestamp_utc"].tzinfo == timezone.utc
    assert ev["raw_record_reference"] == "record:42"


def test_sysmon_process_creation_hex_pid_and_7_digit_fraction():
    ev = xml_to_event(SYSMON_1, "record:7")
    assert ev["event_type"] == "process_creation"
    assert ev["process_id"] == 0x1A2B
    assert ev["process"].endswith("x.exe")
    assert ev["timestamp_utc"].microsecond == 123456


def test_syslog_lines(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Nov 29 02:13:05 web01 sshd[812]: Failed password for invalid user admin from 203.0.113.45 port 22 ssh2\n"
        "2026-11-29T05:13:05+03:00 web01 sshd[813]: Accepted password for admin from 203.0.113.45 port 22 ssh2\n"
        "Nov 29 02:14:00 web01 sudo[900]:    admin : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow\n"
        "garbage\n"
    )
    out = list(SyslogParser().parse(p))
    events = [e for e in out if isinstance(e, dict)]
    errors = [e for e in out if not isinstance(e, dict)]

    assert len(events) == 3 and len(errors) == 1
    assert errors[0].reference == "line:4"

    fail, ok, sudo = events
    assert fail["event_type"] == "auth_failure" and fail["user"] == "admin"
    assert fail["source_ip"] == "203.0.113.45"
    assert fail["timestamp_confidence"] == "inferred"

    assert ok["event_type"] == "auth_success"
    assert ok["timestamp_confidence"] == "exact"
    assert ok["timestamp_utc"].hour == 2  # 05:13 +03:00 -> 02:13 UTC

    assert sudo["event_type"] == "privilege_escalation"
    assert sudo["extra"]["command"] == "/bin/cat /etc/shadow"
