"""Windows Event Log (.evtx) parser, built on python-evtx.

Each record is rendered to XML; `xml_to_event` maps it onto the common schema.
That function is pure so it can be tested without a real .evtx file.
"""
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from .base import BaseParser, ParseError

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
EVTX_MAGIC = b"ElfFile\x00"

# (provider-agnostic) Security / System / Sysmon event IDs -> normalized type
EVENT_TYPES: dict[int, str] = {
    4624: "logon_success", 4625: "logon_failure", 4634: "logoff", 4647: "logoff",
    4648: "explicit_credential_logon", 4672: "special_privileges_assigned",
    4688: "process_creation", 4689: "process_exit",
    4656: "object_handle_request", 4663: "file_access", 4660: "object_deleted",
    4720: "user_created", 4726: "user_deleted", 4732: "group_member_added",
    4698: "scheduled_task_created", 1102: "audit_log_cleared", 7045: "service_installed",
    6416: "device_connected", 4740: "account_locked",
}
SYSMON_TYPES: dict[int, str] = {
    1: "process_creation", 2: "file_time_changed", 3: "network_connection", 5: "process_exit",
    7: "image_loaded", 8: "remote_thread_created", 10: "process_access", 11: "file_create",
    12: "registry_change", 13: "registry_change", 14: "registry_change", 15: "file_stream_created",
    22: "dns_query", 23: "file_delete",
}
LEVELS = {0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose"}

USER_FIELDS = ("TargetUserName", "SubjectUserName", "User")
PROCESS_FIELDS = ("NewProcessName", "Image", "ProcessName")
FILE_FIELDS = ("TargetFilename", "ObjectName")
SRC_IP_FIELDS = ("IpAddress", "SourceIp")
DST_IP_FIELDS = ("DestinationIp",)
EMPTY = {None, "", "-", "::1", "127.0.0.1"}


def _first(data: dict, keys: tuple[str, ...], skip_local: bool = False) -> str | None:
    for k in keys:
        v = data.get(k)
        if v in (None, "", "-"):
            continue
        if skip_local and v in EMPTY:
            continue
        return v
    return None


def _pid(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def normalize_user(value: str | None) -> str | None:
    """'CORP\\jdoe', 'jdoe@corp.local' and 'jdoe' are the same account: keep just 'jdoe'.
    Without this, correlation would treat them as three different users.
    The original value stays in extra.data."""
    if not value or value in ("-", "N/A"):
        return None
    return value.rsplit("\\", 1)[-1].split("@", 1)[0] or None


def parse_windows_time(raw_ts: str | None) -> datetime | None:
    """'2026-12-01 10:22:01.123456' (python-evtx) or '2026-12-01T10:22:01.1234567Z' (JSON exports)."""
    if not raw_ts:
        return None
    cleaned = raw_ts.replace("T", " ").rstrip("Z")
    if cleaned.endswith("+00:00"):
        cleaned = cleaned[:-6]
    if "." in cleaned:
        head, frac = cleaned.split(".", 1)
        cleaned = f"{head}.{frac[:6]}"
    try:
        return datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _message(event_type: str, provider: str, event_id: int, data: dict, user: str | None) -> str:
    d = data.get
    if event_type == "process_creation":
        return f"Process started: {d('CommandLine') or d('Image') or d('NewProcessName') or '?'}"
    if event_type in ("file_create", "file_delete", "file_access", "file_time_changed"):
        return f"{event_type.replace('_', ' ').capitalize()}: {d('TargetFilename') or d('ObjectName') or '?'}"
    if event_type in ("logon_success", "logon_failure"):
        ip = d("IpAddress")
        return (f"{'Logon' if event_type == 'logon_success' else 'Failed logon'} for {user or '?'}"
                f"{f' from {ip}' if ip and ip not in EMPTY else ''} (type {d('LogonType') or '?'})")
    if event_type == "network_connection":
        return f"Connection {d('SourceIp') or '?'} -> {d('DestinationIp') or '?'}:{d('DestinationPort') or '?'}"
    if event_type == "dns_query":
        return f"DNS query: {d('QueryName') or '?'}"
    if event_type == "service_installed":
        return f"Service installed: {d('ServiceName') or '?'} ({d('ImagePath') or '?'})"
    if event_type == "device_connected":
        return f"Device connected: {d('DeviceDescription') or d('DeviceId') or '?'}"
    if event_type == "user_created":
        return f"User account created: {d('TargetUserName') or '?'}"
    if event_type == "audit_log_cleared":
        return f"Security audit log cleared by {user or '?'}"
    return f"{provider} event {event_id}"


def build_windows_event(*, provider: str, event_id: int, channel: str, computer: str | None, level: int,
                        raw_ts: str | None, exec_pid: str | None, data: dict, record_ref: str, raw: str) -> dict:
    """Map one Windows event (from EVTX XML or a JSON export) onto the common event schema."""
    ts_utc = parse_windows_time(raw_ts)
    is_sysmon = "Sysmon" in provider
    event_type = (SYSMON_TYPES if is_sysmon else EVENT_TYPES).get(event_id, f"event_{event_id}")
    severity = LEVELS.get(level, "info")
    if event_id in (4625, 4740):
        severity = "warning"
    if event_id in (1102,):
        severity = "critical"
    pid = _pid(data.get("NewProcessId") or data.get("ProcessId")) or _pid(exec_pid)
    user = normalize_user(_first(data, USER_FIELDS))
    return {
        "timestamp_utc": ts_utc,
        "original_timestamp": raw_ts,
        "timezone": "UTC" if ts_utc else None,
        "timestamp_confidence": "exact" if ts_utc else "uncertain",  # Windows stores UTC FILETIME
        "host": computer,
        "user": user,
        "event_type": event_type,
        "source": f"{channel or 'windows'}:{provider}:{event_id}",
        "severity": severity,
        "process": _first(data, PROCESS_FIELDS),
        "process_id": pid,
        "file_path": _first(data, FILE_FIELDS),
        "source_ip": _first(data, SRC_IP_FIELDS, skip_local=True),
        "destination_ip": _first(data, DST_IP_FIELDS, skip_local=True),
        "message": _message(event_type, provider, event_id, data, user),
        "raw_record_reference": record_ref,
        "raw_record": raw,
        "extra": {"event_id": event_id, "channel": channel, "provider": provider, "data": data},
    }


def xml_to_event(xml: str, record_ref: str) -> dict:
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("record has no <System> element")
    provider_el = system.find("e:Provider", NS)
    tc = system.find("e:TimeCreated", NS)
    execution = system.find("e:Execution", NS)
    data: dict[str, str] = {}
    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for i, d in enumerate(event_data.findall("e:Data", NS)):
            data[d.get("Name") or f"Data{i}"] = (d.text or "").strip()
    return build_windows_event(
        provider=provider_el.get("Name", "") if provider_el is not None else "",
        event_id=int(system.findtext("e:EventID", default="0", namespaces=NS)),
        channel=system.findtext("e:Channel", default="", namespaces=NS),
        computer=system.findtext("e:Computer", default=None, namespaces=NS),
        level=int(system.findtext("e:Level", default="0", namespaces=NS) or 0),
        raw_ts=tc.get("SystemTime") if tc is not None else None,
        exec_pid=execution.get("ProcessID") if execution is not None else None,
        data=data, record_ref=record_ref, raw=xml,
    )


class EvtxParser(BaseParser):
    name = "evtx"
    version = "1.1.0"  # 1.1: usernames normalized, readable messages
    log_type = "windows_evtx"

    @classmethod
    def can_parse(cls, path: Path, head: bytes) -> bool:
        return head.startswith(EVTX_MAGIC)

    def parse(self, path: Path) -> Iterator[dict | ParseError]:
        from Evtx.Evtx import Evtx  # imported lazily: only needed for .evtx files

        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    ref = f"record:{record.record_num()}"
                except Exception:
                    ref = "record:unknown"
                try:
                    yield xml_to_event(record.xml(), ref)
                except Exception as exc:  # one bad record must not stop the file
                    yield ParseError(ref, str(exc))
