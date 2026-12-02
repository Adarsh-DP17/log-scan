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
PROCESS_FIELDS = ("NewProcessName", "ProcessName", "Image")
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


def xml_to_event(xml: str, record_ref: str) -> dict:
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    if system is None:
        raise ValueError("record has no <System> element")

    provider_el = system.find("e:Provider", NS)
    provider = provider_el.get("Name", "") if provider_el is not None else ""
    event_id = int(system.findtext("e:EventID", default="0", namespaces=NS))
    channel = system.findtext("e:Channel", default="", namespaces=NS)
    computer = system.findtext("e:Computer", default=None, namespaces=NS)
    level = int(system.findtext("e:Level", default="0", namespaces=NS) or 0)

    tc = system.find("e:TimeCreated", NS)
    raw_ts = tc.get("SystemTime") if tc is not None else None
    ts_utc, confidence = None, "uncertain"
    if raw_ts:
        # e.g. "2026-12-01 10:22:01.123456" (python-evtx) or "2026-12-01T10:22:01.1234567Z"
        cleaned = raw_ts.replace("T", " ").rstrip("Z")
        if "." in cleaned:
            head, frac = cleaned.split(".", 1)
            cleaned = f"{head}.{frac[:6]}"
        try:
            ts_utc = datetime.fromisoformat(cleaned).replace(tzinfo=timezone.utc)
            confidence = "exact"  # EVTX SystemTime is stored as UTC FILETIME
        except ValueError:
            pass

    execution = system.find("e:Execution", NS)
    exec_pid = execution.get("ProcessID") if execution is not None else None

    data: dict[str, str] = {}
    event_data = root.find("e:EventData", NS)
    if event_data is not None:
        for i, d in enumerate(event_data.findall("e:Data", NS)):
            data[d.get("Name") or f"Data{i}"] = (d.text or "").strip()

    is_sysmon = "Sysmon" in provider
    event_type = (SYSMON_TYPES if is_sysmon else EVENT_TYPES).get(event_id, f"event_{event_id}")
    severity = LEVELS.get(level, "info")
    if event_id in (4625, 4740):
        severity = "warning"
    if event_id in (1102,):
        severity = "critical"

    pid = _pid(data.get("NewProcessId") or data.get("ProcessId")) or _pid(exec_pid)

    return {
        "timestamp_utc": ts_utc,
        "original_timestamp": raw_ts,
        "timezone": "UTC" if ts_utc else None,
        "timestamp_confidence": confidence,
        "host": computer,
        "user": _first(data, USER_FIELDS),
        "event_type": event_type,
        "source": f"{channel or 'evtx'}:{provider}:{event_id}",
        "severity": severity,
        "process": _first(data, PROCESS_FIELDS),
        "process_id": pid,
        "file_path": _first(data, FILE_FIELDS),
        "source_ip": _first(data, SRC_IP_FIELDS, skip_local=True),
        "destination_ip": _first(data, DST_IP_FIELDS, skip_local=True),
        "message": f"{provider} event {event_id}",
        "raw_record_reference": record_ref,
        "raw_record": xml,
        "extra": {"event_id": event_id, "channel": channel, "provider": provider, "data": data},
    }


class EvtxParser(BaseParser):
    name = "evtx"
    version = "1.0.0"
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
