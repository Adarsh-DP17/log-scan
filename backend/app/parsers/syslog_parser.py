"""Linux syslog / auth.log parser.

Handles two line formats:
  RFC 3164:  "Dec  1 10:22:01 web01 sshd[812]: Failed password for root from 10.0.0.5 port 22 ssh2"
  ISO 8601:  "2026-12-01T10:22:01+03:00 web01 sshd[812]: ..."   (rsyslog high-precision format)

RFC 3164 lines carry no year or timezone, so the year is taken from the file's
modification time, UTC is assumed, and the timestamp is marked "inferred".
"""
import re
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from .base import BaseParser, ParseError

RFC3164 = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)"
# (pattern, event_type, severity). First match wins.
RULES: list[tuple[re.Pattern, str, str]] = [
    (re.compile(rf"Failed password for (?:invalid user )?(?P<user>\S+) from {IP}"), "auth_failure", "warning"),
    (re.compile(rf"Invalid user (?P<user>\S+) from {IP}"), "auth_failure", "warning"),
    (re.compile(rf"Accepted \w+ for (?P<user>\S+) from {IP}"), "auth_success", "info"),
    (re.compile(r"session opened for user (?P<user>[^\s(]+)"), "session_open", "info"),
    (re.compile(r"session closed for user (?P<user>[^\s(]+)"), "session_close", "info"),
    (re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$"), "privilege_escalation", "notice"),
    (re.compile(r"authentication failure;.*?(?:user=(?P<user>\S+))?$"), "auth_failure", "warning"),
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "user_created", "notice"),
    (re.compile(r"New USB device found|usb \d+-[\d.]+: new .* USB device", re.I), "device_connected", "info"),
    (re.compile(r"\b(error|failed|failure)\b", re.I), "error", "error"),
]


def _classify(msg: str) -> dict:
    for pattern, event_type, severity in RULES:
        m = pattern.search(msg)
        if m:
            g = m.groupdict()
            out = {"event_type": event_type, "severity": severity, "user": g.get("user"), "source_ip": g.get("ip")}
            if g.get("cmd"):
                out["extra"] = {"command": g["cmd"].strip()}
            return out
    return {"event_type": "generic", "severity": "info"}


class SyslogParser(BaseParser):
    name = "syslog"
    version = "1.0.0"
    log_type = "syslog"

    @classmethod
    def can_parse(cls, path: Path, head: bytes) -> bool:
        if path.suffix.lower() not in (".log", ".txt") and path.suffix:
            return False
        try:
            first = head.decode("utf-8", errors="strict").splitlines()
        except UnicodeDecodeError:
            return False
        lines = [l for l in first if l.strip()][:5]
        return bool(lines) and any(RFC3164.match(l) or ISO.match(l) for l in lines)

    def parse(self, path: Path) -> Iterator[dict | ParseError]:
        year = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).year
        with open(path, encoding="utf-8", errors="replace") as f:
            for lineno, line in enumerate(f, start=1):
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                ref = f"line:{lineno}"
                if m := ISO.match(line):
                    raw_ts = m["ts"]
                    try:
                        ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                    except ValueError:
                        yield ParseError(ref, f"bad timestamp {raw_ts!r}")
                        continue
                    tz_name, confidence = (ts.tzname() or "UTC"), "exact"
                    ts_utc = ts.astimezone(timezone.utc)
                elif m := RFC3164.match(line):
                    raw_ts = m["ts"]
                    try:
                        ts = datetime.strptime(f"{year} {' '.join(raw_ts.split())}", "%Y %b %d %H:%M:%S")
                    except ValueError:
                        yield ParseError(ref, f"bad timestamp {raw_ts!r}")
                        continue
                    tz_name, confidence = None, "inferred"  # no year or zone in the record
                    ts_utc = ts.replace(tzinfo=timezone.utc)
                else:
                    yield ParseError(ref, "line does not match a supported syslog format")
                    continue

                msg = m["msg"]
                info = _classify(msg)
                extra = info.pop("extra", None)
                if confidence == "inferred":
                    extra = {**(extra or {}), "assumed": "year from file mtime, timezone UTC"}
                yield {
                    "timestamp_utc": ts_utc,
                    "original_timestamp": raw_ts,
                    "timezone": tz_name,
                    "timestamp_confidence": confidence,
                    "host": m["host"],
                    "process": m["proc"],
                    "process_id": int(m["pid"]) if m["pid"] else None,
                    "source": f"syslog:{m['proc']}",
                    "message": msg,
                    "raw_record_reference": ref,
                    "raw_record": line,
                    "extra": extra,
                    **info,
                }
