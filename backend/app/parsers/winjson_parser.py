"""Windows events exported as JSON Lines (one JSON object per line).

Tools such as evtx_dump, Chainsaw or a PowerShell/Winlogbeat pipeline can produce this.
Expected keys per line (aliases in brackets):
  EventID [Id], TimeCreated (ISO 8601, UTC), Computer [MachineName], Channel [LogName],
  Provider [ProviderName], Level, EventRecordID [RecordId], ProcessID, EventData {name: value}
Mapping onto the common schema is shared with the EVTX parser (build_windows_event).
"""
import json
from collections.abc import Iterator
from pathlib import Path

from .base import BaseParser, ParseError
from .evtx_parser import build_windows_event


def _get(obj: dict, *keys, default=None):
    for k in keys:
        if obj.get(k) not in (None, ""):
            return obj[k]
    return default


class WinJsonParser(BaseParser):
    name = "winjson"
    version = "1.0.0"
    log_type = "windows_json"

    @classmethod
    def can_parse(cls, path: Path, head: bytes) -> bool:
        if path.suffix.lower() not in (".jsonl", ".json"):
            return False
        for line in head.decode("utf-8", errors="ignore").splitlines():
            if line.strip():
                try:
                    obj = json.loads(line)
                except ValueError:
                    return False
                return isinstance(obj, dict) and _get(obj, "EventID", "Id") is not None and "TimeCreated" in obj
        return False

    def parse(self, path: Path) -> Iterator[dict | ParseError]:
        with open(path, encoding="utf-8", errors="replace") as f:
            for lineno, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                ref = f"line:{lineno}"
                try:
                    obj = json.loads(line)
                    data = obj.get("EventData") or {}
                    if not isinstance(data, dict):
                        raise ValueError("EventData is not an object")
                    yield build_windows_event(
                        provider=str(_get(obj, "Provider", "ProviderName", default="")),
                        event_id=int(_get(obj, "EventID", "Id")),
                        channel=str(_get(obj, "Channel", "LogName", default="")),
                        computer=_get(obj, "Computer", "MachineName"),
                        level=int(_get(obj, "Level", default=0) or 0),
                        raw_ts=_get(obj, "TimeCreated"),
                        exec_pid=_get(obj, "ProcessID"),
                        data={k: "" if v is None else str(v) for k, v in data.items()},
                        record_ref=ref,
                        raw=line,
                    )
                except (ValueError, TypeError, KeyError) as exc:
                    yield ParseError(ref, f"bad JSON event: {exc}")
