"""Shared types for the analysis engine. Detectors work on plain dataclasses, not ORM objects,
so they are fast, easy to unit-test and independent of the database."""
from dataclasses import dataclass, field
from datetime import datetime, timezone

from pydantic import BaseModel, Field

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def max_severity(values) -> str:
    return max(values, key=SEVERITY_ORDER.index, default="info")


class AnalysisParams(BaseModel):
    """Every threshold the engine uses. Stored on each run, so results can be reproduced."""

    brute_force_threshold: int = Field(10, ge=2, description="failed logins needed inside the window")
    brute_force_window_minutes: int = Field(5, ge=1)
    brute_force_success_minutes: int = Field(15, ge=1, description="look for a success this long after the burst")
    file_burst_threshold: int = Field(50, ge=5, description="file events by one process/user inside the window")
    file_burst_window_seconds: int = Field(60, ge=5)
    removable_copy_min_files: int = Field(5, ge=1, description="files written to a removable drive after a device connects")
    removable_copy_window_minutes: int = Field(30, ge=1)
    business_hours_start: int = Field(7, ge=0, le=23, description="UTC hour")
    business_hours_end: int = Field(20, ge=1, le=24, description="UTC hour (exclusive)")
    anomaly_enabled: bool = True
    anomaly_window_minutes: int = Field(60, ge=5)
    anomaly_min_windows: int = Field(30, ge=10, description="skip Isolation Forest below this many windows")
    anomaly_contamination: float = Field(0.05, gt=0, le=0.5)
    correlation_identifier_gap_minutes: int = Field(60, ge=1)
    correlation_heuristic_gap_minutes: int = Field(10, ge=1)


@dataclass(frozen=True)
class Ev:
    """The fields detectors need from one normalized event."""

    event_id: str
    ts: datetime | None
    host: str | None
    user: str | None
    event_type: str
    severity: str | None
    source_ip: str | None
    process: str | None
    process_id: int | None
    file_path: str | None
    timestamp_confidence: str
    extra: dict | None


def as_utc(ts: datetime | None) -> datetime | None:
    if ts is None:
        return None
    return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)


@dataclass
class Draft:
    """A finding before it is saved."""

    kind: str  # rule | anomaly | correlation
    detector: str
    detector_version: str
    title: str
    severity: str
    explanation: dict
    events: list[tuple[str, str]]  # (event_id, role)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    entities: dict = field(default_factory=dict)
    score: float | None = None
    confidence: str | None = None
    members: list[int] = field(default_factory=list)  # correlation: indexes into the run's draft list
    times: list[datetime] = field(default_factory=list)  # timestamps of the finding's own events, sorted


def entities_of(events: list[Ev]) -> dict:
    out: dict[str, list] = {}
    for key in ("user", "host", "source_ip", "process"):
        vals = sorted({getattr(e, key) for e in events if getattr(e, key)})
        if vals:
            out[key] = vals[:20]
    return out


def time_range(events: list[Ev]) -> tuple[datetime | None, datetime | None]:
    ts = [e.ts for e in events if e.ts]
    return (min(ts), max(ts)) if ts else (None, None)
