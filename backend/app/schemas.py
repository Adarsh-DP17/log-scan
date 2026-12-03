from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Role = Literal["analyst", "investigator", "admin"]


class CaseCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = None


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    case_id: str
    name: str
    description: str | None
    created_at: datetime
    created_by: str | None


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    evidence_id: str
    case_id: str
    original_filename: str
    size_bytes: int
    sha256: str
    log_type: str
    uploaded_at: datetime
    uploaded_by: str | None
    status: str
    error: str | None
    event_count: int
    parse_errors: int


class IntegrityOut(BaseModel):
    evidence_id: str
    recorded_sha256: str
    current_sha256: str
    match: bool


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    event_id: str
    case_id: str
    evidence_id: str
    timestamp_utc: datetime | None
    original_timestamp: str | None
    timezone: str | None
    timestamp_confidence: str
    host: str | None
    user: str | None
    event_type: str
    source: str
    severity: str | None
    process: str | None
    process_id: int | None
    file_path: str | None
    source_ip: str | None
    destination_ip: str | None
    message: str | None
    raw_record_reference: str
    parser_name: str
    parser_version: str


class EventDetail(EventOut):
    raw_record: str | None
    extra: dict | None


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]


# ---------- Phase 2: auth, users, audit, provenance ----------

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)
    role: Role


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(None, min_length=10, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    user_id: str
    username: str
    role: str
    is_active: bool
    created_at: datetime


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    audit_id: int
    at: datetime
    user_id: str | None
    username: str | None
    action: str
    resource_type: str | None
    resource_id: str | None
    case_id: str | None
    client_ip: str | None
    success: bool
    details: dict | None


class AuditPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AuditOut]


class ProcessingStepOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    step_id: int
    step: str
    at: datetime
    actor_id: str | None
    details: dict | None


# ---------- Phase 3: analysis ----------

class AnalysisRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    run_id: str
    case_id: str
    started_by: str | None
    started_at: datetime
    finished_at: datetime | None
    status: str
    engine_version: str
    params: dict | None
    summary: dict | None
    error: str | None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    finding_id: str
    run_id: str
    case_id: str
    kind: str
    detector: str
    detector_version: str
    title: str
    severity: str
    score: float | None
    confidence: str | None
    first_seen: datetime | None
    last_seen: datetime | None
    entities: dict | None
    event_count: int
    review_status: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    review_note: str | None


class FindingPage(BaseModel):
    run_id: str | None
    total: int
    limit: int
    offset: int
    items: list[FindingOut]


class LinkedEvent(EventOut):
    role: str | None


class FindingDetail(FindingOut):
    explanation: dict
    events: list[LinkedEvent]
    events_shown: int
    members: list[FindingOut]  # correlation: the findings it groups, in order


class ReviewIn(BaseModel):
    status: Literal["open", "confirmed", "dismissed"]
    note: str | None = Field(None, max_length=4000)
