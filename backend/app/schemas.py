from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class CaseCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = None


class CaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    case_id: str
    name: str
    description: str | None
    created_at: datetime


class EvidenceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    evidence_id: str
    case_id: str
    original_filename: str
    size_bytes: int
    sha256: str
    log_type: str
    uploaded_at: datetime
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
