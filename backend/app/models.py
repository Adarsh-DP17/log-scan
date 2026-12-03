"""Database tables. Field names follow the PRD's Common Event Data Model (section 9)."""
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    user_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(20))  # admin | investigator | analyst
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Case(Base):
    __tablename__ = "cases"

    case_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))

    evidence: Mapped[list["Evidence"]] = relationship(back_populates="case", cascade="all, delete-orphan")


class Evidence(Base):
    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    original_filename: Mapped[str] = mapped_column(String(500))
    stored_path: Mapped[str] = mapped_column(String(1000))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    log_type: Mapped[str] = mapped_column(String(50))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    uploaded_by: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))
    # pending -> processing -> parsed | failed
    status: Mapped[str] = mapped_column(String(20), default="pending")
    error: Mapped[str | None] = mapped_column(Text)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    parse_errors: Mapped[int] = mapped_column(Integer, default=0)

    case: Mapped[Case] = relationship(back_populates="evidence")


class Event(Base):
    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.evidence_id"), index=True)

    timestamp_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    original_timestamp: Mapped[str | None] = mapped_column(String(100))
    timezone: Mapped[str | None] = mapped_column(String(50))
    timestamp_confidence: Mapped[str] = mapped_column(String(20), default="uncertain")  # exact | inferred | uncertain

    host: Mapped[str | None] = mapped_column(String(255), index=True)
    user: Mapped[str | None] = mapped_column(String(255), index=True)
    event_type: Mapped[str] = mapped_column(String(100), index=True)
    source: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str | None] = mapped_column(String(20), index=True)
    process: Mapped[str | None] = mapped_column(String(500))
    process_id: Mapped[int | None] = mapped_column(Integer)
    file_path: Mapped[str | None] = mapped_column(String(1000))
    source_ip: Mapped[str | None] = mapped_column(String(45), index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45))
    message: Mapped[str | None] = mapped_column(Text)

    raw_record_reference: Mapped[str] = mapped_column(String(100))  # e.g. "record:1234" or "line:57"
    raw_record: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict | None] = mapped_column(JSON)

    parser_name: Mapped[str] = mapped_column(String(50))
    parser_version: Mapped[str] = mapped_column(String(20))


class ProcessingStep(Base):
    """Provenance: every thing that happened to one evidence file, in order."""

    __tablename__ = "processing_steps"

    step_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.evidence_id"), index=True)
    step: Mapped[str] = mapped_column(String(30))  # uploaded | parse_started | parse_completed | parse_failed | verified
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))  # None = system
    details: Mapped[dict | None] = mapped_column(JSON)


class AuditLog(Base):
    """Append-only record of user actions. Never updated or deleted (enforced by a DB trigger on Postgres)."""

    __tablename__ = "audit_log"

    audit_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    user_id: Mapped[str | None] = mapped_column(String(36), index=True)
    username: Mapped[str | None] = mapped_column(String(100))  # copied so the log stays readable if a user is renamed
    action: Mapped[str] = mapped_column(String(50), index=True)
    resource_type: Mapped[str | None] = mapped_column(String(30))
    resource_id: Mapped[str | None] = mapped_column(String(36), index=True)
    case_id: Mapped[str | None] = mapped_column(String(36), index=True)
    client_ip: Mapped[str | None] = mapped_column(String(45))
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    details: Mapped[dict | None] = mapped_column(JSON)


# ---------- Phase 3: analysis engine ----------

class AnalysisRun(Base):
    """One execution of the analysis engine over a case. Findings belong to a run."""

    __tablename__ = "analysis_runs"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    started_by: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | running | completed | failed
    engine_version: Mapped[str] = mapped_column(String(20))
    params: Mapped[dict | None] = mapped_column(JSON)  # thresholds used, so results are reproducible
    summary: Mapped[dict | None] = mapped_column(JSON)  # counts per kind/severity, skipped steps, notes
    error: Mapped[str | None] = mapped_column(Text)


class Finding(Base):
    """Automated output for an investigator to review. Never a conclusion by itself (PRD 10.4, 18)."""

    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    run_id: Mapped[str] = mapped_column(ForeignKey("analysis_runs.run_id"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    kind: Mapped[str] = mapped_column(String(20), index=True)  # rule | anomaly | correlation
    detector: Mapped[str] = mapped_column(String(60))  # rule id, "isolation_forest" or "correlator"
    detector_version: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20), index=True)  # info | low | medium | high | critical
    score: Mapped[float | None] = mapped_column()  # anomaly score / correlation confidence, 0..1
    confidence: Mapped[str | None] = mapped_column(String(10))  # correlation: high | medium | low
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    entities: Mapped[dict | None] = mapped_column(JSON)  # {"user": [...], "host": [...], "source_ip": [...]}
    explanation: Mapped[dict] = mapped_column(JSON)  # why it fired: rule logic, thresholds, top features, basis
    event_count: Mapped[int] = mapped_column(Integer, default=0)

    # Investigator review: kept separate from the automated output above.
    review_status: Mapped[str] = mapped_column(String(20), default="open", index=True)  # open | confirmed | dismissed
    reviewed_by: Mapped[str | None] = mapped_column(ForeignKey("users.user_id"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(Text)


class FindingEvent(Base):
    """Links a finding to the source events behind it (PRD: every finding is traceable)."""

    __tablename__ = "finding_events"

    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), primary_key=True)
    event_id: Mapped[str] = mapped_column(ForeignKey("events.event_id"), primary_key=True, index=True)
    role: Mapped[str | None] = mapped_column(String(30))  # e.g. "trigger", "context", "member"


class FindingLink(Base):
    """Members of a correlation finding: which findings it groups, and the basis for each link."""

    __tablename__ = "finding_links"

    correlation_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), primary_key=True)
    member_id: Mapped[str] = mapped_column(ForeignKey("findings.finding_id"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer)  # chronological order within the chain
