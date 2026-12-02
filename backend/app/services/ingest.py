"""Parse a stored evidence file and write normalized events in batches.

Phase 2: runs as a background task after the upload response is sent.
The client polls GET /evidence/{id} until status is "parsed" or "failed".
"""
import logging
import time
from pathlib import Path

from sqlalchemy.orm import Session

from .. import models
from ..database import SessionLocal
from ..parsers import ParseError, detect_parser
from .provenance import add_step

log = logging.getLogger(__name__)
BATCH = 1000
MAX_ERRORS_KEPT = 20


def run_ingest(evidence_id: str) -> None:
    """Background-task entry point. Opens its own DB session: the request's session is already closed."""
    db = SessionLocal()
    try:
        evidence = db.get(models.Evidence, evidence_id)
        if evidence is not None:
            process_evidence(db, evidence)
    finally:
        db.close()


def process_evidence(db: Session, evidence: models.Evidence) -> models.Evidence:
    path = Path(evidence.stored_path)
    parser = detect_parser(path)
    if parser is None:
        evidence.status, evidence.error, evidence.log_type = "failed", "No parser supports this file", "unknown"
        add_step(db, evidence.evidence_id, "parse_failed", details={"reason": evidence.error})
        db.commit()
        return evidence

    evidence.status, evidence.log_type = "processing", parser.log_type
    parser_info = {"parser": parser.name, "parser_version": parser.version}
    add_step(db, evidence.evidence_id, "parse_started", details=parser_info)
    db.commit()

    started = time.monotonic()
    batch: list[models.Event] = []
    count = errors = 0
    sample_errors: list[str] = []
    try:
        for item in parser.parse(path):
            if isinstance(item, ParseError):
                errors += 1
                if len(sample_errors) < MAX_ERRORS_KEPT:
                    sample_errors.append(str(item))
                continue
            batch.append(
                models.Event(
                    case_id=evidence.case_id,
                    evidence_id=evidence.evidence_id,
                    parser_name=parser.name,
                    parser_version=parser.version,
                    **item,
                )
            )
            if len(batch) >= BATCH:
                db.add_all(batch)
                db.flush()
                count += len(batch)
                batch.clear()
        db.add_all(batch)
        count += len(batch)

        evidence.event_count, evidence.parse_errors = count, errors
        evidence.status = "parsed" if count or not errors else "failed"
        evidence.error = "\n".join(sample_errors) or None
        add_step(
            db,
            evidence.evidence_id,
            "parse_completed" if evidence.status == "parsed" else "parse_failed",
            details={**parser_info, "events": count, "parse_errors": errors,
                     "seconds": round(time.monotonic() - started, 3)},
        )
        db.commit()
    except Exception as exc:  # whole-file failure (corrupt EVTX, etc.)
        db.rollback()
        log.exception("Parsing failed for %s", evidence.evidence_id)
        evidence = db.get(models.Evidence, evidence.evidence_id)
        evidence.status, evidence.error = "failed", f"{type(exc).__name__}: {exc}"
        add_step(db, evidence.evidence_id, "parse_failed", details={**parser_info, "error": evidence.error})
        db.commit()
    return evidence
