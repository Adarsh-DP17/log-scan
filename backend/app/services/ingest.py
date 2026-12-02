"""Parse a stored evidence file and write normalized events in batches."""
import logging
from pathlib import Path

from sqlalchemy.orm import Session

from .. import models
from ..parsers import ParseError, detect_parser

log = logging.getLogger(__name__)
BATCH = 1000
MAX_ERRORS_KEPT = 20


def process_evidence(db: Session, evidence: models.Evidence) -> models.Evidence:
    path = Path(evidence.stored_path)
    parser = detect_parser(path)
    if parser is None:
        evidence.status, evidence.error, evidence.log_type = "failed", "No parser supports this file", "unknown"
        db.commit()
        return evidence

    evidence.status, evidence.log_type = "processing", parser.log_type
    db.commit()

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
        db.commit()
    except Exception as exc:  # whole-file failure (corrupt EVTX, etc.)
        db.rollback()
        log.exception("Parsing failed for %s", evidence.evidence_id)
        evidence = db.get(models.Evidence, evidence.evidence_id)
        evidence.status, evidence.error = "failed", f"{type(exc).__name__}: {exc}"
        db.commit()
    return evidence
