"""Processing history for one evidence file (PRD 11: which parser/version, when, by whom)."""
from sqlalchemy.orm import Session

from .. import models


def add_step(db: Session, evidence_id: str, step: str, *, actor_id: str | None = None, details: dict | None = None):
    db.add(models.ProcessingStep(evidence_id=evidence_id, step=step, actor_id=actor_id, details=details))
