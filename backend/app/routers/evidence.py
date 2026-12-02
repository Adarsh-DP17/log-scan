import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..config import settings
from ..database import get_db
from ..services.ingest import process_evidence
from ..storage import EmptyFile, FileTooLarge, save_evidence, sha256_of

router = APIRouter(tags=["evidence"])


@router.post("/cases/{case_id}/evidence", response_model=schemas.EvidenceOut, status_code=201)
def upload_evidence(case_id: str, file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")

    filename = Path(file.filename or "upload").name  # strip any client-side path
    if Path(filename).suffix.lower() not in settings.allowed_extensions:
        raise HTTPException(415, f"Unsupported file type. Allowed: {', '.join(settings.allowed_extensions)}")

    evidence_id = str(uuid.uuid4())
    try:
        path, digest, size = save_evidence(file.file, case_id, evidence_id, filename)
    except FileTooLarge as exc:
        raise HTTPException(413, str(exc))
    
    except EmptyFile as exc:
        raise HTTPException(400, str(exc))
    
    evidence = models.Evidence(
        evidence_id=evidence_id,
        case_id=case_id,
        original_filename=filename,
        stored_path=str(path),
        size_bytes=size,
        sha256=digest,
        log_type="unknown",
    )
    db.add(evidence)
    db.commit()

    # Phase 1: parse synchronously. Later phases can move this to a background worker.
    return process_evidence(db, evidence)


@router.get("/cases/{case_id}/evidence", response_model=list[schemas.EvidenceOut])
def list_evidence(case_id: str, db: Session = Depends(get_db)):
    return db.scalars(
        select(models.Evidence).where(models.Evidence.case_id == case_id).order_by(models.Evidence.uploaded_at)
    ).all()


@router.get("/evidence/{evidence_id}", response_model=schemas.EvidenceOut)
def get_evidence(evidence_id: str, db: Session = Depends(get_db)):
    ev = db.get(models.Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    return ev


@router.get("/evidence/{evidence_id}/verify", response_model=schemas.IntegrityOut)
def verify_evidence(evidence_id: str, db: Session = Depends(get_db)):
    ev = db.get(models.Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    current = sha256_of(ev.stored_path)
    return schemas.IntegrityOut(
        evidence_id=ev.evidence_id, recorded_sha256=ev.sha256, current_sha256=current, match=current == ev.sha256
    )
