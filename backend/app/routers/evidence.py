import uuid
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import require_role
from ..config import settings
from ..database import get_db
from ..services import audit
from ..services.ingest import run_ingest
from ..services.provenance import add_step
from ..storage import EmptyFile, FileTooLarge, save_evidence, sha256_of

router = APIRouter(tags=["evidence"])


@router.post("/cases/{case_id}/evidence", response_model=schemas.EvidenceOut, status_code=202)
def upload_evidence(
    case_id: str,
    request: Request,
    background: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: models.User = Depends(require_role("investigator")),
):
    """Stores and hashes the file, then parses it in the background.
    Poll GET /evidence/{evidence_id} until status is "parsed" or "failed"."""
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")

    filename = Path(file.filename or "upload").name  # strip any client-side path
    if Path(filename).suffix.lower() not in settings.allowed_extensions:
        audit.record(db, "evidence_upload", user=user, request=request, case_id=case_id, success=False,
                     details={"filename": filename, "reason": "unsupported file type"})
        raise HTTPException(415, f"Unsupported file type. Allowed: {', '.join(settings.allowed_extensions)}")

    evidence_id = str(uuid.uuid4())
    try:
        path, digest, size = save_evidence(file.file, case_id, evidence_id, filename)
    except (FileTooLarge, EmptyFile) as exc:
        audit.record(db, "evidence_upload", user=user, request=request, case_id=case_id, success=False,
                     details={"filename": filename, "reason": str(exc)})
        raise HTTPException(413 if isinstance(exc, FileTooLarge) else 400, str(exc))

    evidence = models.Evidence(
        evidence_id=evidence_id,
        case_id=case_id,
        original_filename=filename,
        stored_path=str(path),
        size_bytes=size,
        sha256=digest,
        log_type="unknown",
        uploaded_by=user.user_id,
    )
    db.add(evidence)
    db.flush()
    add_step(db, evidence_id, "uploaded", actor_id=user.user_id,
             details={"original_filename": filename, "size_bytes": size, "sha256": digest,
                      "client_ip": request.client.host if request.client else None})
    audit.record(db, "evidence_upload", user=user, request=request, resource_type="evidence",
                 resource_id=evidence_id, case_id=case_id,
                 details={"filename": filename, "sha256": digest, "size_bytes": size})

    background.add_task(run_ingest, evidence_id)
    return evidence


@router.get("/cases/{case_id}/evidence", response_model=list[schemas.EvidenceOut])
def list_evidence(case_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    return db.scalars(
        select(models.Evidence).where(models.Evidence.case_id == case_id).order_by(models.Evidence.uploaded_at)
    ).all()


@router.get("/evidence/{evidence_id}", response_model=schemas.EvidenceOut)
def get_evidence(evidence_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    ev = db.get(models.Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    return ev


@router.get("/evidence/{evidence_id}/history", response_model=list[schemas.ProcessingStepOut])
def evidence_history(evidence_id: str, db: Session = Depends(get_db),
                     _: models.User = Depends(require_role("analyst"))):
    if not db.get(models.Evidence, evidence_id):
        raise HTTPException(404, "Evidence not found")
    return db.scalars(
        select(models.ProcessingStep).where(models.ProcessingStep.evidence_id == evidence_id)
        .order_by(models.ProcessingStep.step_id)
    ).all()


@router.get("/evidence/{evidence_id}/verify", response_model=schemas.IntegrityOut)
def verify_evidence(evidence_id: str, request: Request, db: Session = Depends(get_db),
                    user: models.User = Depends(require_role("analyst"))):
    ev = db.get(models.Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    try:
        current = sha256_of(ev.stored_path)
    except FileNotFoundError:
        current = "missing"
    match = current == ev.sha256
    add_step(db, evidence_id, "verified", actor_id=user.user_id, details={"match": match, "current_sha256": current})
    audit.record(db, "evidence_verify", user=user, request=request, resource_type="evidence",
                 resource_id=evidence_id, case_id=ev.case_id, success=match,
                 details={"match": match})
    return schemas.IntegrityOut(evidence_id=ev.evidence_id, recorded_sha256=ev.sha256,
                                current_sha256=current, match=match)
