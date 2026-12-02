from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import require_role
from ..database import get_db

router = APIRouter(tags=["audit"])


def _page(db: Session, filters: list, limit: int, offset: int) -> schemas.AuditPage:
    A = models.AuditLog
    total = db.scalar(select(func.count()).select_from(A).where(*filters))
    items = db.scalars(select(A).where(*filters).order_by(A.at.desc(), A.audit_id.desc())
                       .limit(limit).offset(offset)).all()
    return schemas.AuditPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/audit", response_model=schemas.AuditPage)
def full_audit_log(
    user_id: str | None = None,
    action: str | None = None,
    success: bool | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: models.User = Depends(require_role("admin")),
):
    A = models.AuditLog
    f = []
    if user_id:
        f.append(A.user_id == user_id)
    if action:
        f.append(A.action == action)
    if success is not None:
        f.append(A.success == success)
    if start:
        f.append(A.at >= start)
    if end:
        f.append(A.at <= end)
    return _page(db, f, limit, offset)


@router.get("/cases/{case_id}/audit", response_model=schemas.AuditPage)
def case_audit(
    case_id: str,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: models.User = Depends(require_role("investigator")),
):
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")
    return _page(db, [models.AuditLog.case_id == case_id], limit, offset)
