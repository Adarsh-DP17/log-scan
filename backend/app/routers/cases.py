from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import require_role
from ..database import get_db
from ..services import audit

router = APIRouter(prefix="/cases", tags=["cases"])


@router.post("", response_model=schemas.CaseOut, status_code=201)
def create_case(body: schemas.CaseCreate, request: Request, db: Session = Depends(get_db),
                user: models.User = Depends(require_role("investigator"))):
    case = models.Case(name=body.name, description=body.description, created_by=user.user_id)
    db.add(case)
    db.flush()
    audit.record(db, "case_create", user=user, request=request, resource_type="case",
                 resource_id=case.case_id, case_id=case.case_id, details={"name": case.name})
    return case


@router.get("", response_model=list[schemas.CaseOut])
def list_cases(db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    return db.scalars(select(models.Case).order_by(models.Case.created_at.desc())).all()


@router.get("/{case_id}", response_model=schemas.CaseOut)
def get_case(case_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    case = db.get(models.Case, case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case
