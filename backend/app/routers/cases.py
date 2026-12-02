from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db

router = APIRouter(prefix="/cases", tags=["cases"])


@router.post("", response_model=schemas.CaseOut, status_code=201)
def create_case(body: schemas.CaseCreate, db: Session = Depends(get_db)):
    case = models.Case(name=body.name, description=body.description)
    db.add(case)
    db.commit()
    return case


@router.get("", response_model=list[schemas.CaseOut])
def list_cases(db: Session = Depends(get_db)):
    return db.scalars(select(models.Case).order_by(models.Case.created_at.desc())).all()


@router.get("/{case_id}", response_model=schemas.CaseOut)
def get_case(case_id: str, db: Session = Depends(get_db)):
    case = db.get(models.Case, case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case
