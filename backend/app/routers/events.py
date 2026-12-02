from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..auth import require_role
from ..database import get_db
from ..services import audit

router = APIRouter(tags=["events"])


@router.get("/cases/{case_id}/events", response_model=schemas.EventPage)
def search_events(
    case_id: str,
    request: Request,
    start: datetime | None = Query(None, description="ISO time, inclusive"),
    end: datetime | None = Query(None, description="ISO time, inclusive"),
    host: str | None = None,
    user: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    process: str | None = Query(None, description="substring match"),
    file_path: str | None = Query(None, description="substring match"),
    ip: str | None = Query(None, description="matches source or destination IP"),
    evidence_id: str | None = None,
    q: str | None = Query(None, description="free-text search in the message"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current: models.User = Depends(require_role("analyst")),
):
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")

    E = models.Event
    filters = [E.case_id == case_id]
    if start:
        filters.append(E.timestamp_utc >= start)
    if end:
        filters.append(E.timestamp_utc <= end)
    for col, val in ((E.host, host), (E.user, user), (E.event_type, event_type),
                     (E.severity, severity), (E.evidence_id, evidence_id)):
        if val:
            filters.append(col == val)
    if process:
        filters.append(E.process.ilike(f"%{process}%"))
    if file_path:
        filters.append(E.file_path.ilike(f"%{file_path}%"))
    if ip:
        filters.append((E.source_ip == ip) | (E.destination_ip == ip))
    if q:
        filters.append(E.message.ilike(f"%{q}%"))

    total = db.scalar(select(func.count()).select_from(E).where(*filters))
    items = db.scalars(
        select(E).where(*filters).order_by(E.timestamp_utc.asc().nulls_last(), E.raw_record_reference)
        .limit(limit).offset(offset)
    ).all()
    used = {k: v for k, v in request.query_params.items() if k not in ("limit", "offset")}
    audit.record(db, "event_search", user=current, request=request, case_id=case_id,
                 details={"filters": used, "results": total})
    return schemas.EventPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/cases/{case_id}/events/facets")
def event_facets(case_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    """Distinct values + counts for the filter dropdowns."""
    E = models.Event
    out = {}
    for name, col in (("event_type", E.event_type), ("host", E.host), ("user", E.user), ("severity", E.severity)):
        rows = db.execute(
            select(col, func.count()).where(E.case_id == case_id, col.is_not(None))
            .group_by(col).order_by(func.count().desc()).limit(50)
        ).all()
        out[name] = [{"value": v, "count": c} for v, c in rows]
    return out


@router.get("/events/{event_id}", response_model=schemas.EventDetail)
def get_event(event_id: str, request: Request, db: Session = Depends(get_db),
              user: models.User = Depends(require_role("analyst"))):
    ev = db.get(models.Event, event_id)
    if not ev:
        raise HTTPException(404, "Event not found")
    audit.record(db, "event_view", user=user, request=request, resource_type="event",
                 resource_id=event_id, case_id=ev.case_id)
    return ev
