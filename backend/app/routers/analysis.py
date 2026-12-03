from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query, Request
from sqlalchemy import case as sql_case
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..analysis import ENGINE_VERSION
from ..analysis.base import SEVERITY_ORDER, AnalysisParams
from ..analysis.rules import RULES
from ..analysis.runner import run_analysis
from ..auth import require_role
from ..database import get_db
from ..services import audit

router = APIRouter(tags=["analysis"])
MAX_EVENTS_SHOWN = 200


@router.get("/analysis/rules")
def list_rules(_: models.User = Depends(require_role("analyst"))):
    """What the engine checks, and its default thresholds (transparency, PRD 10.4)."""
    return {
        "engine_version": ENGINE_VERSION,
        "rules": [{"id": fn.__name__, "description": desc} for fn, desc in RULES],
        "anomaly": {"method": "Isolation Forest over per-(host, user) time windows"},
        "correlation": {"method": "Shared user / source IP (identifier) or same host close in time (heuristic)"},
        "default_params": AnalysisParams().model_dump(),
    }


@router.post("/cases/{case_id}/analysis", response_model=schemas.AnalysisRunOut, status_code=202)
def start_analysis(
    case_id: str,
    request: Request,
    background: BackgroundTasks,
    params: AnalysisParams = Body(default_factory=AnalysisParams),
    db: Session = Depends(get_db),
    user: models.User = Depends(require_role("investigator")),
):
    """Run rules, anomaly detection and correlation over every event in the case.
    The body is optional: send only the thresholds you want to change.
    Poll GET /analysis/{run_id} until status is "completed"."""
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")
    busy = db.scalar(select(func.count()).select_from(models.Evidence).where(
        models.Evidence.case_id == case_id, models.Evidence.status.in_(("pending", "processing"))))
    if busy:
        raise HTTPException(409, f"{busy} evidence file(s) are still being parsed; try again shortly")

    run = models.AnalysisRun(case_id=case_id, started_by=user.user_id, engine_version=ENGINE_VERSION,
                             params=params.model_dump())
    db.add(run)
    db.flush()
    audit.record(db, "analysis_start", user=user, request=request, resource_type="analysis_run",
                 resource_id=run.run_id, case_id=case_id, details={"params": params.model_dump()})
    background.add_task(run_analysis, run.run_id)
    return run


@router.get("/cases/{case_id}/analysis", response_model=list[schemas.AnalysisRunOut])
def list_runs(case_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    return db.scalars(select(models.AnalysisRun).where(models.AnalysisRun.case_id == case_id)
                      .order_by(models.AnalysisRun.started_at.desc())).all()


@router.get("/analysis/{run_id}", response_model=schemas.AnalysisRunOut)
def get_run(run_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    run = db.get(models.AnalysisRun, run_id)
    if not run:
        raise HTTPException(404, "Analysis run not found")
    return run


@router.get("/cases/{case_id}/findings", response_model=schemas.FindingPage)
def list_findings(
    case_id: str,
    run_id: str | None = Query(None, description="default: the latest completed run"),
    kind: str | None = Query(None, description="rule | anomaly | correlation"),
    severity: str | None = None,
    min_severity: str | None = Query(None, description="e.g. 'medium' returns medium, high, critical"),
    detector: str | None = None,
    review_status: str | None = Query(None, description="open | confirmed | dismissed"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: models.User = Depends(require_role("analyst")),
):
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")
    if run_id is None:
        run_id = db.scalar(select(models.AnalysisRun.run_id).where(
            models.AnalysisRun.case_id == case_id, models.AnalysisRun.status == "completed")
            .order_by(models.AnalysisRun.started_at.desc()).limit(1))
        if run_id is None:
            return schemas.FindingPage(run_id=None, total=0, limit=limit, offset=offset, items=[])

    F = models.Finding
    filters = [F.case_id == case_id, F.run_id == run_id]
    for col, val in ((F.kind, kind), (F.severity, severity), (F.detector, detector), (F.review_status, review_status)):
        if val:
            filters.append(col == val)
    if min_severity:
        if min_severity not in SEVERITY_ORDER:
            raise HTTPException(422, f"min_severity must be one of {SEVERITY_ORDER}")
        filters.append(F.severity.in_(SEVERITY_ORDER[SEVERITY_ORDER.index(min_severity):]))

    rank = sql_case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=F.severity, else_=0)
    total = db.scalar(select(func.count()).select_from(F).where(*filters))
    items = db.scalars(select(F).where(*filters)
                       .order_by(rank.desc(), F.first_seen.asc().nulls_last(), F.finding_id)
                       .limit(limit).offset(offset)).all()
    return schemas.FindingPage(run_id=run_id, total=total, limit=limit, offset=offset, items=items)


@router.get("/findings/{finding_id}", response_model=schemas.FindingDetail)
def get_finding(finding_id: str, request: Request, db: Session = Depends(get_db),
                user: models.User = Depends(require_role("analyst"))):
    f = db.get(models.Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    E, FE = models.Event, models.FindingEvent
    rows = db.execute(
        select(E, FE.role).join(FE, FE.event_id == E.event_id).where(FE.finding_id == finding_id)
        # the events that fired the rule first, then the rest oldest first
        .order_by(sql_case((FE.role == "trigger", 0), else_=1), E.timestamp_utc.asc().nulls_last(),
                  E.raw_record_reference).limit(MAX_EVENTS_SHOWN)
    ).all()
    events = [schemas.LinkedEvent(**schemas.EventOut.model_validate(e).model_dump(), role=role) for e, role in rows]
    members = db.scalars(
        select(models.Finding).join(models.FindingLink, models.FindingLink.member_id == models.Finding.finding_id)
        .where(models.FindingLink.correlation_id == finding_id).order_by(models.FindingLink.position)
    ).all()
    audit.record(db, "finding_view", user=user, request=request, resource_type="finding",
                 resource_id=finding_id, case_id=f.case_id)
    return schemas.FindingDetail(
        **schemas.FindingOut.model_validate(f).model_dump(), explanation=f.explanation,
        events=events, events_shown=len(events),
        members=[schemas.FindingOut.model_validate(m) for m in members],
    )


@router.patch("/findings/{finding_id}/review", response_model=schemas.FindingOut)
def review_finding(finding_id: str, body: schemas.ReviewIn, request: Request, db: Session = Depends(get_db),
                   user: models.User = Depends(require_role("investigator"))):
    """Investigator decision on a finding. Recorded separately from the automated output and audited."""
    f = db.get(models.Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    before = f.review_status
    f.review_status = body.status
    f.review_note = body.note
    f.reviewed_by = user.user_id
    f.reviewed_at = datetime.now(timezone.utc)
    audit.record(db, "finding_review", user=user, request=request, resource_type="finding",
                 resource_id=finding_id, case_id=f.case_id,
                 details={"from": before, "to": body.status, "note": body.note})
    return f
