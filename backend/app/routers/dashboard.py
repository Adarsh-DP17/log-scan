"""Read-only endpoints shaped for the dashboard: one call per screen instead of many."""
from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models
from ..analysis.base import as_utc
from ..auth import require_role
from ..database import get_db

router = APIRouter(tags=["dashboard"])
TIMELINE_MAX = 5000


def _latest_run_id(db: Session, case_id: str) -> str | None:
    R = models.AnalysisRun
    return db.scalar(select(R.run_id).where(R.case_id == case_id, R.status == "completed")
                     .order_by(R.started_at.desc()).limit(1))


def _bucket_size(span: timedelta) -> tuple[str, timedelta]:
    if span <= timedelta(days=2):
        return "hour", timedelta(hours=1)
    if span <= timedelta(days=90):
        return "day", timedelta(days=1)
    return "week", timedelta(weeks=1)


def _floor(ts: datetime, size: timedelta) -> datetime:
    step = int(size.total_seconds())
    return datetime.fromtimestamp(int(ts.timestamp()) // step * step, tz=timezone.utc)


def _top(db: Session, case_id: str, col, n: int) -> list[dict]:
    E = models.Event
    rows = db.execute(select(col, func.count()).where(E.case_id == case_id, col.is_not(None))
                      .group_by(col).order_by(func.count().desc()).limit(n)).all()
    return [{"value": v, "count": c} for v, c in rows]


@router.get("/cases/{case_id}/summary")
def case_summary(case_id: str, db: Session = Depends(get_db), _: models.User = Depends(require_role("analyst"))):
    """Everything the case overview screen shows."""
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")
    E = models.Event
    total = db.scalar(select(func.count()).select_from(E).where(E.case_id == case_id)) or 0
    first, last = db.execute(select(func.min(E.timestamp_utc), func.max(E.timestamp_utc))
                             .where(E.case_id == case_id)).one()
    first, last = as_utc(first), as_utc(last)

    histogram, bucket = [], None
    if first and last:
        bucket, size = _bucket_size(last - first)
        counts = Counter(_floor(as_utc(t), size) for t in db.scalars(
            select(E.timestamp_utc).where(E.case_id == case_id, E.timestamp_utc.is_not(None))))
        cur = _floor(first, size)
        while cur <= last:  # include empty buckets so gaps in the logs are visible
            histogram.append({"t": cur.isoformat(), "count": counts.get(cur, 0)})
            cur += size

    Ev_ = models.Evidence
    evidence = dict(db.execute(select(Ev_.status, func.count()).where(Ev_.case_id == case_id)
                               .group_by(Ev_.status)).all())

    findings = None
    run_id = _latest_run_id(db, case_id)
    if run_id:
        F = models.Finding
        findings = {
            "run_id": run_id,
            "by_severity": dict(db.execute(select(F.severity, func.count()).where(F.run_id == run_id)
                                           .group_by(F.severity)).all()),
            "by_review_status": dict(db.execute(select(F.review_status, func.count()).where(F.run_id == run_id)
                                                .group_by(F.review_status)).all()),
            "by_kind": dict(db.execute(select(F.kind, func.count()).where(F.run_id == run_id)
                                       .group_by(F.kind)).all()),
        }

    return {
        "case_id": case_id,
        "events": total,
        "first_event": first.isoformat() if first else None,
        "last_event": last.isoformat() if last else None,
        "bucket": bucket,
        "histogram": histogram,
        "by_event_type": _top(db, case_id, E.event_type, 15),
        "by_severity": _top(db, case_id, E.severity, 10),
        "by_host": _top(db, case_id, E.host, 10),
        "by_user": _top(db, case_id, E.user, 10),
        "by_source_ip": _top(db, case_id, E.source_ip, 10),
        "timestamp_confidence": _top(db, case_id, E.timestamp_confidence, 5),
        "evidence_by_status": evidence,
        "findings": findings,
    }


@router.get("/cases/{case_id}/timeline")
def case_timeline(
    case_id: str,
    start: datetime | None = None,
    end: datetime | None = None,
    event_type: str | None = None,
    host: str | None = None,
    user: str | None = None,
    min_finding_severity: str = Query("low", description="smallest finding severity to overlay"),
    limit: int = Query(2000, ge=1, le=TIMELINE_MAX),
    db: Session = Depends(get_db),
    _: models.User = Depends(require_role("analyst")),
):
    """Compact events for plotting, plus findings of the latest run to overlay as markers."""
    if not db.get(models.Case, case_id):
        raise HTTPException(404, "Case not found")
    E = models.Event
    f = [E.case_id == case_id, E.timestamp_utc.is_not(None)]
    if start:
        f.append(E.timestamp_utc >= start)
    if end:
        f.append(E.timestamp_utc <= end)
    for col, val in ((E.event_type, event_type), (E.host, host), (E.user, user)):
        if val:
            f.append(col == val)
    total = db.scalar(select(func.count()).select_from(E).where(*f))
    rows = db.execute(select(E.event_id, E.timestamp_utc, E.event_type, E.severity, E.host, E.user,
                             E.source_ip, E.message).where(*f).order_by(E.timestamp_utc).limit(limit)).all()
    events = [{"event_id": r[0], "t": as_utc(r[1]).isoformat(), "event_type": r[2], "severity": r[3],
               "host": r[4], "user": r[5], "source_ip": r[6], "message": (r[7] or "")[:200]} for r in rows]

    order = ["info", "low", "medium", "high", "critical"]
    allowed = order[order.index(min_finding_severity):] if min_finding_severity in order else order
    findings = []
    run_id = _latest_run_id(db, case_id)
    if run_id:
        F = models.Finding
        for fi in db.scalars(select(F).where(F.run_id == run_id, F.severity.in_(allowed), F.kind != "correlation",
                                             F.first_seen.is_not(None))):
            findings.append({"finding_id": fi.finding_id, "title": fi.title, "severity": fi.severity,
                             "kind": fi.kind, "detector": fi.detector, "review_status": fi.review_status,
                             "first_seen": as_utc(fi.first_seen).isoformat(),
                             "last_seen": as_utc(fi.last_seen or fi.first_seen).isoformat()})
    return {"total": total, "returned": len(events), "truncated": total > len(events),
            "events": events, "findings": findings, "run_id": run_id}
