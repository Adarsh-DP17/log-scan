"""Collects everything a report needs from the database, in one place, so the PDF and the
tests see exactly the same facts."""
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import case as sql_case
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models
from ..analysis.base import SEVERITY_ORDER, as_utc
from ..storage import sha256_of

KEY_TIMELINE_MAX = 60
EVENTS_PER_FINDING = 8


def latest_run(db: Session, case_id: str) -> models.AnalysisRun | None:
    R = models.AnalysisRun
    return db.scalars(select(R).where(R.case_id == case_id, R.status == "completed")
                      .order_by(R.started_at.desc()).limit(1)).first()


def collect(db: Session, case_id: str, *, run_id: str | None, include_dismissed: bool,
            generated_by: models.User) -> dict:
    case = db.get(models.Case, case_id)
    run = db.get(models.AnalysisRun, run_id) if run_id else latest_run(db, case_id)
    if run is not None and run.case_id != case_id:
        run = None
    names = dict(db.execute(select(models.User.user_id, models.User.username)).all())

    E = models.Event
    total, first, last = db.execute(select(func.count(), func.min(E.timestamp_utc), func.max(E.timestamp_utc))
                                    .where(E.case_id == case_id)).one()
    inferred = db.scalar(select(func.count()).select_from(E)
                         .where(E.case_id == case_id, E.timestamp_confidence != "exact")) or 0

    evidence = []
    for ev in db.scalars(select(models.Evidence).where(models.Evidence.case_id == case_id)
                         .order_by(models.Evidence.uploaded_at)):
        try:
            current = sha256_of(ev.stored_path)
        except FileNotFoundError:
            current = None
        evidence.append({
            "filename": ev.original_filename, "evidence_id": ev.evidence_id, "log_type": ev.log_type,
            "size_bytes": ev.size_bytes, "sha256": ev.sha256, "uploaded_at": as_utc(ev.uploaded_at),
            "uploaded_by": names.get(ev.uploaded_by, "—"), "status": ev.status, "events": ev.event_count,
            "parse_errors": ev.parse_errors,
            "integrity": "match" if current == ev.sha256 else ("missing" if current is None else "MISMATCH"),
        })
    file_of = {e["evidence_id"]: e["filename"] for e in evidence}

    findings, timeline = [], []
    if run is not None:
        F, FE = models.Finding, models.FindingEvent
        rank = sql_case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=F.severity, else_=0)
        review_rank = sql_case({"confirmed": 0, "open": 1, "dismissed": 2}, value=F.review_status, else_=1)
        q = select(F).where(F.run_id == run.run_id)
        if not include_dismissed:
            q = q.where(F.review_status != "dismissed")
        for f in db.scalars(q.order_by(review_rank, rank.desc(), F.first_seen)):
            rows = db.execute(
                select(E, FE.role).join(FE, FE.event_id == E.event_id).where(FE.finding_id == f.finding_id)
                .order_by(sql_case((FE.role == "trigger", 0), else_=1), E.timestamp_utc).limit(EVENTS_PER_FINDING)
            ).all()
            findings.append({
                "id": f.finding_id, "title": f.title, "severity": f.severity, "kind": f.kind,
                "detector": f.detector, "detector_version": f.detector_version, "confidence": f.confidence,
                "score": f.score, "first_seen": as_utc(f.first_seen), "last_seen": as_utc(f.last_seen),
                "entities": f.entities or {}, "explanation": f.explanation or {}, "event_count": f.event_count,
                "review_status": f.review_status, "reviewed_by": names.get(f.reviewed_by),
                "reviewed_at": as_utc(f.reviewed_at), "review_note": f.review_note,
                "events": [{"time": as_utc(e.timestamp_utc), "type": e.event_type, "user": e.user, "host": e.host,
                            "ref": e.raw_record_reference, "file": file_of.get(e.evidence_id, "?"), "role": role,
                            "message": e.message} for e, role in rows],
            })

        # key timeline: events behind high/critical findings that are not dismissed
        important = select(F.finding_id).where(F.run_id == run.run_id, F.severity.in_(("high", "critical")),
                                                F.review_status != "dismissed", F.kind != "correlation")
        # de-duplicate by event_id in a subquery (Postgres cannot DISTINCT over the JSON column)
        linked = select(FE.event_id).where(FE.finding_id.in_(important), FE.role != "context")
        rows = db.scalars(
            select(E).where(E.event_id.in_(linked)).order_by(E.timestamp_utc).limit(KEY_TIMELINE_MAX)
        ).all()
        timeline = [{"time": as_utc(e.timestamp_utc), "host": e.host, "user": e.user, "type": e.event_type,
                     "message": e.message, "ref": e.raw_record_reference, "file": file_of.get(e.evidence_id, "?")}
                    for e in rows]

    all_findings = []
    if run is not None:
        all_findings = db.execute(select(models.Finding.severity, models.Finding.review_status)
                                  .where(models.Finding.run_id == run.run_id)).all()
    return {
        "case": {"id": case.case_id, "name": case.name, "description": case.description,
                 "created_at": as_utc(case.created_at), "created_by": names.get(case.created_by, "—")},
        "generated_at": datetime.now(timezone.utc),
        "generated_by": generated_by.username,
        "events": {"total": total or 0, "first": as_utc(first), "last": as_utc(last), "inferred_timestamps": inferred},
        "evidence": evidence,
        "run": None if run is None else {
            "id": run.run_id, "started_at": as_utc(run.started_at), "engine_version": run.engine_version,
            "params": run.params or {}, "summary": run.summary or {}, "started_by": names.get(run.started_by, "—")},
        "findings": findings,
        "by_severity": dict(Counter(s for s, _ in all_findings)),
        "by_review": dict(Counter(r for _, r in all_findings)),
        "include_dismissed": include_dismissed,
        "timeline": timeline,
    }
