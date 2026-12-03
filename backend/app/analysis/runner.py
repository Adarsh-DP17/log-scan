"""Runs the full analysis for one case and saves the findings. Called as a background task."""
import logging
import time
from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from ..database import SessionLocal
from .anomaly import detect_anomalies
from .base import AnalysisParams, Draft, Ev, as_utc
from .correlate import correlate
from .rules import run_rules

log = logging.getLogger(__name__)


def load_events(db: Session, case_id: str) -> list[Ev]:
    E = models.Event
    rows = db.execute(
        select(E.event_id, E.timestamp_utc, E.host, E.user, E.event_type, E.severity, E.source_ip,
               E.process, E.process_id, E.file_path, E.timestamp_confidence, E.extra)
        .where(E.case_id == case_id)
    ).all()
    evs = [Ev(r[0], as_utc(r[1]), *r[2:]) for r in rows]
    evs.sort(key=lambda e: (e.ts is None, e.ts or datetime.min.replace(tzinfo=timezone.utc)))
    return evs


def analyze(events: list[Ev], params: AnalysisParams) -> tuple[list[Draft], dict]:
    """Pure function: events in, findings out. Used by the runner and directly by tests."""
    drafts = run_rules(events, params)
    anomalies, anomaly_summary = detect_anomalies(events, params)
    drafts += anomalies
    drafts += correlate([d for d in drafts if d.kind in ("rule", "anomaly")], params, events)
    return drafts, {"anomaly": anomaly_summary}


def save(db: Session, run: models.AnalysisRun, drafts: list[Draft]) -> None:
    saved: list[models.Finding] = []
    base = [d for d in drafts if d.kind != "correlation"]
    for d in drafts:
        f = models.Finding(
            run_id=run.run_id, case_id=run.case_id, kind=d.kind, detector=d.detector,
            detector_version=d.detector_version, title=d.title[:300], severity=d.severity, score=d.score,
            confidence=d.confidence, first_seen=d.first_seen, last_seen=d.last_seen, entities=d.entities,
            explanation=d.explanation, event_count=len(d.events),
        )
        db.add(f)
        db.flush()
        seen = set()
        for event_id, role in d.events:
            if event_id not in seen:
                seen.add(event_id)
                db.add(models.FindingEvent(finding_id=f.finding_id, event_id=event_id, role=role))
        saved.append(f)

    # correlation members point at the rule/anomaly findings saved above
    by_draft = {id(d): f for d, f in zip(drafts, saved)}
    for d, f in zip(drafts, saved):
        if d.kind == "correlation":
            for pos, idx in enumerate(d.members):
                member = by_draft[id(base[idx])]
                db.add(models.FindingLink(correlation_id=f.finding_id, member_id=member.finding_id, position=pos))
                member.explanation = {**member.explanation, "correlation_id": f.finding_id}


def run_analysis(run_id: str) -> None:
    db = SessionLocal()
    try:
        run = db.get(models.AnalysisRun, run_id)
        if run is None:
            return
        run.status = "running"
        db.commit()
        started = time.monotonic()
        try:
            params = AnalysisParams(**(run.params or {}))
            events = load_events(db, run.case_id)
            drafts, summary = analyze(events, params)
            save(db, run, drafts)
            run.status = "completed"
            run.summary = {
                **summary,
                "events_analyzed": len(events),
                "events_without_timestamp": sum(e.ts is None for e in events),
                "findings": len(drafts),
                "by_kind": dict(Counter(d.kind for d in drafts)),
                "by_severity": dict(Counter(d.severity for d in drafts)),
                "by_detector": dict(Counter(d.detector for d in drafts)),
                "seconds": round(time.monotonic() - started, 3),
            }
        except Exception as exc:
            db.rollback()
            log.exception("Analysis run %s failed", run_id)
            run = db.get(models.AnalysisRun, run_id)
            run.status, run.error = "failed", f"{type(exc).__name__}: {exc}"
        run.finished_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()
