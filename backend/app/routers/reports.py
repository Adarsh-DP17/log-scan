import hashlib
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import models
from ..auth import require_role
from ..database import get_db
from ..reports.csv_export import rows_to_csv
from ..reports.data import collect, latest_run
from ..reports.pdf import render_pdf
from ..services import audit

router = APIRouter(tags=["reports"])


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_")[:50] or "case"


def _case_or_404(db: Session, case_id: str) -> models.Case:
    case = db.get(models.Case, case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case


@router.get("/cases/{case_id}/report.pdf", response_class=Response,
            responses={200: {"content": {"application/pdf": {}}}})
def case_report_pdf(case_id: str, request: Request, run_id: str | None = None,
                    include_dismissed: bool = Query(False, description="also list findings marked dismissed"),
                    db: Session = Depends(get_db), user: models.User = Depends(require_role("analyst"))):
    """Investigation report (PRD FR-10). Evidence hashes are re-checked while generating it.
    The report's own SHA-256 is returned in X-Report-SHA256 and stored in the audit log."""
    case = _case_or_404(db, case_id)
    data = collect(db, case_id, run_id=run_id, include_dismissed=include_dismissed, generated_by=user)
    pdf = render_pdf(data)
    digest = hashlib.sha256(pdf).hexdigest()
    audit.record(db, "report_export", user=user, request=request, resource_type="case", resource_id=case_id,
                 case_id=case_id, details={"format": "pdf", "sha256": digest, "bytes": len(pdf),
                                           "run_id": data["run"]["id"] if data["run"] else None,
                                           "findings": len(data["findings"]), "include_dismissed": include_dismissed})
    filename = f"logscan_{_slug(case.name)}_{data['generated_at']:%Y%m%d_%H%M}.pdf"
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "X-Report-SHA256": digest,
                             "Access-Control-Expose-Headers": "Content-Disposition, X-Report-SHA256"})


@router.get("/cases/{case_id}/export/events.csv", response_class=StreamingResponse)
def export_events(case_id: str, request: Request, db: Session = Depends(get_db),
                  user: models.User = Depends(require_role("analyst"))):
    """Every normalized event in the case, with its source file, record reference and parser."""
    case = _case_or_404(db, case_id)
    E, V = models.Event, models.Evidence
    rows = db.execute(
        select(E.event_id, E.timestamp_utc, E.timestamp_confidence, E.original_timestamp, E.host, E.user,
               E.event_type, E.severity, E.source, E.process, E.process_id, E.file_path, E.source_ip,
               E.destination_ip, E.message, V.original_filename, E.raw_record_reference, V.sha256,
               E.parser_name, E.parser_version)
        .join(V, V.evidence_id == E.evidence_id).where(E.case_id == case_id)
        .order_by(E.timestamp_utc.asc().nulls_last(), E.raw_record_reference)
    ).all()  # loaded now: the DB session closes before the response finishes streaming
    audit.record(db, "report_export", user=user, request=request, resource_type="case", resource_id=case_id,
                 case_id=case_id, details={"format": "csv", "content": "events", "rows": len(rows)})
    header = ["event_id", "timestamp_utc", "timestamp_confidence", "original_timestamp", "host", "user", "event_type",
              "severity", "source", "process", "process_id", "file_path", "source_ip", "destination_ip", "message",
              "evidence_file", "raw_record_reference", "evidence_sha256", "parser_name", "parser_version"]
    return StreamingResponse(rows_to_csv(header, (list(r) for r in rows)), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="logscan_{_slug(case.name)}_events.csv"'})


@router.get("/cases/{case_id}/export/findings.csv", response_class=StreamingResponse)
def export_findings(case_id: str, request: Request, run_id: str | None = None, db: Session = Depends(get_db),
                    user: models.User = Depends(require_role("analyst"))):
    """Findings of one run (default: latest), with the review decision and their trigger events."""
    case = _case_or_404(db, case_id)
    run = db.get(models.AnalysisRun, run_id) if run_id else latest_run(db, case_id)
    if run is None or run.case_id != case_id:
        raise HTTPException(404, "No completed analysis run for this case")
    names = dict(db.execute(select(models.User.user_id, models.User.username)).all())
    F, FE, E, V = models.Finding, models.FindingEvent, models.Event, models.Evidence
    refs: dict[str, list[str]] = {}
    for fid, fname, ref in db.execute(
            select(FE.finding_id, V.original_filename, E.raw_record_reference)
            .join(E, E.event_id == FE.event_id).join(V, V.evidence_id == E.evidence_id)
            .join(F, F.finding_id == FE.finding_id)
            .where(F.run_id == run.run_id, FE.role != "context").order_by(E.timestamp_utc)):
        if len(refs.setdefault(fid, [])) < 25:
            refs[fid].append(f"{fname}:{ref}")
    rows = []
    for f in db.scalars(select(F).where(F.run_id == run.run_id).order_by(F.first_seen)):
        x, ent = f.explanation or {}, f.entities or {}
        rows.append([f.finding_id, f.run_id, f.severity, f.kind, f.detector, f.detector_version, f.title,
                     f.confidence, f.score, f.first_seen, f.last_seen, ";".join(ent.get("user", [])),
                     ";".join(ent.get("host", [])), ";".join(ent.get("source_ip", [])), f.event_count,
                     f.review_status, names.get(f.reviewed_by), f.reviewed_at, f.review_note,
                     x.get("logic") or x.get("method"), x.get("limitation"), " ".join(refs.get(f.finding_id, []))])
    audit.record(db, "report_export", user=user, request=request, resource_type="case", resource_id=case_id,
                 case_id=case_id, details={"format": "csv", "content": "findings", "rows": len(rows),
                                           "run_id": run.run_id})
    header = ["finding_id", "run_id", "severity", "kind", "detector", "detector_version", "title", "confidence",
              "score", "first_seen", "last_seen", "users", "hosts", "source_ips", "event_count", "review_status",
              "reviewed_by", "reviewed_at", "review_note", "why", "limitation", "source_records"]
    return StreamingResponse(rows_to_csv(header, rows), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="logscan_{_slug(case.name)}_findings.csv"'})
