"""Command-line admin tasks.

Load the three synthetic scenarios as analyzed cases, ready for a demo (Phase 5):
    python -m app.cli seed-demo --owner admin


Create the first admin (there is no sign-up endpoint, by design):
    python -m app.cli create-user --username admin --role admin
The password is prompted for, so it never lands in your shell history.
For scripts/CI only, pass --password.
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from . import models
from .auth import ROLES, hash_password
from .database import SessionLocal
from .services import audit


def create_user(username: str, role: str, password: str | None) -> int:
    if password is None:
        password = getpass.getpass("Password (min 10 chars): ")
        if password != getpass.getpass("Repeat password: "):
            print("Passwords do not match", file=sys.stderr)
            return 1
    if len(password) < 10:
        print("Password must be at least 10 characters", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        if db.scalar(select(models.User).where(models.User.username == username)):
            print(f"User {username!r} already exists", file=sys.stderr)
            return 1
        user = models.User(username=username, password_hash=hash_password(password), role=role)
        db.add(user)
        db.flush()
        audit.record(db, "user_create", username="cli", resource_type="user", resource_id=user.user_id,
                     details={"username": username, "role": role, "via": "cli"})
        print(f"Created {role} {username!r} ({user.user_id})")
        return 0
    finally:
        db.close()


def seed_demo(owner: str, seed: int) -> int:
    """Creates one case per synthetic scenario, uploads its log, parses it and runs the analysis."""
    import io
    import os
    import uuid

    from .analysis import ENGINE_VERSION
    from .analysis.base import AnalysisParams
    from .analysis.runner import run_analysis
    from .services.ingest import process_evidence
    from .services.provenance import add_step
    from .storage import save_evidence
    from .synthetic import SCENARIOS

    db = SessionLocal()
    try:
        user = db.scalar(select(models.User).where(models.User.username == owner))
        if user is None:
            print(f"User {owner!r} not found. Create it first with create-user.", file=sys.stderr)
            return 1
        for name, make in SCENARIOS.items():
            s = make(seed)
            case = models.Case(name=f"[Demo] {s.title}", description=s.description, created_by=user.user_id)
            db.add(case)
            db.flush()
            audit.record(db, "case_create", user=user, resource_type="case", resource_id=case.case_id,
                         case_id=case.case_id, details={"name": case.name, "via": "cli seed-demo"})
            evidence_id = str(uuid.uuid4())
            path, digest, size = save_evidence(io.BytesIO(s.content.encode()), case.case_id, evidence_id, s.filename)
            if s.file_mtime:  # syslog has no year; the parser reads it from the file date
                try:
                    os.utime(path, (s.file_mtime.timestamp(),) * 2)
                except OSError:
                    pass
            ev = models.Evidence(evidence_id=evidence_id, case_id=case.case_id, original_filename=s.filename,
                                 stored_path=str(path), size_bytes=size, sha256=digest, log_type="unknown",
                                 uploaded_by=user.user_id)
            db.add(ev)
            add_step(db, evidence_id, "uploaded", actor_id=user.user_id,
                     details={"original_filename": s.filename, "size_bytes": size, "sha256": digest, "via": "cli"})
            db.commit()
            process_evidence(db, ev)
            run = models.AnalysisRun(case_id=case.case_id, started_by=user.user_id, engine_version=ENGINE_VERSION,
                                     params=AnalysisParams().model_dump())
            db.add(run)
            db.commit()
            run_analysis(run.run_id)
            db.refresh(run)
            print(f"{case.name}: {ev.event_count} events, {run.summary.get('findings', 0)} findings "
                  f"({run.status}) -> case {case.case_id}")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user", help="create a user")
    cu.add_argument("--username", required=True)
    cu.add_argument("--role", choices=ROLES, required=True)
    cu.add_argument("--password", help="avoid in interactive use; you will be prompted instead")
    sd = sub.add_parser("seed-demo", help="load the synthetic SSH, ransomware and insider scenarios as cases")
    sd.add_argument("--owner", default="admin", help="existing user who will own the demo cases")
    sd.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    if args.cmd == "create-user":
        return create_user(args.username, args.role, args.password)
    if args.cmd == "seed-demo":
        return seed_demo(args.owner, args.seed)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
