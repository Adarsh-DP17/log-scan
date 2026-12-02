"""Command-line admin tasks.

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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user", help="create a user")
    cu.add_argument("--username", required=True)
    cu.add_argument("--role", choices=ROLES, required=True)
    cu.add_argument("--password", help="avoid in interactive use; you will be prompted instead")
    args = ap.parse_args(argv)
    if args.cmd == "create-user":
        return create_user(args.username, args.role, args.password)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
