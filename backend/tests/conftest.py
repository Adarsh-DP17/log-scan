"""Tests run on SQLite + a temp folder by default, so no Postgres is needed.
Set DATABASE_URL to run the same tests against Postgres (CI does both).

The schema is built with the real Alembic migrations, so migrations are tested too.
"""
import os
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp()
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ["EVIDENCE_DIR"] = f"{_tmp}/evidence"
os.environ["SECRET_KEY"] = "test-secret-key-that-is-long-enough-for-hs256"

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import models  # noqa: E402
from app.auth import hash_password  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]
PASSWORD = "correct-horse-battery"


def _migrate_fresh():
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "migrations"))
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


@pytest.fixture(scope="session")
def client():
    _migrate_fresh()
    db = SessionLocal()
    for role in ("admin", "investigator", "analyst"):
        db.add(models.User(username=role, password_hash=hash_password(PASSWORD), role=role))
    db.commit()
    db.close()
    with TestClient(app) as c:
        yield c


def _login(client, username, password=PASSWORD):
    r = client.post("/auth/token", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin(client):
    return _login(client, "admin")


@pytest.fixture(scope="session")
def investigator(client):
    return _login(client, "investigator")


@pytest.fixture(scope="session")
def analyst(client):
    return _login(client, "analyst")
