import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .config import settings
from .routers import analysis, audit, auth, cases, dashboard, events, evidence, reports

log = logging.getLogger("logscan")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.evidence_dir.mkdir(parents=True, exist_ok=True)
    # Phase 2: tables are created by Alembic migrations (`alembic upgrade head`), not here.
    if settings.secret_key == "dev-only-insecure-key-change-me-in-env":
        log.warning("SECRET_KEY is the dev default. Set a real one in .env before sharing this server.")
    yield


app = FastAPI(title="Log Scan API", version="0.5.0", lifespan=lifespan)
app.include_router(auth.router)
app.include_router(cases.router)
app.include_router(evidence.router)
app.include_router(events.router)
app.include_router(analysis.router)
app.include_router(dashboard.router)
app.include_router(reports.router)
app.include_router(audit.router)


@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok"}
