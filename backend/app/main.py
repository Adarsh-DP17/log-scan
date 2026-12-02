from contextlib import asynccontextmanager

from fastapi import FastAPI

from .config import settings
from .database import Base, engine
from .routers import cases, events, evidence


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.evidence_dir.mkdir(parents=True, exist_ok=True)
    # Phase 1 creates tables directly. Switch to Alembic migrations in Phase 2.
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title="Log Scan API", version="0.1.0", lifespan=lifespan)
app.include_router(cases.router)
app.include_router(evidence.router)
app.include_router(events.router)


@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok"}
