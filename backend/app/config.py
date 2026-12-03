from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://logscan:logscan@localhost:5432/logscan"
    evidence_dir: Path = Path("./evidence_store")
    max_upload_mb: int = 200
    allowed_extensions: tuple[str, ...] = (".evtx", ".log", ".txt", ".jsonl", ".json")

    # Auth. SECRET_KEY must be overridden in .env for anything beyond local dev.
    secret_key: str = "dev-only-insecure-key-change-me-in-env"
    access_token_minutes: int = 60


settings = Settings()
