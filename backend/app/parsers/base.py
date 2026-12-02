"""Parser interface. Every parser yields dicts whose keys match columns on models.Event."""
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path


class ParseError(Exception):
    """One record could not be parsed. Ingestion counts it and keeps going."""

    def __init__(self, reference: str, reason: str):
        super().__init__(f"{reference}: {reason}")
        self.reference = reference
        self.reason = reason


class BaseParser(ABC):
    name: str = "base"
    version: str = "0.0.0"
    log_type: str = "unknown"

    @classmethod
    @abstractmethod
    def can_parse(cls, path: Path, head: bytes) -> bool:
        """Decide from the file extension and its first bytes."""

    @abstractmethod
    def parse(self, path: Path) -> Iterator[dict | ParseError]:
        """Yield one normalized event dict per record, or a ParseError for a bad record."""
