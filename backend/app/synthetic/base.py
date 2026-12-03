from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Scenario:
    name: str
    title: str
    description: str
    filename: str
    lines: list[str]
    # line number (1-based) -> expected normalized fields (only fields the generator knows for sure)
    truth: dict[int, dict] = field(default_factory=dict)
    malicious: set[int] = field(default_factory=set)  # line numbers that are part of the attack
    stages: list[dict] = field(default_factory=list)  # [{"name": ..., "lines": [...]}] in attack order
    expected_detectors: list[str] = field(default_factory=list)
    file_mtime: datetime | None = None  # syslog has no year: the parser takes it from the file's mtime

    @property
    def content(self) -> str:
        return "\n".join(self.lines) + "\n"

    def stage_of(self, line: int) -> str | None:
        for s in self.stages:
            if line in s["lines"]:
                return s["name"]
        return None
