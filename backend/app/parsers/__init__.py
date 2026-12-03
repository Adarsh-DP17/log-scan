from pathlib import Path

from .base import BaseParser, ParseError
from .evtx_parser import EvtxParser
from .syslog_parser import SyslogParser
from .winjson_parser import WinJsonParser

# Order matters: the first parser that accepts the file wins.
PARSERS: list[type[BaseParser]] = [EvtxParser, WinJsonParser, SyslogParser]


def detect_parser(path: Path) -> BaseParser | None:
    with open(path, "rb") as f:
        head = f.read(4096)
    for cls in PARSERS:
        if cls.can_parse(path, head):
            return cls()
    return None


__all__ = ["BaseParser", "ParseError", "PARSERS", "detect_parser"]
