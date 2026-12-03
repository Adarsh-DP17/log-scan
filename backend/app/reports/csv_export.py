"""CSV exports. Values are protected against spreadsheet formula injection: log data is
attacker-controlled, and a cell starting with = + - @ would run as a formula in Excel."""
import csv
import io
from collections.abc import Iterable, Iterator

DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def safe(value) -> str:
    if value is None:
        return ""
    s = value.isoformat() if hasattr(value, "isoformat") else str(value)
    return "'" + s if s.startswith(DANGEROUS) else s


def rows_to_csv(header: list[str], rows: Iterable[list]) -> Iterator[str]:
    """Yields the CSV in chunks so large exports stream instead of building in memory."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    buf.write("﻿")  # BOM so Excel opens UTF-8 correctly
    writer.writerow(header)
    for i, row in enumerate(rows, start=1):
        writer.writerow([safe(v) for v in row])
        if i % 1000 == 0:
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()
    yield buf.getvalue()
