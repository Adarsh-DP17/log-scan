"""Evidence storage: originals are written once, hashed, and made read-only."""
import hashlib
import os
import stat
from pathlib import Path
from typing import BinaryIO

from .config import settings

CHUNK = 1024 * 1024


class FileTooLarge(Exception):
    pass

class EmptyFile(Exception):
    pass

def save_evidence(src: BinaryIO, case_id: str, evidence_id: str, filename: str) -> tuple[Path, str, int]:
    """Stream the upload to disk while hashing it. Returns (path, sha256, size)."""
    dest_dir = settings.evidence_dir / case_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{evidence_id}{Path(filename).suffix.lower()}"

    max_bytes = settings.max_upload_mb * 1024 * 1024
    h = hashlib.sha256()
    size = 0
    try:
        with open(dest, "wb") as out:
            while chunk := src.read(CHUNK):
                size += len(chunk)
                if size > max_bytes:
                    raise FileTooLarge(f"File exceeds {settings.max_upload_mb} MB")
                h.update(chunk)
                out.write(chunk)

        if size == 0:
            raise EmptyFile("File is empty")
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    
    except Exception:
        dest.unlink(missing_ok=True)
        raise

    os.chmod(dest, stat.S_IRUSR | stat.S_IRGRP)  # read-only: originals are never modified
    return dest, h.hexdigest(), size


def sha256_of(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()
