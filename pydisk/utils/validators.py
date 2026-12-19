"""Input validation."""
from __future__ import annotations

import re
from pathlib import Path

from ..exceptions import ValidationError

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_HEX = {"md5": 32, "sha1": 40, "sha256": 64}


def validate_id(value: str, what: str = "ID") -> str:
    if not _ID.match(value or ""):
        raise ValidationError(f"Invalid {what} {value!r}: use 1-64 chars of letters, digits, '_', '.', '-' (must start alphanumeric).")
    return value


def validate_image_path(path: str | Path) -> Path:
    p = Path(path)
    if not p.exists():
        raise ValidationError(f"Image not found: {p}")
    if not p.is_file():
        raise ValidationError(f"Image path is not a regular file: {p}")
    return p


def validate_hash(value: str, algo: str) -> str:
    v = value.strip().lower()
    if len(v) != _HEX[algo] or any(c not in "0123456789abcdef" for c in v):
        raise ValidationError(f"Invalid {algo} digest: {value!r}")
    return v


def validate_positive(value: int, name: str) -> int:
    if value <= 0:
        raise ValidationError(f"{name} must be > 0")
    return value
