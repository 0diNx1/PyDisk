"""Typed row models used across modules (plain dataclasses; DB schema lives in migrations)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class EvidenceRecord:
    pk: int
    evidence_id: str
    case_id: str
    path: str
    segments: list[str]
    format: str
    size_bytes: int
    media_size_bytes: int
    sector_size: int
    description: str = ""
    acquisition_date: Optional[str] = None
    examination_date: Optional[str] = None
    source_stat: dict = field(default_factory=dict)
    stored_hashes: dict = field(default_factory=dict)

    def asdict(self) -> dict[str, Any]:
        return asdict(self)
