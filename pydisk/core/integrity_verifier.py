"""Evidence integrity verification and modification detection."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from ..config import Settings
from ..database.models import EvidenceRecord
from ..database.repository import Repository
from ..exceptions import IntegrityError
from ..utils.logger import get_logger
from . import evidence_manager as em

log = get_logger("integrity")


@dataclass
class VerifyResult:
    status: str  # verified | MODIFIED | no_baseline | error
    details: list[str] = field(default_factory=list)
    digests: dict[str, str] = field(default_factory=dict)
    stat_changed: bool = False
    hash_changed: Optional[bool] = None
    acquisition_hash_match: Optional[bool] = None

    @property
    def ok(self) -> bool:
        return self.status == "verified"


def verify(repo: Repository, settings: Settings, ev: EvidenceRecord, phase: str = "verify", full: bool = True, progress=None) -> VerifyResult:
    """Compare current evidence against the initial baseline (size/mtime snapshot and, if *full*, the cryptographic hash)."""
    r = VerifyResult("verified")
    try:
        now = em.stat_snapshot(ev.segments)
    except OSError as e:
        return VerifyResult("error", [f"Cannot stat evidence: {e}"])
    for p, old in ev.source_stat.items():
        cur = now.get(p)
        if cur is None:
            r.details.append(f"Segment missing: {p}")
            r.stat_changed = True
            continue
        for k in ("size", "mtime_ns"):
            if cur[k] != old[k]:
                r.stat_changed = True
                r.details.append(f"{p}: {k} changed {old[k]} -> {cur[k]}")
    baseline = {h["algorithm"]: h["value"] for h in repo.get_hashes(ev.pk, "initial", "container")}
    if full:
        rep = em.hash_evidence(repo, settings, ev, phase, progress, initial=baseline)
        r.digests = rep.digests
        r.acquisition_hash_match = rep.stored_match
        if baseline:
            r.hash_changed = any(rep.digests.get(a) != v for a, v in baseline.items())
            if r.hash_changed:
                r.details.append("Cryptographic hash differs from initial baseline")
        else:
            r.status = "no_baseline"
            r.details.append("No initial hash on record; cannot detect modification")
        if rep.stored_match is False:
            r.details.append("Media hash does not match the hash stored in the E01 acquisition metadata")
    if r.stat_changed or r.hash_changed or r.acquisition_hash_match is False:
        r.status = "MODIFIED"
    repo.add_custody(ev.case_id, ev.pk, f"integrity_{phase}", "pydisk", f"status={r.status}; " + "; ".join(r.details))
    return r


class EvidenceGuard:
    """Context manager: verify evidence is unchanged after an operation. Raises IntegrityError on modification."""

    def __init__(self, repo: Repository, settings: Settings, ev: EvidenceRecord, operation: str = "analysis", progress=None):
        self.repo, self.settings, self.ev, self.operation, self.progress = repo, settings, ev, operation, progress
        self.result: Optional[VerifyResult] = None

    def __enter__(self) -> "EvidenceGuard":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        full = self.settings.final_verification == "full"
        self.result = verify(self.repo, self.settings, self.ev, phase="final", full=full, progress=self.progress)
        if not self.result.ok and self.result.status != "no_baseline":
            msg = f"EVIDENCE MODIFICATION DETECTED after {self.operation}: " + "; ".join(self.result.details)
            log.error(msg)
            if exc_type is None:
                raise IntegrityError(msg)
        return False
