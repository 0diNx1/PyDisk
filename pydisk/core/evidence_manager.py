"""Case and evidence registration, hashing and verification."""
from __future__ import annotations

import getpass
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ..config import Settings
from ..database.models import EvidenceRecord
from ..database.repository import Repository
from ..exceptions import DatabaseError, ValidationError
from ..utils.formatting import utc_now
from ..utils.logger import get_logger
from ..utils.validators import validate_id, validate_image_path
from . import hash_engine
from .image_handler import ImageHandle

log = get_logger("evidence")


def default_examiner() -> str:
    return os.environ.get("PYDISK_EXAMINER") or getpass.getuser()


def stat_snapshot(paths: list[str]) -> dict:
    snap = {}
    for p in paths:
        st = os.stat(p)
        snap[p] = dict(size=st.st_size, mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns, inode=st.st_ino, dev=st.st_dev, mode=oct(st.st_mode))
    return snap


@dataclass
class HashReport:
    digests: dict[str, str]
    media_digests: dict[str, str] = field(default_factory=dict)
    stored: dict[str, str] = field(default_factory=dict)
    stored_match: Optional[bool] = None
    duration_s: float = 0.0


def ensure_case(repo: Repository, case_id: str, investigator: Optional[str] = None, auto: bool = True) -> None:
    validate_id(case_id, "case ID")
    if repo.get_case(case_id):
        return
    if not auto:
        raise ValidationError(f"Case {case_id} does not exist. Create it with: pydisk case create --case {case_id} --investigator NAME")
    repo.create_case(case_id, investigator or default_examiner(), description="Auto-created on first evidence registration")
    log.info("Auto-created case %s", case_id)


def register_evidence(repo: Repository, settings: Settings, case_id: str, image: str | Path, evidence_id: Optional[str] = None,
                      description: str = "", investigator: Optional[str] = None, acquisition_date: Optional[str] = None,
                      compute_hash: bool = True, progress: Optional[Callable[[int], None]] = None) -> EvidenceRecord:
    """Register evidence; compute and store initial hashes; open chain-of-custody entry. Idempotent per (case, path)."""
    image = validate_image_path(image)
    ensure_case(repo, case_id, investigator)
    existing = repo.get_evidence_by_path(case_id, str(image.resolve()))
    if existing:
        return existing
    n = len(repo.list_evidence(case_id)) + 1
    evidence_id = validate_id(evidence_id or f"EV-{n:03d}", "evidence ID")
    if repo.get_evidence(case_id, evidence_id):
        raise ValidationError(f"Evidence ID {evidence_id} already exists in case {case_id}")
    with ImageHandle(image) as h:
        info = h.info
        snap = stat_snapshot(info.segments)
        pk = repo.add_evidence(evidence_id=evidence_id, case_id=case_id, path=info.path, segments=info.segments, description=description,
                               format=info.format, size_bytes=info.container_size, media_size_bytes=info.media_size, sector_size=info.sector_size,
                               acquisition_date=acquisition_date or info.acquisition.get("acquiry_date"), examination_date=utc_now(),
                               source_stat=snap, stored_hashes=info.stored_hashes, acquisition_notes="; ".join(f"{k}={v}" for k, v in info.acquisition.items()))
        repo.add_custody(case_id, pk, "evidence_registered", investigator or default_examiner(),
                         f"{evidence_id}: {info.path} format={info.format} size={info.container_size}")
    rec = repo.get_evidence(case_id, evidence_id)
    assert rec is not None
    if compute_hash:
        hash_evidence(repo, settings, rec, phase="initial", progress=progress, actor=investigator)
    return rec


def hash_evidence(repo: Repository, settings: Settings, ev: EvidenceRecord, phase: str, progress=None, actor: Optional[str] = None,
                  initial: Optional[dict[str, str]] = None) -> HashReport:
    """Hash the container files (and the media stream for EWF), store results, and compare with stored acquisition hashes."""
    algos = hash_engine.algorithms(settings.md5_sha1_legacy_hashes)
    res = hash_engine.hash_paths(ev.segments, algos, settings.chunk_size, progress)
    rep = HashReport(res.digests, duration_s=res.duration_s)
    initial = initial if initial is not None else {r["algorithm"]: r["value"] for r in repo.get_hashes(ev.pk, "initial", "container")}
    for a, v in res.digests.items():
        repo.add_hash(ev.pk, a, v, phase, "container", res.duration_s, (v == initial.get(a)) if initial and phase != "initial" else None)
    if ev.format in ("E01", "EWF"):
        with ImageHandle(ev.path) as h:
            mres = hash_engine.hash_handle(h, [a for a in ("md5", "sha1", "sha256") if a in algos or a in ev.stored_hashes] or ["sha256"], settings.chunk_size, progress)
        rep.media_digests, rep.stored = mres.digests, ev.stored_hashes
        for a, v in mres.digests.items():
            repo.add_hash(ev.pk, a, v, phase, "media", mres.duration_s)
        comparable = {a: (v == mres.digests.get(a)) for a, v in ev.stored_hashes.items() if a in mres.digests}
        rep.stored_match = all(comparable.values()) if comparable else None
        if comparable:
            repo.add_custody(ev.case_id, ev.pk, "acquisition_hash_check", actor or "pydisk",
                             f"stored acquisition hash {'MATCHES' if rep.stored_match else 'DOES NOT MATCH'} media stream: {comparable}")
    repo.add_custody(ev.case_id, ev.pk, f"hash_{phase}", actor or "pydisk", f"sha256={res.digests['sha256']}")
    return rep


def resolve_evidence(repo: Repository, case_id: str, evidence: Optional[str]) -> EvidenceRecord:
    """Look up evidence by ID or path (or the only item in the case)."""
    items = repo.list_evidence(case_id)
    if evidence:
        for e in items:
            if evidence in (e.evidence_id, e.path) or str(Path(evidence).resolve()) == e.path:
                return e
        raise ValidationError(f"Evidence {evidence!r} not found in case {case_id}")
    if len(items) == 1:
        return items[0]
    raise ValidationError(f"Case {case_id} has {len(items)} evidence items; specify --evidence")
