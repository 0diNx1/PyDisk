"""Deleted-file recovery through filesystem metadata (inode/MFT based). Never trusts evidence paths on the output side."""
from __future__ import annotations

import csv
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

from ..exceptions import FilesystemError, RecoveryError, ResourceLimitError, UnsafePathError
from ..utils.file_utils import ensure_dir, require_space, safe_join
from ..utils.formatting import utc_now
from ..utils.logger import get_logger
from .filesystem_engine import FilesystemSession, FsEntry

log = get_logger("recovery")
RECOVERABLE = {"resident_in_mft", "intact_unallocated", "partially_reallocated", "metadata_intact_allocation_unchecked"}


@dataclass
class RecoveryFilter:
    extensions: Optional[set[str]] = None
    min_size: int = 0
    max_size: Optional[int] = None
    include_unrecoverable: bool = False
    path_prefix: Optional[str] = None

    def accepts(self, e: FsEntry) -> bool:
        if e.entry_type != "file" or not e.deleted:
            return False
        if not self.include_unrecoverable and e.recoverability not in RECOVERABLE:
            return False
        if e.size < self.min_size or (self.max_size is not None and e.size > self.max_size):
            return False
        if self.extensions is not None:
            ext = e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
            if ext not in self.extensions:
                return False
        if self.path_prefix and not e.path.lower().startswith(self.path_prefix.lower()):
            return False
        return True


@dataclass
class RecoveredFile:
    method: str
    original_path: str
    inode: str
    output_path: str
    size: int
    expected_size: int
    sha256: str
    md5: str
    sha1: str
    status: str  # complete | incomplete | suspect_zero_filled | failed | skipped
    notes: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    recovered_utc: str = ""

    def db_row(self, evidence_pk: int, partition_idx: int) -> dict:
        return dict(evidence_pk=evidence_pk, partition_idx=partition_idx, method=self.method, original_path=self.original_path, inode=self.inode,
                    output_path=self.output_path, size=self.size, expected_size=self.expected_size, sha256=self.sha256, md5=self.md5, sha1=self.sha1,
                    status=self.status, confidence="high" if self.status == "complete" else "low", notes="; ".join(self.notes),
                    recovered_utc=self.recovered_utc)


class RecoveryEngine:
    """Recover file content by inode to a separate output directory, with verification metadata."""

    def __init__(self, session: FilesystemSession, outdir: Path, chunk_size: int = 4 << 20, space_reserve: int = 64 << 20, max_file_size: Optional[int] = None):
        self.s = session
        self.out = ensure_dir(Path(outdir).resolve())
        self.chunk, self.reserve, self.max_file = chunk_size, space_reserve, max_file_size
        self.files_dir = ensure_dir(self.out / "files")
        self.results: list[RecoveredFile] = []

    def recover_entry(self, e: FsEntry, method: str = "deleted-metadata") -> RecoveredFile:
        """Recover a single FsEntry (file or NTFS stream). Failures are returned as status='failed', never raised silently."""
        rf = RecoveredFile(method, e.path, e.inode, "", 0, e.size, "", "", "", "failed", metadata=_meta(e), recovered_utc=utc_now())
        try:
            if e.entry_type not in ("file",):
                rf.status, rf.notes = "skipped", [f"Entry type {e.entry_type!r} is not recoverable as a file (symlinks are never recreated)"]
                return self._done(rf)
            f, at, aid = self.s.open_inode(e.inode)
            size = self.s.file_size(f, at, aid)
            rf.expected_size = size
            if self.max_file is not None and size > self.max_file:
                raise ResourceLimitError(f"File size {size} exceeds configured maximum {self.max_file}")
            dest = self._dest(e)
            require_space(self.out, size, self.reserve)
            rf = self._write(f, at, aid, size, dest, rf, e)
        except (FilesystemError, ResourceLimitError, UnsafePathError, OSError) as ex:
            rf.status, rf.notes = "failed", rf.notes + [f"{type(ex).__name__}: {ex}"]
            log.warning("Recovery failed for %s (inode %s): %s", e.path, e.inode, ex)
        return self._done(rf)

    def _dest(self, e: FsEntry) -> Path:
        rel = e.path.replace(":", "__ADS__") if e.is_ads else e.path
        dest = safe_join(self.files_dir, rel)
        ensure_dir(dest.parent)
        if dest.exists() or dest.is_symlink():  # name clash (several deleted files with same path)
            dest = dest.with_name(f"{dest.name}.inode{e.inode}")
            n = 1
            while dest.exists():
                dest = dest.with_name(f"{dest.name}.{n}"); n += 1
        return dest

    def _write(self, f, at, aid, size: int, dest: Path, rf: RecoveredFile, e: FsEntry) -> RecoveredFile:
        h256, h1, hm = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        written, nonzero = 0, False
        part = dest.with_name(dest.name + ".partial")
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o640)
        try:
            with os.fdopen(fd, "wb") as out:
                try:
                    for data in self.s.iter_content(f, size, self.chunk, at, aid):
                        out.write(data); h256.update(data); h1.update(data); hm.update(data)
                        written += len(data)
                        nonzero = nonzero or any(data)
                except FilesystemError as ex:
                    rf.notes.append(f"Read error after {written} bytes: {ex}")
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        rf.size = written
        rf.sha256, rf.sha1, rf.md5 = h256.hexdigest(), h1.hexdigest(), hm.hexdigest()
        if written < size:
            rf.status = "incomplete"
            rf.notes.append(f"Recovered {written} of {size} bytes")
        elif size and not nonzero:
            rf.status = "suspect_zero_filled"
            rf.notes.append("All bytes are zero: clusters were likely wiped, trimmed, or the extents were cleared")
        else:
            rf.status = "complete"
        if e.recoverability == "partially_reallocated":
            rf.status = "incomplete" if rf.status == "complete" else rf.status
            rf.notes.append(f"{e.extra.get('clusters_reallocated')} of {e.extra.get('clusters_total')} clusters are now allocated to other files: content likely contains foreign data")
        if "encrypted" in e.extra.get("data_flags", []):
            rf.notes.append("NTFS EFS-encrypted stream: recovered bytes are ciphertext")
        if "compressed" in e.extra.get("data_flags", []):
            rf.notes.append("NTFS-compressed stream (decompressed by the filesystem backend)")
        if e.recoverability == "intact_unallocated":
            rf.notes.append("Clusters unallocated at examination time; content correctness cannot be proven without a reference hash")
        os.replace(part, dest)
        rf.output_path = str(dest)
        return rf

    def _done(self, rf: RecoveredFile) -> RecoveredFile:
        self.results.append(rf)
        return rf

    def recover_inode(self, inode: str, method: str = "inode") -> RecoveredFile:
        """Recover directly by inode / MFT address ('N' or 'N-type-id') regardless of directory entries."""
        try:
            st = self.s.stat(inode)
        except FilesystemError as ex:
            raise RecoveryError(str(ex)) from ex
        name = f"inode_{inode}"
        e = FsEntry(path=f"/__by_inode__/{name}", name=name, inode=inode, entry_type="file" if st["type"] == "file" else st["type"],
                    allocated=st["allocated"], deleted=not st["allocated"], size=st["size"], mtime=st["mtime"], atime=st["atime"], ctime=st["ctime"],
                    crtime=st["crtime"], tz_basis=st["tz_basis"])
        return self.recover_entry(e, method)

    def recover_deleted(self, flt: RecoveryFilter, entries: Optional[Iterable[FsEntry]] = None, alloc_map=None,
                        on_progress: Optional[Callable[[], None]] = None) -> list[RecoveredFile]:
        src = entries if entries is not None else self.s.iter_entries(include_allocated=False, alloc_map=alloc_map)
        for e in src:
            if on_progress:
                on_progress()
            if flt.accepts(e):
                self.recover_entry(e)
        return self.results

    # ------------------------------------------------------------- reporting
    def write_manifest(self, extra: Optional[dict] = None) -> tuple[Path, Path]:
        """Write JSON + CSV manifests with hashes; the JSON manifest embeds its own file list hash for later verification."""
        j = self.out / "recovery_manifest.json"
        doc = dict(generated_utc=utc_now(), tool="PyDisk Forensics", files=[r.__dict__ for r in self.results], summary=self.summary(), **(extra or {}))
        j.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
        c = self.out / "recovery_manifest.csv"
        with open(c, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["status", "inode", "original_path", "output_path", "size", "expected_size", "sha256", "md5", "notes"])
            for r in self.results:
                w.writerow([r.status, r.inode, r.original_path, r.output_path, r.size, r.expected_size, r.sha256, r.md5, "; ".join(r.notes)])
        return j, c

    def summary(self) -> dict:
        d: dict[str, int] = {}
        for r in self.results:
            d[r.status] = d.get(r.status, 0) + 1
        return dict(total=len(self.results), by_status=d, bytes=sum(r.size for r in self.results))


def _meta(e: FsEntry) -> dict:
    return dict(crtime=e.crtime, mtime=e.mtime, atime=e.atime, ctime=e.ctime, tz_basis=e.tz_basis, allocated=e.allocated, mode=e.mode, uid=e.uid, gid=e.gid,
                recoverability=e.recoverability, is_ads=e.is_ads, fs_extra={k: v for k, v in e.extra.items() if k in ("si_times", "fn_times", "ads", "data_flags", "timestomp_hint")})
