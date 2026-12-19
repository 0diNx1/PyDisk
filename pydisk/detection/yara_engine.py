"""YARA scanning of allocated, deleted and unallocated evidence content. Files are only ever read as bytes; nothing is executed."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from ..core.filesystem_engine import FilesystemSession, FsEntry
from ..core.image_handler import ImageHandle
from ..exceptions import DependencyError, ValidationError
from ..utils.file_utils import iter_rule_files
from ..utils.logger import get_logger

log = get_logger("yara")
try:
    import yara  # type: ignore
except Exception:  # pragma: no cover
    yara = None


@dataclass
class RuleSet:
    compiled: Any
    files: list[str]
    sha256: str
    errors: list[str] = field(default_factory=list)


def load_rules(path: Path) -> RuleSet:
    """Compile every .yar/.yara file under *path* (a file or directory). Files that fail to compile are reported and skipped."""
    if yara is None:
        raise DependencyError("yara-python is required (pip install yara-python; apt install yara libyara-dev).")
    files = iter_rule_files(Path(path), (".yar", ".yara"))
    if not files:
        raise ValidationError(f"No YARA rule files (*.yar, *.yara) found in {path}")
    good: dict[str, str] = {}
    errors: list[str] = []
    h = hashlib.sha256()
    for i, f in enumerate(files):
        try:
            yara.compile(filepath=str(f))
            good[f"r{i}_{f.stem}"] = str(f)
            h.update(f.read_bytes())
        except yara.Error as e:
            errors.append(f"{f}: {e}")
    if not good:
        raise ValidationError("No YARA rule file compiled successfully:\n" + "\n".join(errors))
    return RuleSet(yara.compile(filepaths=good), list(good.values()), h.hexdigest(), errors)


def _strings(m, base: int = 0, limit: int = 20) -> list[dict]:
    out = []
    for s in m.strings:
        for inst in s.instances:
            if len(out) >= limit:
                return out
            d = inst.matched_data
            out.append(dict(identifier=s.identifier, offset=base + inst.offset, length=inst.matched_length, hex=d[:32].hex(),
                            ascii=d[:64].decode("latin-1").translate({i: "." for i in list(range(32)) + list(range(127, 256))})))
    return out


def scan_bytes(rs: RuleSet, data: bytes, base: int = 0, timeout: int = 60) -> list[dict]:
    res = []
    for m in rs.compiled.match(data=data, timeout=timeout):
        res.append(dict(rule=m.rule, namespace=m.namespace, tags=list(m.tags), meta=dict(m.meta), strings=_strings(m, base)))
    return res


def scan_reader(rs: RuleSet, read: Callable[[int, int], bytes], size: int, chunk: int = 32 << 20, overlap: int = 1 << 20, timeout: int = 60) -> list[dict]:
    """Chunked scan with overlap; duplicate (rule, string offset) pairs from the overlap are removed."""
    if size <= chunk:
        return scan_bytes(rs, read(0, size), 0, timeout)
    merged: dict[str, dict] = {}
    pos, seen = 0, set()
    while pos < size:
        start = max(0, pos - overlap)
        data = read(start, min(chunk + (pos - start), size - start))
        for r in scan_bytes(rs, data, start, timeout):
            r["strings"] = [s for s in r["strings"] if (r["rule"], s["identifier"], s["offset"]) not in seen]
            for s in r["strings"]:
                seen.add((r["rule"], s["identifier"], s["offset"]))
            if r["rule"] in merged:
                merged[r["rule"]]["strings"] += r["strings"]
            elif r["strings"] or not r["rule"] in merged:
                merged[r["rule"]] = r
        pos += chunk
    return list(merged.values())


def scan_entries(rs: RuleSet, session: FilesystemSession, entries: Iterable[FsEntry], max_file_size: int, exclude_ext: set[str], errors: list[str],
                 timeout: int = 60, on_file: Optional[Callable[[], None]] = None) -> Iterator[dict]:
    for e in entries:
        if on_file:
            on_file()
        if e.entry_type != "file" or e.size == 0 or e.is_ads and False:
            continue
        ext = e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
        if ext in exclude_ext:
            continue
        if e.size > max_file_size:
            errors.append(f"Skipped {e.path}: {e.size} bytes exceeds max file size {max_file_size}")
            continue
        try:
            f, at, aid = session.open_inode(e.inode)
            rd = lambda o, n, f=f, at=at, aid=aid: session.read(f, o, n, at, aid)  # noqa: E731
            for r in scan_reader(rs, rd, e.size, timeout=timeout):
                yield dict(r, source="deleted-file" if e.deleted else "file", path=e.path, inode=e.inode, deleted=e.deleted)
        except yara.TimeoutError:
            errors.append(f"YARA timeout scanning {e.path}")
        except Exception as ex:
            errors.append(f"{e.path}: {type(ex).__name__}: {ex}")


def scan_extents(rs: RuleSet, handle: ImageHandle, extents: list[tuple[int, int]], errors: list[str], chunk: int = 32 << 20, overlap: int = 1 << 20,
                 source: str = "unallocated", progress: Optional[Callable[[int], None]] = None, timeout: int = 120) -> Iterator[dict]:
    """Scan raw regions of the image (unallocated space or whole image). String offsets are absolute image offsets."""
    seen: set = set()
    for start, length in extents:
        pos = 0
        while pos < length:
            s0 = max(0, pos - overlap)
            data = handle.read(start + s0, min(chunk + pos - s0, length - s0))
            if not data:
                errors.append(f"Read failure at image offset {start + s0}")
                break
            try:
                for r in scan_bytes(rs, data, start + s0, timeout):
                    strs = [s for s in r["strings"] if (r["rule"], s["identifier"], s["offset"]) not in seen]
                    for s in strs:
                        seen.add((r["rule"], s["identifier"], s["offset"]))
                    if strs or not r["strings"]:
                        yield dict(r, strings=strs, source=source, path="", inode="", byte_offset=strs[0]["offset"] if strs else start + s0)
            except yara.Error as ex:
                errors.append(f"YARA error at offset {start + s0}: {ex}")
            if progress:
                progress(min(chunk, length - pos))
            pos += chunk
