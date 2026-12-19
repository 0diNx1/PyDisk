"""Filesystem safety utilities (path traversal protection, free space, atomic writes)."""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path
from typing import Iterable

from ..exceptions import ResourceLimitError, UnsafePathError

_BAD = re.compile(r'[\x00-\x1f<>:"|?*\\]')
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}


def sanitize_component(name: str, max_len: int = 120) -> str:
    """Make one untrusted path component safe to create on disk."""
    name = _BAD.sub("_", name.replace("/", "_")).strip(" .")
    if name in ("", ".", ".."):
        name = "_"
    if name.split(".")[0].lower() in _RESERVED:
        name = "_" + name
    return name[:max_len]


def safe_join(base: Path, untrusted: str) -> Path:
    """Join an untrusted evidence path below *base*; never escapes base, never follows symlinks."""
    base = Path(base).resolve()
    parts = [sanitize_component(p) for p in re.split(r"[\\/]+", untrusted) if p not in ("", ".")]
    parts = ["_" if p == ".." else p for p in parts]
    target = base.joinpath(*parts) if parts else base
    # Reject if any existing component is a symlink or resolution escapes base.
    cur = base
    for p in parts:
        cur = cur / p
        if cur.is_symlink():
            raise UnsafePathError(f"Refusing symlink component while writing recovered file: {cur}")
    if os.path.commonpath([str(base), str(target.resolve())]) != str(base):
        raise UnsafePathError(f"Path escapes output directory: {untrusted!r}")
    return target


def ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def free_space(path: Path) -> int:
    p = Path(path)
    while not p.exists():
        p = p.parent
    return shutil.disk_usage(p).free


def require_space(path: Path, needed: int, reserve: int) -> None:
    """Raise ResourceLimitError if writing *needed* bytes would leave less than *reserve* free."""
    free = free_space(path)
    if free - needed < reserve:
        raise ResourceLimitError(f"Insufficient disk space at {path}: need {needed} (+{reserve} reserve), free {free}")


def atomic_write_text(path: Path, text: str) -> None:
    ensure_dir(path.parent)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def iter_rule_files(path: Path, exts: Iterable[str]) -> list[Path]:
    path = Path(path)
    if path.is_file():
        return [path]
    out: list[Path] = []
    for root, _d, files in os.walk(path):
        for f in sorted(files):
            if Path(f).suffix.lower() in exts:
                out.append(Path(root) / f)
    return out
