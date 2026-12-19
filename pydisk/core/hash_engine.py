"""Streaming multi-algorithm hashing. Never loads a whole image into memory."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Sequence

from ..exceptions import ImageError

ALGOS = ("sha256", "sha1", "md5")
ProgressCB = Optional[Callable[[int], None]]


@dataclass
class HashResult:
    digests: dict[str, str]
    size: int
    duration_s: float
    per_segment: dict[str, dict[str, str]] = field(default_factory=dict)


def algorithms(legacy: bool = True) -> tuple[str, ...]:
    return ("sha256", "sha1", "md5") if legacy else ("sha256",)


def hash_bytes(data: bytes, algos: Sequence[str] = ALGOS) -> dict[str, str]:
    return {a: hashlib.new(a, data).hexdigest() for a in algos}


def hash_paths(paths: Iterable[Path | str], algos: Sequence[str] = ALGOS, chunk_size: int = 4 << 20, progress: ProgressCB = None) -> HashResult:
    """Hash one or more files as a single concatenated stream (split segments) and each individually."""
    t0 = time.monotonic()
    total = {a: hashlib.new(a) for a in algos}
    per: dict[str, dict[str, str]] = {}
    size = 0
    for p in paths:
        seg = {a: hashlib.new(a) for a in algos}
        try:
            with open(p, "rb") as f:
                while True:
                    buf = f.read(chunk_size)
                    if not buf:
                        break
                    for h in total.values():
                        h.update(buf)
                    for h in seg.values():
                        h.update(buf)
                    size += len(buf)
                    if progress:
                        progress(len(buf))
        except OSError as e:
            raise ImageError(f"Cannot hash {p}: {e}") from e
        per[str(p)] = {a: h.hexdigest() for a, h in seg.items()}
    return HashResult({a: h.hexdigest() for a, h in total.items()}, size, time.monotonic() - t0, per if len(per) > 1 else {})


def hash_handle(handle, algos: Sequence[str] = ALGOS, chunk_size: int = 4 << 20, progress: ProgressCB = None) -> HashResult:
    """Hash the logical media stream of an ImageHandle (what E01 stored hashes refer to)."""
    t0 = time.monotonic()
    hs = {a: hashlib.new(a) for a in algos}
    size = 0
    for _off, data in handle.iter_chunks(0, None, chunk_size):
        for h in hs.values():
            h.update(data)
        size += len(data)
        if progress:
            progress(len(data))
    return HashResult({a: h.hexdigest() for a, h in hs.items()}, size, time.monotonic() - t0)


def hash_reader(read: Callable[[int, int], bytes], length: int, algos: Sequence[str] = ALGOS, chunk_size: int = 4 << 20) -> dict[str, str]:
    hs = {a: hashlib.new(a) for a in algos}
    pos = 0
    while pos < length:
        buf = read(pos, min(chunk_size, length - pos))
        if not buf:
            break
        for h in hs.values():
            h.update(buf)
        pos += len(buf)
    return {a: h.hexdigest() for a, h in hs.items()}
