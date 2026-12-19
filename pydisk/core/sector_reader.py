"""Raw sector access: streaming search, string extraction, hex preview. All reads are read-only and chunked."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator, Optional

from ..utils.formatting import hexdump
from .image_handler import ImageHandle

_ASCII_RE = {}
_U16_RE = {}


@dataclass
class StringHit:
    offset: int
    encoding: str
    text: str


class SectorReader:
    """Chunked reader with overlap handling for patterns that span chunk boundaries."""

    def __init__(self, handle: ImageHandle, chunk_size: int = 4 << 20):
        self.h = handle
        self.chunk = chunk_size
        self.ss = handle.sector_size

    def read_sectors(self, lba: int, count: int = 1) -> bytes:
        return self.h.read(lba * self.ss, count * self.ss)

    def hex_preview(self, offset: int, length: int = 256) -> str:
        return hexdump(self.h.read(offset, length), offset)

    def sector_of(self, offset: int) -> tuple[int, int]:
        return offset // self.ss, offset % self.ss

    def iter_windows(self, start: int, end: int, overlap: int) -> Iterator[tuple[int, bytes, int]]:
        """Yield (base_offset, data, new_start_index). Bytes before new_start_index were seen in the previous window."""
        pos, carry = start, b""
        end = min(end, self.h.size)
        while pos < end:
            data = self.h.read(pos, min(self.chunk, end - pos))
            if not data:
                break
            buf = carry + data
            yield pos - len(carry), buf, len(carry)
            carry = buf[-overlap:] if overlap else b""
            pos += len(data)

    def search(self, pattern: bytes | re.Pattern, start: int = 0, end: Optional[int] = None, max_hits: int = 10000,
               max_match_len: int = 4096, progress=None) -> Iterator[int]:
        """Yield absolute offsets of *pattern* (literal bytes or compiled bytes regex). Deduplicated across chunk overlap."""
        end = self.h.size if end is None else end
        rx = re.compile(re.escape(pattern)) if isinstance(pattern, bytes) else pattern
        overlap = (len(pattern) - 1) if isinstance(pattern, bytes) else max_match_len
        n = 0
        seen: set[int] = set()
        for base, buf, new_idx in self.iter_windows(start, end, overlap):
            seen = {o for o in seen if o >= base}
            for m in rx.finditer(buf):
                off = base + m.start()
                if off in seen or (m.end() <= new_idx and new_idx):
                    continue
                seen.add(off)
                yield off
                n += 1
                if n >= max_hits:
                    return
            if progress:
                progress(len(buf) - new_idx)

    def strings(self, start: int = 0, end: Optional[int] = None, min_len: int = 6, encodings: tuple[str, ...] = ("ascii", "utf-16le"),
                max_len: int = 4096, progress=None) -> Iterator[StringHit]:
        """Extract printable strings (ASCII and UTF-16LE) with absolute offsets, streaming."""
        end = self.h.size if end is None else end
        a_rx = re.compile(rb"[\x20-\x7e\t]{%d,%d}" % (min_len, max_len))
        u_rx = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,%d}" % (min_len, max_len))
        overlap = max_len * 2 + 2
        for base, buf, new_idx in self.iter_windows(start, end, overlap):
            limit = len(buf)
            if "ascii" in encodings:
                for m in a_rx.finditer(buf):
                    if m.end() < new_idx:
                        continue
                    if m.end() == limit and base + limit < end:
                        continue  # may continue in next window; it will be re-found there
                    yield StringHit(base + m.start(), "ascii", m.group().decode("ascii", "replace"))
            if "utf-16le" in encodings:
                for m in u_rx.finditer(buf):
                    if m.end() < new_idx - 1:
                        continue
                    if m.end() >= limit - 1 and base + limit < end:
                        continue
                    yield StringHit(base + m.start(), "utf-16le", m.group().decode("utf-16le", "replace"))
            if progress:
                progress(len(buf) - new_idx)
