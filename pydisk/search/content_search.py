"""Content search across allocated files, deleted files and raw/unallocated regions with encoding awareness and size limits."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional

from ..core.filesystem_engine import FilesystemSession, FsEntry
from ..core.sector_reader import SectorReader
from ..utils.logger import get_logger
from .regex_search import PATTERNS, valid_ip

log = get_logger("search")
Read = Callable[[int, int], bytes]


@dataclass
class Hit:
    term: str
    encoding: str
    offset: int
    context: str
    path: str = ""
    inode: str = ""
    deleted: bool = False
    source: str = "file"
    extra: dict = field(default_factory=dict)

    def asdict(self) -> dict:
        return dict(self.__dict__)


def compile_terms(terms: Iterable[str], regex: bool = False, ignore_case: bool = True) -> list[tuple[str, str, re.Pattern]]:
    """Return [(term, encoding, compiled byte-regex)] for UTF-8/ASCII and UTF-16LE. Regexes are applied to bytes (utf-8) and to
    decoded UTF-16LE text via ``search_utf16_regex``; literal terms get direct byte patterns for both encodings."""
    flags = re.I if ignore_case else 0
    out = []
    for t in terms:
        if regex:
            out.append((t, "utf-8", re.compile(t.encode("utf-8"), flags)))
            continue
        out.append((t, "utf-8", re.compile(re.escape(t.encode("utf-8")), flags)))
        if ignore_case and t.isascii():
            u16 = b"".join(b"[" + c.lower().encode() + c.upper().encode() + b"]\x00" if c.isalpha() else re.escape(c.encode()) + b"\x00" for c in t)
        else:
            u16 = re.escape(t.encode("utf-16le"))
        out.append((t, "utf-16le", re.compile(u16)))
    return out


def _ctx(buf: bytes, s: int, e: int, enc: str, pad: int = 40) -> str:
    w = pad * (2 if enc == "utf-16le" else 1)
    seg = buf[max(0, s - w):e + w]
    return (seg.decode("utf-16le", "replace") if enc == "utf-16le" else seg.decode("utf-8", "replace")).replace("\n", " ").replace("\r", " ")[:200]


def search_reader(read: Read, size: int, patterns: list[tuple[str, str, re.Pattern]], regex_mode: bool = False, chunk: int = 4 << 20,
                  max_hits: int = 1000, overlap: int = 4096) -> Iterator[tuple[str, str, int, str]]:
    """Stream *size* bytes via *read*; yield (term, encoding, offset, context). Regex mode also decodes UTF-16LE in both alignments."""
    pos, carry, n = 0, b"", 0
    seen: set[tuple[str, int]] = set()
    while pos < size:
        data = read(pos, min(chunk, size - pos))
        if not data:
            break
        buf = carry + data
        base = pos - len(carry)
        seen = {k for k in seen if k[1] >= base}
        for term, enc, rx in patterns:
            for m in rx.finditer(buf):
                off = base + m.start()
                if (term + enc, off) in seen:
                    continue
                seen.add((term + enc, off))
                yield term, enc, off, _ctx(buf, m.start(), m.end(), enc)
                n += 1
                if n >= max_hits:
                    return
            if regex_mode:
                for align in (0, 1):
                    txt = buf[align:len(buf) - ((len(buf) - align) % 2)].decode("utf-16le", "ignore")
                    trx = re.compile(rx.pattern.decode("utf-8", "replace"), rx.flags & re.I)
                    for m in trx.finditer(txt):
                        off = base + align + m.start() * 2
                        if (term + "utf-16le", off) in seen:
                            continue
                        seen.add((term + "utf-16le", off))
                        yield term, "utf-16le", off, txt[max(0, m.start() - 40):m.end() + 40].replace("\n", " ")
                        n += 1
                        if n >= max_hits:
                            return
        carry = buf[-overlap:] if pos + len(data) < size else b""
        pos += len(data)


def search_files(session: FilesystemSession, entries: Iterable[FsEntry], patterns, regex_mode: bool = False, max_file_size: int = 128 << 20, chunk: int = 4 << 20,
                 max_hits_per_file: int = 100, errors: Optional[list[str]] = None) -> Iterator[Hit]:
    for e in entries:
        if e.entry_type != "file" or e.size == 0:
            continue
        if e.size > max_file_size:
            if errors is not None:
                errors.append(f"Skipped {e.path}: {e.size} bytes exceeds max file size {max_file_size}")
            continue
        try:
            f, at, aid = session.open_inode(e.inode)
            rd = lambda o, n, f=f, at=at, aid=aid: session.read(f, o, n, at, aid)  # noqa: E731
            for term, enc, off, ctx in search_reader(rd, e.size, patterns, regex_mode, chunk, max_hits_per_file):
                yield Hit(term, enc, off, ctx, e.path, e.inode, e.deleted, "deleted-file" if e.deleted else "file")
        except Exception as ex:
            if errors is not None:
                errors.append(f"{e.path}: {type(ex).__name__}: {ex}")


def search_raw(reader: SectorReader, patterns, regex_mode: bool = False, extents: Optional[list[tuple[int, int]]] = None, source: str = "raw", max_hits: int = 10000) -> Iterator[Hit]:
    n = 0
    for start, length in extents or [(0, reader.h.size)]:
        rd = lambda o, ln, s=start: reader.h.read(s + o, ln)  # noqa: E731
        for term, enc, off, ctx in search_reader(rd, length, patterns, regex_mode, reader.chunk, max_hits):
            yield Hit(term, enc, start + off, ctx, source=source, extra=dict(sector=(start + off) // reader.ss))
            n += 1
            if n >= max_hits:
                return


def extract_indicators(read: Read, size: int, kinds: list[str], chunk: int = 4 << 20, max_hits: int = 500) -> Iterator[tuple[str, str, int]]:
    """Find IPs/domains/URLs/emails in content (ASCII and UTF-16LE). Yields (kind, value, offset)."""
    pos, carry, n = 0, b"", 0
    seen: set[tuple[str, str]] = set()
    while pos < size:
        data = read(pos, min(chunk, size - pos))
        if not data:
            break
        buf = carry + data
        base = pos - len(carry)
        variants = [(buf, 1)]
        if b"\x00" in buf[:4096] or b"\x00" in buf:
            variants.append((buf.decode("utf-16le", "ignore").encode("ascii", "ignore"), 2))
        for text, mult in variants:
            for k in kinds:
                for off, val in _iter(k, text):
                    key = (k, val.lower())
                    if key in seen:
                        continue
                    seen.add(key)
                    yield k, val, base + off * mult
                    n += 1
                    if n >= max_hits:
                        return
        carry = buf[-512:]
        pos += len(data)


def _iter(kind: str, data: bytes):
    for m in PATTERNS[kind].finditer(data):
        t = m.group().decode("ascii", "replace")
        if kind in ("ipv4", "ipv6") and not valid_ip(m.group()):
            continue
        yield m.start(), t
