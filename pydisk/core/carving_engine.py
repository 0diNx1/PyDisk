"""Signature-based file carving with structure-aware boundary detection and explicit confidence reporting.

Carved output is *never* assumed complete: every hit records ``complete``, ``confidence`` and ``notes`` (fragmentation, truncation,
unverifiable end markers). Streaming only; memory use is bounded by the chunk size.
"""
from __future__ import annotations

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional

from ..exceptions import RecoveryError
from ..utils.file_utils import ensure_dir, require_space
from ..utils.logger import get_logger
from . import signature_engine as sigeng
from .image_handler import ImageHandle

log = get_logger("carve")
Read = Callable[[int, int], bytes]  # absolute reader limited by caller


@dataclass
class SizeResult:
    size: int
    confidence: str  # high | medium | low
    complete: bool
    notes: list[str] = field(default_factory=list)
    key: Optional[str] = None  # refined type key (docx, dll...)


@dataclass
class CarveHit:
    key: str
    offset: int
    size: int
    confidence: str
    complete: bool
    notes: list[str]
    ext: str = ""
    output: str = ""
    sha256: str = ""
    md5: str = ""
    sha1: str = ""
    duplicate_of: str = ""
    nested_in: str = ""
    in_unallocated: Optional[bool] = None

    def asdict(self) -> dict:
        return dict(self.__dict__)


EXT_FOR = {"jpg": "jpg", "png": "png", "gif": "gif", "pdf": "pdf", "zip": "zip", "docx": "docx", "xlsx": "xlsx", "pptx": "pptx", "exe": "exe", "dll": "dll",
           "elf": "elf", "mp3": "mp3", "mp4": "mp4", "sqlite": "sqlite", "rar4": "rar", "rar5": "rar", "7z": "7z"}
CARVABLE = ("jpg", "png", "pdf", "zip", "exe", "elf", "mp3", "mp4", "sqlite", "rar4", "rar5", "7z", "gif")  # docx/xlsx/pptx/dll come from zip/exe refinement
CARVE_TYPE_ALIASES = {"jpeg": "jpg", "docx": "zip", "xlsx": "zip", "pptx": "zip", "dll": "exe", "rar": "rar4", "mz": "exe", "pe": "exe"}
HEADERS = {"jpg": (b"\xff\xd8\xff", 0), "png": (b"\x89PNG\r\n\x1a\n", 0), "gif": (b"GIF8", 0), "pdf": (b"%PDF-", 0), "zip": (b"PK\x03\x04", 0),
           "exe": (b"MZ", 0), "elf": (b"\x7fELF", 0), "mp3": (b"ID3", 0), "mp4": (b"ftyp", 4), "sqlite": (b"SQLite format 3\x00", 0),
           "rar4": (b"Rar!\x1a\x07\x00", 0), "rar5": (b"Rar!\x1a\x07\x01\x00", 0), "7z": (b"7z\xbc\xaf\x27\x1c", 0)}


# =============================================================== boundary detection
def _find(read: Read, start: int, limit: int, needle: bytes, chunk: int = 1 << 20) -> Optional[int]:
    """First absolute-relative position (from start) of needle within [start, limit)."""
    pos, carry = start, b""
    while pos < limit:
        data = read(pos, min(chunk, limit - pos))
        if not data:
            return None
        buf = carry + data
        i = buf.find(needle)
        if i >= 0:
            return pos - len(carry) + i
        carry = buf[-(len(needle) - 1):] if len(needle) > 1 else b""
        pos += len(data)
    return None


def _rfind_before(read: Read, start: int, limit: int, needle: bytes, chunk: int = 1 << 20) -> Optional[int]:
    last, pos, carry = None, start, b""
    while pos < limit:
        data = read(pos, min(chunk, limit - pos))
        if not data:
            break
        buf = carry + data
        base = pos - len(carry)
        i = buf.find(needle)
        while i >= 0:
            if base + i >= start:
                last = base + i
            i = buf.find(needle, i + 1)
        carry = buf[-(len(needle) - 1):]
        pos += len(data)
    return last


def size_jpg(read: Read, o: int, limit: int) -> SizeResult:
    p = o + 2
    notes: list[str] = []
    while p < limit:
        hdr = read(p, 4)
        if len(hdr) < 2 or hdr[0] != 0xFF:
            return SizeResult(min(p - o, limit - o), "low", False, [f"Invalid JPEG marker at +{p - o} (corruption or fragmentation)"])
        m = hdr[1]
        if m == 0xD9:
            return SizeResult(p + 2 - o, "high", True, notes)
        if m in (0x01,) or 0xD0 <= m <= 0xD8 or m == 0xFF:
            p += 1 if m == 0xFF else 2
            continue
        if len(hdr) < 4:
            break
        seg = struct.unpack(">H", hdr[2:4])[0]
        if seg < 2:
            return SizeResult(p - o, "low", False, [f"Invalid segment length at +{p - o}"])
        p += 2 + seg
        if m == 0xDA:  # entropy-coded data: scan for next real marker
            while p < limit:
                data = read(p, 1 << 16)
                if not data:
                    return SizeResult(limit - o, "low", False, ["Image data runs to end of readable region without EOI (truncated/fragmented)"])
                i = 0
                while True:
                    i = data.find(b"\xff", i)
                    if i < 0 or i + 1 >= len(data):
                        break
                    nxt = data[i + 1]
                    if nxt == 0 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                        i += 2
                        continue
                    break
                if i >= 0 and i + 1 < len(data):
                    p += i
                    break
                p += len(data) - (1 if data.endswith(b"\xff") else 0)
    return SizeResult(min(p - o, limit - o), "low", False, ["No EOI marker found before size limit"])


def size_png(read: Read, o: int, limit: int) -> SizeResult:
    p = o + 8
    first = True
    while p + 12 <= limit:
        h = read(p, 8)
        if len(h) < 8:
            break
        ln, typ = struct.unpack(">I4s", h)
        if not re.fullmatch(rb"[A-Za-z]{4}", typ) or ln > 0x7FFFFFFF or (first and typ != b"IHDR"):
            return SizeResult(p - o, "low", False, [f"Invalid PNG chunk at +{p - o}"])
        if first:
            body = read(p + 8, ln + 4)
            if len(body) < ln + 4 or zlib.crc32(typ + body[:ln]) & 0xFFFFFFFF != struct.unpack(">I", body[ln:ln + 4])[0]:
                return SizeResult(0, "low", False, ["IHDR CRC invalid"])
            first = False
        p += 12 + ln
        if typ == b"IEND":
            return SizeResult(p - o, "high", True)
    return SizeResult(min(p, limit) - o, "low", False, ["IEND chunk not found (truncated or fragmented)"])


def size_gif(read: Read, o: int, limit: int) -> SizeResult:
    h = read(o, 13)
    if len(h) < 13 or h[:6] not in (b"GIF87a", b"GIF89a"):
        return SizeResult(0, "low", False, ["Bad GIF header"])
    p = o + 13
    flags = h[10]
    if flags & 0x80:
        p += 3 * (2 << (flags & 7))
    while p < limit:
        b = read(p, 1)
        if not b:
            break
        if b == b"\x3b":
            return SizeResult(p + 1 - o, "high", True)
        if b == b"\x21":
            p += 2
        elif b == b"\x2c":
            d = read(p + 1, 9)
            if len(d) < 9:
                break
            p += 10
            if d[8] & 0x80:
                p += 3 * (2 << (d[8] & 7))
            p += 1
        else:
            return SizeResult(p - o, "low", False, [f"Invalid GIF block 0x{b[0]:02x} at +{p - o}"])
        while True:  # sub-blocks
            ln = read(p, 1)
            if not ln:
                return SizeResult(p - o, "low", False, ["GIF truncated inside data blocks"])
            p += 1
            if ln[0] == 0:
                break
            p += ln[0]
    return SizeResult(min(p, limit) - o, "low", False, ["GIF trailer not found"])


def size_pdf(read: Read, o: int, limit: int) -> SizeResult:
    nxt = _find(read, o + 5, limit, b"%PDF-")
    end_limit = nxt if nxt is not None else limit
    eof = _rfind_before(read, o, end_limit, b"%%EOF")
    if eof is None:
        return SizeResult(end_limit - o, "low", False, ["No %%EOF marker found (truncated, fragmented or size limit reached)"])
    tail = read(eof + 5, 2)
    end = eof + 5 + (2 if tail == b"\r\n" else 1 if tail[:1] in (b"\n", b"\r") else 0)
    notes = ["Multiple %%EOF / incremental update: last marker before next PDF header used"] if _find(read, o, eof, b"%%EOF") is not None else []
    conf = "medium" if (nxt is None and end < limit) else "low"
    return SizeResult(end - o, conf, True, notes + ["PDF end is located by %%EOF only; xref/stream integrity not validated"])


def size_zip(read: Read, o: int, limit: int) -> SizeResult:
    pos = o
    while True:
        e = _find(read, pos + 4, limit, b"PK\x05\x06")
        if e is None:
            return SizeResult(limit - o, "low", False, ["End-of-central-directory record not found (truncated/fragmented)"])
        rec = read(e, 22)
        if len(rec) == 22:
            _d, _cd, _n, total, cd_size, cd_off, clen = struct.unpack("<HHHHIIH", rec[4:22])
            end = e + 22 + clen
            if end <= limit and e - cd_size == o + cd_off:
                key = _zip_kind(read, e - cd_size, cd_size)
                return SizeResult(end - o, "high", True, [], key)
            if end <= limit and cd_off + cd_size <= e - o and cd_size < (1 << 26):
                return SizeResult(end - o, "medium", True, ["Central directory offset inconsistent (prefix data or edited archive)"], _zip_kind(read, e - cd_size, cd_size))
        pos = e


def _zip_kind(read: Read, cd_start: int, cd_size: int) -> str:
    cd = read(cd_start, min(cd_size, 1 << 20))
    if b"word/" in cd:
        return "docx"
    if b"xl/" in cd:
        return "xlsx"
    if b"ppt/" in cd:
        return "pptx"
    if b"META-INF/MANIFEST.MF" in cd:
        return "jar"
    return "zip"


def size_pe(read: Read, o: int, limit: int) -> SizeResult:
    d = read(o, 4096)
    if len(d) < 64:
        return SizeResult(0, "low", False, ["Truncated"])
    pe = struct.unpack_from("<I", d, 60)[0]
    if pe < 64 or pe + 24 > 4096 or d[pe:pe + 4] != b"PE\0\0":
        return SizeResult(0, "low", False, ["No valid PE header"])
    nsec, = struct.unpack_from("<H", d, pe + 6)
    opt_sz, chars = struct.unpack_from("<HH", d, pe + 20)
    if nsec == 0 or nsec > 96:
        return SizeResult(0, "low", False, ["Implausible section count"])
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    hdr_size = struct.unpack_from("<I", d, opt + 60)[0]
    dd_off = opt + (112 if magic == 0x20B else 96)
    sec_off = opt + opt_sz
    end = hdr_size
    for i in range(nsec):
        s = d[sec_off + 40 * i: sec_off + 40 * i + 40]
        if len(s) < 40:
            return SizeResult(0, "low", False, ["Section table truncated"])
        rawsz, rawptr = struct.unpack_from("<II", s, 16)
        if rawptr:
            end = max(end, rawptr + rawsz)
    notes = []
    cert_off, cert_sz = struct.unpack_from("<II", d, dd_off + 8 * 4) if dd_off + 40 <= len(d) else (0, 0)
    if cert_off:
        end = max(end, cert_off + cert_sz)
    notes.append("Size derived from section raw data and certificate table; trailing overlay data (if any) is not included")
    if end > limit - o:
        return SizeResult(limit - o, "low", False, notes + ["Computed size exceeds readable region/limit (truncated)"], "dll" if chars & 0x2000 else "exe")
    return SizeResult(end, "high", True, notes, "dll" if chars & 0x2000 else "exe")


def size_elf(read: Read, o: int, limit: int) -> SizeResult:
    h = read(o, 64)
    if len(h) < 52 or h[4] not in (1, 2) or h[5] not in (1, 2):
        return SizeResult(0, "low", False, ["Bad ELF ident"])
    e = "<" if h[5] == 1 else ">"
    if h[4] == 1:
        phoff, shoff = struct.unpack_from(e + "II", h, 28)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 42)
        ph_fmt, ph_off_idx = e + "IIIIIIII", (1, 4)
    else:
        phoff, shoff = struct.unpack_from(e + "QQ", h, 32)
        phentsize, phnum, shentsize, shnum = struct.unpack_from(e + "HHHH", h, 54)
        ph_fmt, ph_off_idx = e + "IIQQQQQQ", (2, 5)
    end = max(phoff + phentsize * phnum, shoff + shentsize * shnum)
    pht = read(o + phoff, phentsize * phnum) if phnum and phoff else b""
    for i in range(len(pht) // max(phentsize, 1)):
        f = struct.unpack_from(ph_fmt, pht, i * phentsize)
        poff = f[2] if h[4] == 2 else f[1]
        pfilesz = f[5] if h[4] == 2 else f[4]
        end = max(end, poff + pfilesz)
    if end <= 0 or end > limit - o:
        return SizeResult(min(max(end, 0), limit - o), "low", False, ["ELF extents exceed readable region/limit"])
    return SizeResult(end, "high" if shoff else "medium", True, ["No section header table: size from program headers only"] if not shoff else [])


def size_mp4(read: Read, o: int, limit: int) -> SizeResult:
    p = o
    seen = []
    while p + 8 <= limit:
        h = read(p, 16)
        if len(h) < 8:
            break
        sz, typ = struct.unpack(">I4s", h[:8])
        if not re.fullmatch(rb"[ -~]{4}", typ):
            break
        if sz == 1 and len(h) >= 16:
            sz = struct.unpack(">Q", h[8:16])[0]
        elif sz == 0:
            sz = limit - p
        if sz < 8:
            break
        seen.append(typ)
        p += sz
        if p > limit:
            return SizeResult(limit - o, "low", False, ["Box extends beyond readable region (truncated/fragmented)"])
    ok = b"moov" in seen and b"mdat" in seen
    if not seen or seen[0] != b"ftyp":
        return SizeResult(0, "low", False, ["ftyp not first box"])
    return SizeResult(p - o, "high" if ok else "medium", ok, [] if ok else ["moov and/or mdat box missing: media may be incomplete"])


_BR = {3: [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320], 2: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]}
_SR = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000]}


def size_mp3(read: Read, o: int, limit: int) -> SizeResult:
    h = read(o, 10)
    if len(h) < 10 or h[3] not in (2, 3, 4) or any(b & 0x80 for b in h[6:10]):
        return SizeResult(0, "low", False, ["Invalid ID3 header"])
    tag = ((h[6] << 21) | (h[7] << 14) | (h[8] << 7) | h[9]) + 10 + (10 if h[5] & 0x10 else 0)
    p, frames = o + tag, 0
    while p + 4 <= limit and frames < 2_000_000:
        f = read(p, 4)
        if len(f) < 4 or f[0] != 0xFF or (f[1] & 0xE0) != 0xE0:
            break
        ver_bits, layer = (f[1] >> 3) & 3, (f[1] >> 1) & 3
        br_i, sr_i, pad = f[2] >> 4, (f[2] >> 2) & 3, (f[2] >> 1) & 1
        if ver_bits == 1 or layer != 1 or br_i in (0, 15) or sr_i == 3:
            break
        ver = 3 if ver_bits == 3 else 2
        br = _BR[3 if ver == 3 else 2][br_i] * 1000 if br_i < len(_BR[ver]) else 0
        sr = _SR[3 if ver_bits == 3 else 2 if ver_bits == 2 else 0][sr_i]
        ln = (144 * br // sr if ver == 3 else 72 * br // sr) + pad
        if ln < 21:
            break
        p += ln
        frames += 1
    if frames == 0:
        return SizeResult(0, "low", False, ["ID3 tag without MPEG Layer III frames"])
    if read(p, 3) == b"TAG":
        p += 128
    return SizeResult(min(p, limit) - o, "medium", True, [f"{frames} MPEG frames parsed; ends at first invalid frame header (may truncate if fragmented)"])


def size_sqlite(read: Read, o: int, limit: int) -> SizeResult:
    h = read(o, 100)
    if len(h) < 100:
        return SizeResult(0, "low", False, ["Truncated header"])
    ps = struct.unpack(">H", h[16:18])[0]
    ps = 65536 if ps == 1 else ps
    pages = struct.unpack(">I", h[28:32])[0]
    if ps < 512 or ps & (ps - 1) or h[21:24] != b"\x40\x20\x20":
        return SizeResult(0, "low", False, ["Invalid SQLite header"])
    valid = struct.unpack(">I", h[24:28])[0] == struct.unpack(">I", h[92:96])[0] and pages > 0
    if not valid:
        return SizeResult(min(limit - o, 1 << 20), "low", False, ["Page count in header not trustworthy (version-valid-for mismatch)"])
    size = ps * pages
    if size > limit - o:
        return SizeResult(limit - o, "low", False, [f"Header declares {size} bytes, beyond readable region/limit"])
    return SizeResult(size, "high", True, ["WAL/journal files are separate and not included"])


def size_7z(read: Read, o: int, limit: int) -> SizeResult:
    h = read(o, 32)
    if len(h) < 32:
        return SizeResult(0, "low", False, ["Truncated"])
    crc, nho, nhs = struct.unpack("<IQQ", h[8:28])
    if zlib.crc32(h[12:32]) & 0xFFFFFFFF != crc:
        return SizeResult(0, "low", False, ["Start header CRC mismatch"])
    size = 32 + nho + nhs
    if size > limit - o:
        return SizeResult(limit - o, "low", False, [f"Declared size {size} beyond readable region/limit"])
    return SizeResult(size, "high", True)


def size_rar4(read: Read, o: int, limit: int) -> SizeResult:
    p = o + 7
    while p + 7 <= limit:
        h = read(p, 11)
        if len(h) < 7:
            break
        _crc, typ, flags, hsz = struct.unpack("<HBHH", h[:7])
        if typ < 0x72 or typ > 0x7B or hsz < 7:
            return SizeResult(p - o, "low", False, [f"Invalid RAR4 block type 0x{typ:02x} at +{p - o}"])
        add = struct.unpack("<I", h[7:11])[0] if flags & 0x8000 and len(h) >= 11 else 0
        p += hsz + add
        if typ == 0x7B:
            return SizeResult(p - o, "high", True)
    return SizeResult(min(p, limit) - o, "low", False, ["RAR end-of-archive block not found"])


def _vint(b: bytes, i: int) -> tuple[int, int]:
    v = sh = 0
    while i < len(b):
        c = b[i]; i += 1
        v |= (c & 0x7F) << sh; sh += 7
        if not c & 0x80:
            return v, i
    raise ValueError


def size_rar5(read: Read, o: int, limit: int) -> SizeResult:
    p = o + 8
    while p + 8 <= limit:
        b = read(p, 64)
        try:
            hsz, i = _vint(b, 4)
            typ, i = _vint(b, i)
            flags, i = _vint(b, i)
            if flags & 1:
                _e, i = _vint(b, i)
            data = 0
            if flags & 2:
                data, i = _vint(b, i)
        except ValueError:
            return SizeResult(p - o, "low", False, ["Invalid RAR5 block"])
        p += _vint(b, 4)[1] + hsz + data  # crc(4)+size-vint bytes, then header body, then data area
        if typ == 5:
            return SizeResult(p - o, "high", True)
        if typ > 5 or hsz == 0:
            return SizeResult(p - o, "low", False, ["Invalid RAR5 header type"])
    return SizeResult(min(p, limit) - o, "low", False, ["RAR5 end-of-archive block not found"])


SIZERS = {"jpg": size_jpg, "png": size_png, "gif": size_gif, "pdf": size_pdf, "zip": size_zip, "exe": size_pe, "elf": size_elf, "mp3": size_mp3,
          "mp4": size_mp4, "sqlite": size_sqlite, "7z": size_7z, "rar4": size_rar4, "rar5": size_rar5}


# =============================================================== scanner
class Carver:
    """Scan regions of an image for file headers and extract validated candidates."""

    def __init__(self, handle: ImageHandle, chunk_size: int = 4 << 20, max_size: int = 64 << 20, types: Optional[Iterable[str]] = None,
                 aligned: bool = True, min_size: int = 16, include_nested: bool = False):
        self.h, self.chunk, self.max_size = handle, chunk_size, max_size
        self.aligned, self.min_size, self.include_nested = aligned, min_size, include_nested
        want = {CARVE_TYPE_ALIASES.get(t.lower(), t.lower()) for t in types} if types else set(CARVABLE)
        unknown = want - set(HEADERS)
        if unknown:
            raise RecoveryError(f"Unsupported carve types: {sorted(unknown)}. Supported: {sorted(set(CARVABLE) | set(CARVE_TYPE_ALIASES))}")
        self.types = want
        self._keys = sorted(want)
        self._rx = re.compile(b"|".join(b"(?P<g%d>%s)" % (i, re.escape(HEADERS[k][0])) for i, k in enumerate(self._keys)))
        self.sector = handle.sector_size
        self.errors: list[str] = []

    def scan(self, extents: Optional[list[tuple[int, int]]] = None, progress: Optional[Callable[[int], None]] = None,
             resume_from: int = 0, on_checkpoint: Optional[Callable[[int], None]] = None) -> Iterator[CarveHit]:
        """Yield hits (no files written). *extents* are (offset, length); default is the whole image."""
        extents = extents or [(0, self.h.size)]
        covered_until = -1
        nested_of = ""
        for start, length in sorted(extents):
            end = min(start + length, self.h.size)
            pos = max(start, resume_from)
            overlap = 16
            carry = b""
            while pos < end:
                data = self.h.read(pos, min(self.chunk, end - pos))
                if not data:
                    self.errors.append(f"Read failure at offset {pos}; region skipped")
                    break
                buf = carry + data
                base = pos - len(carry)
                for m in self._rx.finditer(buf):
                    key = self._keys[int(m.lastgroup[1:])]
                    hoff = HEADERS[key][1]
                    off = base + m.start() - hoff
                    if off < start or (m.start() < len(carry) and m.end() <= len(carry)) or off < base:
                        continue
                    if self.aligned and off % self.sector:
                        continue
                    if off < covered_until and not self.include_nested:
                        continue
                    hit = self._evaluate(key, off, self.h.size, (start, start + length))
                    if hit is None:
                        continue
                    if hit.size >= self.min_size:
                        covered_until = max(covered_until, off + hit.size) if hit.complete else covered_until
                        yield hit
                carry = buf[-overlap:]
                pos += len(data)
                if progress:
                    progress(len(data))
                if on_checkpoint:
                    on_checkpoint(pos)

    def _evaluate(self, key: str, off: int, media_end: int, region: tuple[int, int]) -> Optional[CarveHit]:
        limit = min(media_end, off + self.max_size)
        read = self.h.read
        try:
            r = SIZERS[key](read, off, limit)
        except Exception as e:  # malformed structure must not stop the scan
            self.errors.append(f"{key} at {off}: {type(e).__name__}: {e}")
            return None
        if r.size <= 0:
            return None
        k = r.key or key
        notes = list(r.notes)
        if off + r.size > region[1]:
            notes.append("Carved range extends beyond the scanned (unallocated) region into other clusters")
            r.confidence = "low" if r.confidence == "high" else r.confidence
        if r.size >= self.max_size:
            notes.append(f"Truncated at configured max carve size ({self.max_size} bytes)")
            r.complete = False
        return CarveHit(key=k, offset=off, size=r.size, confidence=r.confidence, complete=r.complete, notes=notes, ext=EXT_FOR.get(k, k))

    def extract(self, hit: CarveHit, outdir: Path, seen_hashes: dict[str, str], reserve: int = 0) -> CarveHit:
        """Write the hit to *outdir* streaming, hash it, and deduplicate by SHA-256."""
        outdir = ensure_dir(Path(outdir))
        require_space(outdir, hit.size, reserve)
        name = f"{hit.key}_{hit.offset:012x}.{hit.ext}"
        tmp = outdir / (name + ".part")
        h256, h1, hm = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        written = 0
        with open(tmp, "xb") as f:
            while written < hit.size:
                data = self.h.read(hit.offset + written, min(self.chunk, hit.size - written))
                if not data:
                    hit.notes.append(f"Short read at +{written}; extraction truncated")
                    hit.complete = False
                    break
                f.write(data); h256.update(data); h1.update(data); hm.update(data)
                written += len(data)
        hit.size = written
        hit.sha256, hit.sha1, hit.md5 = h256.hexdigest(), h1.hexdigest(), hm.hexdigest()
        if hit.sha256 in seen_hashes:
            hit.duplicate_of = seen_hashes[hit.sha256]
            tmp.unlink()
            hit.output = ""
            hit.notes.append(f"Duplicate content of {hit.duplicate_of}; not written again")
            return hit
        final = outdir / name
        tmp.replace(final)
        hit.output = str(final)
        seen_hashes[hit.sha256] = name
        return hit
