"""Per-file content analysis: hashes, entropy, signature, MIME, embedded objects, explainable suspicion scoring."""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..utils.logger import get_logger
from . import signature_engine as sigeng

log = get_logger("metadata")
try:
    import magic  # type: ignore
except Exception:  # pragma: no cover
    magic = None

Reader = Callable[[int, int], bytes]
_EMBED_RE = re.compile(rb"MZ.{58}[\x00-\xff]{4}|%PDF-1\.|PK\x03\x04|\x7fELF|Rar!\x1a\x07|7z\xbc\xaf\x27\x1c|SQLite format 3\x00", re.S)


@dataclass
class FileAnalysis:
    size: int
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    entropy: float = 0.0
    mime: str = ""
    magic_description: str = ""
    signature: str = ""
    signature_key: str = ""
    category: str = ""
    extension: str = ""
    extension_mismatch: bool = False
    mismatch_reason: str = ""
    embedded: list[dict] = field(default_factory=list)
    indicators: list[dict] = field(default_factory=list)  # {name, points, explanation}
    details: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(i["points"] for i in self.indicators))

    @property
    def level(self) -> str:
        s = self.score
        return "high" if s >= 70 else "medium" if s >= 40 else "low" if s >= 20 else "none"

    def add(self, name: str, points: int, explanation: str) -> None:
        self.indicators.append(dict(name=name, points=points, explanation=explanation))


def shannon(counts: list[int], total: int) -> float:
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def analyze(read: Reader, size: int, name: str = "", chunk: int = 4 << 20, max_embed_scan: int = 64 << 20, deep: bool = True,
            context_path: str = "", static_analysis: bool = True, max_static_size: int = 64 << 20) -> FileAnalysis:
    """Stream the content once: hashes + byte histogram (entropy) + embedded object scan; then identify and score."""
    fa = FileAnalysis(size=size, extension=sigeng.extension_of(name))
    h256, h1, hm = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
    counts = [0] * 256
    head = b""
    pos = 0
    tail = b""
    try:
        while pos < size:
            buf = read(pos, min(chunk, size - pos))
            if not buf:
                fa.errors.append(f"Short read at offset {pos} of {size}")
                break
            if pos == 0:
                head = buf[:65536]
            h256.update(buf); h1.update(buf); hm.update(buf)
            for b, c in enumerate(_hist(buf)):
                counts[b] += c
            if deep and pos < max_embed_scan:
                win = tail + buf
                for m in _EMBED_RE.finditer(win):
                    abs_off = pos - len(tail) + m.start()
                    if abs_off == 0 or abs_off < pos - len(tail) + 0 and False:
                        continue
                    if abs_off and (not fa.embedded or fa.embedded[-1]["offset"] != abs_off) and _valid_embed(win, m):
                        fa.embedded.append(dict(offset=abs_off, type=_embed_name(m.group())))
                        if len(fa.embedded) >= 50:
                            break
                tail = win[-80:]
            pos += len(buf)
    except Exception as e:  # reader failures must never be hidden
        fa.errors.append(f"Read error at offset {pos}: {e}")
    fa.sha256, fa.sha1, fa.md5 = h256.hexdigest(), h1.hexdigest(), hm.hexdigest()
    fa.entropy = round(shannon(counts, pos), 4)
    sig = sigeng.identify(head)
    if sig is not None:
        fa.signature_key, fa.signature, fa.category = sig.key, sig.name, sig.category
        if sig.key == "zip":
            sub = sigeng.zip_subtype(head)
            fa.details["zip_subtype"] = sub
            if sub != "zip":
                fa.signature = f"{sub.upper()} (OOXML/ZIP-based)" if sub in ("docx", "xlsx", "pptx") else fa.signature
    else:
        scr = sigeng.detect_text_script(head)
        if scr:
            fa.signature, fa.category = scr, "script"
    if magic is not None and head:
        try:
            fa.mime = magic.from_buffer(head[:8192], mime=True)
            fa.magic_description = magic.from_buffer(head[:8192])
        except Exception as e:  # libmagic problems are non-fatal
            fa.errors.append(f"libmagic: {e}")
    fa.mime = fa.mime or (sig.mime if sig else "")
    fa.extension_mismatch, fa.mismatch_reason = sigeng.check_mismatch(name, sig if sig else None, head)
    fa.details["head_hex"] = head[:32].hex()
    _score_generic(fa, name, context_path)
    if static_analysis and size <= max_static_size and fa.signature_key in ("mz", "elf", "zip"):
        _static(fa, read, size)
    return fa


def _static(fa: FileAnalysis, read: Reader, size: int) -> None:
    """Run PE/ELF/ZIP structural analysis and merge its explainable indicators."""
    try:
        data = read(0, size)
        if fa.signature_key == "mz":
            from ..analyzers.pe_analyzer import analyze_pe
            r = analyze_pe(data)
            fa.details["pe"] = {k: r[k] for k in ("header", "entry_point_section", "overlay", "imphash") if k in r}
            fa.details["pe"]["sections"] = [dict(name=s["name"], entropy=s["entropy"], flags=s["flags"]) for s in r["sections"]]
        elif fa.signature_key == "elf":
            from ..analyzers.elf_analyzer import analyze_elf
            r = analyze_elf(data)
            fa.details["elf"] = r["header"]
        else:
            from ..analyzers.archive_analyzer import analyze_zip
            r = analyze_zip(data)
            fa.details["zip"] = dict(kind=r["kind"], entries=r["entry_count"], macros=r["office_macros"])
        for i in r["indicators"]:
            fa.indicators.append(dict(i))
    except ValueError as e:
        fa.details["static_analysis_note"] = str(e)
    except Exception as e:
        fa.errors.append(f"static analysis failed: {type(e).__name__}: {e}")


def _hist(buf: bytes) -> list[int]:
    # bytes.count per value is slower than a Counter on small data but much faster than Python loops on large chunks
    from collections import Counter
    c = Counter(buf)
    return [c.get(i, 0) for i in range(256)]


def _embed_name(b: bytes) -> str:
    return ("PE/MZ" if b[:2] == b"MZ" else "PDF" if b[:4] == b"%PDF" else "ZIP" if b[:2] == b"PK" else "ELF" if b[:4] == b"\x7fELF"
            else "RAR" if b[:4] == b"Rar!" else "7Z" if b[:2] == b"7z" else "SQLite")


def _valid_embed(win: bytes, m: re.Match) -> bool:
    if m.group()[:2] != b"MZ":
        return True
    pe = int.from_bytes(win[m.start() + 60:m.start() + 64], "little")
    s = m.start() + pe
    return 64 <= pe < 4096 and win[s:s + 4] == b"PE\0\0" if s + 4 <= len(win) else False


def _score_generic(fa: FileAnalysis, name: str, path: str) -> None:
    ext = fa.extension
    if fa.extension_mismatch:
        pts = 45 if fa.category == "executable" else 20
        fa.add("extension_signature_mismatch", pts, fa.mismatch_reason)
    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in sigeng.EXEC_EXTS and parts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip"):
        fa.add("double_extension", 30, f"Double extension '.{parts[-2]}.{parts[-1]}' commonly used to disguise executables")
    if fa.category in ("executable",) or ext in ("exe", "dll", "scr"):
        if fa.entropy >= 7.2 and fa.size > 4096:
            fa.add("high_entropy_executable", 15, f"Entropy {fa.entropy:.2f}/8 is typical of packed or encrypted executables (not proof of malice)")
    elif fa.category not in ("archive", "image", "media", "document") and fa.size > 4096 and fa.entropy >= 7.6 and not fa.signature:
        fa.add("high_entropy_unknown", 10, f"Unidentified content with entropy {fa.entropy:.2f}/8 (encrypted/compressed container or random data)")
    ex = [e for e in fa.embedded if e["type"] in ("PE/MZ", "ELF")]
    if ex and fa.category != "executable":
        fa.add("embedded_executable", 25, f"Embedded executable content at offset(s) {', '.join(str(e['offset']) for e in ex[:3])}")
    pl = path.lower().replace("\\", "/")
    if fa.category == "executable" and any(x in pl for x in ("/appdata/roaming/microsoft/windows/start menu/programs/startup", "/programdata/microsoft/windows/start menu/programs/startup")):
        fa.add("executable_in_startup", 30, "Executable located in a Windows Startup folder (autostart location)")
    elif fa.category == "executable" and any(x in pl for x in ("/temp/", "/tmp/", "/appdata/local/temp", "/users/public/", "/$recycle.bin/")):
        fa.add("executable_in_temp_location", 15, "Executable in a temporary/world-writable location (commonly used by droppers; also used legitimately by installers)")
