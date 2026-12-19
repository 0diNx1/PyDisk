"""File signature table, identification and extension/signature mismatch logic."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Signature:
    key: str
    name: str
    exts: tuple[str, ...]
    mime: str
    header: bytes
    offset: int = 0
    family: str = ""
    carvable: bool = True
    category: str = "other"  # image | document | archive | executable | media | database | other


def _s(*a, **k) -> Signature:
    return Signature(*a, **k)


SIGNATURES: list[Signature] = [
    _s("jpg", "JPEG image", ("jpg", "jpeg", "jpe", "jfif"), "image/jpeg", b"\xff\xd8\xff", family="image-jpeg", category="image"),
    _s("png", "PNG image", ("png",), "image/png", b"\x89PNG\r\n\x1a\n", family="image-png", category="image"),
    _s("gif", "GIF image", ("gif",), "image/gif", b"GIF8", family="image-gif", category="image"),
    _s("pdf", "PDF document", ("pdf",), "application/pdf", b"%PDF-", family="pdf", category="document"),
    _s("zip", "ZIP archive", ("zip", "jar", "apk", "odt", "ods", "odp", "xpi", "docx", "xlsx", "pptx", "epub", "war"), "application/zip",
       b"PK\x03\x04", family="zip", category="archive"),
    _s("rar5", "RAR archive (v5)", ("rar",), "application/x-rar", b"Rar!\x1a\x07\x01\x00", family="rar", category="archive"),
    _s("rar4", "RAR archive (v4)", ("rar",), "application/x-rar", b"Rar!\x1a\x07\x00", family="rar", category="archive"),
    _s("7z", "7-Zip archive", ("7z",), "application/x-7z-compressed", b"7z\xbc\xaf\x27\x1c", family="7z", category="archive"),
    _s("sqlite", "SQLite database", ("sqlite", "sqlite3", "db", "sqlitedb"), "application/vnd.sqlite3", b"SQLite format 3\x00", family="sqlite", category="database"),
    _s("elf", "ELF binary", ("elf", "so", "o", "ko", "bin", "out", ""), "application/x-executable", b"\x7fELF", family="elf", category="executable"),
    _s("mz", "DOS/PE executable", ("exe", "dll", "sys", "scr", "ocx", "drv", "cpl", "efi", "mui"), "application/vnd.microsoft.portable-executable",
       b"MZ", family="pe", category="executable"),
    _s("mp4", "MP4/ISO media", ("mp4", "m4a", "m4v", "mov", "3gp"), "video/mp4", b"ftyp", offset=4, family="mp4", category="media"),
    _s("mp3", "MP3 (ID3v2)", ("mp3",), "audio/mpeg", b"ID3", family="mp3", category="media"),
    _s("gzip", "GZIP archive", ("gz", "tgz"), "application/gzip", b"\x1f\x8b\x08", family="gzip", category="archive", carvable=False),
    _s("ole2", "OLE2 compound file", ("doc", "xls", "ppt", "msi", "msg"), "application/x-ole-storage", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", family="ole2",
       category="document", carvable=False),
    _s("evtx", "Windows EVTX log", ("evtx",), "application/x-ms-evtx", b"ElfFile\x00", family="evtx", category="other", carvable=False),
    _s("regf", "Windows registry hive", ("dat", "hiv", ""), "application/x-ms-registry", b"regf", family="regf", category="other", carvable=False),
    _s("lnk", "Windows shortcut", ("lnk",), "application/x-ms-shortcut", b"L\x00\x00\x00\x01\x14\x02\x00", family="lnk", category="other", carvable=False),
    _s("bmp", "BMP image", ("bmp",), "image/bmp", b"BM", family="image-bmp", category="image", carvable=False),
    _s("tiff_le", "TIFF image", ("tif", "tiff"), "image/tiff", b"II*\x00", family="image-tiff", category="image", carvable=False),
    _s("macho", "Mach-O binary", ("dylib", "", "bundle"), "application/x-mach-binary", b"\xcf\xfa\xed\xfe", family="macho", category="executable", carvable=False),
]
_BY_KEY = {s.key: s for s in SIGNATURES}
_ZIP_FAMILY_EXT = {"docx", "xlsx", "pptx", "jar", "apk", "odt", "ods", "odp", "xpi", "epub", "war", "zip"}
EXEC_EXTS = {"exe", "dll", "sys", "scr", "ocx", "drv", "cpl", "efi", "com", "so", "ko", "elf", "bat", "cmd", "ps1", "vbs", "js", "msi"}
SCRIPT_EXTS = {"ps1", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta", "sh", "py", "pl"}
# Extensions that make Office/OLE2 ambiguous: ole2 covers doc/xls/ppt
_FAMILY_OF_EXT: dict[str, str] = {}
for _sig in SIGNATURES:
    for _e in _sig.exts:
        if _e and _sig.key not in ("elf", "regf"):
            _FAMILY_OF_EXT.setdefault(_e, _sig.family)
for _e in _ZIP_FAMILY_EXT:
    _FAMILY_OF_EXT[_e] = "zip"
_FAMILY_OF_EXT.update({"txt": "text", "log": "text", "csv": "text", "ini": "text", "xml": "text", "html": "text", "htm": "text", "json": "text",
                        "dat": "", "bin": "", "tmp": "", "db": "sqlite"})


def get(key: str) -> Signature:
    return _BY_KEY[key]


def identify(head: bytes) -> Optional[Signature]:
    """Identify by leading bytes. MZ is validated against the PE header offset where possible."""
    best: Optional[Signature] = None
    for s in SIGNATURES:
        if head[s.offset:s.offset + len(s.header)] == s.header:
            if best is None or len(s.header) > len(best.header):
                best = s
    if best and best.key == "mz" and len(head) >= 64:
        pe = int.from_bytes(head[60:64], "little")
        if pe + 4 <= len(head) and head[pe:pe + 4] != b"PE\0\0":
            return None if pe < 0x1000 else best
    if best and best.key == "bmp" and len(head) >= 14 and head[6:10] != b"\0\0\0\0":
        return None
    if best and best.key == "gif" and head[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    return best


def zip_subtype(head: bytes) -> str:
    """Return docx/xlsx/pptx/zip based on member names visible near the start of the archive."""
    if b"word/" in head:
        return "docx"
    if b"xl/" in head:
        return "xlsx"
    if b"ppt/" in head:
        return "pptx"
    if b"META-INF/MANIFEST.MF" in head:
        return "jar"
    return "zip"


def detect_text_script(head: bytes) -> Optional[str]:
    t = head[:512]
    if t.startswith(b"#!"):
        return "script (shebang)"
    low = t.lower()
    if low.startswith((b"<?php", b"<script", b"@echo off")) or b"powershell" in low[:200]:
        return "script"
    return None


def extension_of(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base.strip(".") else ""


def check_mismatch(name: str, sig: Optional[Signature], head: bytes = b"") -> tuple[bool, str]:
    """Return (mismatch, reason). Only flags when the extension implies a known type that contradicts the content,
    or when executable content hides behind a non-executable extension."""
    ext = extension_of(name)
    if sig is None:
        if ext in ("jpg", "jpeg", "png", "gif", "pdf", "exe", "dll", "zip", "docx", "xlsx", "pptx", "mp3", "mp4", "sqlite", "7z", "rar") and len(head) >= 16:
            return True, f".{ext} extension but content has no matching signature"
        return False, ""
    ext_family = _FAMILY_OF_EXT.get(ext)
    if sig.category == "executable" and ext not in EXEC_EXTS and ext not in ("", "bin", "dat", "tmp"):
        return True, f"{sig.name} content under non-executable extension .{ext}"
    if sig.category == "executable" and ext in ("", "bin", "dat", "tmp"):
        return False, ""
    if ext_family is None or ext_family == "":
        return False, ""
    if sig.family == ext_family:
        return False, ""
    if ext in ("doc", "xls", "ppt") and sig.family in ("ole2", "zip"):
        return False, ""
    if ext in ("exe", "dll", "sys", "scr", "ocx", "drv", "cpl", "efi") and sig.family == "pe":
        return False, ""
    return True, f"Extension .{ext} implies {ext_family} but content is {sig.name}"
