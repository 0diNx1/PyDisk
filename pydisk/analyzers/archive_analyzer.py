"""Archive inspection (ZIP/OOXML, TAR, GZIP header) without extracting to disk or executing anything."""
from __future__ import annotations

import io
import zipfile
from typing import Any


def analyze_zip(data: bytes, max_entries: int = 5000, max_ratio: int = 1000) -> dict[str, Any]:
    """List entries, flag path traversal names, encryption, zip bombs, embedded executables, macro projects."""
    r: dict[str, Any] = dict(entries=[], warnings=[], indicators=[])
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise ValueError(f"Not a valid ZIP: {e}") from e
    names = z.namelist()
    r["entry_count"] = len(names)
    for zi in z.infolist()[:max_entries]:
        e = dict(name=zi.filename, size=zi.file_size, compressed=zi.compress_size, encrypted=bool(zi.flag_bits & 1), crc=f"{zi.CRC:08x}")
        r["entries"].append(e)
        if zi.filename.startswith(("/", "\\")) or ".." in zi.filename.replace("\\", "/").split("/"):
            r["indicators"].append(dict(name="path_traversal_entry", points=25, explanation=f"Entry name {zi.filename!r} would escape the extraction directory"))
        if zi.compress_size and zi.file_size / max(1, zi.compress_size) > max_ratio and zi.file_size > 100 << 20:
            r["indicators"].append(dict(name="zip_bomb_ratio", points=20, explanation=f"{zi.filename}: expansion ratio > {max_ratio}:1"))
        if zi.filename.lower().endswith((".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".lnk", ".hta")):
            r["indicators"].append(dict(name="executable_member", points=10, explanation=f"Archive contains {zi.filename}"))
    if len(names) > max_entries:
        r["warnings"].append(f"Entry listing truncated at {max_entries}")
    r["office_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
    if r["office_macros"]:
        r["indicators"].append(dict(name="vba_macro_project", points=15, explanation="OOXML document contains vbaProject.bin (macros are common in legitimate files too)"))
    if any(n.startswith("word/") for n in names):
        r["kind"] = "docx"
    elif any(n.startswith("xl/") for n in names):
        r["kind"] = "xlsx"
    elif any(n.startswith("ppt/") for n in names):
        r["kind"] = "pptx"
    else:
        r["kind"] = "zip"
    return r
