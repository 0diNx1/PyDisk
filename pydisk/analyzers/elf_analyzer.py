"""ELF analysis using pyelftools (static)."""
from __future__ import annotations

import io
from typing import Any

try:
    from elftools.elf.dynamic import DynamicSection  # type: ignore
    from elftools.elf.elffile import ELFFile  # type: ignore
except Exception:  # pragma: no cover
    ELFFile = None


def analyze_elf(data: bytes) -> dict[str, Any]:
    """Return header, sections, segments, needed libraries and explainable indicators."""
    if ELFFile is None:
        raise RuntimeError("pyelftools is not installed")
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as e:
        raise ValueError(f"Not a valid ELF file: {e}") from e
    h = elf.header
    r: dict[str, Any] = dict(header=dict(
        class_=h["e_ident"]["EI_CLASS"], data=h["e_ident"]["EI_DATA"], os_abi=h["e_ident"]["EI_OSABI"], type=h["e_type"],
        machine=h["e_machine"], entry=hex(h["e_entry"]), program_headers=h["e_phnum"], section_headers=h["e_shnum"]),
        sections=[], segments=[], needed=[], interpreter=None, indicators=[], warnings=[])
    ind = r["indicators"]
    try:
        for s in elf.iter_sections():
            r["sections"].append(dict(name=s.name, type=s["sh_type"], addr=hex(s["sh_addr"]), offset=s["sh_offset"], size=s["sh_size"], flags=s["sh_flags"]))
    except Exception as e:
        r["warnings"].append(f"Section parsing failed: {e}")
    try:
        for seg in elf.iter_segments():
            fl = seg["p_flags"]
            r["segments"].append(dict(type=seg["p_type"], offset=seg["p_offset"], vaddr=hex(seg["p_vaddr"]), filesz=seg["p_filesz"], memsz=seg["p_memsz"],
                                      flags="".join(c for c, m in (("R", 4), ("W", 2), ("X", 1)) if fl & m)))
            if seg["p_type"] == "PT_LOAD" and fl & 2 and fl & 1:
                ind.append(("rwx_segment", 12, "Loadable segment is writable and executable"))
            if seg["p_type"] == "PT_INTERP":
                r["interpreter"] = seg.get_interp_name()
            if seg["p_type"] == "PT_DYNAMIC":
                for t in seg.iter_tags():
                    if t.entry.d_tag == "DT_NEEDED":
                        r["needed"].append(t.needed)
    except Exception as e:
        r["warnings"].append(f"Segment parsing failed: {e}")
    names = {s["name"] for s in r["sections"]}
    if r["header"]["section_headers"] == 0:
        ind.append(("no_section_headers", 15, "No section header table (stripped by packers such as UPX, or hand-crafted)"))
    if any(n.startswith("UPX") for n in names) or b"UPX!" in data[:4096]:
        ind.append(("upx_packed", 15, "UPX packer markers present"))
    if r["segments"] and not r["needed"] and r["interpreter"] is None and r["header"]["type"] == "ET_EXEC":
        r["static_executable"] = True
    r["score"] = min(100, sum(p for _n, p, _e in ind))
    r["indicators"] = [dict(name=n, points=p, explanation=e) for n, p, e in ind]
    return r
