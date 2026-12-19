"""Windows PE analysis via pefile (+ LIEF for Authenticode details when available). Static only; never executes files."""
from __future__ import annotations

import datetime as dt
from typing import Any

from ..utils.logger import get_logger

log = get_logger("pe")
try:
    import pefile  # type: ignore
except Exception:  # pragma: no cover
    pefile = None
try:
    import lief  # type: ignore
except Exception:  # pragma: no cover
    lief = None

STD_SECTIONS = {".text", ".data", ".rdata", ".bss", ".idata", ".edata", ".rsrc", ".reloc", ".pdata", ".tls", ".crt", ".didat", ".gfids", ".00cfg", ".xdata", ".CRT", "CODE", "DATA", "BSS", ".code", "INIT", "PAGE", ".debug"}
PACKER_SECTIONS = {"upx0", "upx1", "upx2", ".upx0", ".upx1", ".aspack", ".adata", ".nsp0", ".nsp1", ".themida", ".vmp0", ".vmp1", ".petite", ".mpress1", ".mpress2", ".enigma1", ".packed"}
INJECTION_APIS = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread"}
HOOK_APIS = {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState"}
CRED_APIS = {"LsaEnumerateLogonSessions", "SamIConnect", "CredEnumerateA", "CredEnumerateW", "CryptUnprotectData"}


def analyze_pe(data: bytes, max_imports: int = 2000) -> dict[str, Any]:
    """Return a structured report. Raises ValueError for non-PE input; partial parse issues go in 'warnings'."""
    if pefile is None:
        raise RuntimeError("pefile is not installed")
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as e:
        raise ValueError(f"Not a valid PE file: {e}") from e
    r: dict[str, Any] = {"warnings": [w for w in pe.get_warnings()[:20]], "indicators": []}
    ind = r["indicators"]
    oh = pe.OPTIONAL_HEADER
    fh = pe.FILE_HEADER
    ts = fh.TimeDateStamp
    ts_iso = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if 0 < ts < 4102444800 else None
    r["header"] = dict(machine=pefile.MACHINE_TYPE.get(fh.Machine, hex(fh.Machine)), is_dll=bool(fh.Characteristics & 0x2000),
                       is_64bit=oh.Magic == 0x20B, subsystem=pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, str(oh.Subsystem)),
                       compile_timestamp=ts_iso, compile_timestamp_raw=ts, image_base=hex(oh.ImageBase),
                       entry_point_rva=hex(oh.AddressOfEntryPoint), size_of_image=oh.SizeOfImage, checksum=hex(oh.CheckSum),
                       dll_characteristics=hex(oh.DllCharacteristics), aslr=bool(oh.DllCharacteristics & 0x40), dep=bool(oh.DllCharacteristics & 0x100))
    now = dt.datetime.now(dt.timezone.utc).timestamp()
    if ts == 0:
        ind.append(("zero_timestamp", 5, "Compile timestamp is zero (stripped or reproducible build)"))
    elif ts > now + 86400:
        ind.append(("future_timestamp", 10, f"Compile timestamp {ts_iso or ts} is in the future (forged or corrupt)"))
    elif 0 < ts < 788918400:  # < 1995
        ind.append(("ancient_timestamp", 5, "Compile timestamp precedes 1995 (implausible for PE)"))
    # sections
    secs = []
    ep = oh.AddressOfEntryPoint
    ep_sec = None
    for s in pe.sections:
        name = s.Name.rstrip(b"\0").decode("latin-1")
        ch = s.Characteristics
        ent = round(s.get_entropy(), 3)
        d = dict(name=name, virtual_address=hex(s.VirtualAddress), virtual_size=s.Misc_VirtualSize, raw_size=s.SizeOfRawData,
                 raw_offset=s.PointerToRawData, entropy=ent, characteristics=hex(ch),
                 flags="".join(c for c, m in (("R", 0x40000000), ("W", 0x80000000), ("X", 0x20000000)) if ch & m))
        secs.append(d)
        if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            ep_sec = name
        if ch & 0x80000000 and ch & 0x20000000:
            ind.append(("rwx_section", 15, f"Section {name} is both writable and executable"))
        if name.lower() in PACKER_SECTIONS:
            ind.append(("packer_section", 20, f"Section name {name} matches a known packer/protector"))
        elif name not in STD_SECTIONS and name:
            ind.append(("nonstandard_section_name", 3, f"Non-standard section name {name!r}"))
        if ent >= 7.4 and s.SizeOfRawData > 2048:
            ind.append(("high_entropy_section", 10, f"Section {name} entropy {ent} (compressed/encrypted data)"))
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000 and ch & 0x20000000:
            ind.append(("virtual_only_exec_section", 10, f"Executable section {name} has no raw data but large virtual size (unpacking stub target)"))
    r["sections"] = secs
    r["entry_point_section"] = ep_sec
    if ep and ep_sec is None:
        ind.append(("entry_point_outside_sections", 15, "Entry point RVA is not inside any section"))
    elif ep_sec and pe.sections and ep_sec != pe.sections[0].Name.rstrip(b"\0").decode("latin-1") and ep_sec.lower() not in (".text", "code", ".code", ".textbss", "init"):
        ind.append(("entry_point_unusual_section", 8, f"Entry point in section {ep_sec} (not the first/code section)"))
    # imports/exports
    imports: dict[str, list[str]] = {}
    n = 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for ent in pe.DIRECTORY_ENTRY_IMPORT:
            dll = ent.dll.decode("latin-1") if ent.dll else "?"
            fns = []
            for imp in ent.imports:
                fns.append(imp.name.decode("latin-1") if imp.name else f"ord{imp.ordinal}")
                n += 1
                if n >= max_imports:
                    break
            imports[dll] = fns
            if n >= max_imports:
                r["warnings"].append(f"Import list truncated at {max_imports}")
                break
    r["imports"] = imports
    flat = {f for v in imports.values() for f in v}
    inj = sorted(flat & INJECTION_APIS)
    if len(inj) >= 3:
        ind.append(("process_injection_apis", 20, f"Imports multiple process-injection APIs: {', '.join(inj)} (also used by debuggers/security tools)"))
    elif inj:
        ind.append(("injection_api_present", 5, f"Imports {', '.join(inj)}"))
    if flat & CRED_APIS:
        ind.append(("credential_apis", 8, f"Imports credential-related APIs: {', '.join(sorted(flat & CRED_APIS))}"))
    if flat & HOOK_APIS and "GetAsyncKeyState" in flat:
        ind.append(("keylogging_apis", 10, "Imports input-capture APIs (GetAsyncKeyState/SetWindowsHookEx)"))
    if len(flat) <= 3 and len(data) > 8192 and not fh.Characteristics & 0x2000:
        ind.append(("very_few_imports", 10, f"Only {len(flat)} imported functions (common in packed binaries; also in minimal programs)"))
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for s in pe.DIRECTORY_ENTRY_EXPORT.symbols[:2000]:
            exports.append(s.name.decode("latin-1") if s.name else f"ord{s.ordinal}")
    r["exports"] = exports
    # overlay
    ov = pe.get_overlay_data_start_offset()
    if ov is not None and ov < len(data):
        sec_dir = oh.DATA_DIRECTORY[4]
        olen = len(data) - ov
        in_sig = sec_dir.VirtualAddress and ov <= sec_dir.VirtualAddress < ov + olen
        r["overlay"] = dict(offset=ov, size=olen, contains_authenticode=bool(in_sig))
        if olen > 4096 and not in_sig:
            ind.append(("overlay_data", 8, f"{olen} bytes of overlay data after last section (installers/self-extractors use this; so does appended payload)"))
    else:
        r["overlay"] = None
    # signature
    sd = oh.DATA_DIRECTORY[4]
    sig = dict(present=bool(sd.VirtualAddress and sd.Size), size=sd.Size, signers=[], verified=None)
    if sig["present"] and lief is not None:
        try:
            b = lief.PE.parse(list(data))
            if b is not None and b.signatures:
                for s in b.signatures:
                    for c in s.certificates:
                        sig["signers"].append(str(c.subject))
                    sig["signers"] = sig["signers"][:10]
                try:
                    v = b.verify_signature()
                    sig["verified"] = str(v)
                except Exception as e:
                    sig["verify_note"] = f"verification unavailable: {e}"
        except Exception as e:
            sig["note"] = f"LIEF could not parse signature: {e}"
    sig["note_scope"] = "Presence/parse of the Authenticode blob only; chain/revocation trust is not established offline."
    r["signature"] = sig
    r["imphash"] = pe.get_imphash() or None
    r["score"] = min(100, sum(p for _n, p, _e in ind))
    r["indicators"] = [dict(name=n_, points=p, explanation=e) for n_, p, e in ind]
    pe.close()
    return r
