"""Windows persistence detection. Every finding is explainable: location, user, timestamp, reasons, supporting evidence, confidence.

An artifact is never labelled malicious solely because it is unusual: results are 'observations' (low) or
'suspicious indicators' (medium/high) that require investigation.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import PureWindowsPath
from typing import Any, Iterable, Optional

from ..constants import CLS_INDICATOR, CLS_OBSERVATION
from ..core import metadata_engine
from ..core.filesystem_engine import FilesystemSession
from ..utils.logger import get_logger
from .windows_registry import user_profiles

log = get_logger("persistence")
TEMP_RE = re.compile(r"(\\temp\\|\\tmp\\|\\appdata\\|\\users\\public\\|\\programdata\\|\\downloads\\|\\\$recycle\.bin\\|\\windows\\debug\\|\\perflogs\\)", re.I)
LOLBIN_RE = re.compile(r"(powershell[^|&]*\s(-e\b|-enc|-encodedcommand|-w(indowstyle)?\s+hidden|-nop\b)|powershell.*(iex|invoke-expression|downloadstring|frombase64string)|mshta(\.exe)?\s+(http|vbscript|javascript)|"
                       r"regsvr32.*(/i:http|scrobj)|rundll32.*(javascript:|http)|certutil.*-urlcache|bitsadmin.*/transfer|wscript.*\.(vbs|js)|cscript.*\.(vbs|js)|cmd(\.exe)?\s+/c\s+(start|powershell|echo))", re.I)
EXT_RE = re.compile(r"\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|scr|cpl|msi|sys|com)\b", re.I)
SCRIPT_EXT = (".ps1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".wsf", ".lnk", ".scr", ".com", ".pif")
SYSTEM_DIRS = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\program files\\", "\\program files (x86)\\", "\\windows\\")
ACCESSIBILITY = ("sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe")
WINLOGON_DEFAULT = {"shell": "explorer.exe", "userinit": "c:\\windows\\system32\\userinit.exe,"}


@dataclass
class Finding:
    rule_id: str
    mechanism: str
    location: str
    name: str
    command: str
    user: str
    timestamp: Optional[str]
    reasons: list[str]
    evidence: dict[str, Any]
    confidence: str
    benign_considerations: list[str] = field(default_factory=list)
    classification: str = CLS_OBSERVATION
    artifact_path: str = ""

    def asdict(self) -> dict:
        return dict(self.__dict__)


def to_fs_path(win: str, user: str = "", profile: str = "") -> str:
    """Translate a Windows path/environment-var path to a path inside the evidence filesystem (best effort)."""
    p = win.strip().strip('"')
    env = {"%systemroot%": "/Windows", "%windir%": "/Windows", "%programfiles%": "/Program Files", "%programfiles(x86)%": "/Program Files (x86)",
           "%programdata%": "/ProgramData", "%systemdrive%": "", "%appdata%": f"{profile}/AppData/Roaming", "%localappdata%": f"{profile}/AppData/Local",
           "%temp%": f"{profile}/AppData/Local/Temp", "%tmp%": f"{profile}/AppData/Local/Temp", "%userprofile%": profile, "%homepath%": profile}
    for k, v in env.items():
        p = re.sub(re.escape(k), lambda _m, v=v: v.replace("/", "\\"), p, flags=re.I)
    p = re.sub(r"^[A-Za-z]:", "", p).replace("\\", "/")
    p = re.sub(r"^\\\\\?\\", "", p)
    return p if p.startswith("/") else "/" + p


def extract_exe(command: str) -> str:
    c = command.strip()
    if c.startswith('"'):
        e = c.find('"', 1)
        return c[1:e] if e > 0 else c[1:]
    m = EXT_RE.search(c)
    return c[:m.end()] if m else c.split(" ")[0]


def _inspect_target(s: FilesystemSession, fs_path: str) -> Optional[dict]:
    try:
        f = s.open_path(fs_path)
    except Exception:
        return None
    size = f.info.meta.size or 0
    if size == 0 or size > 64 << 20:
        return dict(exists=True, size=size)
    try:
        fa = metadata_engine.analyze(lambda o, n: s.read(f, o, n), size, fs_path.rsplit("/", 1)[-1], deep=False, context_path=fs_path)
    except Exception as e:
        return dict(exists=True, size=size, error=str(e))
    return dict(exists=True, size=size, sha256=fa.sha256, signature=fa.signature, entropy=fa.entropy, suspicion=fa.level, indicators=[i["name"] for i in fa.indicators])


def analyze_command(command: str, s: Optional[FilesystemSession], user: str = "", profile: str = "") -> tuple[int, list[str], list[str], dict]:
    """Return (points, reasons, benign_considerations, evidence)."""
    pts, reasons, benign, ev = 0, [], [], {}
    low = command.lower()
    exe = extract_exe(command)
    if TEMP_RE.search(exe.lower() + "\\") or TEMP_RE.search(low):
        pts += 1; reasons.append("references a user-writable / temporary / world-accessible location")
    if LOLBIN_RE.search(command):
        pts += 2; reasons.append("uses a living-off-the-land binary with encoded, hidden-window, remote or script-based arguments")
    elif re.search(r"\b(powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?\b", low):
        pts += 0; benign.append("launcher is a built-in Windows interpreter (common in legitimate autoruns too)")
    if any(x in low.replace("/", "\\") for x in SYSTEM_DIRS) and not TEMP_RE.search(low):
        benign.append("target is under a Windows/Program Files directory (typical of installed software)")
    if re.search(r"https?://|\\\\\d+\.\d+\.\d+\.\d+\\", command):
        pts += 1; reasons.append("references a remote URL or UNC/IP share")
    if s is not None and exe and EXT_RE.search(exe):
        fp = to_fs_path(exe, user, profile)
        t = _inspect_target(s, fp)
        ev["target_path"] = fp
        if t is None:
            ev["target_exists"] = False
            reasons.append("target file not found in the evidence filesystem (deleted, external, or removed after use) - verify against deleted entries")
        else:
            ev["target"] = t
            if t.get("suspicion") in ("medium", "high"):
                pts += 2 if t["suspicion"] == "high" else 1
                reasons.append(f"target content analysis rated {t['suspicion']}: {', '.join(t.get('indicators', [])) or 'see indicators'}")
    return pts, reasons, benign, ev


def _level(pts: int) -> str:
    return "high" if pts >= 3 else "medium" if pts >= 2 else "low"


def _mk(rule: str, mech: str, loc: str, name: str, cmd: str, user: str, ts: Optional[str], pts: int, reasons: list[str], benign: list[str], ev: dict, base_reason: str, path: str = "") -> Finding:
    lvl = _level(pts)
    return Finding(rule, mech, loc, name, cmd, user, ts, ([base_reason] if base_reason else []) + reasons, ev, lvl, benign,
                   CLS_INDICATOR if lvl in ("medium", "high") else CLS_OBSERVATION, path or loc)


def scan_registry_artifacts(artifacts: Iterable[dict], s: Optional[FilesystemSession], profiles: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    for a in artifacts:
        t, user, data = a["artifact_type"], a.get("username") or "", str(a.get("value_data") or "")
        prof = profiles.get(user, "")
        loc = f"{a['hive']}:{a['key_path']}\\{a['value_name']}"
        if t in ("run_key", "runonce_key"):
            pts, rs, bn, ev = analyze_command(data, s, user, prof)
            scope = "per-user (HKCU)" if a["hive"] == "NTUSER.DAT" else "machine-wide (HKLM)"
            out.append(_mk("PERSIST-REG-RUN", "Registry Run/RunOnce", loc, a["value_name"], data, user, a["last_write_utc"], pts, rs, bn, ev,
                           f"{scope} autostart value executed at {'every logon' if t == 'run_key' else 'next logon only'}", a["hive_path"]))
        elif t == "winlogon":
            n = a["value_name"].lower()
            if n in WINLOGON_DEFAULT and data.strip().lower() == WINLOGON_DEFAULT[n]:
                continue
            pts, rs, bn, ev = analyze_command(data, s, user, prof)
            pts = max(pts, 1) + (1 if n == "shell" and data.lower().strip() != "explorer.exe" else 0)
            out.append(_mk("PERSIST-WINLOGON", "Winlogon " + a["value_name"], loc, a["value_name"], data, user, a["last_write_utc"], pts, rs, bn, ev,
                           f"Winlogon\\{a['value_name']} differs from the Windows default ({WINLOGON_DEFAULT.get(n, 'n/a')!r}); extra programs launch at logon", a["hive_path"]))
        elif t == "ifeo" and a["value_name"] == "Debugger":
            tgt = (a.get("details") or {}).get("target", "")
            pts, rs, bn, ev = analyze_command(data, s, user, prof)
            pts += 2 + (1 if tgt.lower() in ACCESSIBILITY else 0)
            bn.append("Debugger values are also used legitimately by developers/crash tools (e.g. vsjitdebugger)")
            out.append(_mk("PERSIST-IFEO", "Image File Execution Options Debugger", loc, tgt, data, user, a["last_write_utc"], pts, rs + ([f"{tgt} is an accessibility binary reachable from the logon screen"] if tgt.lower() in ACCESSIBILITY else []), bn, ev,
                           f"Any launch of {tgt} starts the configured 'debugger' instead", a["hive_path"]))
        elif t == "appinit_dlls" and data.strip():
            en = str((a.get("details") or {}).get("load_appinit"))
            pts, rs, bn, ev = analyze_command(data, s, user, prof)
            pts += 1 if en in ("1", "True") else 0
            out.append(_mk("PERSIST-APPINIT", "AppInit_DLLs", loc, "AppInit_DLLs", data, user, a["last_write_utc"], max(pts, 1) + 1, rs, bn + ["AppInit_DLLs is disabled when LoadAppInit_DLLs=0 or Secure Boot is on"], ev,
                           f"DLL(s) are loaded into every process that loads user32.dll (LoadAppInit_DLLs={en})", a["hive_path"]))
        elif t == "service":
            d = a.get("details") or {}
            img = data or d.get("service_dll") or ""
            start = d.get("start")
            if start not in (0, 1, 2) or not img:
                continue
            pts, rs, bn, ev = analyze_command(img, s, user, prof)
            if pts >= 1:  # only report services with at least one concrete indicator
                out.append(_mk("PERSIST-SERVICE", "Windows service (auto-start)", loc, a["value_name"], img, user, a["last_write_utc"], pts, rs, bn, ev,
                               f"Service configured to start automatically (Start={start}, Type={d.get('type')}, Account={d.get('object_name')})", a["hive_path"]))
    return out


def scan_filesystem(s: FilesystemSession, ev_limit: int = 2000) -> list[Finding]:
    out: list[Finding] = []
    profiles = dict(user_profiles(s))
    # ---- Startup folders
    folders = [("", "/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"), ("", "/Documents and Settings/All Users/Start Menu/Programs/Startup")]
    for u, p in profiles.items():
        folders += [(u, f"{p}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"), (u, f"{p}/Start Menu/Programs/Startup")]
    for user, folder in folders:
        if not s.exists(folder):
            continue
        for e in s.iter_entries(folder, recurse=True, include_deleted=True, deep_attrs=False):
            if e.entry_type != "file" or e.name.lower() == "desktop.ini" or e.is_ads:
                continue
            ext = "." + e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
            pts, rs, bn, ev = 0, [], [], {}
            ts = e.mtime or e.crtime
            ev.update(size=e.size, created=e.crtime, modified=e.mtime, tz_basis=e.tz_basis, deleted=e.deleted)
            t = _inspect_target(s, e.path) if not e.deleted and e.size else None
            if t:
                ev["content"] = t
                if t.get("suspicion") in ("medium", "high"):
                    pts += 2 if t["suspicion"] == "high" else 1
                    rs.append(f"file content analysis rated {t['suspicion']}: {', '.join(t.get('indicators', []))}")
                if t.get("signature", "").startswith(("DOS/PE", "ELF")):
                    pts += 1; rs.append("native executable placed directly in a Startup folder")
            if ext in SCRIPT_EXT:
                pts += 1; rs.append(f"script/shortcut type {ext} in Startup folder")
            if ext == ".lnk":
                try:
                    raw = s.read_path(e.path, 1 << 20)
                    targets = re.findall(rb"[A-Za-z]:\\[\x20-\x7e]{4,200}", raw) + [x.encode() for x in re.findall(r"[A-Za-z]:\\[\x20-\x7e]{4,200}", raw.decode("utf-16le", "ignore"))]
                    ev["lnk_target_strings"] = [x.decode("latin-1") for x in targets[:5]]
                    if targets:
                        p2, r2, b2, e2 = analyze_command(targets[0].decode("latin-1"), s, user, profiles.get(user, ""))
                        pts += p2; rs += r2; bn += b2; ev.update(e2)
                except Exception as ex:
                    ev["lnk_error"] = str(ex)
            if e.deleted:
                rs.append("entry is deleted (previously present in the Startup folder)")
            out.append(_mk("PERSIST-STARTUP", "Startup folder item", e.path, e.name, e.path, user or "(all users)", ts, pts, rs, bn, ev, "File in a Startup folder runs at logon", e.path))
    # ---- Scheduled tasks
    if s.exists("/Windows/System32/Tasks"):
        for e in s.iter_entries("/Windows/System32/Tasks", recurse=True, include_deleted=False, deep_attrs=False):
            if e.entry_type != "file":
                continue
            try:
                raw = s.read_path(e.path, 2 << 20)
            except Exception as ex:
                out.append(_mk("PERSIST-TASK", "Scheduled task", e.path, e.name, "", "", e.mtime, 0, [f"could not read task file: {ex}"], [], {}, "Scheduled task file", e.path))
                continue
            out += _task_findings(s, e, raw, profiles)
    # ---- WMI
    for wp in ("/Windows/System32/wbem/Repository/OBJECTS.DATA", "/Windows/System32/wbem/Repository/FS/OBJECTS.DATA"):
        if s.exists(wp):
            out += _wmi_findings(s, wp)
    return out


def _task_findings(s: FilesystemSession, e, raw: bytes, profiles: dict[str, str]) -> list[Finding]:
    try:
        txt = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
        root = ET.fromstring(txt.replace("encoding=\"UTF-16\"", "").lstrip("\ufeff"))
    except Exception as ex:
        return [_mk("PERSIST-TASK", "Scheduled task", e.path, e.name, "", "", e.mtime, 0, [f"task XML unparsable: {ex}"], [], {}, "Scheduled task file", e.path)]
    ns = {"t": root.tag.split("}")[0][1:]} if root.tag.startswith("{") else {}
    q = (lambda x: x.replace("t:", "")) if not ns else (lambda x: x)
    finds = []
    author = (root.findtext(q(".//t:Author"), namespaces=ns) or "")
    date = root.findtext(q(".//t:RegistrationInfo/t:Date"), namespaces=ns)
    user = root.findtext(q(".//t:Principals/t:Principal/t:UserId"), namespaces=ns) or author
    runlvl = root.findtext(q(".//t:Principals/t:Principal/t:RunLevel"), namespaces=ns)
    hidden = (root.findtext(q(".//t:Settings/t:Hidden"), namespaces=ns) or "").lower() == "true"
    tnode = root.find(q("t:Triggers"), ns)
    trig = [c.tag.split("}")[-1] for c in (list(tnode) if tnode is not None else [])]
    for ex in root.findall(q(".//t:Actions/t:Exec"), ns):
        cmd = (ex.findtext(q("t:Command"), namespaces=ns) or "")
        args = ex.findtext(q("t:Arguments"), namespaces=ns) or ""
        full = f"{cmd} {args}".strip()
        pts, rs, bn, ev = analyze_command(full, s, "", profiles.get(author, ""))
        if hidden:
            pts += 1; rs.append("task is marked Hidden")
        if runlvl == "HighestAvailable":
            rs.append("runs with highest privileges")
        if {"LogonTrigger", "BootTrigger"} & set(trig):
            bn.append("logon/boot trigger provides persistence across reboots")
        ev.update(triggers=trig, author=author, registration_date=date, run_level=runlvl, task_file_modified=e.mtime, task_file_created=e.crtime)
        finds.append(_mk("PERSIST-TASK", "Scheduled task", e.path, e.name, full, user, date or e.mtime, pts, rs, bn, ev,
                         f"Scheduled task executes {cmd!r} (triggers: {', '.join(trig) or 'none'})", e.path))
    return finds


def _wmi_findings(s: FilesystemSession, path: str, limit: int = 512 << 20) -> list[Finding]:
    f = s.open_path(path)
    size = min(f.info.meta.size or 0, limit)
    pat = re.compile(rb"(CommandLineEventConsumer|ActiveScriptEventConsumer)")
    pat16 = re.compile("(CommandLineEventConsumer|ActiveScriptEventConsumer)".encode("utf-16le"))
    hits: list[str] = []
    pos, carry = 0, b""
    while pos < size and len(hits) < 20:
        data = s.read(f, pos, min(4 << 20, size - pos))
        if not data:
            break
        buf = carry + data
        for rx in (pat, pat16):
            for m in rx.finditer(buf):
                ctx = buf[m.start():m.start() + 600]
                ctx = ctx.decode("utf-16le", "ignore") if rx is pat16 else ctx.decode("latin-1")
                strs = re.findall(r"[\x20-\x7e]{6,}", ctx)
                hits.append(" | ".join(strs[:6]))
        carry = buf[-64:]
        pos += len(data)
    if not hits:
        return []
    cmdy = any(re.search(r"(powershell|cmd\.exe|http|\.vbs|\.ps1|mshta|certutil)", h, re.I) for h in hits)
    return [_mk("PERSIST-WMI", "WMI event consumer", path, "WMI repository", "", "", None, 2 if cmdy else 1,
                ["strings near the consumer class reference an interpreter/URL/script"] if cmdy else [],
                ["WMI consumers also exist in default Windows installations (e.g. SCM Event Log Consumer); the repository is a binary store and was only string-scanned"],
                dict(context_strings=hits[:10]), "WMI event consumer class names present in OBJECTS.DATA (possible WMI subscription persistence)", path)]
