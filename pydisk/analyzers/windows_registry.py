"""Windows registry analysis via python-registry. Hives are extracted read-only from the evidence filesystem into the case
output directory (hashed for provenance) and parsed offline. Hive transaction logs are NOT replayed (reported as a limitation)."""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional

from ..core.filesystem_engine import FilesystemSession
from ..exceptions import FilesystemError
from ..utils.file_utils import ensure_dir, sanitize_component
from ..utils.formatting import filetime_to_iso
from ..utils.logger import get_logger

log = get_logger("registry")
try:
    from Registry import Registry  # type: ignore
    from Registry.Registry import RegistryKeyNotFoundException, RegistryValueNotFoundException  # type: ignore
except Exception:  # pragma: no cover
    Registry = None

SYS_HIVES = {"SYSTEM": "/Windows/System32/config/SYSTEM", "SOFTWARE": "/Windows/System32/config/SOFTWARE", "SAM": "/Windows/System32/config/SAM",
             "SECURITY": "/Windows/System32/config/SECURITY"}
MAX_HIVE = 512 << 20


def _iso(t: Any) -> Optional[str]:
    if isinstance(t, dt.datetime):
        return t.replace(tzinfo=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # python-registry returns naive UTC
    return None


def _val(v: Any) -> Any:
    if isinstance(v, bytes):
        return v.hex() if len(v) <= 128 else f"<{len(v)} bytes> {v[:64].hex()}..."
    if isinstance(v, list):
        return [str(x) for x in v]
    return v


@dataclass
class Hive:
    name: str            # SYSTEM | SOFTWARE | SAM | SECURITY | NTUSER.DAT | UsrClass.dat
    path: str            # path inside evidence
    user: str = ""
    reg: Any = None
    extracted: str = ""
    sha256: str = ""
    size: int = 0
    warnings: list[str] = field(default_factory=list)

    def key(self, path: str):
        try:
            return self.reg.open(path)
        except Exception:
            return None

    def values(self, path: str) -> dict[str, Any]:
        k = self.key(path)
        return {v.name(): v.value() for v in k.values()} if k else {}

    def rec(self, atype: str, key_path: str, name: str = "", data: Any = None, ts: Any = None, details: Optional[dict] = None) -> dict:
        return dict(hive=self.name, hive_path=self.path, artifact_type=atype, key_path=key_path, value_name=name,
                    value_data=_val(data) if not isinstance(data, str) else data, username=self.user, last_write_utc=_iso(ts) if not isinstance(ts, str) else ts,
                    details=details or {})


def windows_present(s: FilesystemSession) -> bool:
    return s.exists(SYS_HIVES["SYSTEM"]) or s.exists("/WINDOWS/system32/config/system")


def user_profiles(s: FilesystemSession) -> list[tuple[str, str]]:
    """(username, profile_dir) for Vista+ (/Users) and XP (/Documents and Settings)."""
    out = []
    for base in ("/Users", "/Documents and Settings"):
        for n in s.list_dir(base):
            if n.lower() in ("public", "default", "default user", "all users", "desktop.ini") or n.startswith("."):
                continue
            out.append((n, f"{base}/{n}"))
    return out


def load_hive(s: FilesystemSession, path: str, name: str, outdir: Optional[Path] = None, user: str = "") -> Optional[Hive]:
    """Extract a hive from the evidence (read-only), hash it, and open it. Returns None if absent; raises on corruption."""
    if Registry is None:
        raise FilesystemError("python-registry is not installed")
    try:
        f = s.open_path(path)
    except FilesystemError:
        return None
    size = f.info.meta.size or 0
    if size == 0 or size > MAX_HIVE:
        return Hive(name, path, user, warnings=[f"Hive size {size} unusable"])
    data = b"".join(s.iter_content(f, size))
    h = Hive(name, path, user, size=size, sha256=hashlib.sha256(data).hexdigest())
    if outdir:
        ensure_dir(outdir)
        prefix = sanitize_component(user) + "_" if user else ""
        dest = outdir / f"{prefix}{sanitize_component(name)}.{h.sha256[:12]}"
        if not dest.exists():
            dest.write_bytes(data)
        h.extracted = str(dest)
    if data[:4] != b"regf":
        h.warnings.append("Not a registry hive (missing 'regf' signature)")
        return h
    seq1, seq2 = struct.unpack_from("<II", data, 4)
    if seq1 != seq2:
        logs = [n for n in s.list_dir(path.rsplit("/", 1)[0]) if n.lower().startswith(path.rsplit("/", 1)[1].lower() + ".log")]
        h.warnings.append(f"Hive is DIRTY (sequence {seq1}!={seq2}): recent changes live in transaction logs {logs or '(none found)'} which are not replayed; "
                          "recent key/value changes may be absent from results")
    try:
        h.reg = Registry.Registry(io.BytesIO(data))
    except Exception as e:
        h.warnings.append(f"Hive parse failure: {type(e).__name__}: {e}")
    return h


def discover_hives(s: FilesystemSession, outdir: Optional[Path] = None) -> list[Hive]:
    hives = []
    for name, p in SYS_HIVES.items():
        h = load_hive(s, p, name, outdir)
        if h:
            hives.append(h)
    for user, prof in user_profiles(s):
        for name, rel in (("NTUSER.DAT", "NTUSER.DAT"), ("UsrClass.dat", "AppData/Local/Microsoft/Windows/UsrClass.dat"),
                          ("UsrClass.dat", "Local Settings/Application Data/Microsoft/Windows/UsrClass.dat")):
            h = load_hive(s, f"{prof}/{rel}", name, outdir, user)
            if h:
                hives.append(h)
    return hives


# ------------------------------------------------------------------ extractors
def analyze_hive(h: Hive) -> Iterator[dict]:
    if h.reg is None:
        return
    fn = {"SYSTEM": _system, "SOFTWARE": _software, "SAM": _sam, "SECURITY": _security, "NTUSER.DAT": _ntuser, "UsrClass.dat": _usrclass}[h.name]
    try:
        yield from fn(h)
    except Exception as e:
        h.warnings.append(f"Extractor error in {h.name}: {type(e).__name__}: {e}")
        log.warning("Registry extractor failed for %s: %s", h.name, e)


def _current_cs(h: Hive) -> str:
    cur = h.values("Select").get("Current", 1)
    return f"ControlSet{int(cur):03d}"


def _run_keys(h: Hive, base: str, atype_prefix: str) -> Iterator[dict]:
    for sub, kind in (("Run", "run"), ("RunOnce", "runonce"), ("RunServices", "run"), ("RunServicesOnce", "runonce"), ("Policies\\Explorer\\Run", "run")):
        k = h.key(f"{base}\\{sub}")
        if k:
            for v in k.values():
                yield h.rec(f"{kind}_key", f"{base}\\{sub}", v.name(), v.value(), k.timestamp())


def _software(h: Hive) -> Iterator[dict]:
    for base in ("Microsoft\\Windows\\CurrentVersion", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion"):
        yield from _run_keys(h, base, "")
        un = h.key(f"{base}\\Uninstall")
        if un:
            for a in un.subkeys():
                v = {x.name(): x.value() for x in a.values()}
                if v.get("DisplayName"):
                    yield h.rec("installed_application", f"{base}\\Uninstall\\{a.name()}", v["DisplayName"], v.get("DisplayVersion", ""), a.timestamp(),
                                dict(publisher=v.get("Publisher"), install_date=v.get("InstallDate"), install_location=v.get("InstallLocation")))
    nt = "Microsoft\\Windows NT\\CurrentVersion"
    v = h.values(nt)
    if v:
        idate = v.get("InstallDate")
        yield h.rec("os_info", nt, v.get("ProductName", ""), v.get("CurrentBuildNumber", ""), h.key(nt).timestamp(),
                    dict(registered_owner=v.get("RegisteredOwner"), install_date_utc=dt.datetime.fromtimestamp(idate, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(idate, int) else None))
    wl = h.key(f"{nt}\\Winlogon")
    if wl:
        for n in ("Shell", "Userinit", "Taskman", "VmApplet", "AppSetup"):
            val = h.values(f"{nt}\\Winlogon").get(n)
            if val is not None:
                yield h.rec("winlogon", f"{nt}\\Winlogon", n, val, wl.timestamp())
    ifeo = h.key(f"{nt}\\Image File Execution Options")
    if ifeo:
        for a in ifeo.subkeys():
            for vv in a.values():
                if vv.name() in ("Debugger", "GlobalFlag", "VerifierDlls"):
                    yield h.rec("ifeo", f"{nt}\\Image File Execution Options\\{a.name()}", vv.name(), vv.value(), a.timestamp(), dict(target=a.name()))
    for wk in (f"{nt}\\Windows", f"Wow6432Node\\{nt}\\Windows"):
        w = h.values(wk)
        if w.get("AppInit_DLLs"):
            yield h.rec("appinit_dlls", wk, "AppInit_DLLs", w["AppInit_DLLs"], h.key(wk).timestamp(), dict(load_appinit=w.get("LoadAppInit_DLLs")))
    nl = h.key("Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles")
    if nl:
        for p in nl.subkeys():
            v = {x.name(): x.value() for x in p.values()}
            yield h.rec("network_profile", f"Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{p.name()}", v.get("ProfileName", ""), "", p.timestamp(),
                        dict(first_connect=_systemtime(v.get("DateCreated")), last_connect=_systemtime(v.get("DateLastConnected"))))


def _systemtime(b: Any) -> Optional[str]:
    if isinstance(b, bytes) and len(b) >= 16:
        y, mo, _dow, d, hh, mm, ss, _ms = struct.unpack("<8H", b[:16])
        try:
            return dt.datetime(y, mo, d, hh, mm, ss).strftime("%Y-%m-%dT%H:%M:%S") + " (local time of the machine, zone not recorded here)"
        except ValueError:
            return None
    return None


def _system(h: Hive) -> Iterator[dict]:
    cs = _current_cs(h)
    cn = h.values(f"{cs}\\Control\\ComputerName\\ComputerName").get("ComputerName")
    if cn:
        yield h.rec("computer_name", f"{cs}\\Control\\ComputerName\\ComputerName", "ComputerName", cn)
    tz = h.values(f"{cs}\\Control\\TimeZoneInformation")
    if tz:
        yield h.rec("timezone", f"{cs}\\Control\\TimeZoneInformation", "TimeZoneKeyName", tz.get("TimeZoneKeyName", ""), None,
                    dict(active_time_bias_minutes=tz.get("ActiveTimeBias"), note="Bias is minutes WEST of UTC; needed to convert local-time artifacts to UTC"))
    svc = h.key(f"{cs}\\Services")
    if svc:
        for s_ in svc.subkeys():
            v = {x.name(): x.value() for x in s_.values()}
            if "ImagePath" in v or "ServiceDll" in v:
                params = h.values(f"{cs}\\Services\\{s_.name()}\\Parameters")
                yield h.rec("service", f"{cs}\\Services\\{s_.name()}", s_.name(), v.get("ImagePath", ""), s_.timestamp(),
                            dict(start=v.get("Start"), type=v.get("Type"), display_name=v.get("DisplayName"), object_name=v.get("ObjectName"), service_dll=params.get("ServiceDll")))
    for stor in ("USBSTOR", "USB"):
        k = h.key(f"{cs}\\Enum\\{stor}")
        if k:
            for dev in k.subkeys():
                for inst in dev.subkeys():
                    v = {x.name(): x.value() for x in inst.values()}
                    yield h.rec("usb_device", f"{cs}\\Enum\\{stor}\\{dev.name()}\\{inst.name()}", dev.name(), v.get("FriendlyName", ""), inst.timestamp(),
                                dict(serial=inst.name(), class_=stor, service=v.get("Service"), note="Key last-write approximates last connection/driver event; first/last insert times require setupapi/Properties analysis"))
    ifs = h.key(f"{cs}\\Services\\Tcpip\\Parameters\\Interfaces")
    if ifs:
        for i in ifs.subkeys():
            v = {x.name(): x.value() for x in i.values()}
            if any(k in v for k in ("IPAddress", "DhcpIPAddress")):
                yield h.rec("network_interface", f"{cs}\\Services\\Tcpip\\Parameters\\Interfaces\\{i.name()}", i.name(), v.get("DhcpIPAddress") or v.get("IPAddress"), i.timestamp(),
                            dict(dhcp_server=v.get("DhcpServer"), gateway=v.get("DhcpDefaultGateway") or v.get("DefaultGateway"), domain=v.get("DhcpDomain") or v.get("Domain")))


def _sam(h: Hive) -> Iterator[dict]:
    names = h.key("SAM\\Domains\\Account\\Users\\Names")
    if not names:
        return
    for n in names.subkeys():
        rid = None
        for v in n.values():
            if v.name() in ("", "(default)"):
                rid = v.value_type()
        det: dict[str, Any] = dict(rid=rid)
        if isinstance(rid, int):
            k = h.key(f"SAM\\Domains\\Account\\Users\\{rid:08X}")
            if k:
                try:
                    f = k.value("F").value()
                    if len(f) >= 68:
                        t = struct.unpack_from("<QQQQQ", f, 8)
                        det.update(last_logon=filetime_to_iso(t[0]), password_last_set=filetime_to_iso(t[2]), last_failed_logon=filetime_to_iso(t[4]),
                                   logon_count=struct.unpack_from("<H", f, 66)[0], account_flags=hex(struct.unpack_from("<H", f, 56)[0]))
                except Exception:
                    det["note"] = "F value not present/parsable"
        det["note_scope"] = "Account metadata only; password hashes are intentionally not extracted"
        yield h.rec("user_account", f"SAM\\Domains\\Account\\Users\\Names\\{n.name()}", n.name(), rid, n.timestamp(), det)


def _security(h: Hive) -> Iterator[dict]:
    yield h.rec("hive_opened", "", "SECURITY", "opened; no credential/LSA secret extraction is performed by design")


def _rot13(s: str) -> str:
    return s.translate(str.maketrans("ABCDEFGHIJKLMabcdefghijklmNOPQRSTUVWXYZnopqrstuvwxyz", "NOPQRSTUVWXYZnopqrstuvwxyzABCDEFGHIJKLMabcdefghijklm"))


def _ntuser(h: Hive) -> Iterator[dict]:
    yield from _run_keys(h, "Software\\Microsoft\\Windows\\CurrentVersion", "")
    tp = h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths")
    if tp:
        for v in tp.values():
            yield h.rec("typed_path", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", v.name(), v.value(), tp.timestamp())
    ti = h.key("Software\\Microsoft\\Internet Explorer\\TypedURLs")
    if ti:
        for v in ti.values():
            yield h.rec("typed_url", "Software\\Microsoft\\Internet Explorer\\TypedURLs", v.name(), v.value(), ti.timestamp())
    rd = h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs")
    if rd:
        for v in rd.values():
            if v.name() == "MRUListEx":
                continue
            b = v.value()
            if isinstance(b, bytes):
                end = b.find(b"\0\0")
                end = end + 1 if end % 2 else end
                yield h.rec("recent_doc", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", v.name(), b[:end].decode("utf-16le", "replace"), rd.timestamp())
    ua = h.key("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist")
    if ua:
        for g in ua.subkeys():
            c = g.find_key("Count") if hasattr(g, "find_key") else None
            try:
                c = g.subkey("Count")
            except Exception:
                continue
            for v in c.values():
                d = v.value()
                det: dict[str, Any] = {}
                if isinstance(d, bytes) and len(d) >= 68:
                    det = dict(run_count=struct.unpack_from("<I", d, 4)[0], focus_count=struct.unpack_from("<I", d, 8)[0], focus_ms=struct.unpack_from("<I", d, 12)[0])
                    ft = struct.unpack_from("<Q", d, 60)[0]
                    det["last_execution_utc"] = filetime_to_iso(ft)
                yield h.rec("userassist", f"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{g.name()}\\Count", _rot13(v.name()), det.get("run_count"),
                            det.get("last_execution_utc") or c.timestamp(), dict(det, guid=g.name()))
    yield from _shellbags(h, "Software\\Microsoft\\Windows\\Shell\\BagMRU")


def _usrclass(h: Hive) -> Iterator[dict]:
    yield from _shellbags(h, "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU")


def _shell_item_name(b: bytes) -> str:
    """Heuristic shell-item name recovery (folder/file entries). Partial decode; drives 'where supported'."""
    if len(b) < 4:
        return ""
    t = b[2] & 0x7F
    if t in (0x31, 0x32, 0x35, 0x36, 0x3A) and len(b) > 14:
        name = b[14:b.find(b"\0", 14)] if b.find(b"\0", 14) > 14 else b""
        u = ""
        i = b.find(b"\x04\x00\xef\xbe")  # BEEF0004 extension block holding the long unicode name
        if i >= 0 and len(b) > i + 0x22:
            j = i + 0x2E if b[i - 2:i - 1] else i + 0x2E
            seg = b[j:]
            end = seg.find(b"\0\0")
            end = end + 1 if end % 2 else end
            u = seg[:end if end > 0 else 0].decode("utf-16le", "replace")
        return u or name.decode("latin-1", "replace")
    if t == 0x2F and len(b) > 3:
        return b[3:b.find(b"\0", 3)].decode("latin-1", "replace")
    if t == 0x1F:
        return "<root folder>"
    return ""


def _shellbags(h: Hive, root: str, max_depth: int = 12) -> Iterator[dict]:
    def walk(path: str, shown: str, depth: int):
        k = h.key(path)
        if not k or depth > max_depth:
            return
        for v in k.values():
            if v.name().isdigit() and isinstance(v.value(), bytes):
                nm = _shell_item_name(v.value())
                child = f"{path}\\{v.name()}"
                full = f"{shown}\\{nm}" if nm else f"{shown}\\<item {v.name()}>"
                ck = h.key(child)
                yield h.rec("shellbag", child, nm or f"<item {v.name()}>", full, ck.timestamp() if ck else k.timestamp(),
                            dict(note="Name decoded heuristically from shell item; timestamp is key last-write", item_hex=v.value()[:48].hex()))
                yield from walk(child, full, depth + 1)
    yield from walk(root, "", 0)
