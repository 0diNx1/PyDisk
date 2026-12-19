"""Windows EVTX parsing (python-evtx) with rule-based detection. Logs are extracted read-only to the case output directory."""
from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

from ..core.filesystem_engine import FilesystemSession
from ..exceptions import FilesystemError
from ..utils.file_utils import ensure_dir, sanitize_component
from ..utils.logger import get_logger

log = get_logger("evtx")
try:
    from Evtx.Evtx import Evtx  # type: ignore
except Exception:  # pragma: no cover
    Evtx = None

LOG_DIR = "/Windows/System32/winevt/Logs"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
MAX_LOG = 1 << 30
SUSPICIOUS_CMD = re.compile(r"(mimikatz|sekurlsa|procdump.*lsass|-enc(odedcommand)?\b|-nop\b.*-w\s+hidden|invoke-expression|iex\s*\(|downloadstring|frombase64string|"
                            r"certutil.*-urlcache|bitsadmin.*/transfer|regsvr32.*scrobj|mshta\s+http|rundll32.*javascript|vssadmin.*delete\s+shadows|wevtutil\s+cl|net\s+user\s+.*\s/add|schtasks.*/create)", re.I)
TEMP_PATH = re.compile(r"(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|\\downloads\\|\$recycle\.bin)", re.I)


@dataclass
class EventRule:
    event_id: int
    name: str
    severity: str  # info | low | medium | high
    description: str
    channel: str = ""       # restrict to channel substring if set
    fields: tuple[str, ...] = ()


DEFAULT_RULES: list[EventRule] = [
    EventRule(4624, "Successful logon", "info", "Account logged on; interpret with LogonType and source address", "Security", ("TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "WorkstationName", "AuthenticationPackageName")),
    EventRule(4625, "Failed logon", "low", "Logon attempt failed", "Security", ("TargetUserName", "LogonType", "IpAddress", "WorkstationName", "Status", "SubStatus")),
    EventRule(4648, "Logon with explicit credentials", "low", "Process supplied alternate credentials (runas, lateral movement tools)", "Security", ("SubjectUserName", "TargetUserName", "TargetServerName", "ProcessName", "IpAddress")),
    EventRule(4672, "Special privileges assigned to new logon", "info", "Administrator-equivalent token created", "Security", ("SubjectUserName", "PrivilegeList")),
    EventRule(4688, "Process creation", "info", "Process created (command line only if auditing enabled)", "Security", ("SubjectUserName", "NewProcessName", "CommandLine", "ParentProcessName")),
    EventRule(4697, "Service installed (Security)", "medium", "A service was installed on the system", "Security", ("SubjectUserName", "ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType")),
    EventRule(4698, "Scheduled task created", "medium", "A scheduled task was created", "Security", ("SubjectUserName", "TaskName", "TaskContent")),
    EventRule(4720, "User account created", "medium", "A local/domain user account was created", "Security", ("SubjectUserName", "TargetUserName")),
    EventRule(4732, "Member added to local group", "medium", "Account added to a security-enabled local group", "Security", ("SubjectUserName", "MemberName", "TargetUserName")),
    EventRule(1102, "Security audit log cleared", "high", "The Security log was cleared; commonly done to hide activity (also by legitimate admins)", "Security", ("SubjectUserName",)),
    EventRule(7045, "Service installed (System)", "medium", "A new service was installed", "System", ("ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName")),
    EventRule(104, "Event log cleared (System)", "high", "A non-Security log was cleared", "System", ("SubjectUserName", "Channel")),
    EventRule(4104, "PowerShell script block", "info", "PowerShell script block logged", "PowerShell", ("ScriptBlockText", "Path")),
    EventRule(4103, "PowerShell module logging", "info", "PowerShell pipeline execution logged", "PowerShell", ("Payload",)),
    EventRule(1, "Sysmon process creation", "info", "Process created (Sysmon)", "Sysmon", ("Image", "CommandLine", "ParentImage", "User", "Hashes")),
    EventRule(3, "Sysmon network connection", "info", "Network connection (Sysmon)", "Sysmon", ("Image", "DestinationIp", "DestinationPort", "User")),
]


def load_rules(custom: Optional[Path] = None) -> list[EventRule]:
    """Default rules plus optional JSON file: [{"event_id":4663,"name":"...","severity":"low","description":"...","channel":"Security","fields":["ObjectName"]}]"""
    rules = list(DEFAULT_RULES)
    if custom:
        for r in json.loads(Path(custom).read_text()):
            rules.append(EventRule(int(r["event_id"]), r["name"], r.get("severity", "info"), r.get("description", ""), r.get("channel", ""), tuple(r.get("fields", ()))))
    return rules


@dataclass
class EvtxResult:
    log_path: str
    extracted: str = ""
    sha256: str = ""
    records_total: int = 0
    records_kept: int = 0
    errors: list[str] = field(default_factory=list)


def find_logs(s: FilesystemSession) -> list[str]:
    return [f"{LOG_DIR}/{n}" for n in s.list_dir(LOG_DIR) if n.lower().endswith(".evtx")]


def extract_log(s: FilesystemSession, path: str, outdir: Path) -> tuple[Path, str]:
    f = s.open_path(path)
    size = f.info.meta.size or 0
    if size > MAX_LOG:
        raise FilesystemError(f"{path} is {size} bytes (> limit)")
    h = hashlib.sha256()
    ensure_dir(outdir)
    tmp = outdir / ("tmp_" + sanitize_component(path.rsplit("/", 1)[-1]))
    with open(tmp, "wb") as out:
        for chunk in s.iter_content(f, size):
            out.write(chunk); h.update(chunk)
    dest = outdir / f"{sanitize_component(path.rsplit('/', 1)[-1])}.{h.hexdigest()[:12]}"
    tmp.replace(dest)
    return dest, h.hexdigest()


def parse_xml(xml: str) -> Optional[dict]:
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    sysn = root.find("e:System", NS)
    if sysn is None:
        return None

    def t(tag: str) -> str:
        n = sysn.find(f"e:{tag}", NS)
        return (n.text or "") if n is not None else ""
    prov = sysn.find("e:Provider", NS)
    tc = sysn.find("e:TimeCreated", NS)
    sec = sysn.find("e:Security", NS)
    data = {}
    for d in root.findall(".//e:EventData/e:Data", NS) + root.findall(".//e:UserData//*", NS):
        n = d.get("Name") or d.tag.split("}")[-1]
        if d.text is not None and len(list(d)) == 0:
            data[n] = d.text
    eid_n = sysn.find("e:EventID", NS)
    return dict(event_id=int(eid_n.text) if eid_n is not None and (eid_n.text or "").isdigit() else 0, record_id=int(t("EventRecordID") or 0), channel=t("Channel"),
                computer=t("Computer"), provider=prov.get("Name") if prov is not None else "", level=int(t("Level") or 0),
                timestamp_utc=_norm_ts(tc.get("SystemTime")) if tc is not None else None, user_sid=sec.get("UserID") if sec is not None else None, data=data)


def _norm_ts(ts: Optional[str]) -> Optional[str]:
    """EVTX SystemTime is UTC by specification."""
    if not ts:
        return None
    m = re.match(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(\.\d+)?", ts)
    return f"{m.group(1)}T{m.group(2)}{(m.group(3) or '')[:7].rstrip('0').rstrip('.') if m.group(3) else ''}Z" if m else None


def iter_events(path: Path, rules: Iterable[EventRule], event_ids: Optional[set[int]] = None, keep_all: bool = False, source_name: str = "",
                result: Optional[EvtxResult] = None, max_records: Optional[int] = None) -> Iterator[dict]:
    """Yield events that match a rule (or *event_ids*; or all if *keep_all*). Parse failures are counted into *result*, never hidden."""
    if Evtx is None:
        raise FilesystemError("python-evtx is not installed")
    by_id: dict[int, list[EventRule]] = {}
    for r in rules:
        by_id.setdefault(r.event_id, []).append(r)
    n = 0
    try:
        with Evtx(str(path)) as ev:
            it = ev.records()
            while True:
                try:
                    rec = next(it)
                except StopIteration:
                    break
                except Exception as e:  # corrupted chunk: python-evtx cannot resume
                    if result:
                        result.errors.append(f"Iteration aborted after {n} records: {type(e).__name__}: {e}")
                    break
                n += 1
                if result:
                    result.records_total = n
                if max_records and n > max_records:
                    break
                try:
                    d = parse_xml(rec.xml())
                except Exception as e:
                    if result and len(result.errors) < 50:
                        result.errors.append(f"Record {n}: XML render failed: {type(e).__name__}: {e}")
                    continue
                if d is None:
                    continue
                matched = [r for r in by_id.get(d["event_id"], []) if not r.channel or r.channel.lower() in (d["channel"] or "").lower() or r.channel.lower() in source_name.lower()]
                if event_ids is not None and d["event_id"] not in event_ids:
                    continue
                if not matched and event_ids is None and not keep_all:
                    continue
                rule = matched[0] if matched else None
                d.update(log_file=source_name, detection_rule=rule.name if rule else None, severity=rule.severity if rule else "info",
                         description=rule.description if rule else "", username=_user(d))
                if rule:
                    d["data"] = {k: v for k, v in d["data"].items() if k in rule.fields or not rule.fields}
                _annotate(d)
                if result:
                    result.records_kept += 1
                yield d
    except Exception as e:
        if result:
            result.errors.append(f"EVTX open/parse failure: {type(e).__name__}: {e}")


def _user(d: dict) -> str:
    x = d["data"]
    for k in ("TargetUserName", "SubjectUserName", "User", "AccountName"):
        if x.get(k) and x[k] not in ("-", "SYSTEM") and not x[k].endswith("$"):
            return x[k]
    return d.get("user_sid") or ""


def _annotate(d: dict) -> None:
    """Raise severity with explicit, explainable reasons."""
    x, notes = d["data"], []
    cmd = x.get("CommandLine") or x.get("ScriptBlockText") or x.get("Payload") or x.get("TaskContent") or ""
    if cmd and SUSPICIOUS_CMD.search(cmd):
        notes.append("command line matches known attacker tradecraft pattern")
    path = x.get("ServiceFileName") or x.get("ImagePath") or x.get("NewProcessName") or x.get("Image") or ""
    if path and TEMP_PATH.search(path) and d["event_id"] in (4697, 7045, 4688, 1):
        notes.append(f"executable in user-writable/temp location: {path}")
    if d["event_id"] == 4624 and x.get("LogonType") in ("10", "3") and x.get("IpAddress") not in (None, "-", "::1", "127.0.0.1", ""):
        notes.append(f"remote logon type {x.get('LogonType')} from {x.get('IpAddress')}")
    if d["event_id"] == 4732 and any(g in (x.get("TargetUserName") or "").lower() for g in ("administrators", "remote desktop")):
        notes.append("membership change to a privileged group")
    if notes:
        d["notes"] = notes
        d["severity"] = {"info": "low", "low": "medium", "medium": "high"}.get(d["severity"], d["severity"])
