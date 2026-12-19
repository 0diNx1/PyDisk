"""Rule-based correlation. Findings describe co-occurring artifacts; they never invent execution from file timestamps."""
from __future__ import annotations

import datetime as dt
import re
from typing import Iterable, Optional

from ..constants import CLS_INDICATOR, CLS_INTERPRETATION


def _t(s: Optional[str]) -> Optional[dt.datetime]:
    if not s:
        return None
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)", s)
    return dt.datetime(*map(int, m.groups()), tzinfo=dt.timezone.utc) if m else None


def _draft(rule, title, path, ts, expl, indicators, conf, action, cls=CLS_INTERPRETATION, source="correlation") -> dict:
    return dict(rule=rule, category="correlation", title=title, evidence_source=source, artifact_path=path, timestamp_utc=ts, explanation=expl, indicators=indicators,
                confidence=conf, classification=cls, recommended_action=action)


def correlate(persistence: list[dict], events: list[dict], entries: list[dict], file_meta: list[dict], registry: list[dict], cfg: dict) -> list[dict]:
    """*entries*: filesystem rows (dict with path, deleted, crtime, mtime, extra JSON/dict, entry_type). Returns finding drafts."""
    out: list[dict] = []
    by_path = {e["path"].lower(): e for e in entries}
    # C1/C9: persistence target created shortly before the persistence entry / target deleted
    w = dt.timedelta(seconds=cfg["persistence_after_exe_seconds"])
    for p in persistence:
        tgt = (p.get("evidence") or {}).get("target_path")
        pts = _t(p.get("timestamp"))
        if not tgt:
            continue
        ent = by_path.get(tgt.lower())
        if ent and pts:
            created = _t(ent.get("crtime"))
            if created and dt.timedelta(0) <= pts - created <= w and "UTC" in (ent.get("tz_basis") or "UTC"):
                out.append(_draft("CORR-EXE-BEFORE-PERSISTENCE", "Executable created shortly before persistence entry", tgt, p["timestamp"],
                                  f"{tgt} was created {int((pts - created).total_seconds())}s before the {p['mechanism']} entry '{p['name']}' that references it.",
                                  [f"file created: {ent['crtime']}", f"persistence last-write/created: {p['timestamp']}", f"mechanism: {p['mechanism']}", *p["reasons"][:3]],
                                  "medium" if p["confidence"] != "low" else "low", "Establish who/what created the file (browser download, installer, remote session) and confirm the persistence entry was intended."))
        if not ent or ent.get("deleted"):
            dele = [e for e in entries if e["deleted"] and e["path"].lower() == tgt.lower()]
            if dele:
                out.append(_draft("CORR-PERSISTENCE-TARGET-DELETED", "Persistence entry references a deleted file", tgt, p.get("timestamp"),
                                  f"The {p['mechanism']} '{p['name']}' points to {tgt}, which exists only as a deleted entry (inode {dele[0]['inode']}).",
                                  [f"deleted entry mtime: {dele[0].get('mtime')}", f"recoverability: {dele[0].get('recoverability')}", f"persistence: {p['location']}"], "medium",
                                  "Recover the deleted file and analyze it; check when it was deleted relative to the persistence entry."))
    # C2: scheduled task creation event + task finding
    tw = dt.timedelta(seconds=cfg["task_event_window_seconds"])
    for p in (x for x in persistence if x["rule_id"] == "PERSIST-TASK" and x["confidence"] != "low"):
        pts = _t(p.get("timestamp"))
        for e in events:
            et = _t(e["timestamp_utc"])
            if e["event_id"] in (4698, 106) and pts and et and abs(et - pts) <= tw:
                out.append(_draft("CORR-TASK-EVENT", "Scheduled task with unusual action matches task-creation event", p["artifact_path"], e["timestamp_utc"],
                                  f"Task '{p['name']}' has suspicious attributes and event {e['event_id']} records task creation within {int(abs((et - pts).total_seconds()))}s of its registration date.",
                                  [f"event record {e['record_id']}", *p["reasons"][:3]], "medium", "Confirm creator account from the event; review the task action target."))
    # C4: extension/signature mismatch executables
    for m in file_meta:
        if m.get("extension_mismatch") and (m.get("signature_type") or "").startswith(("DOS/PE", "ELF")):
            out.append(_draft("CORR-EXEC-MISMATCH", "Executable content under a non-executable extension", m["path"], None,
                              f"{m['path']} has {m['signature_type']} content but a non-executable extension.", [f"sha256={m.get('sha256')}", f"suspicion score={m.get('suspicion_score')}"],
                              "medium", "Treat as potentially disguised executable; analyze statically and review how it arrived on the system.", CLS_INDICATOR, "file_metadata"))
    # C5: execution evidence (UserAssist / process events) for persistence targets
    exec_names = {}
    for r in registry:
        if r["artifact_type"] == "userassist":
            exec_names[r["value_name"].lower().replace("\\", "/").rsplit("/", 1)[-1]] = ("UserAssist", r["last_write_utc"], r.get("username"))
    for e in events:
        if e["event_id"] in (4688, 1):
            img = (e["data"].get("NewProcessName") or e["data"].get("Image") or "").lower().replace("\\", "/").rsplit("/", 1)[-1]
            if img:
                exec_names.setdefault(img, (f"event {e['event_id']}", e["timestamp_utc"], e.get("username")))
    generic = {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "wscript.exe", "cscript.exe", "mshta.exe", "regsvr32.exe", "explorer.exe", "svchost.exe", "conhost.exe"}
    for p in persistence:
        tgt = ((p.get("evidence") or {}).get("target_path") or p["command"] or "").lower().replace("\\", "/").rsplit("/", 1)[-1].split(" ")[0]
        if tgt and tgt not in generic and tgt in exec_names and p["confidence"] in ("medium", "high"):
            src, ts, usr = exec_names[tgt]
            out.append(_draft("CORR-EXECUTION-AND-PERSISTENCE", "Execution evidence matches a suspicious persistence target", p["artifact_path"], ts,
                              f"{tgt} appears in {src} (execution evidence) and is also referenced by {p['mechanism']} '{p['name']}'.",
                              [f"execution source: {src} @ {ts}", f"user: {usr}", *p["reasons"][:3]], "medium",
                              "Review the process creation context (parent, command line) and compare with the persistence entry timing."))
    # C6: log cleared then account activity
    lw = dt.timedelta(seconds=cfg["log_clear_window_seconds"])
    clears = [e for e in events if e["event_id"] in (1102, 104)]
    for c in clears:
        ct = _t(c["timestamp_utc"])
        after = [e for e in events if e["event_id"] in (4720, 4732, 4672, 4697, 7045, 4698) and (et := _t(e["timestamp_utc"])) and ct and dt.timedelta(0) <= et - ct <= lw]
        if after:
            out.append(_draft("CORR-LOG-CLEAR-THEN-ACTIVITY", "Audit log cleared followed by account/service changes", f"{c['log_file']}#record{c['record_id']}", c["timestamp_utc"],
                              f"Event {c['event_id']} (log cleared) at {c['timestamp_utc']} was followed within {int(lw.total_seconds())}s by {len(after)} account/privilege/service event(s).",
                              [f"{a['event_id']} @ {a['timestamp_utc']}" for a in after[:8]], "medium", "Determine who cleared the log (SubjectUserName) and whether the follow-on changes were authorized.", CLS_INDICATOR, "evtx"))
    # C7: failed logons then success
    thr, win = cfg["failed_logon_threshold"], dt.timedelta(seconds=cfg["failed_logon_window_seconds"])
    fails = [e for e in events if e["event_id"] == 4625]
    for s in (e for e in events if e["event_id"] == 4624 and e["data"].get("LogonType") not in ("0", "5")):
        st = _t(s["timestamp_utc"])
        user = s["data"].get("TargetUserName")
        pre = [f for f in fails if f["data"].get("TargetUserName") == user and (ft := _t(f["timestamp_utc"])) and st and dt.timedelta(0) <= st - ft <= win]
        if len(pre) >= thr:
            out.append(_draft("CORR-FAILED-THEN-SUCCESS", "Multiple failed logons followed by a successful logon", f"{s['log_file']}#record{s['record_id']}", s["timestamp_utc"],
                              f"{len(pre)} failed logons for '{user}' within {int(win.total_seconds())}s preceded a successful logon (type {s['data'].get('LogonType')}, source {s['data'].get('IpAddress')}).",
                              [f"first failure {pre[0]['timestamp_utc']}", f"sources: {sorted({f['data'].get('IpAddress') for f in pre})}"], "medium",
                              "Check whether the success came from the same source as the failures; consider password-guessing versus a user mistyping.", CLS_INDICATOR, "evtx"))
    # C8: timestomp hints
    for e in entries:
        x = e.get("extra") or {}
        if isinstance(x, dict) and x.get("timestomp_hint") and e.get("entry_type") == "file" and not e["path"].startswith("/$"):
            out.append(_draft("CORR-TIMESTOMP-HINT", "NTFS $STANDARD_INFORMATION earlier than $FILE_NAME creation", e["path"], e.get("ctime"),
                              x["timestomp_hint"] + ". This can indicate timestamp manipulation but also results from normal copy/move operations.",
                              [f"si_times={x.get('si_times')}", f"fn_times={x.get('fn_times')}"], "low", "Compare with $UsnJrnl and $LogFile records and other artifacts for the same file before concluding.", CLS_INDICATOR, "filesystem"))
    return out
