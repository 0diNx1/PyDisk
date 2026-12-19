"""Unified timeline builder/search/exporter. Distinguishes filesystem timestamps from timestamps embedded in file content."""
from __future__ import annotations

import csv
import io
import json
import sqlite3
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Iterator, Optional

from ..core.filesystem_engine import FilesystemSession, FsEntry
from ..database.repository import Repository
from ..utils.logger import get_logger
from . import timestamp_parser as tp

log = get_logger("timeline")
ORIGIN_FS = "filesystem-metadata"          # timestamps kept by the filesystem about the file
ORIGIN_CONTENT = "embedded-in-content"     # timestamps stored inside file content (logs, registry values, browser DBs)
ORIGIN_REGKEY = "registry-key-lastwrite"
UNKNOWN_TZ = "unknown-local-time"


def _norm(ts: Optional[str], tz_basis: str, assume_tz: Optional[str]) -> tuple[Optional[str], str]:
    """Return (ts_utc, tz_basis_recorded). Local/unknown values stay NULL unless an explicit assumption is given."""
    if ts is None:
        return None, tz_basis
    if tz_basis.startswith("UTC"):
        return ts, tz_basis
    if assume_tz:
        return tp.local_to_utc(ts, assume_tz), f"ASSUMED {assume_tz} ({tz_basis.split(' ')[0]})"
    return None, tz_basis


def fs_events(entries: Iterable[FsEntry], assume_tz: Optional[str] = None) -> Iterator[dict]:
    """One event per distinct timestamp per file, with a MACB flag string (M modified, A accessed, C metadata-changed, B born)."""
    for e in entries:
        if e.path.startswith("/$") and e.entry_type != "file":
            continue
        grp: dict[str, set[str]] = defaultdict(set)
        for flag, ts in (("M", e.mtime), ("A", e.atime), ("C", e.ctime), ("B", e.crtime)):
            if ts:
                grp[ts].add(flag)
        for ts, flags in grp.items():
            utc, basis = _norm(ts, e.tz_basis, assume_tz)
            yield dict(ts_utc=utc, ts_original=ts, tz_basis=basis, ts_origin=ORIGIN_FS, source="filesystem", event_type="file_" + ("deleted_entry" if e.deleted else "activity"),
                       macb=tp.macb(flags), username=None, description=f"{tp.macb(flags)} {e.path}" + (" [deleted]" if e.deleted else ""), path=e.path, inode=e.inode,
                       details=dict(size=e.size, allocated=e.allocated, is_ads=e.is_ads))


def mft_events(records: Iterable[dict], names: dict[int, str]) -> Iterator[dict]:
    """$STANDARD_INFORMATION and $FILE_NAME timestamps from raw MFT records (kept separate: FN is harder to forge)."""
    for r in records:
        if "error" in r:
            continue
        label = names.get(r["record"], f"MFT#{r['record']}")
        for src, d in (("$SI", r.get("si")), *[(f"$FN({f['namespace']})", f) for f in r.get("fn", [])[:2]]):
            if not d:
                continue
            grp: dict[str, set[str]] = defaultdict(set)
            for flag, k in (("B", "created"), ("M", "modified"), ("C", "mft_modified"), ("A", "accessed")):
                if d.get(k):
                    grp[d[k]].add(flag)
            for ts, flags in grp.items():
                yield dict(ts_utc=ts, ts_original=ts, tz_basis="UTC (FILETIME)", ts_origin=ORIGIN_FS, source="ntfs-mft", event_type="mft_timestamp", macb=tp.macb(flags),
                           username=None, description=f"{src} {tp.macb(flags)} {label} (in_use={r['in_use']})", path=label, inode=str(r["record"]), details=dict(attribute=src))


def usn_events(records: Iterable[dict]) -> Iterator[dict]:
    for r in records:
        yield dict(ts_utc=r["timestamp"], ts_original=r["timestamp"], tz_basis="UTC (FILETIME)", ts_origin=ORIGIN_FS, source="ntfs-usn", event_type="usn_" + (r["reasons"][0].lower() if r["reasons"] else "change"),
                   macb="", username=None, description=f"USN {'|'.join(r['reasons'])}: {r['name']}", path=r["name"], inode=str(r["file_ref"]), details=dict(usn=r["usn"]))


def registry_events(rows: Iterable[dict]) -> Iterator[dict]:
    for r in rows:
        det = r.get("details") or {}
        if r["artifact_type"] == "userassist" and det.get("last_execution_utc"):
            yield dict(ts_utc=det["last_execution_utc"], ts_original=det["last_execution_utc"], tz_basis="UTC (FILETIME)", ts_origin=ORIGIN_CONTENT, source="registry-userassist",
                       event_type="program_execution_evidence", macb="", username=r.get("username"), description=f"UserAssist: {r['value_name']} (runs={det.get('run_count')})", path=r["value_name"], inode="", details=det)
        if r.get("last_write_utc") and r["artifact_type"] in ("run_key", "runonce_key", "winlogon", "ifeo", "appinit_dlls", "service", "usb_device", "user_account", "typed_path", "recent_doc", "shellbag"):
            yield dict(ts_utc=r["last_write_utc"], ts_original=r["last_write_utc"], tz_basis="UTC (registry key last-write)", ts_origin=ORIGIN_REGKEY, source=f"registry-{r['hive']}",
                       event_type=f"registry_{r['artifact_type']}", macb="", username=r.get("username"), description=f"{r['artifact_type']}: {r['key_path']}\\{r['value_name']} = {str(r['value_data'])[:120]}",
                       path=r["key_path"], inode="", details=dict(hive=r["hive"], note="Last-write applies to the KEY, not necessarily this value"))
        if r["artifact_type"] == "user_account":
            for k in ("last_logon", "password_last_set", "last_failed_logon"):
                if det.get(k):
                    yield dict(ts_utc=det[k], ts_original=det[k], tz_basis="UTC (FILETIME)", ts_origin=ORIGIN_CONTENT, source="registry-SAM", event_type=f"account_{k}", macb="",
                               username=r["value_name"], description=f"SAM {k.replace('_', ' ')} for {r['value_name']}", path=r["key_path"], inode="", details=dict(rid=det.get("rid")))


def eventlog_events(rows: Iterable[dict]) -> Iterator[dict]:
    for e in rows:
        d = e["data"] if isinstance(e["data"], dict) else json.loads(e["data"] or "{}")
        yield dict(ts_utc=e["timestamp_utc"], ts_original=e["timestamp_utc"], tz_basis="UTC (EVTX SystemTime)", ts_origin=ORIGIN_CONTENT, source=f"evtx:{e.get('channel') or e.get('log_file')}",
                   event_type=f"event_{e['event_id']}", macb="", username=e.get("username"), description=f"{e.get('detection_rule') or 'Event ' + str(e['event_id'])} {json.dumps({k: v for k, v in list(d.items())[:5]})}"[:300],
                   path=e.get("log_file"), inode=str(e.get("record_id")), suspicious=int(e.get("detection_rule") is not None and (e.get("severity") in ("medium", "high") if "severity" in e else False)), details=d)


def browser_events(session: FilesystemSession, profiles: list[tuple[str, str]], tmpdir: Path, max_rows: int = 50000) -> Iterator[dict]:
    """Chrome/Edge (History) and Firefox (places.sqlite) visits and downloads. Databases are copied out read-only and opened immutable."""
    cands = []
    for user, prof in profiles:
        for rel, kind in (("AppData/Local/Google/Chrome/User Data/Default/History", "chrome"), ("AppData/Local/Microsoft/Edge/User Data/Default/History", "edge")):
            cands.append((user, f"{prof}/{rel}", kind))
        ff = f"{prof}/AppData/Roaming/Mozilla/Firefox/Profiles"
        for p in session.list_dir(ff):
            cands.append((user, f"{ff}/{p}/places.sqlite", "firefox"))
    for user, path, kind in cands:
        if not session.exists(path):
            continue
        try:
            data = session.read_path(path, 512 << 20)
        except Exception as e:
            log.warning("browser db %s unreadable: %s", path, e)
            continue
        with tempfile.NamedTemporaryFile(dir=tmpdir, suffix=".sqlite", delete=False) as tf:
            tf.write(data)
        try:
            con = sqlite3.connect(f"file:{tf.name}?mode=ro&immutable=1", uri=True)
            if kind == "firefox":
                rows = con.execute("SELECT p.url, p.title, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date DESC LIMIT ?", (max_rows,)).fetchall()
                for url, title, us in rows:
                    ts = tp.unix_us_to_iso(us)
                    yield dict(ts_utc=ts, ts_original=ts, tz_basis="UTC (PRTime)", ts_origin=ORIGIN_CONTENT, source=f"browser:{kind}", event_type="web_visit", macb="", username=user,
                               description=f"Visited {url} ({title or ''})"[:300], path=path, inode="", details=dict(url=url))
            else:
                for url, title, wk in con.execute("SELECT url, title, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?", (max_rows,)):
                    ts = tp.webkit_to_iso(wk)
                    yield dict(ts_utc=ts, ts_original=ts, tz_basis="UTC (WebKit)", ts_origin=ORIGIN_CONTENT, source=f"browser:{kind}", event_type="web_visit", macb="", username=user,
                               description=f"Visited {url} ({title or ''})"[:300], path=path, inode="", details=dict(url=url, note="last_visit_time reflects only the most recent visit"))
                try:
                    for tgt, st, tab, total in con.execute("SELECT target_path, start_time, tab_url, total_bytes FROM downloads LIMIT ?", (max_rows,)):
                        ts = tp.webkit_to_iso(st)
                        yield dict(ts_utc=ts, ts_original=ts, tz_basis="UTC (WebKit)", ts_origin=ORIGIN_CONTENT, source=f"browser:{kind}", event_type="web_download", macb="", username=user,
                                   description=f"Downloaded {tgt} from {tab}", path=tgt, inode="", suspicious=int(str(tgt).lower().endswith((".exe", ".scr", ".msi", ".js", ".vbs", ".ps1", ".bat"))), details=dict(tab_url=tab, bytes=total))
                except sqlite3.Error:
                    pass
            con.close()
        except sqlite3.Error as e:
            log.warning("browser db %s parse failed: %s", path, e)
        finally:
            Path(tf.name).unlink(missing_ok=True)


def store(repo: Repository, evidence_pk: int, events: Iterable[dict], suspicious_paths: set[str], batch: int = 5000) -> int:
    n, buf = 0, []
    sp = {p.lower() for p in suspicious_paths}
    for ev in events:
        row = dict(evidence_pk=evidence_pk, ts_utc=ev.get("ts_utc"), ts_original=ev.get("ts_original"), tz_basis=ev["tz_basis"], ts_origin=ev["ts_origin"], source=ev.get("source"),
                   event_type=ev.get("event_type"), macb=ev.get("macb"), username=ev.get("username"), description=ev.get("description"), path=ev.get("path"), inode=ev.get("inode"),
                   suspicious=int(bool(ev.get("suspicious")) or (ev.get("path") or "").lower() in sp), details=ev.get("details"))
        buf.append(row)
        if len(buf) >= batch:
            n += repo.insert_many("timeline_events", buf); buf = []
    n += repo.insert_many("timeline_events", buf)
    return n


def query(repo: Repository, evidence_pk: int, start: Optional[str] = None, end: Optional[str] = None, user: Optional[str] = None, types: Optional[list[str]] = None,
          text: Optional[str] = None, suspicious_only: bool = False, limit: Optional[int] = None, include_unknown_tz: bool = True) -> list[dict]:
    sql, p = "SELECT * FROM timeline_events WHERE evidence_pk=?", [evidence_pk]
    if start:
        sql += " AND ts_utc>=?"; p.append(start)
    if end:
        sql += " AND ts_utc<=?"; p.append(end)
    if user:
        sql += " AND LOWER(username)=LOWER(?)"; p.append(user)
    if types:
        sql += " AND (" + " OR ".join("event_type LIKE ?" for _ in types) + ")"; p += [f"{t}%" for t in types]
    if text:
        sql += " AND (description LIKE ? OR path LIKE ?)"; p += [f"%{text}%"] * 2
    if suspicious_only:
        sql += " AND suspicious=1"
    if not include_unknown_tz or start or end:
        pass
    sql += " ORDER BY COALESCE(ts_utc, ts_original), id"
    if limit:
        sql += " LIMIT ?"; p.append(limit)
    out = []
    for r in repo.query(sql, p):
        d = dict(r)
        d["details"] = json.loads(d["details"]) if d.get("details") else {}
        out.append(d)
    return out


COLS = ["ts_utc", "ts_original", "tz_basis", "ts_origin", "source", "event_type", "macb", "username", "description", "path", "inode", "suspicious"]


def to_csv(events: list[dict]) -> str:
    b = io.StringIO()
    w = csv.DictWriter(b, COLS, extrasaction="ignore")
    w.writeheader()
    w.writerows(events)
    return b.getvalue()


def to_json(events: list[dict]) -> str:
    return json.dumps(events, indent=2, default=str)


def plot(events: list[dict], path: Path, bins: int = 60) -> Optional[Path]:
    """Events-per-interval histogram (UTC-normalised events only), suspicious events overlaid."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    ds = [(tp.parse_iso(e["ts_utc"]), e["suspicious"]) for e in events if e.get("ts_utc")]
    ds = [(d, s) for d, s in ds if d]
    if len(ds) < 2:
        return None
    fig, ax = plt.subplots(figsize=(11, 3.6))
    ax.hist([d for d, _ in ds], bins=bins, color="#4c78a8", label="all events")
    sus = [d for d, s in ds if s]
    if sus:
        ax.hist(sus, bins=bins, color="#e45756", label="flagged")
    ax.set_title("Event density over time (UTC-normalised events only)")
    ax.set_ylabel("events"); ax.legend(); fig.autofmt_xdate(); fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)
    return path
