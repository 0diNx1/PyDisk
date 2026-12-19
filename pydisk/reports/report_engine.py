"""Collects case data from SQLite into one report model and dispatches to the format writers."""
from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from .. import __version__
from ..config import Settings
from ..constants import CLS_HYPOTHESIS, CLS_INDICATOR, CLS_INTERPRETATION, CLS_OBSERVATION
from ..database.repository import Repository
from ..exceptions import ValidationError
from ..utils.formatting import human_size, utc_now

LIMITATIONS = {
    "registry": "Registry hives are parsed as found on disk; transaction logs (.LOG1/.LOG2) are not replayed, so recent changes may be missing. SAM/SECURITY secrets and password hashes are not extracted.",
    "timestamps": "FAT/exFAT store local time without a zone; such events carry no UTC value unless an explicit --assume-tz was supplied. Registry key last-write times refer to the key, not a specific value.",
    "recovery": "Recovered file content is read from unallocated clusters as-is; absence of overwrite is not proof the data is the original file. Carved results can be fragmented or incomplete (see per-file confidence).",
    "carving": "Carving relies on signatures and format structure. Fragmented files, files without reliable end markers and embedded objects may be mis-sized.",
    "ntfs": "$LogFile transaction contents are not decoded (signature checks only). $UsnJrnl records are parsed from allocated stream ranges only.",
    "yara": "A YARA match is an indicator requiring investigation, not proof of malware. Matching depends on the supplied ruleset.",
    "correlation": "Correlation findings describe co-occurrence of artifacts and do not establish causation or intent. No process execution is inferred from filesystem timestamps.",
    "formats": "Evidence formats tested: RAW/DD/IMG and E01. AFF/AFF4 and virtual-disk containers are not supported by the built-in backends.",
}


def _tool_versions() -> dict[str, str]:
    v = {"pydisk": __version__, "python": sys.version.split()[0], "platform": platform.platform()}
    for mod, attr in (("pytsk3", "TSK_VERSION_STR"), ("yara", "YARA_VERSION"), ("pefile", "__version__"), ("Registry", "__version__"), ("pyewf", "get_version"), ("jinja2", "__version__")):
        try:
            m = __import__(mod)
            val = getattr(m, attr, None)
            v[mod] = str(val() if callable(val) else val) if val is not None else "installed"
        except Exception:
            v[mod] = "not installed"
    for tool in ("mmls", "fls", "icat", "ewfinfo"):
        p = shutil.which(tool)
        if p:
            try:
                out = subprocess.run([p, "-V"], capture_output=True, text=True, timeout=5)
                v[tool] = (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else "present"
            except Exception:
                v[tool] = "present"
    return v


def _j(s: Any) -> Any:
    if isinstance(s, str) and s[:1] in "[{":
        try:
            return json.loads(s)
        except ValueError:
            return s
    return s


def _rows(repo: Repository, sql: str, p: list, jsoncols: tuple = ()) -> list[dict]:
    out = []
    for r in repo.query(sql, p):
        d = dict(r)
        for c in jsoncols:
            if c in d:
                d[c] = _j(d[c])
        out.append(d)
    return out


def collect(repo: Repository, settings: Settings, case_id: str, evidence_id: Optional[str] = None, timeline_limit: int = 500) -> dict:
    case = repo.get_case(case_id)
    if not case:
        raise ValidationError(f"Case {case_id} not found")
    evs = [e for e in repo.list_evidence(case_id) if not evidence_id or e.evidence_id == evidence_id]
    if not evs:
        raise ValidationError(f"Case {case_id} has no matching evidence; add it with 'pydisk evidence add'")
    ok, bad = repo.verify_custody_chain(case_id)
    rep: dict[str, Any] = dict(generated_utc=utc_now(), tool=dict(name="PyDisk Forensics", version=__version__), case=dict(case), tool_versions=_tool_versions(),
                               custody=_rows(repo, "SELECT * FROM chain_of_custody WHERE case_id=? ORDER BY id", [case_id]), custody_chain_valid=ok,
                               custody_chain_first_invalid=bad, evidence=[], limitations=[], errors=[], notes=[])
    ran: set[str] = set()
    for e in evs:
        hashes = _rows(repo, "SELECT * FROM evidence_hashes WHERE evidence_pk=? ORDER BY id", [e.pk])
        init = [h for h in hashes if h["phase"] == "initial"]
        final = [h for h in hashes if h["phase"] in ("final", "verify")]
        last_final = {}
        for h in final:
            last_final[(h["algorithm"], h["scope"])] = h
        status = "not re-verified"
        if last_final:
            status = "VERIFIED (hashes match initial)" if all(h["matches_initial"] in (1, None) for h in last_final.values()) and any(h["matches_initial"] == 1 for h in last_final.values()) else "MODIFIED OR MISMATCH - see hash table"
        parts = _rows(repo, "SELECT * FROM partitions WHERE evidence_pk=? ORDER BY idx", [e.pk], ("fs_details", "warnings"))
        fs_stats = _rows(repo, "SELECT partition_idx, COUNT(*) total, SUM(deleted) deleted, SUM(CASE WHEN entry_type='dir' THEN 1 ELSE 0 END) dirs, SUM(is_ads) ads, "
                               "SUM(is_hidden) hidden, SUM(is_system) system, SUM(size) bytes FROM filesystem_entries WHERE evidence_pk=? GROUP BY partition_idx", [e.pk])
        deleted = _rows(repo, "SELECT path, inode, size, mtime, crtime, tz_basis, recoverability, partition_idx FROM filesystem_entries WHERE evidence_pk=? AND deleted=1 AND path NOT LIKE '/$%' "
                              "ORDER BY path LIMIT 500", [e.pk])
        recovered = _rows(repo, "SELECT * FROM recovered_files WHERE evidence_pk=? ORDER BY id LIMIT 1000", [e.pk])
        yara = _rows(repo, "SELECT * FROM yara_matches WHERE evidence_pk=? ORDER BY id LIMIT 1000", [e.pk], ("meta", "strings", "tags"))
        ioc = _rows(repo, "SELECT * FROM ioc_matches WHERE evidence_pk=? ORDER BY id LIMIT 1000", [e.pk])
        findings = _rows(repo, "SELECT * FROM findings WHERE case_id=? AND evidence_pk=? ORDER BY CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, id", [case_id, e.pk], ("indicators",))
        events = _rows(repo, "SELECT * FROM event_logs WHERE evidence_pk=? AND detection_rule IS NOT NULL ORDER BY timestamp_utc LIMIT 1000", [e.pk], ("data",))
        reg = _rows(repo, "SELECT artifact_type, COUNT(*) n FROM registry_artifacts WHERE evidence_pk=? GROUP BY artifact_type", [e.pk])
        ntl = repo.query("SELECT COUNT(*), SUM(suspicious), SUM(CASE WHEN ts_utc IS NULL THEN 1 ELSE 0 END) FROM timeline_events WHERE evidence_pk=?", [e.pk])[0]
        tl_flag = _rows(repo, "SELECT * FROM timeline_events WHERE evidence_pk=? AND suspicious=1 ORDER BY COALESCE(ts_utc,ts_original) LIMIT ?", [e.pk, timeline_limit], ("details",))
        tl_head = _rows(repo, "SELECT * FROM timeline_events WHERE evidence_pk=? AND suspicious=0 ORDER BY COALESCE(ts_utc,ts_original) LIMIT ?", [e.pk, max(0, timeline_limit - len(tl_flag))], ("details",))
        ops = _rows(repo, "SELECT * FROM operation_logs WHERE evidence_pk=? ORDER BY id", [e.pk], ("params", "config", "tool_versions"))
        for o in ops:
            ran.add(o["operation"])
            if o["status"] in ("warning", "error", "partial") and o["message"]:
                rep["errors"].append(dict(evidence=e.evidence_id, operation=o["operation"], status=o["status"], message=o["message"], ts=o["ts_utc"]))
        by_cls = {c: [f for f in findings if f["classification"] == c] for c in (CLS_OBSERVATION, CLS_INDICATOR, CLS_INTERPRETATION, CLS_HYPOTHESIS)}
        observations = [f"Image {e.path} ({e.format}), {human_size(e.size_bytes)} container / {human_size(e.media_size_bytes)} media, sector size {e.sector_size}."]
        observations += [f"Partition {p['idx']}: {p['scheme']} start sector {p['start_sector']} size {human_size(p['size_bytes'])}, filesystem {p['filesystem']}." for p in parts]
        observations += [f"{s['deleted'] or 0} deleted directory entries recorded of {s['total']} entries in partition {s['partition_idx']}." for s in fs_stats]
        observations += [f"{r['n']} registry artifacts of type {r['artifact_type']} were extracted." for r in reg]
        rep["evidence"].append(dict(
            id=e.evidence_id, pk=e.pk, path=e.path, segments=e.segments, format=e.format, size_bytes=e.size_bytes, media_size_bytes=e.media_size_bytes, sector_size=e.sector_size,
            description=e.description, acquisition_date=e.acquisition_date, examination_date=e.examination_date, stored_hashes=e.stored_hashes,
            hashes_initial=init, hashes_final=final, verification_status=status, partitions=parts, fs_stats=fs_stats, deleted=deleted, recovered=recovered, yara=yara, ioc=ioc,
            findings=findings, findings_by_class=by_cls, events=events, registry_summary=reg, timeline=tl_flag + tl_head,
            timeline_counts=dict(total=ntl[0] or 0, flagged=ntl[1] or 0, unknown_utc=ntl[2] or 0), operations=ops, observations=observations))
    cfgs = [o["config"] for ev in rep["evidence"] for o in ev["operations"] if o.get("config")]
    rep["analysis_config"] = cfgs[-1] if cfgs else settings.reproducible()
    rep["ruleset_versions"] = sorted({(y.get("ruleset_hash") or "")[:16] for ev in rep["evidence"] for y in ev["yara"] if y.get("ruleset_hash")})
    rep["limitations"] = [v for k, v in LIMITATIONS.items() if k in ("formats", "correlation", "yara") or any(k in op or (k == "registry" and "windows" in op) or (k == "recovery" and "recover" in op) or
                          (k == "carving" and "carve" in op) or (k == "timestamps" and "timeline" in op) or (k == "ntfs" and "analyze" in op) for op in ran)]
    return rep


def hash_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def exported_artifacts(rep: dict) -> list[dict]:
    """Hashes of exported artifacts referenced by the report (recovery manifests/carved files)."""
    out, seen = [], set()
    for ev in rep["evidence"]:
        for r in ev["recovered"]:
            if r.get("output_path") and r.get("sha256") and r["output_path"] not in seen:
                seen.add(r["output_path"])
                out.append(dict(path=r["output_path"], sha256=r["sha256"], status=r["status"]))
    return out[:500]


def generate(repo: Repository, settings: Settings, case_id: str, fmt: str, output: Path, evidence_id: Optional[str] = None, timeline_limit: int = 500) -> list[Path]:
    from . import csv_report, html_report, json_report, pdf_report
    rep = collect(repo, settings, case_id, evidence_id, timeline_limit)
    rep["exported_artifacts"] = exported_artifacts(rep)
    output.mkdir(parents=True, exist_ok=True)
    writers = {"html": html_report.write, "json": json_report.write, "csv": csv_report.write, "pdf": pdf_report.write}
    if fmt not in writers:
        raise ValidationError(f"Unsupported report format {fmt!r}. Choose one of: {', '.join(writers)}")
    files = writers[fmt](rep, output, case_id)
    for f in files:
        (f.with_name(f.name + ".sha256")).write_text(f"{hash_file(f)}  {f.name}\n")
    repo.add_custody(case_id, None, "report_generated", "pydisk", f"{fmt}: " + ", ".join(f"{f.name}={hash_file(f)[:16]}" for f in files))
    return files
