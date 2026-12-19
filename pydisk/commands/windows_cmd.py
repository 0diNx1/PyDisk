"""pydisk windows ..."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..analyzers import windows_eventlogs as we, windows_persistence as wp, windows_registry as wr
from ..core.filesystem_engine import FilesystemSession
from ..detection.findings_engine import FindingsEngine
from ..exceptions import UnsupportedFormatError
from ..utils.file_utils import ensure_dir
from ..utils.formatting import utc_now
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, OutputOpt, PartitionOpt, console, emit, get_app, handle_errors, note, open_target, out_dir, show_table, usable_partitions)

app = typer.Typer(help="Windows artifacts: registry, event logs, persistence.", no_args_is_help=True)


def windows_session(t, partition: Optional[int]) -> FilesystemSession:
    """Open the Windows partition (explicit --partition, or the first usable partition containing /Windows/System32/config/SYSTEM)."""
    cands = [t.table.by_index(partition)] if partition is not None else usable_partitions(t.table)
    for p in cands:
        if p is None:
            continue
        try:
            s = FilesystemSession(t.handle, p)
        except Exception:
            continue
        if wr.windows_present(s):
            t.part = p
            return s
    raise UnsupportedFormatError("No Windows installation found (expected /Windows/System32/config/SYSTEM on a partition with a supported filesystem). "
                                 "Partitions checked: " + ", ".join(f"{p.index}({p.filesystem})" for p in t.table.usable()))


def _store_registry(a, t, rows: list[dict]) -> None:
    if t.ev:
        a.repo.delete_where("registry_artifacts", "evidence_pk=?", [t.ev.pk])
        a.repo.insert_many("registry_artifacts", [dict(evidence_pk=t.ev.pk, hive=r["hive"], hive_path=r["hive_path"], artifact_type=r["artifact_type"], key_path=r["key_path"], value_name=r["value_name"],
                                                       value_data=r["value_data"] if isinstance(r["value_data"], str) else str(r["value_data"]), username=r["username"], last_write_utc=r["last_write_utc"], details=r["details"]) for r in rows])


def collect_registry(a, s, art: Path) -> tuple[list[dict], list[wr.Hive]]:
    hives = wr.discover_hives(s, art)
    rows = [r for h in hives for r in wr.analyze_hive(h)]
    return rows, hives


@app.command("registry")
@handle_errors
def registry(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
             hive: Annotated[Optional[str], typer.Option(help="Only this hive: SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat")] = None,
             type_: Annotated[Optional[str], typer.Option("--type", help="Artifact type filter: usb_device, service, run_key, userassist, shellbag, installed_application, user_account, ...")] = None,
             user: Annotated[Optional[str], typer.Option(help="Only this user's hives")] = None, limit: Annotated[int, typer.Option()] = 500) -> None:
    """Parse registry hives: accounts, installed software, USB history, network, services, autoruns, UserAssist, shellbags, typed paths, recent docs."""
    a = get_app(ctx)
    t0 = time.monotonic()
    with open_target(a, image, case, evidence, None, op="windows registry", verify=a.settings.final_verification) as t:
        s = windows_session(t, partition)
        art = ensure_dir(out_dir(a, output, t, "artifacts", adhoc_ok=True))
        rows, hives = collect_registry(a, s, art)
        _store_registry(a, t, rows)
        warns = [f"{h.name}{'/' + h.user if h.user else ''}: {w}" for h in hives for w in h.warnings]
        t.log("windows registry", "warning" if warns else "ok", dict(hives=[h.name for h in hives]), "; ".join(warns))
        sel = [r for r in rows if (not hive or r["hive"].lower() == hive.lower()) and (not type_ or r["artifact_type"] == type_) and (not user or (r["username"] or "").lower() == user.lower())]
        emit(a, dict(hives=[dict(name=h.name, user=h.user, path=h.path, sha256=h.sha256, extracted=h.extracted, warnings=h.warnings) for h in hives], artifacts=sel),
             lambda: (show_table("Registry hives", ["Hive", "User", "Path", "SHA-256", "Warnings"], [[h.name, h.user, h.path, h.sha256[:16], "; ".join(h.warnings)[:80]] for h in hives]),
                      show_table(f"{len(sel)} artifacts (showing {min(limit, len(sel))})", ["Type", "Hive", "User", "Key / name", "Data", "Last write (UTC)"],
                                 [[r["artifact_type"], r["hive"], r["username"], f"{r['key_path'][-60:]} :: {r['value_name']}", str(r["value_data"])[:70], r["last_write_utc"] or ""] for r in sel[:limit]])))


@app.command("eventlogs")
@handle_errors
def eventlogs(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
              log: Annotated[Optional[str], typer.Option("--log", help="Only logs whose file name contains this (e.g. Security)")] = None,
              ids: Annotated[Optional[str], typer.Option("--ids", help="Custom event ID filter, comma separated (e.g. 4624,4625,7045)")] = None,
              rules: Annotated[Optional[Path], typer.Option(help="JSON file with additional detection rules")] = None,
              all_events: Annotated[bool, typer.Option("--all", help="Keep every event (can be very large)")] = False, max_records: Annotated[Optional[int], typer.Option(help="Parse at most N records per log")] = None,
              limit: Annotated[int, typer.Option()] = 300) -> None:
    """Parse EVTX logs (Security, System, Application, PowerShell, Sysmon) and apply detection rules (4624/4625/4648/4672/4688/4697/4698/4720/4732/1102/7045 ...)."""
    a = get_app(ctx)
    t0 = time.monotonic()
    idset = {int(x) for x in ids.split(",")} if ids else None
    with open_target(a, image, case, evidence, None, op="windows eventlogs", verify=a.settings.final_verification) as t:
        s = windows_session(t, partition)
        art = ensure_dir(out_dir(a, output, t, "artifacts", adhoc_ok=True))
        rl = we.load_rules(rules)
        events, results = [], []
        logs = [p for p in we.find_logs(s) if not log or log.lower() in p.lower()]
        if not logs:
            note(a, f"No EVTX logs found in {we.LOG_DIR}", "yellow")
        for lp in logs:
            res = we.EvtxResult(lp)
            try:
                dest, res.sha256 = we.extract_log(s, lp, art)
                res.extracted = str(dest)
                with a.progress(f"Parsing {lp.rsplit('/', 1)[-1]}", None, bytes_mode=False) as adv:
                    for ev in we.iter_events(dest, rl, idset, all_events, lp.rsplit("/", 1)[-1], res, max_records):
                        events.append(ev); adv(1)
            except Exception as e:
                res.errors.append(f"{type(e).__name__}: {e}")
            results.append(res)
        if t.ev:
            a.repo.delete_where("event_logs", "evidence_pk=?", [t.ev.pk])
            a.repo.insert_many("event_logs", [dict(evidence_pk=t.ev.pk, log_file=e["log_file"], channel=e["channel"], event_id=e["event_id"], record_id=e["record_id"], timestamp_utc=e["timestamp_utc"], computer=e["computer"],
                                                   provider=e["provider"], level=e["level"], username=e["username"], data=dict(e["data"], _severity=e["severity"], _notes=e.get("notes", [])), detection_rule=e["detection_rule"]) for e in events])
            fe = FindingsEngine(a.repo, t.case_id, t.ev.pk)
            for e in events:
                fe.from_event(e)
        errs = [f"{r.log_path}: {x}" for r in results for x in r.errors]
        t.log("windows eventlogs", "warning" if errs else "ok", dict(ids=ids, logs=[r.log_path for r in results]), "; ".join(errs)[:4000], t0)
        from collections import Counter
        c = Counter((e["event_id"], e["detection_rule"]) for e in events)
        shown = sorted(events, key=lambda e: e["timestamp_utc"] or "")[:limit]
        emit(a, dict(logs=[r.__dict__ for r in results], summary={f"{k[0]} {k[1]}": v for k, v in c.items()}, events=shown),
             lambda: (show_table("Event logs", ["Log", "Records parsed", "Kept", "SHA-256", "Errors"], [[r.log_path, r.records_total, r.records_kept, r.sha256[:16], "; ".join(r.errors)[:80]] for r in results]),
                      show_table("Detection summary", ["Event ID", "Rule", "Count"], [[k[0], k[1], v] for k, v in sorted(c.items())]),
                      show_table(f"Events (first {len(shown)} by time, UTC)", ["Time (UTC)", "ID", "Rule", "User", "Severity", "Data / notes"],
                                 [[e["timestamp_utc"], e["event_id"], e["detection_rule"], e["username"], e["severity"], (str(e["data"]) + (" NOTES: " + "; ".join(e["notes"]) if e.get("notes") else ""))[:110]] for e in shown])))


@app.command("persistence")
@handle_errors
def persistence(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
                min_confidence: Annotated[str, typer.Option(help="Show findings at or above: low, medium, high")] = "low") -> None:
    """Detect persistence: Run/RunOnce, Winlogon, IFEO, AppInit_DLLs, services, Startup folders, scheduled tasks, WMI. Findings are explained, never labelled 'malicious'."""
    a = get_app(ctx)
    t0 = time.monotonic()
    order = {"low": 0, "medium": 1, "high": 2}
    with open_target(a, image, case, evidence, None, op="windows persistence", verify=a.settings.final_verification) as t:
        s = windows_session(t, partition)
        art = ensure_dir(out_dir(a, output, t, "artifacts", adhoc_ok=True))
        rows, hives = collect_registry(a, s, art)
        _store_registry(a, t, rows)
        profiles = dict(wr.user_profiles(s))
        finds = wp.scan_registry_artifacts(rows, s, profiles) + wp.scan_filesystem(s)
        finds.sort(key=lambda f: (-order[f.confidence], f.rule_id))
        if t.ev:
            fe = FindingsEngine(a.repo, t.case_id, t.ev.pk)
            for f in finds:
                fe.from_persistence(f.asdict())
        warns = [f"{h.name}: {w}" for h in hives for w in h.warnings] + s.errors[:10]
        t.log("windows persistence", "warning" if warns else "ok", dict(min_confidence=min_confidence), "; ".join(warns)[:4000], t0)
        sel = [f for f in finds if order[f.confidence] >= order[min_confidence]]

        def r():
            console.print(f"[bold]Windows partition:[/] {t.part.index} ({t.part.filesystem}); hives parsed: {', '.join(sorted({h.name for h in hives}))}; users: {', '.join(profiles) or 'none'}")
            for f in sel:
                col = {"high": "red", "medium": "yellow", "low": "white"}[f.confidence]
                console.print(f"\n[{col} bold]{f.confidence.upper()}[/] [{f.rule_id}] {f.mechanism}: [bold]{f.name}[/]")
                console.print(f"  location : {f.location}\n  user     : {f.user or '-'}    timestamp: {f.timestamp or '-'}\n  command  : {f.command or '-'}")
                for rr in f.reasons:
                    console.print(f"  - {rr}")
                for b in f.benign_considerations:
                    console.print(f"  [dim]~ benign consideration: {b}[/]")
            console.print(f"\n{len(sel)} finding(s) shown of {len(finds)}. These are indicators for investigation, not verdicts.")
            for w in warns[:8]:
                console.print(f"[yellow]warning:[/] {w}")
        emit(a, dict(partition=t.part.index, findings=[f.asdict() for f in sel], warnings=warns), r)
