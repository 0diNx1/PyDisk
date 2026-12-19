"""pydisk timeline ..."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..analyzers import ntfs as ntfs_an, windows_eventlogs as we, windows_registry as wr
from ..core import evidence_manager as em
from ..core.filesystem_engine import FilesystemSession
from ..exceptions import ValidationError
from ..timeline import event_correlator, timeline_engine as te
from ..utils.file_utils import ensure_dir
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, OutputOpt, PartitionOpt, console, emit, get_alloc_map, get_app, handle_errors, note, open_target, out_dir, show_table, usable_partitions)

app = typer.Typer(help="Unified forensic timeline: generate, search, export.", no_args_is_help=True)


def _filters(start, end, user, types, text, suspicious):
    return dict(start=start, end=end, user=user, types=[x.strip() for x in types.split(",")] if types else None, text=text, suspicious_only=suspicious)


@app.command("generate")
@handle_errors
def generate(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], image: ImageOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
             assume_tz: Annotated[Optional[str], typer.Option("--assume-tz", help="Treat FAT/unknown-zone local times as this zone (IANA name or UTC+HH:MM). Recorded as an ASSUMPTION; default: leave UTC empty")] = None,
             mft: Annotated[bool, typer.Option("--mft/--no-mft", help="NTFS: $STANDARD_INFORMATION and $FILE_NAME times from raw MFT records")] = True,
             usn: Annotated[bool, typer.Option("--usn/--no-usn")] = True, windows: Annotated[bool, typer.Option("--windows/--no-windows", help="Registry + event log + browser artifacts")] = True) -> None:
    """Build the timeline from filesystem metadata, MFT, USN, registry, event logs and browser data into the case database."""
    a = get_app(ctx)
    t0 = time.monotonic()
    with open_target(a, image, case, evidence, None, op="timeline generate", verify=a.settings.final_verification) as t:
        pk = t.ev.pk
        a.repo.delete_where("timeline_events", "evidence_pk=?", [pk])
        sus = {r["artifact_path"].lower() for r in a.repo.query("SELECT artifact_path FROM findings WHERE case_id=? AND evidence_pk=? AND confidence IN ('medium','high')", [case, pk])}
        total = 0
        cands = [t.table.by_index(partition)] if partition is not None else usable_partitions(t.table)
        errors: list[str] = []
        for p in cands:
            if p is None:
                continue
            s = FilesystemSession(t.handle, p)
            with a.progress(f"Filesystem timeline p{p.index}", None, bytes_mode=False) as adv:
                def gen():
                    for e in s.iter_entries(deep_attrs=False):
                        adv(1)
                        yield e
                total += te.store(a.repo, pk, te.fs_events(gen(), assume_tz), sus)
            errors += s.errors[:10]
            if s.family == "ntfs" and mft:
                names = {int(r["inode"]): r["path"] for r in a.repo.query("SELECT inode, path FROM filesystem_entries WHERE evidence_pk=? AND partition_idx=? AND inode NOT LIKE '%-%'", [pk, p.index])}
                total += te.store(a.repo, pk, te.mft_events(ntfs_an.iter_mft_records(s), names), sus)
            if s.family == "ntfs" and usn:
                total += te.store(a.repo, pk, te.usn_events(ntfs_an.iter_usn_records(s)), sus)
            if windows and wr.windows_present(s):
                art = ensure_dir(out_dir(a, output, t, "artifacts", adhoc_ok=True))
                hives = wr.discover_hives(s, art)
                rows = [r for h in hives for r in wr.analyze_hive(h)]
                total += te.store(a.repo, pk, te.registry_events(rows), sus)
                rl = we.load_rules()
                for lp in we.find_logs(s):
                    res = we.EvtxResult(lp)
                    try:
                        dest, _ = we.extract_log(s, lp, art)
                        evs = list(we.iter_events(dest, rl, None, False, lp.rsplit("/", 1)[-1], res))
                        total += te.store(a.repo, pk, te.eventlog_events(evs), sus)
                    except Exception as e:
                        errors.append(f"{lp}: {e}")
                    errors += res.errors
                total += te.store(a.repo, pk, te.browser_events(s, wr.user_profiles(s), art), sus)
        t.log("timeline generate", "warning" if errors else "ok", dict(assume_tz=assume_tz, mft=mft, usn=usn), "; ".join(errors[:30]))
        unk = a.repo.query("SELECT COUNT(*) FROM timeline_events WHERE evidence_pk=? AND ts_utc IS NULL", [pk])[0][0]
        evs = te.query(a.repo, pk)
        b = event_correlator.bursts(evs)
        emit(a, dict(events=total, without_utc=unk, bursts=b), lambda: (console.print(f"[green]{total} timeline events stored.[/] {unk} have no UTC value (unknown timezone)." if unk else f"[green]{total} timeline events stored.[/]"),
             show_table("Busiest 5-minute windows", ["Window start (UTC)", "Events", "Top types"], [[x["window_start"], x["events"], x["top_types"]] for x in b]) if b else None))


@app.command("search")
@handle_errors
def search(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], evidence: EvidenceOpt = None,
           start: Annotated[Optional[str], typer.Option(help="UTC start, e.g. 2023-11-14T00:00:00Z")] = None, end: Annotated[Optional[str], typer.Option(help="UTC end")] = None,
           user: Annotated[Optional[str], typer.Option()] = None, types: Annotated[Optional[str], typer.Option(help="Event type prefixes, comma separated (file_, mft_, registry_, event_, web_, usn_)")] = None,
           text: Annotated[Optional[str], typer.Option(help="Substring of description/path")] = None, suspicious: Annotated[bool, typer.Option("--suspicious", help="Only flagged events")] = False,
           limit: Annotated[int, typer.Option()] = 200) -> None:
    """Query the stored timeline (UTC filter applies to UTC-normalised events)."""
    a = get_app(ctx)
    ev = em.resolve_evidence(a.repo, case, evidence)
    rows = te.query(a.repo, ev.pk, limit=limit, **_filters(start, end, user, types, text, suspicious))
    emit(a, rows, lambda: show_table(f"{len(rows)} event(s)", ["Time (UTC)", "Original", "TZ basis", "Origin", "MACB", "Type", "User", "Description"],
                                     [[("[red]!" if r["suspicious"] else "") + (r["ts_utc"] or "-"), r["ts_original"], (r["tz_basis"] or "")[:22], r["ts_origin"].split("-")[0], r["macb"], r["event_type"], r["username"] or "", (r["description"] or "")[:90]] for r in rows]))


@app.command("export")
@handle_errors
def export(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], output: Annotated[Path, typer.Option("--output", "-o", help="Output file (.csv, .json, .html) or directory")], evidence: EvidenceOpt = None,
           fmt: Annotated[Optional[str], typer.Option("--format", help="csv, json or html (default from file extension)")] = None, start: Annotated[Optional[str], typer.Option()] = None,
           end: Annotated[Optional[str], typer.Option()] = None, user: Annotated[Optional[str], typer.Option()] = None, types: Annotated[Optional[str], typer.Option()] = None,
           text: Annotated[Optional[str], typer.Option()] = None, suspicious: Annotated[bool, typer.Option("--suspicious")] = False) -> None:
    """Export the (filtered) timeline as CSV, JSON or a standalone HTML page (with chart)."""
    a = get_app(ctx)
    ev = em.resolve_evidence(a.repo, case, evidence)
    rows = te.query(a.repo, ev.pk, **_filters(start, end, user, types, text, suspicious))
    fmt = (fmt or output.suffix.lstrip(".") or "csv").lower()
    if output.suffix == "":
        output.mkdir(parents=True, exist_ok=True)
        output = output / f"timeline_{case}.{fmt}"
    output.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "csv":
        output.write_text(te.to_csv(rows), encoding="utf-8")
    elif fmt == "json":
        output.write_text(te.to_json(rows), encoding="utf-8")
    elif fmt == "html":
        import base64, tempfile
        from jinja2 import Environment, select_autoescape
        with tempfile.TemporaryDirectory() as td:
            png = te.plot(rows, Path(td) / "t.png")
            img = "data:image/png;base64," + base64.b64encode(png.read_bytes()).decode() if png else ""
        tpl = Environment(autoescape=select_autoescape(default=True)).from_string(
            "<!doctype html><meta charset=utf-8><title>Timeline {{c}}</title><style>body{font:13px system-ui;margin:1.5rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:3px 5px;vertical-align:top;word-break:break-word}"
            "th{background:#eef}tr.s{background:#fde}</style><h2>Timeline - {{c}} ({{n}} events)</h2><p>Events with an empty UTC column have an unknown time zone; the original value is shown. 'Origin' distinguishes filesystem timestamps from timestamps embedded in file content.</p>"
            "{% if img %}<img style='max-width:100%' src='{{img}}'>{% endif %}<table><tr><th>UTC</th><th>Original</th><th>TZ basis</th><th>Origin</th><th>MACB</th><th>Type</th><th>User</th><th>Description</th></tr>"
            "{% for r in rows %}<tr{% if r.suspicious %} class=s{% endif %}><td>{{r.ts_utc or '-'}}</td><td>{{r.ts_original}}</td><td>{{r.tz_basis}}</td><td>{{r.ts_origin}}</td><td>{{r.macb}}</td><td>{{r.event_type}}</td><td>{{r.username or ''}}</td><td>{{r.description}}</td></tr>{% endfor %}</table>")
        output.write_text(tpl.render(c=case, n=len(rows), rows=rows, img=img), encoding="utf-8")
    else:
        raise ValidationError("format must be csv, json or html")
    emit(a, dict(file=str(output), events=len(rows)), lambda: console.print(f"[green]Exported {len(rows)} events to {output}[/]"))
