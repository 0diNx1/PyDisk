"""ioc, findings, report, doctor and plugin commands."""
from __future__ import annotations

import importlib
import json
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..constants import CLS_INDICATOR, CLS_OBSERVATION
from ..core import evidence_manager as em, integrity_verifier as iv
from ..core.filesystem_engine import FilesystemSession
from ..database.connection import Database
from ..detection import correlation_engine, ioc_engine, rules_engine
from ..detection.findings_engine import FindingsEngine
from ..exceptions import ValidationError
from ..plugins.base import PluginContext
from ..plugins.manager import discover
from ..reports import report_engine
from ..utils.file_utils import free_space
from ..utils.formatting import human_size, utc_now
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_app, handle_errors, note, open_target, show_table, usable_partitions)

ioc_app = typer.Typer(help="IOC matching (offline).", no_args_is_help=True)
findings_app = typer.Typer(help="List and correlate findings.", no_args_is_help=True)
report_app = typer.Typer(help="Generate investigation reports.", no_args_is_help=True)
plugins_app = typer.Typer(help="Plugins (trusted code).", no_args_is_help=True)


@ioc_app.command("scan")
@handle_errors
def ioc_scan(ctx: typer.Context, ioc: Annotated[Path, typer.Option("--ioc", help="IOC list (hashes, IPs, domains, URLs, filenames, paths)")], image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None,
             partition: PartitionOpt = None, content: Annotated[bool, typer.Option("--content/--no-content", help="Also search file contents for network indicators")] = True,
             deleted: Annotated[bool, typer.Option("--deleted/--no-deleted")] = True) -> None:
    """Match IOCs against file names, paths, SHA-256/SHA-1/MD5 hashes and (ASCII/UTF-16LE) file content. No internet needed."""
    a = get_app(ctx)
    t0 = time.monotonic()
    iocs = ioc_engine.load_iocs(ioc)
    for r in iocs.rejected:
        note(a, f"IOC line not recognized and skipped: {r}", "yellow")
    with open_target(a, image, case, evidence, None, op="ioc scan", verify=a.settings.final_verification) as t:
        parts = [t.table.by_index(partition)] if partition is not None else usable_partitions(t.table)
        matches, errors = [], []
        for p in parts:
            s = FilesystemSession(t.handle, p)
            ents = s.iter_entries(include_deleted=deleted, deep_attrs=False)
            with a.progress(f"IOC scan p{p.index}", None, bytes_mode=False) as adv:
                for m in ioc_engine.match_entries(s, ents, iocs, a.settings.max_file_size, a.settings.chunk_size, errors, content):
                    m["partition"] = p.index
                    matches.append(m); adv(1)
        if t.ev:
            a.repo.insert_many("ioc_matches", [dict(evidence_pk=t.ev.pk, ioc_type=m["ioc_type"], ioc_value=m["ioc_value"], location=m["location"], path=m["path"], inode=m["inode"], byte_offset=m["byte_offset"], context=m["context"], matched_utc=utc_now()) for m in matches])
            fe = FindingsEngine(a.repo, t.case_id, t.ev.pk)
            for m in matches:
                hashy = m["ioc_type"] in ("sha256", "sha1", "md5")
                fe.add(f"IOC-{m['ioc_type'].upper()}", "ioc", f"IOC match ({m['ioc_type']}): {m['ioc_value'][:60]}", m["path"],
                       f"The {m['ioc_type']} indicator {m['ioc_value']} was found via {m['location']}." + (" The file hash equals the IOC hash (identical content)." if hashy else " The match shows presence of the string/name, not that it was used or executed."),
                       "ioc", None, [f"location={m['location']}", f"offset={m['byte_offset']}", f"context={m['context'][:100]}"], "high" if hashy else "low", CLS_OBSERVATION if hashy else CLS_INDICATOR)
        t.log("ioc scan", "warning" if errors else "ok", dict(ioc=str(ioc), counts=iocs.counts()), "; ".join(errors[:30]), t0)
        emit(a, dict(iocs=iocs.counts(), matches=matches, errors=errors[:100]), lambda: show_table(f"{len(matches)} IOC match(es) for {sum(iocs.counts().values())} indicators", ["Type", "IOC", "Location", "Path", "Offset", "Context"],
             [[m["ioc_type"], m["ioc_value"][:50], m["location"], m["path"], m["byte_offset"], (m["context"] or "")[:60]] for m in matches]))


@findings_app.command("list")
@handle_errors
def findings_list(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], evidence: EvidenceOpt = None, category: Annotated[Optional[str], typer.Option(help="persistence, eventlog, yara, ioc, correlation, suspicious_file")] = None,
                  min_confidence: Annotated[Optional[str], typer.Option(help="low|medium|high")] = None, details: Annotated[bool, typer.Option("--details")] = False) -> None:
    """List findings with ID, evidence source, artifact, timestamp, rule, explanation, indicators, confidence and recommended action."""
    a = get_app(ctx)
    ev = em.resolve_evidence(a.repo, case, evidence) if evidence or len(a.repo.list_evidence(case)) == 1 else None
    rows = FindingsEngine(a.repo, case, ev.pk if ev else None).list(category, min_confidence)

    def r():
        show_table(f"{len(rows)} finding(s)", ["ID", "Conf.", "Class", "Rule", "Artifact", "Time (UTC)", "Explanation"], [[x["finding_id"], x["confidence"], x["classification"].replace("_", " "), x["rule"], x["artifact_path"], x["timestamp_utc"] or "", x["explanation"][:100]] for x in rows])
        if details:
            for x in rows:
                console.print(f"\n[bold]{x['finding_id']}[/] {x['title']}\n  source: {x['evidence_source']}\n  explanation: {x['explanation']}\n  recommended: {x['recommended_action']}")
                for i in x["indicators"]:
                    console.print(f"   - {i}")
    emit(a, rows, r)


def _persist_from_row(x: dict) -> dict:
    ind = x["indicators"]
    tgt = next((i[8:].rsplit(" exists=", 1)[0] for i in ind if i.startswith("target: ")), None)
    exists = next((i.rsplit("exists=", 1)[1] == "True" for i in ind if i.startswith("target: ")), True)
    mech, _, name = (x["title"] or "").partition(": ")
    return dict(rule_id=x["rule"], mechanism=mech, name=name, command=next((i[9:] for i in ind if i.startswith("command: ")), ""), timestamp=x["timestamp_utc"], artifact_path=x["artifact_path"],
                location=x["artifact_path"], reasons=[i[8:] for i in ind if i.startswith("reason: ")], confidence=x["confidence"], evidence=dict(target_path=tgt, target_exists=exists))


@findings_app.command("add")
@handle_errors
def findings_add(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], title: Annotated[str, typer.Option(help="Short title")], text: Annotated[str, typer.Option(help="Explanation / reasoning")],
                 classification: Annotated[str, typer.Option(help="confirmed_observation | suspicious_indicator | analytical_interpretation | unverified_hypothesis")] = "unverified_hypothesis",
                 confidence: Annotated[str, typer.Option(help="low|medium|high")] = "low", artifact: Annotated[str, typer.Option(help="Related artifact path/ID")] = "(examiner note)",
                 evidence: EvidenceOpt = None) -> None:
    """Record an examiner-authored note (e.g. an unverified hypothesis). The tool never generates hypotheses on its own."""
    a = get_app(ctx)
    if classification not in ("confirmed_observation", "suspicious_indicator", "analytical_interpretation", "unverified_hypothesis"):
        raise ValidationError("invalid classification")
    if confidence not in ("low", "medium", "high"):
        raise ValidationError("invalid confidence")
    ev = em.resolve_evidence(a.repo, case, evidence)
    fid = FindingsEngine(a.repo, case, ev.pk).add("EXAMINER-NOTE", "examiner", title, artifact, text, "examiner", utc_now(), ["authored by the examiner, not detected automatically"], confidence, classification,
                                                  "Corroborate with independent artifacts before relying on this statement.")
    a.repo.add_custody(case, ev.pk, "examiner_note", em.default_examiner(), f"{fid}: {classification}")
    emit(a, dict(finding_id=fid), lambda: console.print(f"[green]Recorded {fid} ({classification})[/]"))


@findings_app.command("correlate")
@handle_errors
def findings_correlate(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], evidence: EvidenceOpt = None, rules: Annotated[Optional[Path], typer.Option(help="Detection rules JSON (default rules/detection/default_rules.json)")] = None) -> None:
    """Run correlation rules over stored artifacts (persistence, event logs, filesystem inventory, file analysis, registry). Run the analysis commands first."""
    a = get_app(ctx)
    ev = em.resolve_evidence(a.repo, case, evidence)
    cfg = rules_engine.load_detection_rules(rules)
    j = lambda v: json.loads(v) if isinstance(v, str) and v[:1] in "[{" else v  # noqa: E731
    pers = [_persist_from_row(dict(r, indicators=json.loads(r["indicators"] or "[]"))) for r in a.repo.query("SELECT * FROM findings WHERE case_id=? AND evidence_pk=? AND category='persistence'", [case, ev.pk])]
    events = []
    for r in a.repo.query("SELECT * FROM event_logs WHERE evidence_pk=?", [ev.pk]):
        d = j(r["data"]) or {}
        events.append(dict(event_id=r["event_id"], record_id=r["record_id"], timestamp_utc=r["timestamp_utc"], log_file=r["log_file"], username=r["username"], computer=r["computer"], data={k: v for k, v in d.items() if not k.startswith("_")}))
    entries = []
    for r in a.repo.query("SELECT * FROM filesystem_entries WHERE evidence_pk=?", [ev.pk]):
        d = dict(r); d["extra"] = j(d["extra"]); d["deleted"] = bool(d["deleted"]); entries.append(d)
    fm = [dict(r) for r in a.repo.query("SELECT * FROM file_metadata WHERE evidence_pk=?", [ev.pk])]
    reg = []
    for r in a.repo.query("SELECT * FROM registry_artifacts WHERE evidence_pk=?", [ev.pk]):
        d = dict(r); d["details"] = j(d["details"]); d["last_write_utc"] = d["last_write_utc"]; reg.append(d)
    fe = FindingsEngine(a.repo, case, ev.pk)
    from ..core.filesystem_engine import FsEntry
    drafts = correlation_engine.correlate(pers, events, entries, fm, reg, cfg["correlation"])
    fo = [fe.add_draft(d) for d in drafts]
    # filename / location rules over the stored inventory
    nm = 0
    for r in a.repo.query("SELECT * FROM filesystem_entries WHERE evidence_pk=? AND entry_type='file'", [ev.pk]):
        e = FsEntry(path=r["path"], name=r["name"], inode=r["inode"], entry_type=r["entry_type"], allocated=bool(r["allocated"]), deleted=bool(r["deleted"]), size=r["size"] or 0, mtime=r["mtime"], crtime=r["crtime"], tz_basis=r["tz_basis"] or "")
        for d in rules_engine.match_entries([e], cfg):
            nm += bool(fe.add_draft(d))
    new = [x for x in fo if x]
    emit(a, dict(correlation_findings=len(new), name_rule_findings=nm), lambda: console.print(f"[green]{len(new)} correlation finding(s) and {nm} name/location rule finding(s) added.[/] See: pydisk findings list --case {case}"))


@report_app.command("generate")
@handle_errors
def report_generate(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], fmt: Annotated[str, typer.Option("--format", "-f", help="html, json, csv or pdf")] = "html", evidence: EvidenceOpt = None,
                    output: Annotated[Optional[Path], typer.Option("--output", "-o", help="Report directory (default: <case workspace>/reports)")] = None,
                    verify: Annotated[bool, typer.Option("--verify/--no-verify", help="Re-hash the evidence now and include the final verification status")] = True,
                    timeline_limit: Annotated[int, typer.Option(help="Max timeline rows per evidence item")] = 500) -> None:
    """Generate the investigation report (case, integrity, disk analysis, findings by classification, timeline, errors, limitations, tool versions)."""
    a = get_app(ctx)
    if verify:
        for ev in a.repo.list_evidence(case):
            if not evidence or ev.evidence_id == evidence:
                with a.progress(f"Final verification of {ev.evidence_id}", sum(Path(s).stat().st_size for s in ev.segments)) as adv:
                    r = iv.verify(a.repo, a.settings, ev, "final", True, adv)
                note(a, f"{ev.evidence_id}: {r.status}", "green" if r.ok else "bold red")
    out = output or a.settings.case_dir(case) / "reports"
    files = report_engine.generate(a.repo, a.settings, case, fmt.lower(), out, evidence, timeline_limit)
    emit(a, dict(files=[str(f) for f in files]), lambda: [console.print(f"[green]Report written:[/] {f}  (sha256 sidecar: {f.name}.sha256)") for f in files])


# ----------------------------------------------------------------- doctor
REQUIRED_PY = [("typer", "typer"), ("rich", "rich"), ("pydantic", "pydantic"), ("jinja2", "jinja2"), ("pytsk3", "pytsk3"), ("yara", "yara-python"), ("magic", "python-magic"),
               ("pefile", "pefile"), ("Registry", "python-registry"), ("Evtx", "python-evtx"), ("numpy", "numpy"), ("elftools", "pyelftools")]
OPTIONAL_PY = [("pyewf", "libewf-python (E01 support)"), ("lief", "lief (Authenticode details)"), ("pandas", "pandas"), ("matplotlib", "matplotlib (timeline charts)"), ("reportlab", "reportlab (PDF reports)"),
               ("pyfatfs", "pyfatfs (test fixtures)"), ("pytest", "pytest (tests)")]
TSK_TOOLS = ["mmls", "fsstat", "fls", "icat", "istat", "ewfinfo", "ewfverify", "ewfmount", "blkls", "blkcat"]


def run_doctor(a) -> list[dict]:
    rows: list[dict] = []

    def add(area, name, req, ok, detail=""):
        rows.append(dict(area=area, check=name, required=req, status="OK" if ok else ("MISSING" if req else "optional-missing"), detail=detail))
    add("python", "Python >= 3.9", True, sys.version_info >= (3, 9), sys.version.split()[0])
    for mod, label in REQUIRED_PY:
        try:
            m = importlib.import_module(mod); add("python deps", label, True, True, str(getattr(m, "__version__", "")))
        except Exception as e:
            add("python deps", label, True, False, f"{type(e).__name__}: {e}")
    for mod, label in OPTIONAL_PY:
        try:
            m = importlib.import_module(mod); add("python deps", label, False, True, str(getattr(m, "__version__", "")))
        except Exception as e:
            add("python deps", label, False, False, "pip install " + label.split()[0])
    for t in TSK_TOOLS:
        p = shutil.which(t)
        add("sleuthkit/ewf tools", t, False, bool(p), p or "apt install sleuthkit ewf-tools (PyDisk uses pytsk3; CLI tools are optional)")
    try:
        import yara
        yara.compile(source="rule t { condition: true }")
        add("yara", "yara-python compiles rules", True, True, getattr(yara, "YARA_VERSION", ""))
    except Exception as e:
        add("yara", "yara-python compiles rules", True, False, str(e))
    try:
        import pyewf
        add("ewf", "libewf (E01/Ex01)", False, True, pyewf.get_version())
    except Exception as e:
        add("ewf", "libewf (E01/Ex01)", False, False, "E01 images will be rejected: apt install libewf2 ewf-tools; pip install libewf-python")
    try:
        import pytsk3
        add("filesystem backend", "pytsk3 (NTFS/FAT/exFAT/ext)", True, True, getattr(pytsk3, "TSK_VERSION_STR", ""))
    except Exception as e:
        add("filesystem backend", "pytsk3 (NTFS/FAT/exFAT/ext)", True, False, str(e))
    try:
        import magic
        magic.from_buffer(b"MZ\x90\x00", mime=True)
        add("libmagic", "libmagic via python-magic", True, True)
    except Exception as e:
        add("libmagic", "libmagic via python-magic", True, False, f"{e} (apt install libmagic1)")
    try:
        a.settings.home.mkdir(parents=True, exist_ok=True)
        d = Database(a.settings.db_path); v = d.schema_version(); d.close()
        add("database", f"SQLite case DB ({a.settings.db_path})", True, True, f"schema v{v}")
    except Exception as e:
        add("database", "SQLite case DB", True, False, str(e))
    import os
    add("filesystem", f"workspace writable ({a.settings.home})", True, os.access(a.settings.home, os.W_OK), "")
    fs = free_space(a.settings.home)
    add("filesystem", "free disk space (>= 1 GiB recommended)", False, fs >= 1 << 30, human_size(fs))
    return rows


@report_app.callback()
def _r() -> None:
    pass


def doctor(ctx: typer.Context) -> None:
    """Check Python, dependencies, Sleuth Kit/EWF/YARA backends, database, permissions and disk space."""
    a = get_app(ctx)
    rows = run_doctor(a)
    bad = [r for r in rows if r["status"] == "MISSING"]
    emit(a, rows, lambda: (show_table("PyDisk doctor", ["Area", "Check", "Required", "Status", "Detail"], [[r["area"], r["check"], "required" if r["required"] else "optional", ("[green]OK[/]" if r["status"] == "OK" else "[red]MISSING[/]" if r["status"] == "MISSING" else "[yellow]absent[/]"), r["detail"]] for r in rows]),
                           console.print("[green]All required dependencies are available.[/]" if not bad else f"[red]{len(bad)} required check(s) failed.[/]")))
    if bad:
        raise typer.Exit(1)
doctor = handle_errors(doctor)


@plugins_app.command("list")
@handle_errors
def plugins_list(ctx: typer.Context) -> None:
    """List discovered plugins."""
    a = get_app(ctx)
    ps = discover(a.settings.home)
    emit(a, [dict(name=p.name, version=p.version, description=p.description) for p in ps.values()], lambda: show_table("Plugins", ["Name", "Version", "Description"], [[p.name, p.version, p.description] for p in ps.values()]))


@plugins_app.command("run")
@handle_errors
def plugins_run(ctx: typer.Context, name: Annotated[str, typer.Argument()], image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None) -> None:
    """Run a plugin against an image (read-only context)."""
    a = get_app(ctx)
    ps = discover(a.settings.home)
    if name not in ps:
        raise ValidationError(f"Plugin {name!r} not found. Available: {sorted(ps)}")
    with open_target(a, image, case, evidence, partition, need_fs=True, op=f"plugin {name}", verify=a.settings.final_verification) as t:
        res = ps[name].run(PluginContext(t.handle, t.session, t.case_id, t.ev.evidence_id if t.ev else None, a.settings))
        emit(a, res, lambda: console.print_json(json.dumps(res, default=str)))
