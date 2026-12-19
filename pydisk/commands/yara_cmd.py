"""pydisk yara ..."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..analyzers.unallocated_analyzer import unallocated_byte_extents
from ..constants import CLS_INDICATOR
from ..core.filesystem_engine import FilesystemSession
from ..detection import yara_engine as ye
from ..detection.findings_engine import FindingsEngine
from ..exceptions import ValidationError
from ..utils.formatting import utc_now
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_app, handle_errors, note, open_target, parse_ext_list, show_table, usable_partitions)

app = typer.Typer(help="YARA scanning (indicators, not verdicts).", no_args_is_help=True)
from ..config import rules_dir


def default_rules() -> Path:
    return rules_dir("yara")


@app.command("scan")
@handle_errors
def scan(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
         rules: Annotated[Optional[Path], typer.Option("--rules", "-r", help="Rule file or directory (default: rules/yara/)")] = None,
         path: Annotated[Optional[str], typer.Option("--path", help="Only scan this directory inside the filesystem")] = None,
         allocated: Annotated[bool, typer.Option("--allocated/--no-allocated", help="Scan allocated files")] = True,
         deleted: Annotated[bool, typer.Option("--deleted", help="Also scan deleted files via their inodes")] = False,
         unallocated: Annotated[bool, typer.Option("--unallocated", help="Scan unallocated space (raw)")] = False,
         raw: Annotated[bool, typer.Option("--raw", help="Scan the whole image bytes (no filesystem needed)")] = False,
         recovered: Annotated[Optional[Path], typer.Option(help="Scan a directory of recovered files on the host")] = None,
         exclude_ext: Annotated[Optional[str], typer.Option(help="Comma separated extensions to skip")] = None, max_size: Annotated[Optional[int], typer.Option(help="Max file size to scan (bytes)")] = None,
         export: Annotated[Optional[Path], typer.Option(help="Write JSON results here")] = None, timeout: Annotated[int, typer.Option(help="Per-scan YARA timeout seconds")] = 60) -> None:
    """Scan allocated/deleted files, unallocated space or raw image bytes with YARA rules. A match is an indicator requiring investigation."""
    a = get_app(ctx)
    t0 = time.monotonic()
    rs = ye.load_rules(rules or default_rules())
    for e in rs.errors:
        note(a, f"rule compile error (skipped): {e}", "yellow")
    maxs = max_size or a.settings.max_file_size
    excl = parse_ext_list(exclude_ext) or set()
    errors: list[str] = []
    matches: list[dict] = []
    if recovered:
        for p in sorted(Path(recovered).rglob("*")):
            if p.is_file() and not p.is_symlink() and p.suffix.lower().lstrip(".") not in excl:
                if p.stat().st_size > maxs:
                    errors.append(f"Skipped {p}: exceeds max size")
                    continue
                try:
                    for r in ye.scan_bytes(rs, p.read_bytes(), 0, timeout):
                        matches.append(dict(r, source="recovered", path=str(p), inode="", byte_offset=r["strings"][0]["offset"] if r["strings"] else None))
                except Exception as e:
                    errors.append(f"{p}: {e}")
        if not (image or case):
            _finish(a, None, rs, matches, errors, export, t0)
            return
    use_fs = not raw
    with open_target(a, image, case, evidence, partition if use_fs else None, need_fs=False, need_partition=False, op="yara scan", verify=a.settings.final_verification) as t:
        h = t.handle
        parts = [t.table.by_index(partition)] if partition is not None else (usable_partitions(t.table) if use_fs else [])
        if use_fs and not parts:
            note(a, "No supported filesystem found; scanning raw image bytes instead.", "yellow")
            raw = True
        for p in parts:
            if p is None:
                raise ValidationError(f"Partition {partition} not found")
            s = FilesystemSession(h, p)
            with a.progress(f"YARA partition {p.index}", None, bytes_mode=False) as adv:
                if allocated or deleted:
                    ents = s.iter_entries(path or "/", include_allocated=allocated, include_deleted=deleted, deep_attrs=False)
                    for m in ye.scan_entries(rs, s, ents, maxs, excl, errors, timeout, lambda: adv(1)):
                        m["partition"] = p.index
                        matches.append(m)
            errors += s.errors[:20]
            if unallocated:
                ext_ = unallocated_byte_extents(s)
                total = sum(n for _, n in ext_)
                with a.progress(f"YARA unallocated p{p.index}", total) as adv2:
                    for m in ye.scan_extents(rs, h, ext_, errors, progress=adv2, timeout=timeout):
                        m["partition"] = p.index
                        matches.append(m)
        if raw:
            with a.progress("YARA raw image", h.size) as adv3:
                for m in ye.scan_extents(rs, h, [(0, h.size)], errors, source="raw-image", progress=adv3, timeout=timeout):
                    matches.append(m)
        _finish(a, t, rs, matches, errors, export, t0)


def _finish(a, t, rs, matches, errors, export, t0) -> None:
    if t and t.ev:
        a.repo.insert_many("yara_matches", [dict(evidence_pk=t.ev.pk, source=m["source"], path=m.get("path"), inode=m.get("inode"), byte_offset=m.get("byte_offset", m["strings"][0]["offset"] if m["strings"] else None),
                                                 rule=m["rule"], namespace=m["namespace"], tags=m["tags"], meta=m["meta"], strings=m["strings"], ruleset_hash=rs.sha256, scanned_utc=utc_now()) for m in matches])
        fe = FindingsEngine(a.repo, t.case_id, t.ev.pk)
        for m in matches:
            sev = str(m["meta"].get("severity", "low"))
            if sev == "info":
                continue
            loc = m.get("path") or f"image offset {m.get('byte_offset')}"
            fe.add(f"YARA-{m['rule']}", "yara", f"YARA rule {m['rule']} matched", loc, f"{m['meta'].get('description', 'Rule matched')}. A match is an indicator requiring investigation, not proof of malware.",
                   f"yara:{m['source']}", None, [f"rule={m['rule']}", f"source={m['source']}", *[f"{s['identifier']}@{s['offset']}: {s['ascii'][:40]}" for s in m["strings"][:5]]],
                   "medium" if sev == "high" else "low", CLS_INDICATOR)
        t.log("yara scan", "warning" if errors else "ok", dict(rules=rs.files, ruleset_sha256=rs.sha256), "; ".join(errors[:30]), t0)
    doc = dict(ruleset=dict(files=rs.files, sha256=rs.sha256, compile_errors=rs.errors), matches=matches, errors=errors, generated_utc=utc_now(),
               disclaimer="A YARA match is an indicator requiring investigation, not automatic proof of malware.")
    if export:
        Path(export).write_text(json.dumps(doc, indent=2, default=str))
        note(a, f"Results exported to {export}", "green")

    def r():
        show_table(f"{len(matches)} YARA match(es) - ruleset {rs.sha256[:12]}", ["Rule", "Severity", "Source", "Path / offset", "Strings (identifier@offset)"],
                   [[m["rule"], m["meta"].get("severity", ""), m["source"], m.get("path") or m.get("byte_offset"), "; ".join(f"{s['identifier']}@{s['offset']}" for s in m["strings"][:4])] for m in matches])
        for e in errors[:10]:
            console.print(f"[yellow]scan error:[/] {e}")
        console.print("[dim]A match is an indicator requiring investigation, not proof of malware.[/]")
    emit(a, doc, r)
