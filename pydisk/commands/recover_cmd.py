"""pydisk recover ..."""
from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..analyzers.unallocated_analyzer import unallocated_byte_extents
from ..core.carving_engine import CARVABLE, CARVE_TYPE_ALIASES, Carver
from ..core.recovery_engine import RecoveryEngine, RecoveryFilter
from ..core.evidence_manager import hash_engine  # noqa: F401
from ..exceptions import ValidationError
from ..utils.formatting import human_size, utc_now
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, OutputOpt, PartitionOpt, console, emit, get_alloc_map, get_app, handle_errors, note, open_target, out_dir, parse_ext_list, show_table)

app = typer.Typer(help="Recover deleted files (metadata based) and carve files from unallocated space.", no_args_is_help=True)


def _store(a, t, eng: RecoveryEngine, part_idx: Optional[int]) -> None:
    if t.ev:
        a.repo.insert_many("recovered_files", [r.db_row(t.ev.pk, part_idx) for r in eng.results])
        j, c = eng.write_manifest(dict(case=t.case_id, evidence=t.ev.evidence_id)) if eng.results else (None, None)
        if j:
            from ..reports.report_engine import hash_file
            a.repo.add_custody(t.case_id, t.ev.pk, "files_recovered", "pydisk", f"{len(eng.results)} files; manifest sha256={hash_file(j)}")
    elif eng.results:
        eng.write_manifest()


def _render(eng: RecoveryEngine):
    def r():
        show_table("Recovery results", ["Status", "Inode", "Original path", "Size", "SHA-256", "Notes"],
                   [[x.status, x.inode, x.original_path, x.size, x.sha256[:16], "; ".join(x.notes)[:90]] for x in eng.results])
        console.print(f"Summary: {eng.summary()}  Manifest: {eng.out / 'recovery_manifest.json'}")
    return r


def _run_deleted(ctx, image, case, evidence, partition, output, flt: RecoveryFilter, op: str, resume: bool = True) -> None:
    a = get_app(ctx)
    t0 = time.monotonic()
    with open_target(a, image, case, evidence, partition, need_fs=True, op=op, verify=a.settings.final_verification) as t:
        out = out_dir(a, output, t, "recovered")
        amap = get_alloc_map(a, t.session)
        done: set[str] = set()
        if t.ev and resume:
            done = {r["inode"] for r in a.repo.query("SELECT inode FROM recovered_files WHERE evidence_pk=? AND partition_idx=? AND method='deleted-metadata' AND status IN ('complete','incomplete')", [t.ev.pk, t.part.index])}
        eng = RecoveryEngine(t.session, out, a.settings.chunk_size, a.settings.min_free_space_bytes, a.settings.max_file_size)
        cand = (e for e in t.session.iter_entries(include_allocated=False, alloc_map=amap) if e.inode not in done)
        with a.progress("Recovering deleted files", None, bytes_mode=False) as adv:
            eng.recover_deleted(flt, cand, amap, on_progress=lambda: adv(1))
        _store(a, t, eng, t.part.index)
        failed = [r for r in eng.results if r.status in ("failed", "incomplete", "suspect_zero_filled")]
        t.log(op, "warning" if failed else "ok", dict(ext=sorted(flt.extensions or []), min_size=flt.min_size, output=str(out)), "; ".join(f"{r.original_path}: {r.status} {'; '.join(r.notes)}" for r in failed)[:4000], t0)
        emit(a, dict(output=str(out), summary=eng.summary(), results=[r.__dict__ for r in eng.results], skipped_already_recovered=len(done)), _render(eng))


@app.command("deleted")
@handle_errors
def deleted(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
            ext: Annotated[Optional[str], typer.Option(help="Only these extensions (comma separated)")] = None, min_size: Annotated[int, typer.Option()] = 0,
            max_size: Annotated[Optional[int], typer.Option()] = None, include_unrecoverable: Annotated[bool, typer.Option("--include-unrecoverable", help="Also try entries judged overwritten/unavailable")] = False,
            path_prefix: Annotated[Optional[str], typer.Option(help="Only entries below this path")] = None) -> None:
    """Recover deleted files through filesystem metadata into a separate output directory, with hashes and a manifest."""
    _run_deleted(ctx, image, case, evidence, partition, output, RecoveryFilter(parse_ext_list(ext), min_size, max_size, include_unrecoverable, path_prefix), "recover deleted")


@app.command("by-extension")
@handle_errors
def by_extension(ctx: typer.Context, ext: Annotated[str, typer.Argument(help="Comma separated extensions, e.g. docx,pdf,jpg")], image: ImageOpt = None, case: CaseOpt = None,
                 evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None, min_size: Annotated[int, typer.Option()] = 0,
                 max_size: Annotated[Optional[int], typer.Option()] = None) -> None:
    """Recover deleted files filtered by extension (and optional size)."""
    _run_deleted(ctx, image, case, evidence, partition, output, RecoveryFilter(parse_ext_list(ext), min_size, max_size), "recover by-extension")


@app.command("inode")
@handle_errors
def inode(ctx: typer.Context, inode: Annotated[str, typer.Option("--inode", help="Inode / MFT address ('N' or 'N-type-id' for an NTFS stream)")], image: ImageOpt = None, case: CaseOpt = None,
          evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None) -> None:
    """Extract content by inode/MFT address, independent of directory entries."""
    a = get_app(ctx)
    t0 = time.monotonic()
    with open_target(a, image, case, evidence, partition, need_fs=True, op="recover inode", verify=a.settings.final_verification) as t:
        eng = RecoveryEngine(t.session, out_dir(a, output, t, "recovered"), a.settings.chunk_size, a.settings.min_free_space_bytes, a.settings.max_file_size)
        eng.recover_inode(inode)
        _store(a, t, eng, t.part.index)
        t.log("recover inode", "ok" if eng.results[0].status == "complete" else "warning", dict(inode=inode), "; ".join(eng.results[0].notes), t0)
        emit(a, dict(summary=eng.summary(), results=[r.__dict__ for r in eng.results]), _render(eng))


@app.command("carve")
@handle_errors
def carve(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, output: OutputOpt = None,
          types: Annotated[Optional[str], typer.Option(help=f"Comma separated types (default all): {','.join(sorted(set(CARVABLE) | set(CARVE_TYPE_ALIASES)))}")] = None,
          whole_image: Annotated[bool, typer.Option("--whole-image", help="Carve the entire image instead of only unallocated space")] = False,
          max_size: Annotated[Optional[int], typer.Option(help="Maximum carved size in bytes")] = None, chunk_size: Annotated[Optional[int], typer.Option(help="Read chunk in bytes")] = None,
          sector_size: Annotated[Optional[int], typer.Option(help="Override sector size for alignment")] = None,
          unaligned: Annotated[bool, typer.Option("--unaligned", help="Accept headers at any byte offset (many more false positives)")] = False,
          include_nested: Annotated[bool, typer.Option("--include-nested", help="Also carve objects embedded inside other carved files")] = False,
          resume: Annotated[bool, typer.Option("--resume/--no-resume")] = True) -> None:
    """Carve files from unallocated space (or the whole image) by signature, with boundary detection and confidence reporting."""
    a = get_app(ctx)
    t0 = time.monotonic()
    use_fs = not whole_image
    with open_target(a, image, case, evidence, partition if use_fs else None, need_partition=use_fs, op="recover carve", verify=a.settings.final_verification) as t:
        h = t.handle
        if sector_size:
            h.info.sector_size = sector_size
        extents, scope = None, "whole image"
        if use_fs:
            from ..core.filesystem_engine import FilesystemSession
            try:
                s = FilesystemSession(h, t.part)
                extents = unallocated_byte_extents(s)
                scope = f"unallocated space of partition {t.part.index} ({t.part.filesystem}): {len(extents)} extents, {human_size(sum(n for _, n in extents))}"
            except Exception as e:
                extents = [(t.part.byte_offset, t.part.size_bytes)]
                scope = f"entire partition {t.part.index} (allocation map unavailable: {e})"
                note(a, scope, "yellow")
        out = out_dir(a, output, t, "carved")
        out.mkdir(parents=True, exist_ok=True)
        c = Carver(h, chunk_size or a.settings.chunk_size, max_size or a.settings.max_carve_size, parse_ext_list(types), not unaligned, include_nested=include_nested)
        task = f"carve:{t.part.index if t.part else 'all'}"
        resume_from = 0
        if t.ev and resume:
            cp = a.repo.load_checkpoint(t.ev.pk, task)
            if cp and not cp.get("_completed"):
                resume_from = cp.get("offset", 0)
                note(a, f"Resuming carve from offset {resume_from}", "cyan")
        seen: dict[str, str] = {}
        hits = []
        total = sum(n for _, n in (extents or [(0, h.size)]))
        with a.progress("Carving", total) as adv:
            ck = (lambda off: a.repo.save_checkpoint(t.ev.pk, task, dict(offset=off))) if t.ev else None
            for hit in c.scan(extents, adv, resume_from, ck):
                c.extract(hit, out, seen, a.settings.min_free_space_bytes)
                hits.append(hit)
        if t.ev:
            a.repo.save_checkpoint(t.ev.pk, task, dict(offset=h.size, hits=len(hits)), completed=True)
            a.repo.insert_many("recovered_files", [dict(evidence_pk=t.ev.pk, partition_idx=t.part.index if t.part else None, method="carve", original_path="", inode="", output_path=x.output,
                               size=x.size, sha256=x.sha256, md5=x.md5, sha1=x.sha1, status="complete" if x.complete else "incomplete", confidence=x.confidence, signature=x.key, byte_offset=x.offset,
                               notes="; ".join(x.notes + ([f"duplicate of {x.duplicate_of}"] if x.duplicate_of else [])), recovered_utc=utc_now()) for x in hits])
        import json
        manifest = out / "carve_manifest.json"
        manifest.write_text(json.dumps([x.asdict() for x in hits], indent=2, default=str))
        t.log("recover carve", "warning" if c.errors else "ok", dict(types=types, scope=scope), "; ".join(c.errors[:20]), t0)

        def r():
            show_table(f"Carved {len(hits)} candidate(s) from {scope}", ["Type", "Offset", "Sector", "Size", "Confidence", "Complete", "SHA-256", "Notes"],
                       [[x.key, x.offset, x.offset // h.sector_size, x.size, x.confidence, x.complete, x.sha256[:16], "; ".join(x.notes)[:80]] for x in hits])
            console.print(f"Output: {out}  Manifest: {manifest}")
            console.print("[yellow]Carving limitations:[/] 'complete' means a structural end marker was found, not that the file is intact; fragmented files may be truncated or contain foreign data.")
        emit(a, dict(scope=scope, output=str(out), hits=[x.asdict() for x in hits], errors=c.errors), r)


@app.command("report")
@handle_errors
def report(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], evidence: EvidenceOpt = None) -> None:
    """Summarize recovered files stored in the case database."""
    a = get_app(ctx)
    ev = a.repo.list_evidence(case)
    rows = [dict(r) for r in a.repo.query("SELECT r.* FROM recovered_files r JOIN evidence e ON e.id=r.evidence_pk WHERE e.case_id=? AND (?1 IS NULL OR e.evidence_id=?1) ORDER BY r.id" if False else
                                          "SELECT r.* FROM recovered_files r JOIN evidence e ON e.id=r.evidence_pk WHERE e.case_id=? ORDER BY r.id", [case])]
    summ: dict = {}
    for r in rows:
        summ[(r["method"], r["status"])] = summ.get((r["method"], r["status"]), 0) + 1
    emit(a, dict(summary={f"{k[0]}:{k[1]}": v for k, v in summ.items()}, files=rows),
         lambda: (show_table("Recovery summary", ["Method", "Status", "Files"], [[k[0], k[1], v] for k, v in summ.items()]),
                  show_table("Recovered files", ["Method", "Status", "Original path / offset", "Size", "SHA-256"], [[r["method"], r["status"], r["original_path"] or r["byte_offset"], r["size"], (r["sha256"] or "")[:16]] for r in rows])))
