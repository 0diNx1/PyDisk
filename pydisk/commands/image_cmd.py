"""pydisk image ..."""
from __future__ import annotations

import time
from typing import Annotated, Optional

import typer

from ..analyzers import ext as ext_an, fat as fat_an, ntfs as ntfs_an
from ..core.filesystem_engine import FilesystemSession
from ..core.sector_reader import SectorReader
from ..exceptions import PyDiskError
from ..utils.formatting import human_size
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_alloc_map, get_app, handle_errors, note, open_target, show_table, usable_partitions)

app = typer.Typer(help="Identify and analyze disk images: format, partitions, filesystems.", no_args_is_help=True)


def _part_rows(t) -> list[dict]:
    return [dict(partition=p.index, scheme=p.scheme, start_sector=p.start_sector, end_sector=p.end_sector, sectors=p.sector_count, size=human_size(p.size_bytes),
                 size_bytes=p.size_bytes, byte_offset=p.byte_offset, type=p.type_desc or p.type_code, name=p.name, filesystem=p.filesystem, label=p.fs.label if p.fs else "",
                 kind=p.kind, bootable=p.bootable, warnings=p.warnings) for p in t.table.partitions]


@app.command("info")
@handle_errors
def info(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None) -> None:
    """Image format, size, sector size, acquisition metadata and partition scheme summary."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, op="image info") as t:
        i = t.handle.info
        d = dict(path=i.path, format=i.format, segments=i.segments, container_size=i.container_size, media_size=i.media_size, sector_size=i.sector_size, sectors=i.media_size // i.sector_size,
                 backend=i.backend, stored_hashes=i.stored_hashes, acquisition=i.acquisition, notes=i.notes, partition_scheme=t.table.scheme, disk_guid=t.table.disk_guid,
                 mbr_signature=t.table.mbr_signature, protective_mbr=t.table.protective_mbr, partition_table_warnings=t.table.warnings)
        emit(a, d, lambda: show_table("Image information", ["Field", "Value"], [[k, v] for k, v in d.items()]))


@app.command("partitions")
@handle_errors
def partitions(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None) -> None:
    """Partition table with boundaries, sizes and detected filesystems (all values come from the evidence)."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, op="image partitions") as t:
        rows = _part_rows(t)

        def r():
            show_table(f"Partition table: {t.table.scheme.upper()} (sector size {t.table.sector_size})",
                       ["Partition", "Start Sector", "End Sector", "Size", "Filesystem", "Type", "Label/Name"],
                       [[x["partition"], x["start_sector"], x["end_sector"], x["size"], x["filesystem"], x["type"], x["label"] or x["name"]] for x in rows])
            for w in t.table.warnings + [f"partition {x['partition']}: {w}" for x in rows for w in x["warnings"]]:
                console.print(f"[yellow]warning:[/] {w}")
        emit(a, dict(scheme=t.table.scheme, sector_size=t.table.sector_size, partitions=rows, warnings=t.table.warnings), r)


def _health(t, p) -> list[dict]:
    fam = p.filesystem
    try:
        if fam == "NTFS":
            return ntfs_an.boot_health(t.handle, p)
        if fam.startswith("FAT"):
            return fat_an.boot_health(t.handle, p)
        if fam.startswith("EXT"):
            return ext_an.boot_health(t.handle, p)
    except Exception as e:
        return [dict(severity="error", check="health_check_failed", detail=f"{type(e).__name__}: {e}")]
    return []


@app.command("filesystem")
@handle_errors
def filesystem(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None) -> None:
    """Filesystem volume metadata, boot sector fields and structural health for one partition."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_partition=True, op="image filesystem") as t:
        p = t.part
        d = dict(partition=p.index, filesystem=p.filesystem, label=p.fs.label, details=p.fs.details, tsk_supported=p.fs.tsk_supported, health=_health(t, p), warnings=p.warnings)
        if p.fs.tsk_supported:
            try:
                s = FilesystemSession(t.handle, p)
                d["volume"] = s.volume_info()
            except PyDiskError as e:
                d["volume_error"] = str(e)
        emit(a, d, lambda: (show_table(f"Partition {p.index}: {p.filesystem} {p.fs.label}", ["Field", "Value"], [[k, v] for k, v in {**p.fs.details, **d.get("volume", {})}.items()]),
                            show_table("Structural health", ["Severity", "Check", "Detail"], [[h["severity"], h["check"], h["detail"]] for h in d["health"]] or [["ok", "all checks", "no structural problems detected"]])))


@app.command("analyze")
@handle_errors
def analyze(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None,
            investigator: Annotated[Optional[str], typer.Option(help="Examiner (used if the case is auto-created)")] = None,
            verify_after: Annotated[str, typer.Option("--verify-after", help="Final integrity check: full (re-hash), stat, none")] = "full",
            inventory: Annotated[bool, typer.Option("--inventory/--no-inventory", help="Store the complete file inventory (incl. deleted entries) in the case DB")] = True,
            force: Annotated[bool, typer.Option("--force", help="Re-run partitions already analyzed")] = False) -> None:
    """Full image analysis: hash, partitions, filesystems, health checks and file inventory stored in the case database."""
    a = get_app(ctx)
    if not case:
        raise typer.BadParameter("--case is required (results are stored in the case database)")
    t0 = time.monotonic()
    with open_target(a, image, case, evidence, op="image analyze", verify=verify_after, investigator=investigator) as t:
        ev = t.ev
        result: dict = dict(evidence=ev.evidence_id, image=str(t.image_path), format=t.handle.info.format, scheme=t.table.scheme, partitions=[], warnings=list(t.table.warnings))
        for p in t.table.usable():
            entry = dict(partition=p.index, filesystem=p.filesystem, start_sector=p.start_sector, size=human_size(p.size_bytes), health=_health(t, p), inventory=None, errors=[])
            result["partitions"].append(entry)
            if not (p.fs and p.fs.tsk_supported and inventory):
                entry["note"] = "filesystem not supported by backend or inventory disabled" if p.fs and p.fs.type != "unknown" else "no recognizable filesystem"
                continue
            task = f"analyze:p{p.index}"
            cp = a.repo.load_checkpoint(ev.pk, task)
            if cp and cp.get("_completed") and not force:
                entry["note"] = f"already analyzed ({cp.get('entries')} entries); use --force to redo"
                continue
            try:
                s = FilesystemSession(t.handle, p)
                amap = get_alloc_map(a, s)
                a.repo.delete_where("filesystem_entries", "evidence_pk=? AND partition_idx=?", [ev.pk, p.index])
                a.repo.save_checkpoint(ev.pk, task, dict(started=True, entries=0))
                n = deleted = 0
                batch: list[dict] = []
                with a.progress(f"Inventory partition {p.index} ({p.filesystem})", None, bytes_mode=False) as adv:
                    for e in s.iter_entries(alloc_map=amap):
                        batch.append(e.db_row(ev.pk, p.index)); n += 1; deleted += e.deleted
                        if len(batch) >= 5000:
                            a.repo.insert_many("filesystem_entries", batch); batch = []
                            a.repo.save_checkpoint(ev.pk, task, dict(entries=n))
                        adv(1)
                a.repo.insert_many("filesystem_entries", batch)
                a.repo.save_checkpoint(ev.pk, task, dict(entries=n, deleted=deleted, errors=len(s.errors)), completed=True)
                entry["inventory"] = dict(entries=n, deleted=deleted, parse_errors=len(s.errors), allocation_map=bool(amap))
                entry["errors"] = s.errors[:20]
                if s.family == "ntfs":
                    entry["mft"] = ntfs_an.mft_summary(s)
                if s.family == "ext":
                    entry["journal"] = ext_an.journal_summary(s)
            except PyDiskError as e:
                entry["errors"].append(str(e))
                note(a, f"Partition {p.index}: {e}", "yellow")
        msgs = [f"p{x['partition']}: {e}" for x in result["partitions"] for e in x["errors"]] + [f"p{x['partition']} health: {h['detail']}" for x in result["partitions"] for h in x["health"]]
        t.log("image analyze", "warning" if msgs or result["warnings"] else "ok", dict(verify_after=verify_after, inventory=inventory), "; ".join(msgs + result["warnings"])[:4000], t0)
        a.repo.add_custody(t.case_id, ev.pk, "analysis_image_analyze", "pydisk", f"partitions={len(result['partitions'])}")

        def r():
            show_table(f"Image analysis - {ev.evidence_id} ({t.handle.info.format}, {human_size(t.handle.size)})", ["Partition", "Filesystem", "Start", "Size", "Entries", "Deleted", "Issues"],
                       [[x["partition"], x["filesystem"], x["start_sector"], x["size"], (x["inventory"] or {}).get("entries", x.get("note", "-")), (x["inventory"] or {}).get("deleted", "-"),
                         len(x["health"]) + len(x["errors"])] for x in result["partitions"]])
            for x in result["partitions"]:
                for h in x["health"]:
                    console.print(f"[yellow]p{x['partition']} {h['severity']}:[/] {h['detail']}")
        emit(a, result, r)


@app.command("hexdump")
@handle_errors
def hexdump(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None,
            offset: Annotated[int, typer.Option(help="Byte offset (decimal or 0x hex via shell arithmetic)")] = 0,
            sector: Annotated[Optional[int], typer.Option(help="Sector (LBA) instead of --offset")] = None,
            length: Annotated[int, typer.Option(help="Bytes to show")] = 512) -> None:
    """Hex + ASCII preview of raw image bytes with sector/offset identification (read-only)."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, op="image hexdump") as t:
        r = SectorReader(t.handle, a.settings.chunk_size)
        off = sector * t.handle.sector_size if sector is not None else offset
        lba, rem = r.sector_of(off)
        txt = r.hex_preview(off, min(length, 1 << 20))
        emit(a, dict(offset=off, sector=lba, offset_in_sector=rem, hexdump=txt.splitlines()), lambda: (console.print(f"offset {off} (0x{off:x}) = sector {lba} + {rem}"), console.print(txt, markup=False, highlight=False)))


@app.command("strings")
@handle_errors
def strings(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
            start: Annotated[int, typer.Option(help="Start byte offset (absolute)")] = 0, end: Annotated[Optional[int], typer.Option(help="End byte offset")] = None,
            unallocated: Annotated[bool, typer.Option("--unallocated", help="Only strings from unallocated space of --partition")] = False,
            min_len: Annotated[int, typer.Option(help="Minimum string length")] = 6, encoding: Annotated[str, typer.Option(help="ascii, utf-16le or both")] = "both",
            grep: Annotated[Optional[str], typer.Option(help="Only strings containing this text (case-insensitive)")] = None, limit: Annotated[int, typer.Option()] = 1000) -> None:
    """Extract ASCII / UTF-16LE strings from raw image bytes (streamed) with absolute byte offsets and sector numbers."""
    from ..analyzers.unallocated_analyzer import unallocated_byte_extents
    from ..search.string_search import strings_raw
    a = get_app(ctx)
    encs = ("ascii", "utf-16le") if encoding == "both" else (encoding,)
    if any(e not in ("ascii", "utf-16le") for e in encs):
        raise typer.BadParameter("encoding must be ascii, utf-16le or both")
    with open_target(a, image, case, evidence, partition, need_fs=unallocated, op="image strings") as t:
        rdr = SectorReader(t.handle, a.settings.chunk_size)
        regions = unallocated_byte_extents(t.session) if unallocated else [(start, (end or t.handle.size) - start)]
        out = []
        for st, ln in regions:
            for h in strings_raw(rdr, st, st + ln, min_len, encs, grep, limit - len(out)):
                out.append(dict(offset=h.offset, sector=h.offset // t.handle.sector_size, encoding=h.encoding, text=h.text))
            if len(out) >= limit:
                break
        emit(a, out, lambda: show_table(f"{len(out)} string(s)", ["Offset", "Sector", "Enc", "Text"], [[x["offset"], x["sector"], x["encoding"], x["text"][:110]] for x in out]))
