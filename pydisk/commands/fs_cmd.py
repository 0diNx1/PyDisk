"""pydisk fs ..."""
from __future__ import annotations

from collections import Counter
from typing import Annotated, Optional

import typer
from rich.tree import Tree

from ..core import signature_engine as sigeng
from ..core.filesystem_engine import FsEntry
from ..search import filename_search
from ..utils.formatting import human_size
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_alloc_map, get_app, handle_errors, note, open_target, parse_ext_list, show_table)

app = typer.Typer(help="Filesystem forensics: traversal, listing, search, metadata, deleted entries.", no_args_is_help=True)
PathOpt = Annotated[str, typer.Option("--path", help="Directory path inside the filesystem")]


def _row(e: FsEntry) -> list:
    flags = "".join(c for c, on in (("D", e.deleted), ("H", e.is_hidden), ("S", e.is_system), ("A", e.is_ads)) if on)
    return [e.inode, e.entry_type, "alloc" if e.allocated else "unalloc", flags, e.size, e.mtime or "", e.path]


COLS = ["Inode", "Type", "Status", "Flags", "Size", "Modified (basis: see --json)", "Path"]


@app.command("tree")
@handle_errors
def tree(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, path: PathOpt = "/",
         deleted: Annotated[bool, typer.Option("--deleted/--no-deleted", help="Include deleted entries (shown in red)")] = True,
         max_entries: Annotated[int, typer.Option(help="Stop after this many entries")] = 5000) -> None:
    """Directory tree (lazy traversal)."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs tree") as t:
        root = Tree(f"[bold]{path}[/]  ({t.part.filesystem}, partition {t.part.index})")
        nodes = {path.rstrip("/"): root}
        n = 0
        flat = []
        for e in t.session.iter_entries(path, include_deleted=deleted, deep_attrs=False):
            if e.is_ads:
                continue
            n += 1
            flat.append(e.path)
            if n > max_entries:
                note(a, f"Truncated at {max_entries} entries (use --max-entries)", "yellow")
                break
            parent = e.path.rsplit("/", 1)[0] if "/" in e.path.strip("/") else path.rstrip("/")
            p_ = nodes.get(parent, root)
            label = f"[red]{e.name} (deleted)[/]" if e.deleted else (f"[blue]{e.name}/[/]" if e.entry_type == "dir" else f"{e.name} [dim]{human_size(e.size)}[/]")
            nodes[e.path] = p_.add(label)
        emit(a, dict(path=path, entries=flat), lambda: console.print(root))


@app.command("list")
@handle_errors
def list_(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, path: PathOpt = "/",
          recursive: Annotated[bool, typer.Option("--recursive", "-r")] = False, deleted_only: Annotated[bool, typer.Option("--deleted-only")] = False,
          no_deleted: Annotated[bool, typer.Option("--no-deleted")] = False, limit: Annotated[int, typer.Option()] = 2000) -> None:
    """List files/directories with inode, allocation status, flags (D=deleted H=hidden S=system A=ADS), size and times."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs list") as t:
        ents = []
        for e in t.session.iter_entries(path, recurse=recursive, include_allocated=not deleted_only, include_deleted=not no_deleted):
            ents.append(e)
            if len(ents) >= limit:
                note(a, f"Output limited to {limit} entries (--limit)", "yellow")
                break
        emit(a, [e.asdict() for e in ents], lambda: (show_table(f"{path} ({t.part.filesystem})", COLS, [_row(e) for e in ents], f"timestamp basis: {t.session.tz_basis}"),
                                                     [note(a, f"parse warning: {x}", "yellow") for x in t.session.errors[:5]]))


@app.command("search")
@handle_errors
def search(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
           term: Annotated[Optional[str], typer.Option("--term", help="Substring of the file name/path (case-insensitive)")] = None,
           regex: Annotated[Optional[str], typer.Option("--regex", help="Regular expression on the path")] = None, ext: Annotated[Optional[str], typer.Option(help="Comma-separated extensions")] = None,
           deleted_only: Annotated[bool, typer.Option("--deleted-only")] = False, limit: Annotated[int, typer.Option()] = 1000) -> None:
    """Search filenames and paths (including deleted entries)."""
    a = get_app(ctx)
    if not (term or regex or ext):
        raise typer.BadParameter("give --term, --regex or --ext")
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs search") as t:
        hits = []
        for e in filename_search.search_entries(t.session.iter_entries(deep_attrs=False), term, regex, parse_ext_list(ext), True, deleted_only):
            hits.append(e)
            if len(hits) >= limit:
                break
        emit(a, [e.asdict() for e in hits], lambda: show_table(f"{len(hits)} match(es)", COLS, [_row(e) for e in hits]))


@app.command("metadata")
@handle_errors
def metadata(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
             inode: Annotated[Optional[str], typer.Option(help="Inode / MFT address ('N' or 'N-type-id')")] = None,
             fs_path: Annotated[Optional[str], typer.Option("--fs-path", help="Path inside the filesystem")] = None) -> None:
    """Detailed metadata of one inode/MFT entry: times, mode, attributes (NTFS), ADS and data runs."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs metadata") as t:
        if fs_path:
            inode = str(t.session.open_path(fs_path).info.meta.addr)
        if inode is None:
            raise typer.BadParameter("give --inode or --fs-path")
        d = t.session.stat(inode)
        emit(a, d, lambda: (show_table(f"Inode {inode}", ["Field", "Value"], [[k, v] for k, v in d.items() if k != "attributes"]),
                            show_table("Attributes / streams", ["Type", "ID", "Name", "Size", "Resident", "Runs (block,len)"], [[x["type"], x["id"], x["name"], x["size"], x["resident"], x["runs"][:6]] for x in d["attributes"]])))


@app.command("deleted")
@handle_errors
def deleted(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
            ext: Annotated[Optional[str], typer.Option(help="Comma-separated extensions")] = None, min_size: Annotated[int, typer.Option()] = 0,
            show_all: Annotated[bool, typer.Option("--all", help="Include system ($MFT, ...) entries and directories")] = False,
            orphans: Annotated[bool, typer.Option("--orphans/--no-orphans", help="EXT: also scan inode tables for freed inodes without directory entries")] = True) -> None:
    """Find deleted entries, assess recoverability (are the clusters still unallocated?) and show original paths and metadata."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs deleted") as t:
        amap = get_alloc_map(a, t.session)
        exts = parse_ext_list(ext)
        out = []
        for e in t.session.iter_entries(include_allocated=False, alloc_map=amap):
            if not show_all and (e.path.startswith("/$") or e.entry_type == "dir"):
                continue
            if e.size < min_size or (exts and (e.name.rsplit(".", 1)[-1].lower() if "." in e.name else "") not in exts):
                continue
            out.append(e)
        orphan_rows = []
        if orphans and t.session.family == "ext":
            from ..analyzers.ext import orphan_deleted_inodes
            known = {e.inode for e in out}
            orphan_rows = [o for o in orphan_deleted_inodes(t.handle, t.part) if str(o["inode"]) not in known]

        def r():
            show_table(f"Deleted entries - partition {t.part.index} ({t.part.filesystem})", ["Inode", "Original path", "Size", "Modified", "Created", "Recoverability", "Note"],
                       [[e.inode, e.path, e.size, e.mtime or "", e.crtime or "", e.recoverability,
                         (f"{e.extra.get('clusters_reallocated')}/{e.extra.get('clusters_total')} clusters reused" if e.extra.get("clusters_total") else e.extra.get("note", ""))] for e in out],
                       f"timestamp basis: {t.session.tz_basis}. 'intact_unallocated' = clusters not reallocated; content integrity cannot be proven without a reference hash.")
            if orphan_rows:
                show_table("Freed ext inodes without directory entries (orphans)", ["Inode", "Size", "Deleted (dtime)", "Modified", "Recoverability"],
                           [[o["inode"], o["size"], o["deleted"], o["modified"], o["recoverability"]] for o in orphan_rows])
                note(a, "Orphan inodes can be recovered with: pydisk recover inode --inode N", "cyan")
        emit(a, dict(deleted=[e.asdict() for e in out], orphan_inodes=orphan_rows, errors=t.session.errors[:50]), r)


@app.command("stats")
@handle_errors
def stats(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None) -> None:
    """Counts of files, directories, deleted, hidden, system, ADS, total bytes and top extensions."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs stats") as t:
        c: Counter = Counter()
        exts: Counter = Counter()
        total = 0
        for e in t.session.iter_entries(deep_attrs=True):
            c["entries"] += 1
            c[e.entry_type] += 1
            c["deleted"] += e.deleted
            c["hidden"] += bool(e.is_hidden)
            c["system"] += bool(e.is_system)
            c["alternate_data_streams"] += e.is_ads
            if e.entry_type == "file" and not e.deleted:
                total += e.size
                exts[e.name.rsplit(".", 1)[-1].lower() if "." in e.name else "(none)"] += 1
        d = dict(counts=dict(c), allocated_file_bytes=total, top_extensions=exts.most_common(15), volume=t.session.volume_info(), parse_errors=len(t.session.errors), tz_basis=t.session.tz_basis)
        emit(a, d, lambda: (show_table("Filesystem statistics", ["Metric", "Value"], [[k, v] for k, v in c.items()] + [["allocated file bytes", human_size(total)], ["parse errors", len(t.session.errors)]]),
                            show_table("Top extensions", ["Extension", "Files"], exts.most_common(15))))


@app.command("mismatch")
@handle_errors
def mismatch(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
             include_deleted: Annotated[bool, typer.Option("--include-deleted")] = True) -> None:
    """Find files whose extension disagrees with their content signature (reads only the first 64 KiB of each file)."""
    a = get_app(ctx)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="fs mismatch") as t:
        hits = []
        for e in t.session.iter_entries(include_deleted=include_deleted, deep_attrs=False):
            if e.entry_type != "file" or e.size < 16 or e.path.startswith("/$") or e.is_ads:
                continue
            try:
                f, at, aid = t.session.open_inode(e.inode)
                head = t.session.read(f, 0, 65536 if e.size > 65536 else e.size, at, aid)
            except Exception:
                continue
            sig = sigeng.identify(head)
            bad, why = sigeng.check_mismatch(e.name, sig, head)
            if bad:
                hits.append(dict(path=e.path, inode=e.inode, deleted=e.deleted, size=e.size, signature=sig.name if sig else None, reason=why))
        emit(a, hits, lambda: show_table(f"{len(hits)} extension/signature mismatch(es)", ["Path", "Deleted", "Detected", "Reason"], [[h["path"], h["deleted"], h["signature"], h["reason"]] for h in hits]))
