"""pydisk file ..."""
from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Iterator, Optional

import typer

from ..analyzers.elf_analyzer import analyze_elf
from ..analyzers.pe_analyzer import analyze_pe
from ..core import hash_engine, metadata_engine
from ..core import signature_engine as sigeng
from ..exceptions import ValidationError
from ..utils.formatting import human_size, utc_now
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_app, handle_errors, note, open_target, show_table)

app = typer.Typer(help="Analyze individual files (host files or files inside an image): hashes, signature, entropy, PE, ELF.", no_args_is_help=True)
FileOpt = Annotated[Optional[Path], typer.Option("--file", "-f", help="File on the examiner host")]
FsPathOpt = Annotated[Optional[str], typer.Option("--fs-path", help="Path inside the evidence filesystem (with --image)")]
InodeOpt = Annotated[Optional[str], typer.Option("--inode", help="Inode/MFT address inside the evidence filesystem (with --image)")]


@contextmanager
def source(ctx, file, image, case, evidence, partition, fs_path, inode) -> Iterator[tuple]:
    """Yield (read(off,len), size, name, mtime_info) for a host file or an evidence file."""
    a = get_app(ctx)
    if file:
        if not file.is_file():
            raise ValidationError(f"File not found: {file}")
        fd = os.open(file, os.O_RDONLY)
        try:
            st = os.fstat(fd)
            yield (lambda o, n: os.pread(fd, n, o)), st.st_size, file.name, dict(source="host")
        finally:
            os.close(fd)
        return
    if not (fs_path or inode):
        raise ValidationError("Give --file, or --image with --fs-path/--inode")
    with open_target(a, image, case, evidence, partition, need_fs=True, op="file analysis") as t:
        s = t.session
        if fs_path:
            f, at, aid = s.open_path(fs_path), None, None
            name = fs_path.rsplit("/", 1)[-1]
        else:
            f, at, aid = s.open_inode(inode)
            name = f"inode_{inode}"
        size = s.file_size(f, at, aid)
        yield (lambda o, n: s.read(f, o, n, at, aid)), size, name, dict(source="evidence", path=fs_path, inode=inode)


def _load(read, size: int, limit: int) -> bytes:
    if size > limit:
        raise ValidationError(f"File is {human_size(size)}, above --max-size {human_size(limit)}")
    return read(0, size)


@app.command("info")
@handle_errors
def info(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None,
         inode: InodeOpt = None) -> None:
    """Hashes, MIME, signature, extension mismatch, entropy, embedded objects and explainable suspicion score."""
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        with a.progress("Analyzing", size) as adv:
            fa = metadata_engine.analyze(lambda o, n: (adv(n), read(o, n))[1], size, name, a.settings.chunk_size, context_path=fs_path or str(file or ""))
        d = dict(name=name, **meta, size=size, sha256=fa.sha256, sha1=fa.sha1, md5=fa.md5, mime=fa.mime, description=fa.magic_description, signature=fa.signature, category=fa.category,
                 extension=fa.extension, extension_mismatch=fa.extension_mismatch, mismatch_reason=fa.mismatch_reason, entropy=fa.entropy, embedded=fa.embedded,
                 suspicion_score=fa.score, suspicion_level=fa.level, indicators=fa.indicators, details=fa.details, errors=fa.errors)
        emit(a, d, lambda: (show_table(f"File {name}", ["Field", "Value"], [[k, v] for k, v in d.items() if k not in ("indicators", "details", "embedded", "errors")]),
                            show_table(f"Suspicion indicators (score {fa.score}, level {fa.level})", ["Indicator", "Points", "Explanation"], [[i["name"], i["points"], i["explanation"]] for i in fa.indicators]) if fa.indicators else None,
                            note(a, "Score is a triage aid built from explainable indicators; it is not a malware verdict.")))


@app.command("hash")
@handle_errors
def hash_(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None) -> None:
    """SHA-256, SHA-1 and MD5 of a file (streamed)."""
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        d = hash_engine.hash_reader(read, size, hash_engine.ALGOS, a.settings.chunk_size)
        emit(a, dict(name=name, size=size, **d), lambda: show_table(f"Hashes of {name} ({human_size(size)})", ["Algorithm", "Digest"], list(d.items())))


@app.command("signature")
@handle_errors
def signature(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None) -> None:
    """Identify the file type from content and report extension mismatch."""
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        head = read(0, min(size, 65536))
        sig = sigeng.identify(head)
        bad, why = sigeng.check_mismatch(name, sig, head)
        d = dict(name=name, signature=sig.name if sig else None, family=sig.family if sig else None, mime=sig.mime if sig else None, extension=sigeng.extension_of(name), mismatch=bad, reason=why, head_hex=head[:16].hex())
        emit(a, d, lambda: show_table("Signature analysis", ["Field", "Value"], [[k, v] for k, v in d.items()]))


@app.command("entropy")
@handle_errors
def entropy(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None,
            block: Annotated[int, typer.Option(help="Block size for the entropy profile (bytes)")] = 65536) -> None:
    """Shannon entropy (0-8 bits/byte) overall and per block (high blocks indicate compression/encryption)."""
    a = get_app(ctx)
    from collections import Counter
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        tot = [0] * 256
        prof = []
        pos = 0
        while pos < size:
            b = read(pos, min(block, size - pos))
            if not b:
                break
            c = Counter(b)
            cnt = [c.get(i, 0) for i in range(256)]
            for i in range(256):
                tot[i] += cnt[i]
            prof.append((pos, round(metadata_engine.shannon(cnt, len(b)), 3)))
            pos += len(b)
        overall = round(metadata_engine.shannon(tot, pos), 4)
        interp = "likely encrypted/compressed" if overall > 7.5 else "possibly packed/compressed" if overall > 7.0 else "typical of structured/text data" if overall < 6.5 else "mixed content"
        d = dict(name=name, size=size, entropy=overall, interpretation=interp, blocks=[dict(offset=o, entropy=e) for o, e in prof[:5000]])
        emit(a, d, lambda: (console.print(f"{name}: entropy {overall}/8 - {interp}"), show_table("High-entropy blocks (>7.5)", ["Offset", "Entropy"], [[o, e] for o, e in prof if e > 7.5][:50])))


@app.command("strings")
@handle_errors
def strings(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None,
            min_len: Annotated[int, typer.Option(help="Minimum length")] = 6, grep: Annotated[Optional[str], typer.Option(help="Only strings containing this text")] = None,
            limit: Annotated[int, typer.Option()] = 1000) -> None:
    """ASCII and UTF-16LE strings from a file with in-file offsets."""
    from ..search.string_search import strings_from_reader
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        out = [dict(offset=h.offset, encoding=h.encoding, text=h.text) for h in strings_from_reader(read, size, min_len, needle=grep, max_results=limit)]
        emit(a, out, lambda: show_table(f"{len(out)} string(s) in {name}", ["Offset", "Enc", "Text"], [[x["offset"], x["encoding"], x["text"][:110]] for x in out]))


@app.command("pe")
@handle_errors
def pe(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None,
       max_size: Annotated[int, typer.Option(help="Maximum file size to load")] = 256 << 20) -> None:
    """PE analysis: headers, sections, imports, exports, compile timestamp, entry point, signature, overlay, suspicious traits."""
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        try:
            r = analyze_pe(_load(read, size, max_size))
        except ValueError as e:
            raise ValidationError(str(e))

        def rd():
            show_table("PE header", ["Field", "Value"], [[k, v] for k, v in r["header"].items()] + [["entry point section", r["entry_point_section"]], ["imphash", r["imphash"]], ["overlay", r["overlay"]]])
            show_table("Sections", ["Name", "VA", "VSize", "Raw size", "Entropy", "Flags"], [[s["name"], s["virtual_address"], s["virtual_size"], s["raw_size"], s["entropy"], s["flags"]] for s in r["sections"]])
            show_table("Imports", ["DLL", "Functions"], [[d, ", ".join(f[:12]) + (f" (+{len(f) - 12})" if len(f) > 12 else "")] for d, f in r["imports"].items()])
            if r["exports"]:
                console.print("Exports: " + ", ".join(r["exports"][:40]))
            console.print(f"Digital signature: {r['signature']}")
            show_table(f"Suspicious characteristics (score {r['score']})", ["Indicator", "Points", "Explanation"], [[i["name"], i["points"], i["explanation"]] for i in r["indicators"]] or [["none", 0, "no suspicious characteristics found"]])
        emit(a, r, rd)


@app.command("elf")
@handle_errors
def elf(ctx: typer.Context, file: FileOpt = None, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None, fs_path: FsPathOpt = None, inode: InodeOpt = None,
        max_size: Annotated[int, typer.Option()] = 256 << 20) -> None:
    """ELF analysis: header, architecture, sections, segments, dynamic dependencies."""
    a = get_app(ctx)
    with source(ctx, file, image, case, evidence, partition, fs_path, inode) as (read, size, name, meta):
        try:
            r = analyze_elf(_load(read, size, max_size))
        except ValueError as e:
            raise ValidationError(str(e))
        emit(a, r, lambda: (show_table("ELF header", ["Field", "Value"], [[k, v] for k, v in r["header"].items()] + [["interpreter", r["interpreter"]]]),
                            show_table("Segments", ["Type", "Offset", "VAddr", "FileSz", "MemSz", "Flags"], [[s["type"], s["offset"], s["vaddr"], s["filesz"], s["memsz"], s["flags"]] for s in r["segments"]]),
                            show_table("Sections", ["Name", "Type", "Addr", "Size"], [[s["name"], s["type"], s["addr"], s["size"]] for s in r["sections"]][:60]),
                            console.print("Needed libraries: " + (", ".join(r["needed"]) or "none")),
                            show_table("Indicators", ["Indicator", "Points", "Explanation"], [[i["name"], i["points"], i["explanation"]] for i in r["indicators"]] or [["none", 0, "-"]])))


@app.command("scan")
@handle_errors
def scan(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
         ext: Annotated[Optional[str], typer.Option(help="Only these extensions")] = None, include_deleted: Annotated[bool, typer.Option("--include-deleted")] = True,
         min_score: Annotated[int, typer.Option(help="Only list files with at least this suspicion score")] = 20) -> None:
    """Analyze every file in a filesystem (hashes, entropy, signatures, PE/ELF indicators) and store the results in the case database."""
    from ..core import filesystem_engine  # noqa: F401
    from ._common import parse_ext_list
    a = get_app(ctx)
    exts = parse_ext_list(ext)
    with open_target(a, image, case, evidence, partition, need_fs=True, op="file scan", verify=a.settings.final_verification) as t:
        rows, shown = [], []
        errors = []
        with a.progress("Analyzing files", None, bytes_mode=False) as adv:
            for e in t.session.iter_entries(include_deleted=include_deleted, deep_attrs=False):
                adv(1)
                if e.entry_type != "file" or e.size == 0 or e.path.startswith("/$") or e.is_ads:
                    continue
                if exts and (e.name.rsplit(".", 1)[-1].lower() if "." in e.name else "") not in exts:
                    continue
                if e.size > a.settings.max_file_size:
                    errors.append(f"skipped {e.path}: exceeds max file size")
                    continue
                try:
                    f, at, aid = t.session.open_inode(e.inode)
                    fa = metadata_engine.analyze(lambda o, n, f=f, at=at, aid=aid: t.session.read(f, o, n, at, aid), e.size, e.name, a.settings.chunk_size, deep=False, context_path=e.path)
                except Exception as ex:
                    errors.append(f"{e.path}: {type(ex).__name__}: {ex}")
                    continue
                row = dict(partition_idx=t.part.index, path=e.path, inode=e.inode, size=e.size, sha256=fa.sha256, sha1=fa.sha1, md5=fa.md5, mime=fa.mime, signature_type=fa.signature,
                           extension_mismatch=int(fa.extension_mismatch), entropy=fa.entropy, suspicion_score=fa.score, indicators=fa.indicators, details=dict(fa.details, deleted=e.deleted, category=fa.category), analyzed_utc=utc_now())
                rows.append(row)
                if fa.score >= min_score:
                    shown.append(row)
        if t.ev:
            a.repo.delete_where("file_metadata", "evidence_pk=? AND partition_idx=?", [t.ev.pk, t.part.index])
            a.repo.insert_many("file_metadata", [dict(r, evidence_pk=t.ev.pk) for r in rows])
            t.log("file scan", "warning" if errors else "ok", dict(ext=ext), "; ".join(errors[:30]))
        emit(a, dict(analyzed=len(rows), flagged=shown, errors=errors[:100]), lambda: show_table(f"{len(rows)} files analyzed; {len(shown)} with score >= {min_score}", ["Score", "Path", "Signature", "Entropy", "Indicators"],
             [[r["suspicion_score"], r["path"], r["signature_type"], r["entropy"], ", ".join(i["name"] for i in r["indicators"])] for r in sorted(shown, key=lambda x: -x["suspicion_score"])]))
