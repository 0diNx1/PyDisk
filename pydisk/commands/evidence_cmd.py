"""pydisk evidence ..."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from ..core import evidence_manager as em
from ..core import hash_engine, integrity_verifier as iv
from ..core.image_handler import ImageHandle
from ..utils.formatting import human_size
from ..utils.validators import validate_image_path
from ._common import CaseOpt, EvidenceOpt, ImageOpt, console, emit, get_app, handle_errors, show_table

app = typer.Typer(help="Register evidence, hash it, and verify integrity.", no_args_is_help=True)


@app.command("add")
@handle_errors
def add(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], image: Annotated[Path, typer.Option("--image", "-i")],
        evidence_id: Annotated[Optional[str], typer.Option("--evidence-id", help="Evidence ID (default EV-001...)")] = None,
        description: Annotated[str, typer.Option(help="Evidence description")] = "", investigator: Annotated[Optional[str], typer.Option()] = None,
        acquisition_date: Annotated[Optional[str], typer.Option(help="Acquisition date (ISO) if known")] = None,
        no_hash: Annotated[bool, typer.Option("--no-hash", help="Skip hashing now (NOT recommended; no baseline for modification detection)")] = False) -> None:
    """Register an image as evidence: record metadata, compute baseline SHA-256 (+SHA-1/MD5), open chain of custody."""
    a = get_app(ctx)
    em.ensure_case(a.repo, case, investigator)
    with a.progress("Hashing evidence", None) as adv:
        ev = em.register_evidence(a.repo, a.settings, case, validate_image_path(image), evidence_id, description, investigator, acquisition_date, not no_hash, adv)
    hs = {h["algorithm"]: h["value"] for h in a.repo.get_hashes(ev.pk, "initial", "container")}
    emit(a, dict(evidence=ev.asdict(), hashes=hs), lambda: (console.print(f"[green]Evidence {ev.evidence_id} registered in {case}[/]"),
         show_table("Initial hashes", ["Algorithm", "Value"], list(hs.items()))))


@app.command("info")
@handle_errors
def info(ctx: typer.Context, case: CaseOpt = None, evidence: EvidenceOpt = None, image: ImageOpt = None) -> None:
    """Show registered evidence details or inspect an image without registering it."""
    a = get_app(ctx)
    if case:
        ev = em.resolve_evidence(a.repo, case, evidence)
        hs = [dict(r) for r in a.repo.get_hashes(ev.pk)]
        d = dict(evidence=ev.asdict(), hashes=hs)
        emit(a, d, lambda: (show_table(f"Evidence {ev.evidence_id}", ["Field", "Value"], [[k, v] for k, v in ev.asdict().items() if k not in ("source_stat",)]),
                            show_table("Hashes", ["Phase", "Scope", "Algorithm", "Value", "Matches initial"], [[h["phase"], h["scope"], h["algorithm"], h["value"], h["matches_initial"]] for h in hs])))
        return
    with ImageHandle(validate_image_path(image)) as h:
        i = h.info
        d = dict(path=i.path, format=i.format, segments=i.segments, container_size=i.container_size, media_size=i.media_size, sector_size=i.sector_size,
                 backend=i.backend, stored_hashes=i.stored_hashes, acquisition=i.acquisition, notes=i.notes)
        emit(a, d, lambda: show_table("Image", ["Field", "Value"], [[k, v] for k, v in d.items()]))


@app.command("hash")
@handle_errors
def hash_(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None,
          sha256_only: Annotated[bool, typer.Option("--sha256-only", help="Skip legacy SHA-1/MD5")] = False) -> None:
    """Compute hashes of an image (streamed). With --case the result is stored as a 'manual' hash record."""
    a = get_app(ctx)
    if case and not image:
        image = Path(em.resolve_evidence(a.repo, case, evidence).path)
    img = validate_image_path(image)
    with ImageHandle(img) as h:
        segs = h.info.segments
    algos = hash_engine.algorithms(a.settings.md5_sha1_legacy_hashes and not sha256_only)
    total = sum(Path(s).stat().st_size for s in segs)
    with a.progress("Hashing", total) as adv:
        res = hash_engine.hash_paths(segs, algos, a.settings.chunk_size, adv)
    if case:
        ev = em.resolve_evidence(a.repo, case, evidence)
        for k, v in res.digests.items():
            a.repo.add_hash(ev.pk, k, v, "manual", "container", res.duration_s)
    emit(a, dict(image=str(img), size=res.size, digests=res.digests, per_segment=res.per_segment, duration_s=res.duration_s),
         lambda: show_table(f"Hashes of {img.name} ({human_size(res.size)}, {res.duration_s:.1f}s)", ["Algorithm", "Digest"], list(res.digests.items())))


@app.command("verify")
@handle_errors
def verify(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")], evidence: EvidenceOpt = None,
           quick: Annotated[bool, typer.Option("--quick", help="Only compare size/mtime snapshot (no hashing)")] = False) -> None:
    """Re-hash the evidence and compare with the initial baseline and any acquisition hash (E01). Exit code 3 if modified."""
    a = get_app(ctx)
    items = [em.resolve_evidence(a.repo, case, evidence)] if evidence else a.repo.list_evidence(case)
    bad = False
    for ev in items:
        with a.progress(f"Verifying {ev.evidence_id}", sum(Path(s).stat().st_size for s in ev.segments) if not quick else None) as adv:
            r = iv.verify(a.repo, a.settings, ev, "verify", full=not quick, progress=adv)
        bad |= r.status == "MODIFIED"
        emit(a, dict(evidence=ev.evidence_id, status=r.status, details=r.details, digests=r.digests, acquisition_hash_match=r.acquisition_hash_match),
             lambda r=r, ev=ev: console.print(f"{ev.evidence_id}: " + (f"[green]{r.status}[/]" if r.ok else f"[bold red]{r.status}[/]") + ("  " + "; ".join(r.details) if r.details else "")
                                              + ("" if r.acquisition_hash_match is None else f"  acquisition hash match: {r.acquisition_hash_match}")))
    if bad:
        raise typer.Exit(3)


@app.command("list")
@handle_errors
def list_(ctx: typer.Context, case: CaseOpt = None) -> None:
    """List registered evidence."""
    a = get_app(ctx)
    ev = a.repo.list_evidence(case)
    emit(a, [e.asdict() for e in ev], lambda: show_table("Evidence", ["Case", "ID", "Format", "Container size", "Path"], [[e.case_id, e.evidence_id, e.format, human_size(e.size_bytes), e.path] for e in ev]))
