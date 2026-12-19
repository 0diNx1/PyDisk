"""Shared CLI plumbing: app context, evidence targets, output helpers and error handling."""
from __future__ import annotations

import functools
import json
import sys
import time
import traceback
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, Callable, Iterator, Optional, Sequence

import typer
from rich.console import Console
from rich.table import Table

from ..config import Settings
from ..core import evidence_manager as em
from ..core import integrity_verifier as iv
from ..core.filesystem_engine import FilesystemSession
from ..core.image_handler import ImageHandle
from ..core.partition_parser import Partition, PartitionTable, parse_partition_table
from ..database.connection import Database
from ..database.models import EvidenceRecord
from ..database.repository import Repository
from ..exceptions import IntegrityError, PyDiskError, UnsupportedFormatError, ValidationError
from ..utils.formatting import human_size
from ..utils.logger import get_logger
from ..utils.progress import progress_bar

log = get_logger("cli")
_W = None if (sys.__stdout__ is not None and sys.__stdout__.isatty()) or __import__('os').environ.get('COLUMNS') else 150  # piped output: avoid wrapping headers
console = Console(width=_W)
err_console = Console(stderr=True, width=_W)

ImageOpt = Annotated[Optional[Path], typer.Option("--image", "-i", help="Evidence image (RAW/DD/IMG/E01). Opened read-only.")]
CaseOpt = Annotated[Optional[str], typer.Option("--case", "-c", help="Case ID: store results in the case database and track integrity.")]
EvidenceOpt = Annotated[Optional[str], typer.Option("--evidence", "-e", help="Evidence ID within the case (default: the only/registered one).")]
PartitionOpt = Annotated[Optional[int], typer.Option("--partition", "-p", help="Partition number (see 'pydisk image partitions'). Default: the only filesystem partition.")]
OutputOpt = Annotated[Optional[Path], typer.Option("--output", "-o", help="Output directory (must be separate from the evidence location).")]


class App:
    """Runtime context shared by all commands."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._db: Optional[Database] = None
        self._repo: Optional[Repository] = None

    @property
    def repo(self) -> Repository:
        if self._repo is None:
            self._db = Database(self.settings.db_path)
            self._repo = Repository(self._db)
        return self._repo

    def close(self) -> None:
        if self._db:
            self._db.close()

    @property
    def json(self) -> bool:
        return self.settings.json_output

    @property
    def quiet(self) -> bool:
        return self.settings.quiet

    def progress(self, desc: str, total: Optional[int], bytes_mode: bool = True):
        return progress_bar(desc, total, enabled=not (self.quiet or self.json), bytes_mode=bytes_mode)


def get_app(ctx: typer.Context) -> App:
    return ctx.obj


def emit(app: App, data: Any, render: Optional[Callable[[], None]] = None) -> None:
    """JSON mode prints *data*; otherwise runs *render* (Rich output)."""
    if app.json:
        print(json.dumps(data, indent=2, default=str))
    elif render and not app.quiet:
        render()


def show_table(title: str, cols: Sequence[str], rows: Sequence[Sequence[Any]], caption: str = "") -> None:
    t = Table(title=title, caption=caption or None, header_style="bold cyan", show_lines=False)
    for c in cols:
        t.add_column(c, overflow="fold")
    for r in rows:
        t.add_row(*["" if v is None else str(v) for v in r])
    console.print(t)


def note(app: App, msg: str, style: str = "dim") -> None:
    if not (app.quiet or app.json):
        err_console.print(f"[{style}]{msg}[/]")


def handle_errors(fn: Callable) -> Callable:
    """Turn PyDiskError into a clean message + exit code 2; other exceptions exit 1 (traceback with --debug)."""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except typer.Exit:
            raise
        except IntegrityError as e:
            err_console.print(f"[bold red]EVIDENCE INTEGRITY FAILURE:[/] {e}")
            raise typer.Exit(3)
        except PyDiskError as e:
            err_console.print(f"[bold red]Error:[/] {e}")
            raise typer.Exit(2)
        except KeyboardInterrupt:
            err_console.print("[yellow]Interrupted. Partial results (if any) are stored; resumable operations can be re-run.[/]")
            raise typer.Exit(130)
        except Exception as e:
            err_console.print(f"[bold red]Unexpected error:[/] {type(e).__name__}: {e}")
            if get_logger().level <= 10 or "--debug" in sys.argv:
                traceback.print_exc()
            raise typer.Exit(1)
    return wrapper


@dataclass
class Target:
    app: App
    handle: ImageHandle
    table: PartitionTable
    ev: Optional[EvidenceRecord]
    case_id: Optional[str]
    image_path: Path
    part: Optional[Partition] = None
    session: Optional[FilesystemSession] = None
    notes: list[str] = field(default_factory=list)

    def store_partitions(self) -> None:
        if not self.ev:
            return
        rows = [dict(idx=p.index, scheme=p.scheme, start_sector=p.start_sector, end_sector=p.end_sector, sector_count=p.sector_count, size_bytes=p.size_bytes,
                     byte_offset=p.byte_offset, type_code=p.type_code, type_desc=p.type_desc, name=p.name, bootable=int(p.bootable), filesystem=p.filesystem,
                     fs_details=dict(p.fs.details, label=p.fs.label) if p.fs else {}, warnings=p.warnings) for p in self.table.partitions]
        self.app.repo.replace_partitions(self.ev.pk, rows)

    def log(self, op: str, status: str, params: Optional[dict] = None, message: str = "", t0: Optional[float] = None) -> None:
        if self.case_id:
            from ..reports.report_engine import _tool_versions
            self.app.repo.log_operation(self.case_id, self.ev.pk if self.ev else None, op, status, params, message,
                                        time.monotonic() - t0 if t0 else None, _tool_versions(), self.app.settings.reproducible())


def usable_partitions(table: PartitionTable) -> list[Partition]:
    return [p for p in table.usable() if p.fs and p.fs.type != "unknown" and p.fs.tsk_supported]


def select_partition(table: PartitionTable, idx: Optional[int]) -> Partition:
    if idx is not None:
        p = table.by_index(idx)
        if p is None or p.is_container:
            raise ValidationError(f"Partition {idx} not found. Available: {[q.index for q in table.usable()]}")
        return p
    cands = usable_partitions(table)
    if len(cands) == 1:
        return cands[0]
    if not cands:
        raise UnsupportedFormatError("No partition with a supported filesystem was found" + (f" ({'; '.join(table.warnings)})" if table.warnings else "") +
                                     ". Use 'pydisk image partitions' and 'pydisk recover carve --whole-image' for raw analysis.")
    raise ValidationError("Multiple filesystem partitions found; choose one with --partition: " + ", ".join(f"{p.index}({p.filesystem})" for p in cands))


@contextmanager
def open_target(app: App, image: Optional[Path], case: Optional[str], evidence: Optional[str] = None, partition: Optional[int] = None, need_fs: bool = False,
                need_partition: bool = False, verify: str = "none", op: str = "operation", investigator: Optional[str] = None) -> Iterator[Target]:
    """Open evidence read-only. With --case the evidence is registered (hashed on first use) and integrity is re-checked afterwards."""
    ev: Optional[EvidenceRecord] = None
    if case:
        em.ensure_case(app.repo, case, investigator)
        if image:
            with app.progress("Hashing evidence (first registration)", None) as adv:
                ev = em.register_evidence(app.repo, app.settings, case, image, evidence_id=evidence if evidence and not app.repo.get_evidence(case, evidence) else None,
                                          investigator=investigator, progress=adv)
        else:
            ev = em.resolve_evidence(app.repo, case, evidence)
        image = Path(ev.path)
    if image is None:
        raise ValidationError("Provide --image PATH, or --case with a registered evidence item.")
    if not Path(image).exists():
        raise ValidationError(f"Image not found: {image}")
    t0 = time.monotonic()
    handle = ImageHandle(image)
    try:
        table = parse_partition_table(handle)
        t = Target(app, handle, table, ev, case, Path(image))
        t.store_partitions()
        if need_fs or need_partition:
            t.part = select_partition(table, partition)
        if need_fs:
            t.session = FilesystemSession(handle, t.part)
        ok = False
        try:
            yield t
            ok = True
        finally:
            if t.session is not None:
                t.session.close()
        if ok and ev is not None and verify != "none":
            with app.progress("Re-verifying evidence integrity", None) as adv:
                r = iv.verify(app.repo, app.settings, ev, phase="final", full=(verify == "full"), progress=adv)
            if not r.ok and r.status != "no_baseline":
                raise IntegrityError(f"Evidence modified during {op}: " + "; ".join(r.details))
            note(app, f"Evidence integrity: {r.status}" + (" (SHA-256 re-computed)" if verify == "full" else " (size/mtime snapshot)"), "green")
    finally:
        handle.close()


def get_alloc_map(app: App, session: FilesystemSession):
    from ..analyzers.unallocated_analyzer import build_allocation_map
    try:
        return build_allocation_map(session)
    except (UnsupportedFormatError, Exception) as e:  # allocation analysis is an enhancement; report why it is missing
        note(app, f"Allocation map unavailable: {e}. Recoverability will be reported as 'allocation_unchecked'.", "yellow")
        return None


def parse_ext_list(s: Optional[str]) -> Optional[set[str]]:
    return {x.strip().lower().lstrip(".") for x in s.split(",") if x.strip()} if s else None


def out_dir(app: App, output: Optional[Path], t: Target, sub: str, adhoc_ok: bool = False) -> Path:
    """Resolve the output directory. *adhoc_ok*: without --case/--output, fall back to <home>/adhoc/<image>-<id>/<sub> (artifact extraction only)."""
    from ..utils.permissions import check_output_dir
    if output is None and not t.case_id and adhoc_ok:
        import hashlib
        tag = hashlib.sha256(str(t.image_path.resolve()).encode()).hexdigest()[:10]
        output = app.settings.home / "adhoc" / f"{t.image_path.stem}-{tag}" / sub
        note(app, f"No --case/--output given: extracted artifacts are kept in {output}", "cyan")
    if output is None:
        if not t.case_id:
            raise ValidationError("--output is required when no --case is given.")
        output = app.settings.case_dir(t.case_id) / "output" / (t.ev.evidence_id if t.ev else "ev") / sub
    return check_output_dir(output, list(map(Path, t.ev.segments)) if t.ev else [t.image_path])
