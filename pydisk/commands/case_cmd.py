"""pydisk case ..."""
from __future__ import annotations

from typing import Annotated, Optional

import typer

from ..core.evidence_manager import default_examiner
from ..exceptions import ValidationError
from ..utils.validators import validate_id
from ._common import console, emit, get_app, handle_errors, show_table

app = typer.Typer(help="Create and inspect forensic cases.", no_args_is_help=True)


@app.command("create")
@handle_errors
def create(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c", help="Case ID, e.g. CASE-001")],
           investigator: Annotated[Optional[str], typer.Option("--investigator", help="Examiner name (default: $PYDISK_EXAMINER or OS user)")] = None,
           name: Annotated[str, typer.Option(help="Case title")] = "", organization: Annotated[str, typer.Option()] = "",
           description: Annotated[str, typer.Option()] = "") -> None:
    """Register a new case (creates the case record and the first chain-of-custody entry)."""
    a = get_app(ctx)
    validate_id(case, "case ID")
    a.repo.create_case(case, investigator or default_examiner(), name, organization, description)
    a.settings.case_dir(case).mkdir(parents=True, exist_ok=True)
    emit(a, dict(case_id=case, investigator=investigator or default_examiner(), workspace=str(a.settings.case_dir(case))),
         lambda: console.print(f"[green]Case {case} created.[/] Workspace: {a.settings.case_dir(case)}"))


@app.command("list")
@handle_errors
def list_(ctx: typer.Context) -> None:
    """List cases in the workspace database."""
    a = get_app(ctx)
    rows = [dict(r) for r in a.repo.list_cases()]
    emit(a, rows, lambda: show_table("Cases", ["Case", "Name", "Investigator", "Created (UTC)", "Status", "Evidence"],
                                     [[r["case_id"], r["name"], r["investigator"], r["created_utc"], r["status"], r["evidence_count"]] for r in rows]))


@app.command("show")
@handle_errors
def show(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")]) -> None:
    """Show case details, evidence and findings counts."""
    a = get_app(ctx)
    c = a.repo.get_case(case)
    if not c:
        raise ValidationError(f"Case {case} not found")
    ev = a.repo.list_evidence(case)
    counts = {r["category"]: r["n"] for r in a.repo.query("SELECT category, COUNT(*) n FROM findings WHERE case_id=? GROUP BY category", [case])}
    data = dict(case=dict(c), evidence=[e.asdict() for e in ev], findings_by_category=counts)

    def r():
        console.print(f"[bold]{case}[/] - {c['name'] or ''} (investigator {c['investigator']}, created {c['created_utc']})")
        show_table("Evidence", ["ID", "Format", "Size", "Path"], [[e.evidence_id, e.format, e.size_bytes, e.path] for e in ev])
        show_table("Findings", ["Category", "Count"], list(counts.items()))
    emit(a, data, r)


@app.command("custody")
@handle_errors
def custody(ctx: typer.Context, case: Annotated[str, typer.Option("--case", "-c")]) -> None:
    """Print the chain-of-custody log and verify its hash chain."""
    a = get_app(ctx)
    rows = [dict(r) for r in a.repo.query("SELECT * FROM chain_of_custody WHERE case_id=? ORDER BY id", [case])]
    ok, bad = a.repo.verify_custody_chain(case)
    emit(a, dict(valid=ok, first_invalid=bad, entries=rows), lambda: (show_table(f"Chain of custody - {case}", ["Time (UTC)", "Action", "Actor", "Details", "Hash"],
         [[r["ts_utc"], r["action"], r["actor"], r["details"], r["entry_hash"][:12]] for r in rows]),
         console.print("[green]Hash chain valid[/]" if ok else f"[red]Hash chain BROKEN at entry {bad}[/]")))
