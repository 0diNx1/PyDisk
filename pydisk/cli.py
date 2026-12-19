"""PyDisk command line interface (Typer + Rich)."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from . import __version__
from .commands import case_cmd, evidence_cmd, file_cmd, fs_cmd, image_cmd, misc_cmd, recover_cmd, search_cmd, timeline_cmd, windows_cmd, yara_cmd
from .commands._common import App, handle_errors
from .config import load_settings
from .constants import APP_NAME, BANNER, TAGLINE
from .utils.logger import setup_logging

app = typer.Typer(name="pydisk", help=f"{APP_NAME} - {TAGLINE}. Evidence is always opened read-only.", no_args_is_help=True, add_completion=False, rich_markup_mode="rich",
                  epilog="Global options go BEFORE the command, e.g. 'pydisk --json fs deleted --image disk.raw'.")
app.add_typer(case_cmd.app, name="case")
app.add_typer(evidence_cmd.app, name="evidence")
app.add_typer(image_cmd.app, name="image")
app.add_typer(fs_cmd.app, name="fs")
app.add_typer(recover_cmd.app, name="recover")
app.add_typer(file_cmd.app, name="file")
app.add_typer(yara_cmd.app, name="yara")
app.add_typer(windows_cmd.app, name="windows")
app.add_typer(timeline_cmd.app, name="timeline")
app.add_typer(misc_cmd.ioc_app, name="ioc")
app.add_typer(misc_cmd.findings_app, name="findings")
app.add_typer(misc_cmd.report_app, name="report")
app.add_typer(misc_cmd.plugins_app, name="plugins")
app.command("search")(search_cmd.search)
app.command("doctor")(misc_cmd.doctor)


def banner(quiet: bool = False) -> None:
    if quiet or not sys.stderr.isatty():
        return
    c = Console(stderr=True)
    c.print(f"[bold cyan]{BANNER}[/]")
    c.print(f"[bold]{APP_NAME}[/]\n{TAGLINE}\nVersion {__version__}\n")


def _version(v: bool) -> None:
    if v:
        banner()
        print(f"{APP_NAME} {__version__}")
        raise typer.Exit()


@app.callback()
def main_cb(ctx: typer.Context,
            version: Annotated[bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit")] = False,
            home: Annotated[Optional[Path], typer.Option("--home", envvar="PYDISK_HOME", help="Workspace directory (case DB, case outputs). Default ~/.pydisk")] = None,
            config: Annotated[Optional[Path], typer.Option("--config", help="JSON settings file")] = None,
            verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Informational logging")] = False, debug: Annotated[bool, typer.Option("--debug", help="Debug logging and tracebacks")] = False,
            quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Errors only; no banner, tables or progress")] = False,
            json_output: Annotated[bool, typer.Option("--json", help="Machine-readable JSON on stdout")] = False,
            chunk_size: Annotated[Optional[int], typer.Option(help="Read chunk size in bytes (default 4 MiB)")] = None, workers: Annotated[Optional[int], typer.Option(help="Parallel workers (1-16)")] = None,
            max_file_size: Annotated[Optional[int], typer.Option(help="Max file size to hash/scan/search (bytes)")] = None,
            final_verification: Annotated[Optional[str], typer.Option(help="Post-command integrity check: stat or full")] = None) -> None:
    """Global options."""
    try:
        s = load_settings(config, home=home, verbose=verbose, debug=debug, quiet=quiet, json_output=json_output, chunk_size=chunk_size, workers=workers, max_file_size=max_file_size, final_verification=final_verification)
    except Exception as e:
        Console(stderr=True).print(f"[red]Invalid settings:[/] {e}")
        raise typer.Exit(2)
    s.home.mkdir(parents=True, exist_ok=True)
    setup_logging(verbose, debug, quiet, s.home / "pydisk.log")
    if not json_output and ctx.invoked_subcommand not in (None,):
        banner(quiet)
    ctx.obj = App(s)
    ctx.call_on_close(ctx.obj.close)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
