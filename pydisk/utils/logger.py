"""Logging setup: rich console + optional file log."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

LOGGER_NAME = "pydisk"


def get_logger(name: str = "") -> logging.Logger:
    return logging.getLogger(f"{LOGGER_NAME}.{name}" if name else LOGGER_NAME)


def setup_logging(verbose: bool = False, debug: bool = False, quiet: bool = False, logfile: Optional[Path] = None) -> None:
    """Configure root pydisk logger. Console level: WARNING (default), INFO (verbose), DEBUG (debug)."""
    log = logging.getLogger(LOGGER_NAME)
    log.handlers.clear()
    log.setLevel(logging.DEBUG)
    log.propagate = False
    console_level = logging.DEBUG if debug else logging.INFO if verbose else logging.ERROR if quiet else logging.WARNING
    try:
        from rich.logging import RichHandler
        ch: logging.Handler = RichHandler(level=console_level, show_path=debug, rich_tracebacks=debug, markup=False)
    except Exception:  # pragma: no cover
        ch = logging.StreamHandler()
        ch.setLevel(console_level)
    log.addHandler(ch)
    if logfile:
        logfile.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logfile, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter("%(asctime)sZ %(levelname)s %(name)s: %(message)s", "%Y-%m-%dT%H:%M:%S"))
        log.addHandler(fh)
