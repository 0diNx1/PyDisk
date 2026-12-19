"""Progress reporting that is silent in quiet/JSON mode."""
from __future__ import annotations

from contextlib import contextmanager
from typing import Callable, Iterator, Optional

from rich.console import Console
from rich.progress import BarColumn, DownloadColumn, Progress, TextColumn, TimeRemainingColumn, TransferSpeedColumn

_console = Console(stderr=True)
ProgressCB = Callable[[int], None]


@contextmanager
def progress_bar(description: str, total: Optional[int], enabled: bool = True, bytes_mode: bool = True) -> Iterator[ProgressCB]:
    """Yield an ``advance(n)`` callback. Draws to stderr so stdout stays machine readable."""
    if not enabled or not _console.is_terminal:
        yield lambda n: None
        return
    cols = [TextColumn("[cyan]{task.description}"), BarColumn()]
    cols += [DownloadColumn(), TransferSpeedColumn()] if bytes_mode else [TextColumn("{task.completed}/{task.total}")]
    cols.append(TimeRemainingColumn())
    with Progress(*cols, console=_console, transient=True) as p:
        t = p.add_task(description, total=total)
        yield lambda n: p.advance(t, n)
