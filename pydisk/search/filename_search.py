"""Filename / path / extension / deleted-entry search over filesystem metadata."""
from __future__ import annotations

import re
from typing import Iterable, Iterator, Optional

from ..core.filesystem_engine import FsEntry


def search_entries(entries: Iterable[FsEntry], term: Optional[str] = None, regex: Optional[str] = None, ext: Optional[set[str]] = None,
                   in_path: bool = True, deleted_only: bool = False, include_deleted: bool = True, ignore_case: bool = True) -> Iterator[FsEntry]:
    flags = re.I if ignore_case else 0
    rx = re.compile(regex, flags) if regex else None
    t = term.lower() if term and ignore_case else term
    for e in entries:
        if deleted_only and not e.deleted:
            continue
        if not include_deleted and e.deleted:
            continue
        if ext is not None:
            ex = e.name.rsplit(".", 1)[-1].lower() if "." in e.name else ""
            if ex not in ext:
                continue
        hay = e.path if in_path else e.name
        h = hay.lower() if ignore_case else hay
        if t and t not in h:
            continue
        if rx and not rx.search(hay):
            continue
        yield e
