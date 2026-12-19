"""ASCII / UTF-16LE string extraction from files and raw regions."""
from __future__ import annotations

import re
from typing import Callable, Iterator, Optional

from ..core.sector_reader import SectorReader, StringHit


def strings_from_reader(read: Callable[[int, int], bytes], size: int, min_len: int = 6, encodings=("ascii", "utf-16le"), chunk: int = 4 << 20,
                        needle: Optional[str] = None, max_results: int = 100000) -> Iterator[StringHit]:
    a_rx = re.compile(rb"[\x20-\x7e\t]{%d,4096}" % min_len)
    u_rx = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,4096}" % min_len)
    pos, carry, n = 0, b"", 0
    nd = needle.lower() if needle else None
    while pos < size:
        data = read(pos, min(chunk, size - pos))
        if not data:
            break
        buf = carry + data
        base = pos - len(carry)
        last = pos + len(data) >= size
        for enc, rx in (("ascii", a_rx), ("utf-16le", u_rx)):
            if enc not in encodings:
                continue
            for m in rx.finditer(buf):
                if m.end() < len(carry) and carry:
                    continue
                if not last and m.end() >= len(buf) - 1:
                    continue
                txt = m.group().decode(enc, "replace")
                if nd and nd not in txt.lower():
                    continue
                yield StringHit(base + m.start(), enc, txt)
                n += 1
                if n >= max_results:
                    return
        carry = buf[-8200:]
        pos += len(data)


def strings_raw(reader: SectorReader, start: int = 0, end: Optional[int] = None, min_len: int = 6, encodings=("ascii", "utf-16le"), needle: Optional[str] = None,
                max_results: int = 100000) -> Iterator[StringHit]:
    nd = needle.lower() if needle else None
    n = 0
    for h in reader.strings(start, end, min_len, encodings):
        if nd and nd not in h.text.lower():
            continue
        yield h
        n += 1
        if n >= max_results:
            return
