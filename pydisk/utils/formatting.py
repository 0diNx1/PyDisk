"""Formatting helpers."""
from __future__ import annotations

import datetime as dt
from typing import Optional


def human_size(n: Optional[int]) -> str:
    if n is None:
        return "-"
    x = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if x < 1024 or unit == "PiB":
            return f"{int(x)} B" if unit == "B" else f"{x:.1f} {unit}"
        x /= 1024
    return str(n)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def epoch_to_iso(ts: int | float | None, nanos: int = 0) -> Optional[str]:
    """Epoch seconds -> ISO-8601 UTC. 0/None -> None (unset in TSK)."""
    if not ts:
        return None
    try:
        d = dt.datetime.fromtimestamp(int(ts), dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    frac = f".{int(nanos):09d}".rstrip("0") if nanos else ""
    frac = "" if frac == "." else frac
    return d.strftime("%Y-%m-%dT%H:%M:%S") + frac + "Z"


def filetime_to_iso(ft: int) -> Optional[str]:
    """Windows FILETIME (100ns since 1601) -> ISO UTC."""
    if not ft:
        return None
    try:
        d = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=ft // 10)
    except OverflowError:
        return None
    return d.strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0").rstrip(".") + "Z"


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hx}  |{asc}|")
    return "\n".join(lines)
