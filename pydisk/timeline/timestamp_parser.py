"""Timestamp normalisation. Unknown-timezone values are never silently treated as UTC."""
from __future__ import annotations

import datetime as dt
import re
from typing import Optional

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None  # type: ignore

_ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:\.(\d+))?")


def parse_iso(s: Optional[str]) -> Optional[dt.datetime]:
    """Parse an ISO string produced by this tool (naive or Z-suffixed) into a naive datetime (no zone claimed)."""
    if not s:
        return None
    m = _ISO.match(s)
    if not m:
        return None
    y, mo, d, h, mi, se = map(int, m.groups()[:6])
    us = int((m.group(7) or "0")[:6].ljust(6, "0"))
    try:
        return dt.datetime(y, mo, d, h, mi, se, us)
    except ValueError:
        return None


def fmt(d: dt.datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S") + (f".{d.microsecond:06d}".rstrip("0") if d.microsecond else "") + "Z"


def local_to_utc(s: Optional[str], tzname: str) -> Optional[str]:
    """Convert an explicitly *assumed* local time to UTC. tzname: IANA name ('America/Los_Angeles') or fixed offset ('UTC-08:00')."""
    d = parse_iso(s)
    if d is None:
        return None
    m = re.fullmatch(r"UTC([+-])(\d\d):?(\d\d)", tzname.strip())
    if m:
        off = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3))) * (1 if m.group(1) == "+" else -1)
        return fmt(d - off)
    if ZoneInfo is None:
        raise ValueError("zoneinfo unavailable")
    return fmt(d.replace(tzinfo=ZoneInfo(tzname)).astimezone(dt.timezone.utc).replace(tzinfo=None))


def webkit_to_iso(us: int) -> Optional[str]:
    """Chrome/Edge WebKit time: microseconds since 1601-01-01 UTC."""
    if not us:
        return None
    try:
        return fmt(dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=us))
    except OverflowError:
        return None


def unix_us_to_iso(us: int) -> Optional[str]:
    if not us:
        return None
    try:
        return fmt(dt.datetime(1970, 1, 1) + dt.timedelta(microseconds=us))
    except OverflowError:
        return None


def macb(flags: set[str]) -> str:
    return "".join(c if c in flags else "." for c in "MACB")
