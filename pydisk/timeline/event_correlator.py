"""Activity density analysis over timeline events (burst detection)."""
from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Iterable

from .timestamp_parser import parse_iso


def bursts(events: Iterable[dict], window_s: int = 300, min_events: int = 20, top: int = 10) -> list[dict]:
    """Return the busiest windows (UTC-normalised events only). A burst is an observation, not evidence of malice."""
    buckets: Counter = Counter()
    types: dict = {}
    for e in events:
        d = parse_iso(e.get("ts_utc"))
        if d is None:
            continue
        b = int(d.replace(tzinfo=dt.timezone.utc).timestamp()) // window_s
        buckets[b] += 1
        types.setdefault(b, Counter())[e.get("event_type")] += 1
    out = []
    for b, n in buckets.most_common(top):
        if n >= min_events:
            start = dt.datetime.fromtimestamp(b * window_s, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            out.append(dict(window_start=start, window_seconds=window_s, events=n, top_types=dict(types[b].most_common(3))))
    return sorted(out, key=lambda x: x["window_start"])
