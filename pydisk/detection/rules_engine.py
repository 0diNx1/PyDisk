"""Rule definitions loaded from JSON (rules/detection). Rules are data: users can add or tune them without code changes."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Iterator, Optional

from ..constants import CLS_INDICATOR
from ..core.filesystem_engine import FsEntry

FALLBACK = {"suspicious_names": [], "suspicious_locations": [], "correlation": {"persistence_after_exe_seconds": 900, "log_clear_window_seconds": 3600,
            "failed_logon_threshold": 5, "failed_logon_window_seconds": 600, "task_event_window_seconds": 900}}


def load_detection_rules(path: Optional[Path] = None) -> dict:
    from ..config import rules_dir
    p = Path(path) if path else rules_dir("detection") / "default_rules.json"
    if not p.is_file():
        return FALLBACK
    doc = json.loads(p.read_text())
    for k, v in FALLBACK.items():
        doc.setdefault(k, v)
    for k, v in FALLBACK["correlation"].items():
        doc["correlation"].setdefault(k, v)
    return doc


def match_entries(entries: Iterable[FsEntry], rules: dict) -> Iterator[dict]:
    names = [(r, re.compile(r["pattern"], re.I)) for r in rules.get("suspicious_names", [])]
    locs = [(r, re.compile(r["pattern"], re.I)) for r in rules.get("suspicious_locations", [])]
    for e in entries:
        if e.entry_type != "file" and not e.is_ads:
            continue
        for r, rx in names:
            if rx.search(e.name):
                yield _f(r, e, f"File name {e.name!r} matches rule pattern")
        for r, rx in locs:
            if rx.search(e.path.lower()):
                yield _f(r, e, f"Path {e.path!r} matches suspicious-location pattern")


def _f(r: dict, e: FsEntry, why: str) -> dict:
    conf = {"high": "medium", "medium": "medium", "low": "low"}.get(r["severity"], "low")  # name/path alone never gives high confidence
    return dict(rule=r["id"], category="suspicious_file", title=r["description"][:80], evidence_source="filesystem", artifact_path=e.path, timestamp_utc=e.mtime or e.crtime,
                explanation=f"{why}. {r['description']}.", indicators=[f"inode={e.inode}", f"deleted={e.deleted}", f"size={e.size}", f"tz_basis={e.tz_basis}"],
                confidence=conf, classification=CLS_INDICATOR,
                recommended_action="Hash the file and scan with YARA; review content, origin (Downloads/browser history) and execution artifacts before drawing conclusions.")
