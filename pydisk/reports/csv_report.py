"""CSV report writer: one CSV per section in a directory."""
from __future__ import annotations

import csv
import json
from pathlib import Path


def _w(path: Path, rows: list[dict], cols: list[str]) -> Path:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: (json.dumps(v, default=str) if isinstance(v, (list, dict)) else v) for k, v in r.items()})
    return path


def write(rep: dict, out: Path, case_id: str) -> list[Path]:
    d = out / f"report_{case_id}_csv"
    d.mkdir(parents=True, exist_ok=True)
    files = []
    for ev in rep["evidence"]:
        eid = ev["id"]
        files += [
            _w(d / f"{eid}_partitions.csv", ev["partitions"], ["idx", "scheme", "start_sector", "end_sector", "size_bytes", "type_desc", "filesystem", "warnings"]),
            _w(d / f"{eid}_findings.csv", ev["findings"], ["finding_id", "classification", "confidence", "category", "rule", "title", "artifact_path", "timestamp_utc", "explanation", "indicators", "recommended_action"]),
            _w(d / f"{eid}_deleted.csv", ev["deleted"], ["path", "inode", "size", "mtime", "crtime", "tz_basis", "recoverability"]),
            _w(d / f"{eid}_recovered.csv", ev["recovered"], ["method", "original_path", "inode", "output_path", "size", "sha256", "status", "confidence", "notes"]),
            _w(d / f"{eid}_yara.csv", ev["yara"], ["rule", "source", "path", "byte_offset", "tags", "meta", "strings"]),
            _w(d / f"{eid}_ioc.csv", ev["ioc"], ["ioc_type", "ioc_value", "location", "path", "byte_offset", "context"]),
            _w(d / f"{eid}_events.csv", ev["events"], ["timestamp_utc", "event_id", "detection_rule", "username", "computer", "channel", "data"]),
            _w(d / f"{eid}_timeline.csv", ev["timeline"], ["ts_utc", "ts_original", "tz_basis", "ts_origin", "source", "event_type", "macb", "username", "description", "path", "suspicious"]),
            _w(d / f"{eid}_hashes.csv", ev["hashes_initial"] + ev["hashes_final"], ["phase", "scope", "algorithm", "value", "computed_utc", "matches_initial"]),
        ]
    files.append(_w(d / "errors_and_limitations.csv", [dict(kind="error", text=json.dumps(e)) for e in rep["errors"]] + [dict(kind="limitation", text=t) for t in rep["limitations"]], ["kind", "text"]))
    return files
