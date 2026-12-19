"""JSON report writer."""
from __future__ import annotations

import json
from pathlib import Path


def write(rep: dict, out: Path, case_id: str) -> list[Path]:
    p = out / f"report_{case_id}.json"
    p.write_text(json.dumps(rep, indent=2, default=str), encoding="utf-8")
    return [p]
