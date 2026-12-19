"""Output location policy: evidence and output must be kept separate."""
from __future__ import annotations

import os
from pathlib import Path

from ..exceptions import ValidationError


def check_output_dir(output: Path, evidence_paths: list[Path]) -> Path:
    """Ensure *output* is writable and not the evidence file itself / inside the evidence directory tree root."""
    output = Path(output).resolve()
    for ev in evidence_paths:
        ev = Path(ev).resolve()
        if output == ev or output == ev.parent:
            raise ValidationError(f"Output directory {output} must be separate from the evidence location {ev.parent}.")
    p = output
    while not p.exists():
        p = p.parent
    if not os.access(p, os.W_OK):
        raise ValidationError(f"Output location is not writable: {p}")
    return output
