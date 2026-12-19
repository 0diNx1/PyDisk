"""HTML report writer (Jinja2, autoescaped, self-contained; timeline chart embedded as PNG data URI)."""
from __future__ import annotations

import base64
import tempfile
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..timeline import timeline_engine as te
from ..utils.formatting import human_size

TEMPLATES = Path(__file__).parent / "templates"


def write(rep: dict, out: Path, case_id: str) -> list[Path]:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html", "j2"]))
    env.filters["size"] = human_size
    for ev in rep["evidence"]:
        ev["chart"] = None
        with tempfile.TemporaryDirectory() as td:
            png = te.plot(ev["timeline"], Path(td) / "t.png")
            if png:
                ev["chart"] = "data:image/png;base64," + base64.b64encode(png.read_bytes()).decode()
    p = out / f"report_{case_id}.html"
    p.write_text(env.get_template("report.html.j2").render(r=rep), encoding="utf-8")
    return [p]
