"""Plugin discovery: entry point group 'pydisk.plugins' and *.py files in <home>/plugins."""
from __future__ import annotations

import importlib.metadata
import importlib.util
from pathlib import Path
from typing import Optional

from ..utils.logger import get_logger
from .base import Plugin

log = get_logger("plugins")


def discover(home: Path) -> dict[str, Plugin]:
    found: dict[str, Plugin] = {}
    try:
        for ep in importlib.metadata.entry_points(group="pydisk.plugins"):
            try:
                cls = ep.load()
                p = cls()
                found[p.name] = p
            except Exception as e:
                log.warning("plugin entry point %s failed: %s", ep.name, e)
    except Exception as e:  # pragma: no cover
        log.debug("entry point scan failed: %s", e)
    d = Path(home) / "plugins"
    if d.is_dir():
        for f in sorted(d.glob("*.py")):
            try:
                spec = importlib.util.spec_from_file_location(f"pydisk_plugin_{f.stem}", f)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                for v in vars(mod).values():
                    if isinstance(v, type) and issubclass(v, Plugin) and v is not Plugin:
                        p = v()
                        found[p.name] = p
            except Exception as e:
                log.warning("plugin file %s failed to load: %s", f, e)
    return found
