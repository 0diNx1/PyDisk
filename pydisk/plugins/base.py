"""Plugin API. Plugins are TRUSTED code run with the examiner's privileges: only install plugins you have reviewed."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class PluginContext:
    """Read-only view of the evidence given to a plugin."""
    handle: Any                 # pydisk.core.image_handler.ImageHandle
    session: Any                # pydisk.core.filesystem_engine.FilesystemSession (or None)
    case_id: Optional[str]
    evidence_id: Optional[str]
    settings: Any


class Plugin(ABC):
    name: str = "unnamed"
    version: str = "0.0"
    description: str = ""

    @abstractmethod
    def run(self, ctx: PluginContext) -> list[dict]:
        """Return a list of result dicts (JSON-serialisable). Must not write to the evidence."""
