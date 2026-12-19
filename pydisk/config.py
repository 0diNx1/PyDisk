"""Configuration handling (pydantic). Reproducible: the effective config is stored with each operation."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field, field_validator

from . import constants as C


class Settings(BaseModel):
    """Effective runtime settings."""

    home: Path = Field(default_factory=lambda: Path(os.environ.get("PYDISK_HOME", Path.home() / ".pydisk")))
    chunk_size: int = C.DEFAULT_CHUNK_SIZE
    max_file_size: int = C.DEFAULT_MAX_FILE_SIZE
    max_carve_size: int = C.DEFAULT_MAX_CARVE_SIZE
    workers: int = C.DEFAULT_WORKERS
    timeout_seconds: int = C.DEFAULT_TIMEOUT
    min_free_space_bytes: int = 256 * 1024 * 1024
    md5_sha1_legacy_hashes: bool = True
    final_verification: str = "stat"  # "full" re-hashes the image after each command; "stat" compares size/mtime (full is always done by evidence verify, image analyze and report generate)
    verbose: bool = False
    debug: bool = False
    quiet: bool = False
    json_output: bool = False

    @field_validator("chunk_size")
    @classmethod
    def _chunk(cls, v: int) -> int:
        if v < 4096 or v > 1024 ** 3:
            raise ValueError("chunk_size must be between 4 KiB and 1 GiB")
        return v

    @field_validator("workers")
    @classmethod
    def _workers(cls, v: int) -> int:
        if not 1 <= v <= 16:
            raise ValueError("workers must be between 1 and 16")
        return v

    @field_validator("final_verification")
    @classmethod
    def _fv(cls, v: str) -> str:
        if v not in ("full", "stat"):
            raise ValueError("final_verification must be 'full' or 'stat'")
        return v

    @property
    def db_path(self) -> Path:
        return self.home / "pydisk.db"

    def case_dir(self, case_id: str) -> Path:
        return self.home / "cases" / case_id

    def reproducible(self) -> dict:
        d = self.model_dump(mode="json")
        for k in ("verbose", "debug", "quiet", "json_output"):
            d.pop(k, None)
        return d


def load_settings(config_file: Optional[Path] = None, **overrides) -> Settings:
    """Load settings from (optional) JSON file, then env, then explicit overrides."""
    data: dict = {}
    candidates = [config_file] if config_file else [Path(os.environ.get("PYDISK_HOME", Path.home() / ".pydisk")) / "config.json"]
    for c in candidates:
        if c and Path(c).is_file():
            data.update(json.loads(Path(c).read_text()))
    data.update({k: v for k, v in overrides.items() if v is not None})
    return Settings(**data)


def rules_dir(kind: str) -> Path:
    """Locate the shipped/default rules directory for *kind* ('yara', 'ioc', 'detection').

    Search order: $PYDISK_RULES_DIR/<kind>, (legacy) $PYDISK_RULES for yara, source tree ./rules/<kind>, <PYDISK_HOME>/rules/<kind>,
    <sys.prefix>/share/pydisk/rules/<kind> (pip data-files), /usr/share/pydisk/rules/<kind>.
    """
    import sys
    home = Path(os.environ.get("PYDISK_HOME", Path.home() / ".pydisk"))
    cands = []
    if os.environ.get("PYDISK_RULES_DIR"):
        cands.append(Path(os.environ["PYDISK_RULES_DIR"]) / kind)
    if kind == "yara" and os.environ.get("PYDISK_RULES"):
        cands.append(Path(os.environ["PYDISK_RULES"]))
    cands += [Path(__file__).resolve().parents[1] / "rules" / kind, home / "rules" / kind, Path(sys.prefix) / "share" / "pydisk" / "rules" / kind, Path("/usr/share/pydisk/rules") / kind]
    for c in cands:
        if c.exists():
            return c
    return cands[0] if cands else Path("rules") / kind
