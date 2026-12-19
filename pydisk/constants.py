"""Shared constants."""
from __future__ import annotations

VERSION = "1.0.0"
APP_NAME = "PyDisk Forensics"
TAGLINE = "Advanced Digital Forensics Framework"
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024
DEFAULT_SECTOR_SIZE = 512
DEFAULT_MAX_FILE_SIZE = 256 * 1024 * 1024
DEFAULT_MAX_CARVE_SIZE = 64 * 1024 * 1024
DEFAULT_WORKERS = 2
DEFAULT_TIMEOUT = 600
MAX_DIR_DEPTH = 256
MAX_PARTITIONS = 256

BANNER = r"""
██████╗ ██╗   ██╗██████╗ ██╗███████╗██╗  ██╗
██╔══██╗╚██╗ ██╔╝██╔══██╗██║██╔════╝██║ ██╔╝
██████╔╝ ╚████╔╝ ██║  ██║██║███████╗█████╔╝
██╔═══╝   ╚██╔╝  ██║  ██║██║╚════██║██╔═██╗
██║        ██║   ██║  ██║██║███████║██║  ██╗
╚═╝        ╚═╝   ╚═╝  ╚═╝╚═╝╚══════╝╚═╝  ╚═╝
"""

# Report classification vocabulary (see docs/FORENSIC_METHODOLOGY.md)
CLS_OBSERVATION = "confirmed_observation"
CLS_INDICATOR = "suspicious_indicator"
CLS_INTERPRETATION = "analytical_interpretation"
CLS_HYPOTHESIS = "unverified_hypothesis"

CONF_LOW, CONF_MEDIUM, CONF_HIGH = "low", "medium", "high"
