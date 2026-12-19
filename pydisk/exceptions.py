"""Exception hierarchy. Every error carries a user-actionable message."""
from __future__ import annotations


class PyDiskError(Exception):
    """Base class for all PyDisk errors."""


class ValidationError(PyDiskError):
    """User supplied input failed validation."""


class DependencyError(PyDiskError):
    """A required or optional dependency is missing or unusable."""


class UnsupportedFormatError(PyDiskError):
    """Evidence format or filesystem is not supported by an available backend."""


class ImageError(PyDiskError):
    """The image could not be opened or read."""


class FilesystemError(PyDiskError):
    """Filesystem parsing failed."""


class IntegrityError(PyDiskError):
    """Evidence integrity check failed (hash mismatch or modification)."""


class RecoveryError(PyDiskError):
    """File recovery failed."""


class DatabaseError(PyDiskError):
    """Case database failure."""


class UnsafePathError(PyDiskError):
    """A path escapes its permitted base directory."""


class ResourceLimitError(PyDiskError):
    """A configured resource limit (size, time, space) was exceeded."""
