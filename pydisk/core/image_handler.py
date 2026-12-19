"""Read-only evidence image access (RAW/DD/IMG and EWF E01/Ex01 via libewf).

Never opens evidence for writing. Unsupported containers raise UnsupportedFormatError with a recommended alternative.
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Optional

from ..exceptions import DependencyError, ImageError, UnsupportedFormatError
from ..utils.logger import get_logger

log = get_logger("image")

try:  # optional backends
    import pyewf  # type: ignore
except Exception:  # pragma: no cover
    pyewf = None
try:
    import pytsk3  # type: ignore
except Exception:  # pragma: no cover
    pytsk3 = None

_UNSUPPORTED = [
    (b"AFF10\r\n\x00", "AFF", "Convert with 'affcat image.aff > image.raw' (afflib-tools) or use 'affuse', then analyze the RAW output."),
    (b"LVF\x09\x0d\x0a\xff\x00", "EWF-L01 (logical evidence)", "Logical EWF is not a disk image; export to a physical image with a tool such as ewfexport."),
    (b"KDMV", "VMDK", "Convert with 'qemu-img convert -O raw in.vmdk out.raw' (qemu-utils)."),
    (b"# Disk DescriptorFile", "VMDK descriptor", "Convert with 'qemu-img convert -O raw in.vmdk out.raw'."),
    (b"vhdxfile", "VHDX", "Convert with 'qemu-img convert -O raw in.vhdx out.raw'."),
    (b"QFI\xfb", "QCOW2", "Convert with 'qemu-img convert -O raw in.qcow2 out.raw'."),
    (b"conectix", "VHD", "Convert with 'qemu-img convert -O raw in.vhd out.raw'."),
]


@dataclass
class ImageInfo:
    path: str
    segments: list[str]
    format: str
    container_size: int
    media_size: int
    sector_size: int
    backend: str
    stored_hashes: dict[str, str] = field(default_factory=dict)
    acquisition: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def detect_format(path: Path) -> str:
    """Return 'raw', 'ewf', or raise UnsupportedFormatError / ImageError."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            f.seek(0, os.SEEK_END)
            size = f.tell()
            tail = b""
            if size >= 512:
                f.seek(-512, os.SEEK_END)
                tail = f.read(512)
    except OSError as e:
        raise ImageError(f"Cannot read {path}: {e}") from e
    if size == 0:
        raise ImageError(f"Image is empty (0 bytes): {path}")
    if head.startswith((b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\r\n\x81\x00")):
        return "ewf"
    for magic, name, advice in _UNSUPPORTED:
        if head.startswith(magic):
            raise UnsupportedFormatError(f"{name} images are not supported by the built-in backends. {advice}")
    if tail[:8] == b"conectix":
        raise UnsupportedFormatError("VHD images are not supported. Convert with 'qemu-img convert -O raw in.vhd out.raw'.")
    if path.suffix.lower() == ".aff4" or (head[:2] == b"PK" and path.suffix.lower() == ".aff4"):
        raise UnsupportedFormatError("AFF4 is not supported by the built-in backends. Use 'pyaff4' / 'aff4imager --export' to produce a RAW image first.")
    return "raw"


class ImageHandle:
    """Thread-safe random-access reader over an evidence image."""

    def __init__(self, path: str | Path):
        self.path = Path(path).resolve()
        if not self.path.is_file():
            raise ImageError(f"Image not found: {self.path}")
        kind = detect_format(self.path)
        self._lock = threading.Lock()
        self._fd: Optional[int] = None
        self._ewf = None
        self.bytes_read = 0
        if kind == "ewf":
            self._open_ewf()
        else:
            self._open_raw()
        self.info.sector_size = self._detect_sector_size()

    # ----- open -----
    def _open_raw(self) -> None:
        try:
            self._fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))  # read-only, never O_WRONLY/O_RDWR
            size = os.fstat(self._fd).st_size
        except OSError as e:
            raise ImageError(f"Cannot open image read-only: {e}") from e
        ext = self.path.suffix.lower()
        fmt = {".raw": "RAW", ".dd": "DD", ".img": "IMG", ".bin": "RAW"}.get(ext, "RAW")
        self.info = ImageInfo(str(self.path), [str(self.path)], fmt, size, size, 512, "builtin-pread")
        if size % 512:
            self.info.notes.append(f"Image size {size} is not a multiple of 512 (possible truncation).")

    def _open_ewf(self) -> None:
        if pyewf is None:
            raise DependencyError("E01 support requires libewf-python (pip install libewf-python; apt install libewf2 ewf-tools).")
        try:
            segs = pyewf.glob(str(self.path))
            h = pyewf.handle()
            h.open(segs)
        except Exception as e:
            raise ImageError(f"libewf could not open {self.path}: {e}. Missing segment files? Check E01/E02... are all present.") from e
        self._ewf = h
        size = h.get_media_size()
        container = sum(os.path.getsize(s) for s in segs)
        info = ImageInfo(str(self.path), [str(Path(s).resolve()) for s in segs], "E01" if str(segs[0]).lower().endswith("e01") else "EWF",
                         container, size, 512, "libewf")
        try:
            info.sector_size = int(h.get_bytes_per_sector()) or 512
        except Exception:
            pass
        for algo in ("MD5", "SHA1"):
            try:
                v = h.get_hash_value(algo)
                if v:
                    info.stored_hashes[algo.lower()] = v.lower()
            except Exception:
                pass
        for key in ("case_number", "description", "examiner_name", "evidence_number", "notes", "acquiry_date", "system_date", "acquiry_operating_system", "acquiry_software_version"):
            try:
                v = h.get_header_value(key)
                if v:
                    info.acquisition[key] = v
            except Exception:
                pass
        if len(segs) > 1:
            info.notes.append(f"Split EWF with {len(segs)} segments")
        self.info = info

    def _detect_sector_size(self) -> int:
        if self._ewf is not None:
            return self.info.sector_size
        if self.info.media_size >= 4104 and self.read(512, 8) != b"EFI PART" and self.read(4096, 8) == b"EFI PART":
            return 4096
        return 512

    # ----- io -----
    @property
    def size(self) -> int:
        return self.info.media_size

    @property
    def sector_size(self) -> int:
        return self.info.sector_size

    def read(self, offset: int, length: int) -> bytes:
        """Read up to *length* bytes at *offset*; returns fewer bytes only at end of media."""
        if offset < 0 or length < 0:
            raise ImageError("negative offset/length")
        if offset >= self.size or length == 0:
            return b""
        length = min(length, self.size - offset)
        if self._fd is not None:
            out = bytearray()
            while len(out) < length:
                chunk = os.pread(self._fd, length - len(out), offset + len(out))
                if not chunk:
                    break
                out += chunk
            data = bytes(out)
        else:
            with self._lock:
                self._ewf.seek(offset)
                data = self._ewf.read(length)
        self.bytes_read += len(data)
        return data

    def iter_chunks(self, start: int = 0, end: Optional[int] = None, chunk_size: int = 4 << 20) -> Iterator[tuple[int, bytes]]:
        end = self.size if end is None else min(end, self.size)
        pos = start
        while pos < end:
            data = self.read(pos, min(chunk_size, end - pos))
            if not data:
                raise ImageError(f"Unexpected end of media at offset {pos} (expected {end})")
            yield pos, data
            pos += len(data)

    def tsk_img(self):
        """Return a pytsk3.Img_Info reading through this handle (so all access stays read-only and counted)."""
        if pytsk3 is None:
            raise DependencyError("pytsk3 is required for filesystem analysis (pip install pytsk3).")
        return _TskImg(self)

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        if self._ewf is not None:
            try:
                self._ewf.close()
            except Exception:
                pass
            self._ewf = None

    def __enter__(self) -> "ImageHandle":
        return self

    def __exit__(self, *a) -> None:
        self.close()


if pytsk3 is not None:
    class _TskImg(pytsk3.Img_Info):  # type: ignore[misc]
        def __init__(self, handle: ImageHandle):
            self._h = handle
            super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

        def close(self) -> None:  # lifecycle owned by ImageHandle
            return

        def read(self, offset, size):
            return self._h.read(offset, size)

        def get_size(self):
            return self._h.size
else:  # pragma: no cover
    _TskImg = None  # type: ignore
