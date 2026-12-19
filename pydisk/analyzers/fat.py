"""FAT family analysis: boot-sector health, FAT mirror consistency and directory-entry attributes (hidden/system)."""
from __future__ import annotations

import hashlib
import struct
from typing import Optional

import numpy as np

from ..core.image_handler import ImageHandle
from ..core.partition_parser import Partition
from ..utils.logger import get_logger

log = get_logger("fat")


def boot_health(h: ImageHandle, part: Partition) -> list[dict]:
    """Structural checks; each issue is {severity, check, detail}."""
    issues: list[dict] = []
    d = part.fs.details if part.fs else {}
    if not d:
        return issues
    ss, rsvd, nfats, fsz = d["bytes_per_sector"], d["reserved_sectors"], d["fat_count"], d["fat_size_sectors"]
    base = part.byte_offset
    boot = h.read(base, ss)
    if boot[510:512] != b"\x55\xaa":
        issues.append(dict(severity="error", check="boot_signature", detail="0x55AA missing"))
    if ss != h.sector_size:
        issues.append(dict(severity="warning", check="sector_size", detail=f"BPB says {ss}, image sector size {h.sector_size}"))
    if d["total_sectors"] * ss > part.size_bytes:
        issues.append(dict(severity="error", check="volume_size", detail="BPB volume size exceeds partition size (truncated image or wrong table)"))
    if part.filesystem == "FAT32":
        bk = d.get("backup_boot_sector", 0)
        if bk:
            backup = h.read(base + bk * ss, ss)
            if backup[:90] != boot[:90] and backup[:3] != b"\0\0\0":
                issues.append(dict(severity="warning", check="backup_boot_sector", detail="Backup boot sector differs from primary (BPB fields)"))
            elif backup[:3] == b"\0\0\0":
                issues.append(dict(severity="warning", check="backup_boot_sector", detail="Backup boot sector is empty"))
        fi = h.read(base + d.get("fsinfo_sector", 1) * ss, ss)
        if fi[0:4] != b"RRaA" or fi[484:488] != b"rrAa":
            issues.append(dict(severity="warning", check="fsinfo", detail="FSInfo signatures invalid"))
    if nfats >= 2:
        a = h.read(base + rsvd * ss, fsz * ss)
        b = h.read(base + (rsvd + fsz) * ss, fsz * ss)
        if hashlib.sha256(a).digest() != hashlib.sha256(b).digest():
            issues.append(dict(severity="warning", check="fat_mirror", detail="FAT1 and FAT2 differ (inconsistent allocation tables; possible interrupted write or tampering)"))
    return issues


def build_attributes(session) -> dict[int, int]:
    """Map TSK inode -> FAT attribute byte by walking directories raw. Verified for FAT32 (inode = (off-data_start)/32 + 3)."""
    p = session.partition
    d = p.fs.details
    if p.filesystem != "FAT32":
        raise NotImplementedError("Attribute mapping is only verified for FAT32")
    h = session.handle
    ss, spc, rsvd, nfats, fsz = d["bytes_per_sector"], d["sectors_per_cluster"], d["reserved_sectors"], d["fat_count"], d["fat_size_sectors"]
    first_data = rsvd + nfats * fsz
    fat = np.frombuffer(h.read(p.byte_offset + rsvd * ss, fsz * ss), dtype="<u4") & 0x0FFFFFFF
    csize = ss * spc
    out: dict[int, int] = {}
    seen: set[int] = set()
    stack = [d["root_cluster"]]
    while stack and len(seen) < 200000:
        c = stack.pop()
        if c in seen or c < 2 or c >= len(fat):
            continue
        seen.add(c)
        chain, n = [], c
        while 2 <= n < 0x0FFFFFF8 and len(chain) < 1 << 20:
            chain.append(n)
            n = int(fat[n])
        for cl in chain:
            off = (first_data + (cl - 2) * spc) * ss
            data = h.read(p.byte_offset + off, csize)
            for i in range(0, len(data) - 31, 32):
                e = data[i:i + 32]
                if e[0] == 0:
                    break
                attr = e[11]
                if attr & 0x0F == 0x0F:
                    continue
                out[(off + i - first_data * ss) // 32 + 3] = attr
                if attr & 0x10 and e[0] not in (0xE5, 0x2E):
                    fc = struct.unpack_from("<H", e, 20)[0] << 16 | struct.unpack_from("<H", e, 26)[0]
                    stack.append(fc)
    return out
