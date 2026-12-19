"""Filesystem allocation maps: which clusters/blocks are in use. Used for recoverability assessment and unallocated-space carving.

Parsed directly from NTFS $Bitmap, the FAT table, ext block bitmaps and the exFAT allocation bitmap. Where a filesystem is not
supported the map is marked unknown; callers must then report the limitation instead of guessing.
"""
from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from typing import Optional

import numpy as np

from ..core.filesystem_engine import FilesystemSession
from ..core.image_handler import ImageHandle
from ..exceptions import FilesystemError, UnsupportedFormatError
from ..utils.logger import get_logger

log = get_logger("alloc")


@dataclass
class AllocationMap:
    first_block: int          # first TSK block address covered by unit 0
    unit_blocks: int          # TSK blocks per allocation unit (cluster)
    nunits: int
    bits: np.ndarray          # uint8 array of 0/1 per unit, 1 = allocated
    block_size: int
    note: str = ""

    def count_allocated(self, block: int, nblocks: int) -> int:
        """Number of allocation units overlapping [block, block+nblocks) that are currently allocated."""
        u0 = (block - self.first_block) // self.unit_blocks
        u1 = (block + nblocks - 1 - self.first_block) // self.unit_blocks
        u0, u1 = max(u0, 0), min(u1, self.nunits - 1)
        if u1 < u0:
            return 0
        return int(self.bits[u0:u1 + 1].sum())

    def unallocated_units(self) -> int:
        return int(self.nunits - self.bits.sum())

    def unallocated_extents(self) -> list[tuple[int, int]]:
        """Merged (start_block, block_count) extents of unallocated units."""
        free = (self.bits == 0).astype(np.int8)
        if not free.any():
            return []
        d = np.diff(np.concatenate(([0], free, [0])))
        starts, ends = np.where(d == 1)[0], np.where(d == -1)[0]
        return [(self.first_block + int(s) * self.unit_blocks, int(e - s) * self.unit_blocks) for s, e in zip(starts, ends)]


def _unpack(raw: bytes, nunits: int) -> np.ndarray:
    return np.unpackbits(np.frombuffer(raw, dtype=np.uint8), bitorder="little")[:nunits].copy()


def build_allocation_map(session: FilesystemSession) -> AllocationMap:
    """Build the allocation map for the session's filesystem or raise UnsupportedFormatError."""
    fam = session.family
    if fam == "ntfs":
        return _ntfs(session)
    if fam == "fat":
        return _fat(session)
    if fam == "ext":
        return _ext(session)
    if fam == "exfat":
        return _exfat(session)
    raise UnsupportedFormatError(f"Allocation map is not implemented for {session.tsk_type}")


def _ntfs(s: FilesystemSession) -> AllocationMap:
    f = s.fs.open_meta(inode=6)  # $Bitmap
    size = f.info.meta.size
    raw = b"".join(s.iter_content(f, size))
    n = s.block_count
    if len(raw) * 8 < n:
        raise FilesystemError(f"$Bitmap ({len(raw)} bytes) too small for {n} clusters")
    return AllocationMap(0, 1, n, _unpack(raw, n), s.block_size, "NTFS $Bitmap")


def _fat(s: FilesystemSession) -> AllocationMap:
    d = s.partition.fs.details
    ss, spc = d["bytes_per_sector"], d["sectors_per_cluster"]
    rsvd, nfats, fsz, total = d["reserved_sectors"], d["fat_count"], d["fat_size_sectors"], d["total_sectors"]
    root_secs = (d["root_entries"] * 32 + ss - 1) // ss
    first_data = rsvd + nfats * fsz + root_secs
    nclusters = d["cluster_count"]
    off = s.partition.byte_offset + rsvd * ss
    raw = s.handle.read(off, fsz * ss)
    ftype = s.partition.filesystem
    if ftype == "FAT32":
        arr = np.frombuffer(raw[:((nclusters + 2) * 4)], dtype="<u4") & 0x0FFFFFFF
    elif ftype == "FAT16":
        arr = np.frombuffer(raw[:((nclusters + 2) * 2)], dtype="<u2")
    else:
        v = np.frombuffer(raw[:((nclusters + 2) * 3 // 2 + 2)], dtype=np.uint8).astype(np.uint16)
        idx = np.arange(nclusters + 2)
        lo = (idx * 3) // 2
        pair = v[lo] | (v[lo + 1] << 8)
        arr = np.where(idx % 2 == 0, pair & 0x0FFF, pair >> 4)
    bits = (arr[2:nclusters + 2] != 0).astype(np.uint8)
    return AllocationMap(first_data, spc, len(bits), bits, s.block_size, f"{ftype} table")


def _ext(s: FilesystemSession) -> AllocationMap:
    d = s.partition.fs.details
    if d["feature_incompat"] & 0x10:  # META_BG
        raise UnsupportedFormatError("ext META_BG layout is not supported by the allocation map reader")
    bs, bpg, first = d["block_size"], d["blocks_per_group"], d["first_data_block"]
    total = d["block_count"]
    dsz = d["desc_size"] if d["feature_incompat"] & 0x80 and d["desc_size"] >= 64 else 32
    ngroups = (total - first + bpg - 1) // bpg
    base = s.partition.byte_offset
    gdt = s.handle.read(base + (first + 1) * bs, ngroups * dsz)
    if len(gdt) < ngroups * dsz:
        raise FilesystemError("Group descriptor table truncated")
    bits = np.zeros(total, dtype=np.uint8)
    for g in range(ngroups):
        gd = gdt[g * dsz:(g + 1) * dsz]
        bb = struct.unpack_from("<I", gd, 0)[0] | ((struct.unpack_from("<I", gd, 0x20)[0] << 32) if dsz >= 64 else 0)
        flags = struct.unpack_from("<H", gd, 0x12)[0]
        g0 = first + g * bpg
        nb = min(bpg, total - g0)
        if flags & 0x2:  # BLOCK_UNINIT: no data blocks ever allocated in this group
            continue
        raw = s.handle.read(base + bb * bs, (nb + 7) // 8)
        if len(raw) * 8 < nb:
            raise FilesystemError(f"Block bitmap for group {g} unreadable (block {bb})")
        bits[g0:g0 + nb] = _unpack(raw, nb)
    bits[:first] = 1
    return AllocationMap(0, 1, total, bits, bs, "ext block bitmaps (BLOCK_UNINIT groups treated as unallocated)")


def _exfat(s: FilesystemSession) -> AllocationMap:
    d = s.partition.fs.details
    ss, spc = d["bytes_per_sector"], d["sectors_per_cluster"]
    heap, ncl, root = d["cluster_heap_offset"], d["cluster_count"], d["root_cluster"]
    base = s.partition.byte_offset
    csize = ss * spc
    rootdir = s.handle.read(base + (heap + (root - 2) * spc) * ss, csize)
    for i in range(0, len(rootdir), 32):
        if rootdir[i] == 0x81:
            first, length = struct.unpack_from("<IQ", rootdir, i + 20)
            raw = s.handle.read(base + (heap + (first - 2) * spc) * ss, length)
            if len(raw) * 8 < ncl:
                raise FilesystemError("exFAT allocation bitmap shorter than cluster count")
            return AllocationMap(heap, spc, ncl, _unpack(raw, ncl), s.block_size, "exFAT allocation bitmap (assumes contiguous bitmap)")
    raise FilesystemError("exFAT allocation bitmap entry not found in first root cluster")


def unallocated_byte_extents(session: FilesystemSession, amap: Optional[AllocationMap] = None) -> list[tuple[int, int]]:
    """Absolute (image offset, length) extents of unallocated space."""
    amap = amap or build_allocation_map(session)
    base = session.partition.byte_offset
    return [(base + b * amap.block_size, n * amap.block_size) for b, n in amap.unallocated_extents()]
