"""EXT2/3/4 analysis: superblock health, orphan deleted-inode discovery, and jbd2 journal inspection."""
from __future__ import annotations

import struct
from typing import Iterator, Optional

from ..core.image_handler import ImageHandle
from ..core.partition_parser import Partition
from ..utils.formatting import epoch_to_iso
from ..utils.logger import get_logger

log = get_logger("ext")
JBD2_MAGIC = 0xC03B3998


def boot_health(h: ImageHandle, part: Partition) -> list[dict]:
    issues: list[dict] = []
    d = part.fs.details
    for w in part.fs.warnings:
        issues.append(dict(severity="warning", check="superblock_state", detail=w))
    bs, bpg, first, total = d["block_size"], d["blocks_per_group"], d["first_data_block"], d["block_count"]
    if total * bs > part.size_bytes:
        issues.append(dict(severity="error", check="volume_size", detail="Superblock block count exceeds partition size (truncated image)"))
    if d["feature_compat"] & 0x2 or d["feature_ro_compat"] & 0x1:  # sparse_super backups at group 1
        off = part.byte_offset + (first + bpg) * bs
        if (first + bpg) < total:
            bk = h.read(off + (1024 if first == 0 and bs > 1024 else 0), 1024)
            if len(bk) >= 58 and struct.unpack_from("<H", bk, 56)[0] != 0xEF53:
                issues.append(dict(severity="warning", check="backup_superblock", detail="Backup superblock in group 1 missing/invalid"))
    return issues


def _group_desc(h: ImageHandle, part: Partition) -> Iterator[tuple[int, int, int, int]]:
    """Yield (group, inode_table_block, itable_unused, flags)."""
    d = part.fs.details
    bs, first = d["block_size"], d["first_data_block"]
    dsz = d["desc_size"] if d["feature_incompat"] & 0x80 and d["desc_size"] >= 64 else 32
    ngroups = (d["block_count"] - first + d["blocks_per_group"] - 1) // d["blocks_per_group"]
    gdt = h.read(part.byte_offset + (first + 1) * bs, ngroups * dsz)
    for g in range(min(ngroups, len(gdt) // dsz)):
        gd = gdt[g * dsz:(g + 1) * dsz]
        it = struct.unpack_from("<I", gd, 8)[0] | ((struct.unpack_from("<I", gd, 0x28)[0] << 32) if dsz >= 64 else 0)
        unused = struct.unpack_from("<H", gd, 0x1C)[0]
        flags = struct.unpack_from("<H", gd, 0x12)[0]
        yield g, it, unused, flags


def orphan_deleted_inodes(h: ImageHandle, part: Partition, max_inodes: int = 2_000_000) -> list[dict]:
    """Find regular-file inodes that are freed (link count 0, dtime set) by scanning inode tables.

    Catches deleted files whose directory entries are gone and therefore invisible to directory-walk based listing.
    ext4 clears the extent tree on most real deletions, so 'extent_tree_intact' is the recoverability indicator.
    """
    d = part.fs.details
    bs, ipg, isz = d["block_size"], d["inodes_per_group"], d["inode_size"]
    out: list[dict] = []
    scanned = 0
    for g, itab, unused, flags in _group_desc(h, part):
        if flags & 0x1:  # INODE_UNINIT
            continue
        used = ipg - unused if d["feature_ro_compat"] & 0x10 else ipg  # GDT_CSUM
        raw = h.read(part.byte_offset + itab * bs, used * isz)
        for i in range(min(used, len(raw) // isz)):
            scanned += 1
            if scanned > max_inodes:
                return out
            ino = raw[i * isz:(i + 1) * isz]
            mode, = struct.unpack_from("<H", ino, 0)
            dtime, links = struct.unpack_from("<I", ino, 20)[0], struct.unpack_from("<H", ino, 26)[0]
            if (mode & 0xF000) != 0x8000 or links != 0 or dtime == 0:
                continue
            size = struct.unpack_from("<I", ino, 4)[0] | (struct.unpack_from("<I", ino, 108)[0] << 32)
            flg = struct.unpack_from("<I", ino, 32)[0]
            iblock = ino[40:100]
            extents = flg & 0x80000 and struct.unpack_from("<H", iblock, 0)[0] == 0xF30A
            entries = struct.unpack_from("<H", iblock, 2)[0] if extents else 0
            ptrs = [x for x in struct.unpack_from("<15I", iblock) if x] if not extents else []
            out.append(dict(inode=g * ipg + i + 1, size=size, deleted=epoch_to_iso(dtime), modified=epoch_to_iso(struct.unpack_from("<I", ino, 16)[0]),
                            accessed=epoch_to_iso(struct.unpack_from("<I", ino, 8)[0]), changed=epoch_to_iso(struct.unpack_from("<I", ino, 12)[0]),
                            extent_tree_intact=bool(extents and entries), block_pointers_intact=bool(ptrs),
                            recoverability="metadata_and_block_map_present" if (extents and entries) or ptrs else "block_map_cleared"))
    return out


def journal_summary(session, max_blocks: int = 262144) -> dict:
    """Parse the jbd2 superblock and count committed transactions / logged blocks. Read-only."""
    part = session.partition
    d = part.fs.details
    if not d["has_journal"] or not d["journal_inode"]:
        return dict(present=False)
    try:
        f = session.fs.open_meta(inode=d["journal_inode"])
        size = f.info.meta.size
    except OSError as e:
        return dict(present=True, error=f"Cannot open journal inode: {e}")
    sb = session.read(f, 0, 1024)
    if len(sb) < 1024 or struct.unpack(">I", sb[:4])[0] != JBD2_MAGIC:
        return dict(present=True, error="Journal superblock magic invalid (journal corrupt or external)", size=size)
    btype, bsize, maxlen, first, seq, start = struct.unpack(">IIIIII", sb[4:28]) if False else (
        struct.unpack(">I", sb[4:8])[0], struct.unpack(">I", sb[12:16])[0], struct.unpack(">I", sb[16:20])[0], struct.unpack(">I", sb[20:24])[0],
        struct.unpack(">I", sb[24:28])[0], struct.unpack(">I", sb[28:32])[0])
    incompat = struct.unpack(">I", sb[40:44])[0]
    csum_v3 = bool(incompat & 0x10)
    r = dict(present=True, size=size, block_size=bsize, blocks=maxlen, first_block=first, first_sequence=seq, start_block=start,
             needs_recovery=start != 0, features_incompat=hex(incompat), transactions=0, logged_blocks=0, sequences=[], logged_inode_table_blocks=0)
    if start == 0:
        r["note"] = "Journal is empty/clean (no uncommitted transactions); historical transactions may still exist on disk but are not indexed."
    tag = 16 if csum_v3 else 8
    blk = first
    scanned = 0
    while blk < min(maxlen, max_blocks):
        b = session.read(f, blk * bsize, 12)
        if len(b) < 12 or struct.unpack(">I", b[:4])[0] != JBD2_MAGIC:
            blk += 1
            scanned += 1
            if scanned > 4096 and r["transactions"] == 0:
                break
            continue
        typ, sq = struct.unpack(">II", b[4:12])
        if typ == 1:  # descriptor
            data = session.read(f, blk * bsize, bsize)
            p = 12
            n = 0
            while p + tag <= len(data):
                flags = struct.unpack(">I", data[p + 4:p + 8])[0] if csum_v3 else struct.unpack(">H", data[p + 6:p + 8])[0]
                n += 1
                p += tag + (0 if flags & 2 else 16)
                if flags & 8:
                    break
            r["logged_blocks"] += n
            blk += 1 + n
            continue
        if typ == 2:
            r["transactions"] += 1
            if len(r["sequences"]) < 1000:
                r["sequences"].append(sq)
        blk += 1
    return r
