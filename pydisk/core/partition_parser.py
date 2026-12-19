"""Partition table parsing (MBR, extended/EBR, protective MBR, GPT) and filesystem identification.

Implemented directly with ``struct`` so results do not depend on external tools. Every structural
inconsistency is reported as a warning rather than silently corrected.
"""
from __future__ import annotations

import struct
import uuid
import zlib
from dataclasses import asdict, dataclass, field
from typing import Optional

from ..constants import MAX_PARTITIONS
from .image_handler import ImageHandle

MBR_TYPES = {
    0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended (CHS)", 0x06: "FAT16", 0x07: "NTFS/exFAT/HPFS", 0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)", 0x0F: "Extended (LBA)", 0x11: "Hidden FAT12", 0x14: "Hidden FAT16", 0x17: "Hidden NTFS",
    0x1B: "Hidden FAT32", 0x27: "Windows RE", 0x82: "Linux swap", 0x83: "Linux", 0x85: "Linux extended", 0x8E: "Linux LVM",
    0xA5: "FreeBSD", 0xAF: "HFS/HFS+", 0xEE: "GPT protective", 0xEF: "EFI System", 0xFD: "Linux RAID",
}
GPT_TYPES = {
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI System", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft basic data",
    "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft reserved", "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows recovery",
    "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3": "Windows LDM metadata", "AF9B60A0-1431-4F62-BC68-3311714A69AD": "Windows LDM data",
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux filesystem", "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap",
    "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM", "A19D880F-05FC-4D3B-A006-743F0F84911E": "Linux RAID",
    "21686148-6449-6E6F-744E-656564454649": "BIOS boot", "48465300-0000-11AA-AA11-00306543ECAC": "Apple HFS+",
    "7C3457EF-0000-11AA-AA11-00306543ECAC": "Apple APFS",
}
MBR_EXTENDED = (0x05, 0x0F, 0x85)


@dataclass
class FsInfo:
    type: str = "unknown"
    label: str = ""
    details: dict = field(default_factory=dict)
    tsk_supported: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class Partition:
    index: int
    scheme: str  # mbr | gpt | none
    start_sector: int
    end_sector: int
    sector_count: int
    size_bytes: int
    byte_offset: int
    type_code: str = ""
    type_desc: str = ""
    name: str = ""
    bootable: bool = False
    kind: str = "primary"  # primary | logical | extended-container | whole-image
    filesystem: str = "unknown"
    fs: Optional[FsInfo] = None
    unique_guid: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def is_container(self) -> bool:
        return self.kind == "extended-container"

    def asdict(self) -> dict:
        d = asdict(self)
        return d


@dataclass
class PartitionTable:
    scheme: str  # mbr | gpt | gpt+protective-mbr | none | unknown
    sector_size: int
    partitions: list[Partition]
    warnings: list[str] = field(default_factory=list)
    disk_guid: str = ""
    protective_mbr: bool = False
    mbr_signature: str = ""

    def by_index(self, idx: int) -> Optional[Partition]:
        return next((p for p in self.partitions if p.index == idx), None)

    def usable(self) -> list[Partition]:
        return [p for p in self.partitions if not p.is_container]


# ---------------------------------------------------------------- filesystem identification
def identify_filesystem(h: ImageHandle, offset: int, length: Optional[int] = None) -> FsInfo:
    """Identify the filesystem at byte *offset* from on-disk signatures and validate key BPB/superblock fields."""
    boot = h.read(offset, 4096)
    if len(boot) < 512:
        return FsInfo(warnings=["Region shorter than one sector"])
    if boot[3:11] == b"NTFS    ":
        return _ntfs(boot)
    if boot[3:11] == b"EXFAT   ":
        return _exfat(boot)
    if boot[3:11] == b"-FVE-FS-" or boot[160:168] == b"-FVE-FS-":
        return FsInfo("BitLocker", warnings=["Volume is BitLocker encrypted; contents cannot be analyzed without recovery key/FVEK."])
    if len(boot) >= 1082 and struct.unpack_from("<H", boot, 1080)[0] == 0xEF53:
        return _ext(boot[1024:2048])
    fat = _fat(boot)
    if fat:
        return fat
    if boot[:4] == b"LUKS":
        return FsInfo("LUKS", warnings=["LUKS encrypted container; not analyzable without key."])
    if len(boot) >= 4096 and boot[4086:4096] == b"SWAPSPACE2":
        return FsInfo("Linux swap")
    if boot[:4] == b"XFSB":
        return FsInfo("XFS", warnings=["XFS recognized but not supported by The Sleuth Kit."])
    if boot[1024:1026] in (b"H+", b"HX"):
        return FsInfo("HFS+", tsk_supported=True)
    if boot[32:36] == b"NXSB":
        return FsInfo("APFS", warnings=["APFS recognized; TSK support is limited."])
    sb = h.read(offset + 0x10040, 8)
    if sb == b"_BHRfS_M":
        return FsInfo("Btrfs", warnings=["Btrfs recognized but not supported by The Sleuth Kit."])
    return FsInfo("unknown")


def _ntfs(b: bytes) -> FsInfo:
    bps, spc = struct.unpack_from("<HB", b, 11)
    total, mft, mirr = struct.unpack_from("<QQQ", b, 40)
    cpr = struct.unpack_from("<b", b, 64)[0]
    rec = (1 << -cpr) if cpr < 0 else cpr * spc * bps
    serial = struct.unpack_from("<Q", b, 72)[0]
    w = []
    if bps not in (512, 1024, 2048, 4096):
        w.append(f"Implausible NTFS bytes/sector {bps}")
    if spc == 0 or spc & (spc - 1):
        w.append(f"Implausible NTFS sectors/cluster {spc}")
    if b[510:512] != b"\x55\xaa":
        w.append("Missing 0x55AA boot signature")
    return FsInfo("NTFS", details=dict(bytes_per_sector=bps, sectors_per_cluster=spc, cluster_size=bps * spc, total_sectors=total,
                                       mft_cluster=mft, mftmirr_cluster=mirr, mft_record_size=rec, serial=f"{serial:016X}"),
                  tsk_supported=True, warnings=w)


def _exfat(b: bytes) -> FsInfo:
    vol_len, fat_off, fat_len, heap_off, clusters, root = struct.unpack_from("<QIIIII", b, 72)[0:1] + struct.unpack_from("<IIIII", b, 80)
    bps_shift, spc_shift = b[108], b[109]
    serial = struct.unpack_from("<I", b, 100)[0]
    w = []
    if not 9 <= bps_shift <= 12:
        w.append(f"Implausible exFAT bytes-per-sector shift {bps_shift}")
    return FsInfo("exFAT", details=dict(bytes_per_sector=1 << bps_shift, sectors_per_cluster=1 << spc_shift, volume_length_sectors=vol_len,
                                        fat_offset=fat_off, cluster_heap_offset=heap_off, cluster_count=clusters, root_cluster=root,
                                        serial=f"{serial:08X}"), tsk_supported=True, warnings=w)


def _fat(b: bytes) -> Optional[FsInfo]:
    if b[510:512] != b"\x55\xaa" or b[0] not in (0xEB, 0xE9):
        return None
    bps, spc, rsvd, nfats, root_ent, tot16, media, fsz16 = struct.unpack_from("<HBHBHHBH", b, 11)
    tot32, = struct.unpack_from("<I", b, 32)
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1) or rsvd == 0 or nfats not in (1, 2, 3, 4):
        return None
    fsz32, = struct.unpack_from("<I", b, 36)
    fsz = fsz16 or fsz32
    total = tot16 or tot32
    root_secs = (root_ent * 32 + bps - 1) // bps
    data = total - (rsvd + nfats * fsz + root_secs)
    clusters = data // spc if spc else 0
    if clusters <= 0:
        return None
    ftype = "FAT12" if clusters < 4085 else "FAT16" if clusters < 65525 else "FAT32"
    structural32 = fsz16 == 0 and root_ent == 0 and fsz32 != 0  # FAT32 BPB layout (no fixed root directory)
    w0: list[str] = []
    if structural32 and ftype != "FAT32":
        w0.append(f"BPB is FAT32-style but cluster count {clusters} is below the 65525 FAT32 minimum; treated as FAT32 (non-standard volume)")
        ftype = "FAT32"
    elif not structural32 and ftype == "FAT32":
        ftype = "FAT16"
    off = 71 if ftype == "FAT32" else 43
    label = b[off:off + 11].decode("ascii", "replace").strip()
    serial = struct.unpack_from("<I", b, 67 if ftype == "FAT32" else 39)[0]
    d = dict(bytes_per_sector=bps, sectors_per_cluster=spc, reserved_sectors=rsvd, fat_count=nfats, fat_size_sectors=fsz,
             total_sectors=total, cluster_count=clusters, root_entries=root_ent, media=media, serial=f"{serial:08X}",
             oem=b[3:11].decode("ascii", "replace").strip())
    w = w0
    if ftype == "FAT32":
        d["root_cluster"] = struct.unpack_from("<I", b, 44)[0]
        d["fsinfo_sector"], d["backup_boot_sector"] = struct.unpack_from("<HH", b, 48)
    return FsInfo(ftype, label if label != "NO NAME" else "", d, True, w)


def _ext(sb: bytes) -> FsInfo:
    (inodes, blocks_lo, _rb, free_blocks, free_inodes, first_data, log_bs, _lc, bpg, _cpg, ipg) = struct.unpack_from("<11I", sb, 0)
    state, errors = struct.unpack_from("<HH", sb, 58)
    rev = struct.unpack_from("<I", sb, 76)[0]
    compat, incompat, rocompat = struct.unpack_from("<III", sb, 92)
    uid = uuid.UUID(bytes=sb[104:120])
    label = sb[120:136].split(b"\0")[0].decode("utf-8", "replace")
    last_mounted = sb[136:200].split(b"\0")[0].decode("utf-8", "replace")
    blocks_hi = struct.unpack_from("<I", sb, 0x150)[0] if incompat & 0x80 else 0
    desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if incompat & 0x80 else 32
    journal_inum = struct.unpack_from("<I", sb, 0xE0)[0]
    inode_size = struct.unpack_from("<H", sb, 88)[0] if rev else 128
    blocks = blocks_lo | (blocks_hi << 32)
    ext4_incompat = 0x40 | 0x80 | 0x200 | 0x400 | 0x1000  # extents,64bit,flex_bg,ea_inode,inline_data..
    ext4_ro = 0x8 | 0x10 | 0x20  # huge_file, dir_nlink, extra_isize
    if incompat & ext4_incompat or rocompat & ext4_ro:
        t = "EXT4"
    elif compat & 0x4:
        t = "EXT3"
    else:
        t = "EXT2"
    w = []
    if not state & 1:
        w.append("Filesystem was not cleanly unmounted (state flag 'valid' not set)")
    if state & 2:
        w.append("Filesystem state flags report errors")
    if compat & 0x4 and incompat & 0x4:
        w.append("Journal needs recovery (uncommitted transactions present)")
    return FsInfo(t, label, dict(uuid=str(uid), block_size=1024 << log_bs, block_count=blocks, inode_count=inodes, blocks_per_group=bpg,
                                 inodes_per_group=ipg, free_blocks=free_blocks, free_inodes=free_inodes, first_data_block=first_data, inode_size=inode_size, state=state,
                                 feature_compat=compat, feature_incompat=incompat, feature_ro_compat=rocompat, has_journal=bool(compat & 4),
                                 journal_inode=journal_inum, desc_size=desc_size, last_mounted=last_mounted, errors_behavior=errors),
                  tsk_supported=True, warnings=w)


# ---------------------------------------------------------------- partition tables
def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=b)).upper()


def parse_partition_table(h: ImageHandle) -> PartitionTable:
    """Detect and parse the partition scheme; falls back to a single whole-image filesystem."""
    ss = h.sector_size
    s0 = h.read(0, ss if ss >= 512 else 512)
    warnings: list[str] = []
    if h.size < 512:
        return PartitionTable("unknown", ss, [], ["Image smaller than one sector; cannot contain a partition table or filesystem"])
    fs0 = identify_filesystem(h, 0)
    entries = _mbr_entries(s0) if s0[510:512] == b"\x55\xaa" else None
    sane = entries is not None and _mbr_sane(entries, h.size // ss)
    if fs0.type != "unknown" and not (sane and any(e["type"] for e in entries)):
        p = Partition(1, "none", 0, h.size // ss - 1, h.size // ss, h.size, 0, "", "Whole image", kind="whole-image",
                      filesystem=fs0.type, fs=fs0)
        return PartitionTable("none", ss, [p], ["No partition table; filesystem starts at sector 0"])
    gpt_hdr = h.read(ss, ss)
    protective = bool(entries) and any(e["type"] == 0xEE for e in entries)
    if gpt_hdr[:8] == b"EFI PART" or protective:
        tbl = _parse_gpt(h, ss, protective)
        if tbl:
            return tbl
        warnings.append("Protective MBR present but GPT header is invalid; attempted backup header too")
    if entries is None:
        return PartitionTable("unknown", ss, [], ["No valid MBR signature (0x55AA) and no recognizable filesystem at sector 0"])
    if not sane:
        warnings.append("MBR partition entries are inconsistent with image size (possible corruption, wiped table, or wrong sector size)")
    return _parse_mbr(h, ss, s0, entries, warnings)


def _mbr_entries(sec: bytes) -> list[dict]:
    out = []
    for i in range(4):
        e = sec[446 + 16 * i: 462 + 16 * i]
        status, ptype, lba, cnt = e[0], e[4], struct.unpack_from("<I", e, 8)[0], struct.unpack_from("<I", e, 12)[0]
        out.append(dict(slot=i + 1, status=status, type=ptype, lba=lba, count=cnt))
    return out


def _mbr_sane(entries: list[dict], total_sectors: int) -> bool:
    used = [e for e in entries if e["type"] or e["count"]]
    if not used:
        return True
    for e in used:
        if e["status"] not in (0, 0x80) or e["count"] == 0 or e["lba"] + e["count"] > total_sectors and e["type"] != 0xEE:
            return False
    return True


def _mk(idx: int, scheme: str, start: int, count: int, ss: int, **kw) -> Partition:
    return Partition(idx, scheme, start, start + count - 1, count, count * ss, start * ss, **kw)


def _parse_mbr(h: ImageHandle, ss: int, s0: bytes, entries: list[dict], warnings: list[str]) -> PartitionTable:
    total = h.size // ss
    parts: list[Partition] = []
    idx = 0
    for e in entries:
        if not e["type"] or not e["count"]:
            continue
        idx += 1
        if e["type"] in MBR_EXTENDED:
            p = _mk(idx, "mbr", e["lba"], e["count"], ss, type_code=f"0x{e['type']:02X}", type_desc=MBR_TYPES.get(e["type"], "Extended"),
                    bootable=e["status"] == 0x80, kind="extended-container", filesystem="-")
            parts.append(p)
            idx = _walk_ebr(h, ss, e["lba"], parts, idx, total, warnings)
            continue
        p = _mk(idx, "mbr", e["lba"], e["count"], ss, type_code=f"0x{e['type']:02X}", type_desc=MBR_TYPES.get(e["type"], f"Unknown type 0x{e['type']:02X}"),
                bootable=e["status"] == 0x80)
        if e["lba"] + e["count"] > total:
            p.warnings.append(f"Partition extends beyond image end (needs {e['lba'] + e['count']} sectors, image has {total})")
        parts.append(p)
    _annotate(h, parts)
    sig = f"{struct.unpack_from('<I', s0, 440)[0]:08X}"
    return PartitionTable("mbr", ss, parts, warnings, mbr_signature=sig)


def _walk_ebr(h: ImageHandle, ss: int, ext_start: int, parts: list[Partition], idx: int, total: int, warnings: list[str]) -> int:
    cur, seen = ext_start, set()
    while len(parts) < MAX_PARTITIONS:
        if cur in seen:
            warnings.append(f"EBR loop detected at sector {cur}")
            break
        seen.add(cur)
        sec = h.read(cur * ss, ss)
        if len(sec) < 512 or sec[510:512] != b"\x55\xaa":
            warnings.append(f"Invalid EBR signature at sector {cur}")
            break
        e = _mbr_entries(sec)
        first, nxt = e[0], e[1]
        if first["type"] and first["count"]:
            idx += 1
            start = cur + first["lba"]
            p = _mk(idx, "mbr", start, first["count"], ss, type_code=f"0x{first['type']:02X}",
                    type_desc=MBR_TYPES.get(first["type"], "Unknown"), kind="logical", bootable=first["status"] == 0x80)
            if start + first["count"] > total:
                p.warnings.append("Logical partition extends beyond image end")
            parts.append(p)
        if nxt["type"] in MBR_EXTENDED and nxt["lba"]:
            cur = ext_start + nxt["lba"]
        else:
            break
    return idx


def _parse_gpt(h: ImageHandle, ss: int, protective: bool) -> Optional[PartitionTable]:
    warnings: list[str] = []
    total = h.size // ss
    hdr = _read_gpt_header(h, ss, 1)
    if hdr is None:
        hdr = _read_gpt_header(h, ss, total - 1)
        if hdr is None:
            return None
        warnings.append("Primary GPT header invalid; using BACKUP header")
    else:
        bk = _read_gpt_header(h, ss, hdr["backup_lba"]) if hdr["backup_lba"] < total else None
        if bk is None:
            warnings.append("Backup GPT header missing or invalid (image truncated, or backup not at last LBA)")
        elif bk["entries_crc"] != hdr["entries_crc"]:
            warnings.append("Primary and backup GPT entry-array CRCs differ")
    n, esz = hdr["num_entries"], hdr["entry_size"]
    if esz < 128 or esz > 4096 or n > 4096 or n * esz > 16 << 20:
        warnings.append(f"Implausible GPT entry table (entries={n}, size={esz})")
        return PartitionTable("gpt", ss, [], warnings, hdr["disk_guid"], protective)
    raw = h.read(hdr["entries_lba"] * ss, n * esz)
    if len(raw) < n * esz:
        warnings.append("GPT entry array truncated by end of image")
    elif zlib.crc32(raw) & 0xFFFFFFFF != hdr["entries_crc"]:
        warnings.append("GPT entry array CRC32 mismatch (table modified or corrupted)")
    parts: list[Partition] = []
    for i in range(len(raw) // esz):
        e = raw[i * esz:(i + 1) * esz]
        if e[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        if last < first:
            warnings.append(f"GPT entry {i + 1} has end < start; skipped")
            continue
        tg = _guid(e[:16])
        p = _mk(i + 1, "gpt", first, last - first + 1, ss, type_code=tg, type_desc=GPT_TYPES.get(tg, "Unknown"),
                name=e[56:128].decode("utf-16le", "replace").split("\0")[0], unique_guid=_guid(e[16:32]),
                bootable=bool(struct.unpack_from("<Q", e, 48)[0] & 4))
        if last >= total:
            p.warnings.append("Partition extends beyond image end")
        parts.append(p)
    _annotate(h, parts)
    return PartitionTable("gpt+protective-mbr" if protective else "gpt", ss, parts, warnings, hdr["disk_guid"], protective)


def _read_gpt_header(h: ImageHandle, ss: int, lba: int) -> Optional[dict]:
    b = h.read(lba * ss, ss)
    if len(b) < 92 or b[:8] != b"EFI PART":
        return None
    hsz = struct.unpack_from("<I", b, 12)[0]
    if hsz < 92 or hsz > ss:
        return None
    crc = struct.unpack_from("<I", b, 16)[0]
    chk = b[:16] + b"\0\0\0\0" + b[20:hsz]
    if zlib.crc32(chk) & 0xFFFFFFFF != crc:
        return None
    cur, bk, fu, lu = struct.unpack_from("<QQQQ", b, 24)
    elba, n, esz, ecrc = struct.unpack_from("<QIII", b, 72)
    return dict(current_lba=cur, backup_lba=bk, first_usable=fu, last_usable=lu, disk_guid=_guid(b[56:72]), entries_lba=elba,
                num_entries=n, entry_size=esz, entries_crc=ecrc)


def _annotate(h: ImageHandle, parts: list[Partition]) -> None:
    for p in parts:
        if p.is_container:
            continue
        p.fs = identify_filesystem(h, p.byte_offset, p.size_bytes)
        p.filesystem = p.fs.type
        p.warnings += p.fs.warnings
