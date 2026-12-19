"""NTFS analysis: boot health, $MFT record parsing (SI/FN timestamps), $UsnJrnl:$J, $Recycle.Bin ($I), $LogFile sanity."""
from __future__ import annotations

import struct
from typing import Iterator, Optional

from ..core.filesystem_engine import FilesystemSession
from ..core.image_handler import ImageHandle
from ..core.partition_parser import Partition
from ..utils.formatting import filetime_to_iso
from ..utils.logger import get_logger

log = get_logger("ntfs")

USN_REASONS = {0x1: "DATA_OVERWRITE", 0x2: "DATA_EXTEND", 0x4: "DATA_TRUNCATION", 0x10: "NAMED_DATA_OVERWRITE", 0x20: "NAMED_DATA_EXTEND", 0x40: "NAMED_DATA_TRUNCATION",
               0x100: "FILE_CREATE", 0x200: "FILE_DELETE", 0x400: "EA_CHANGE", 0x800: "SECURITY_CHANGE", 0x1000: "RENAME_OLD_NAME", 0x2000: "RENAME_NEW_NAME",
               0x4000: "INDEXABLE_CHANGE", 0x8000: "BASIC_INFO_CHANGE", 0x10000: "HARD_LINK_CHANGE", 0x20000: "COMPRESSION_CHANGE", 0x40000: "ENCRYPTION_CHANGE",
               0x80000: "OBJECT_ID_CHANGE", 0x100000: "REPARSE_POINT_CHANGE", 0x200000: "STREAM_CHANGE", 0x80000000: "CLOSE"}


def boot_health(h: ImageHandle, part: Partition) -> list[dict]:
    issues: list[dict] = []
    d = part.fs.details
    ss, base = d["bytes_per_sector"], part.byte_offset
    boot = h.read(base, 512)
    if boot[510:512] != b"\x55\xaa":
        issues.append(dict(severity="error", check="boot_signature", detail="0x55AA missing"))
    vol_bytes = d["total_sectors"] * ss
    if vol_bytes + ss > part.size_bytes:
        issues.append(dict(severity="error", check="volume_size", detail="Boot sector volume size exceeds partition size (truncated image or wrong partition table)"))
    else:
        bak = h.read(base + vol_bytes, 512)  # backup boot sector is the sector after the last volume sector
        if bak[:512] != boot[:512]:
            issues.append(dict(severity="warning", check="backup_boot_sector", detail="Backup boot sector differs from or is missing relative to primary"))
    cs = d["cluster_size"]
    for nm, cl in (("$MFT", d["mft_cluster"]), ("$MFTMirr", d["mftmirr_cluster"])):
        rec = h.read(base + cl * cs, 4)
        if rec != b"FILE":
            issues.append(dict(severity="error", check=nm.strip("$").lower() + "_signature", detail=f"{nm} first record signature is {rec!r}, expected b'FILE'"))
    return issues


def _fixup(rec: bytearray, ss: int = 512) -> bool:
    uso, usc = struct.unpack_from("<HH", rec, 4)
    if uso + usc * 2 > len(rec) or usc < 2:
        return False
    usn = rec[uso:uso + 2]
    for i in range(1, usc):
        end = i * ss - 2
        if end + 2 > len(rec) or rec[end:end + 2] != usn:
            return False
        rec[end:end + 2] = rec[uso + 2 * i:uso + 2 * i + 2]
    return True


def iter_mft_records(session: FilesystemSession, limit: Optional[int] = None) -> Iterator[dict]:
    """Yield parsed $MFT records: number, flags, in_use, sequence, names, SI/FN timestamps. Unparseable records are reported with an 'error'."""
    d = session.partition.fs.details
    rsz = d["mft_record_size"]
    f = session.fs.open_meta(inode=0)
    size = f.info.meta.size
    nrec = size // rsz
    if limit:
        nrec = min(nrec, limit)
    chunk_recs = max(1, (4 << 20) // rsz)
    n = 0
    while n < nrec:
        cnt = min(chunk_recs, nrec - n)
        data = session.read(f, n * rsz, cnt * rsz)
        for i in range(len(data) // rsz):
            raw = bytearray(data[i * rsz:(i + 1) * rsz])
            num = n + i
            sig = bytes(raw[:4])
            if sig == b"\0\0\0\0":
                continue
            if sig != b"FILE":
                yield dict(record=num, error=f"bad signature {sig!r}" + (" (BAAD: failed multi-sector transfer)" if sig == b"BAAD" else ""))
                continue
            if not _fixup(raw):
                yield dict(record=num, error="fixup validation failed (torn write or corruption)")
                continue
            rec = _parse_record(num, raw)
            yield rec
        n += cnt


def _parse_record(num: int, raw: bytearray) -> dict:
    flags, = struct.unpack_from("<H", raw, 22)
    seq, links, aoff = struct.unpack_from("<HHH", raw, 16)
    base_ref, = struct.unpack_from("<Q", raw, 32)
    rec = dict(record=num, sequence=seq, link_count=links, in_use=bool(flags & 1), is_dir=bool(flags & 2), base_record=base_ref & 0xFFFFFFFFFFFF, names=[], si=None, fn=[], has_ads=False)
    p = aoff
    while p + 16 <= len(raw):
        atype, alen = struct.unpack_from("<II", raw, p)
        if atype == 0xFFFFFFFF or alen == 0 or p + alen > len(raw):
            break
        nonres, nlen = raw[p + 8], raw[p + 9]
        if not nonres:
            clen, coff = struct.unpack_from("<IH", raw, p + 16)
            c = bytes(raw[p + coff:p + coff + clen])
            if atype == 0x10 and len(c) >= 48:
                rec["si"] = dict(zip(("created", "modified", "mft_modified", "accessed"), map(filetime_to_iso, struct.unpack_from("<4Q", c, 0))))
                rec["si_flags"] = struct.unpack_from("<I", c, 32)[0]
            elif atype == 0x30 and len(c) >= 66:
                nl, ns = c[64], c[65]
                rec["fn"].append(dict(parent=struct.unpack_from("<Q", c, 0)[0] & 0xFFFFFFFFFFFF, namespace=ns,
                                      name=c[66:66 + nl * 2].decode("utf-16le", "replace"),
                                      **dict(zip(("created", "modified", "mft_modified", "accessed"), map(filetime_to_iso, struct.unpack_from("<4Q", c, 8))))))
        if atype == 0x80 and nlen:
            rec["has_ads"] = True
        p += alen
    return rec


def mft_summary(session: FilesystemSession, limit: Optional[int] = None) -> dict:
    tot = used = free = dirs = bad = 0
    for r in iter_mft_records(session, limit):
        tot += 1
        if "error" in r:
            bad += 1
        elif r["in_use"]:
            used += 1
            dirs += r["is_dir"]
        else:
            free += 1
    return dict(records_parsed=tot, in_use=used, not_in_use=free, directories=dirs, bad_records=bad)


def parse_usn_buffer(data: bytes) -> tuple[list[dict], int]:
    """Parse USN_RECORD_V2 entries from a buffer. Returns (records, consumed_bytes). Skips zero padding and garbage in 8-byte steps."""
    out: list[dict] = []
    i = 0
    while i + 60 <= len(data):
        rl, maj = struct.unpack_from("<IH", data, i)
        if rl == 0:
            i += 8
            continue
        if maj != 2 or rl < 60 or rl > 1024:
            i += 8
            continue
        if i + rl > len(data):
            break  # record continues in next buffer
        fref, pref, usn, ts, reason, _src, _sid, fattr, nl, no = struct.unpack_from("<QQqQIIIIHH", data, i + 8)
        name = data[i + no:i + no + nl].decode("utf-16le", "replace")
        out.append(dict(usn=usn, timestamp=filetime_to_iso(ts), file_ref=fref & 0xFFFFFFFFFFFF, parent_ref=pref & 0xFFFFFFFFFFFF, reason=reason,
                        reasons=[v for k, v in USN_REASONS.items() if reason & k], attributes=fattr, name=name))
        i += (rl + 7) & ~7
    return out, i


def iter_usn_records(session: FilesystemSession, max_bytes: int = 512 << 20) -> Iterator[dict]:
    """Parse USN_RECORD_V2 entries from $Extend\\$UsnJrnl:$J, skipping sparse (never-written) ranges."""
    try:
        f = session.fs.open("/$Extend/$UsnJrnl")
    except OSError:
        return
    j = None
    for a in f:
        if a.info.type == 128 and a.info.name == b"$J":
            j = a
            break
    if j is None:
        return
    spans = []
    for r in j:
        if not r.flags & getattr(__import__("pytsk3"), "TSK_FS_ATTR_RUN_FLAG_SPARSE", 2):
            spans.append((r.offset * session.block_size, r.len * session.block_size))
    budget = max_bytes
    for off, ln in spans:
        pos, end = off, min(off + ln, j.info.size)
        while pos < end and budget > 0:
            data = session.read(f, pos, min(1 << 20, end - pos), 128, j.info.id)
            if not data:
                break
            budget -= len(data)
            recs, i = parse_usn_buffer(data)
            yield from recs
            pos += i if i else len(data)


def recycle_bin_entries(session: FilesystemSession) -> list[dict]:
    """Parse $Recycle.Bin $I metadata files (Vista+ v1 and Win10 v2)."""
    out: list[dict] = []
    for sid in session.list_dir("/$Recycle.Bin"):
        for name in session.list_dir(f"/$Recycle.Bin/{sid}"):
            if not name.startswith("$I"):
                continue
            try:
                b = session.read_path(f"/$Recycle.Bin/{sid}/{name}", 1 << 20)
            except Exception as e:
                out.append(dict(sid=sid, entry=name, error=str(e)))
                continue
            if len(b) < 24:
                out.append(dict(sid=sid, entry=name, error="short $I file"))
                continue
            ver, size, ts = struct.unpack_from("<QQQ", b, 0)
            if ver == 2:
                nchars = struct.unpack_from("<I", b, 24)[0]
                path = b[28:28 + nchars * 2].decode("utf-16le", "replace").rstrip("\0")
            else:
                path = b[24:24 + 520].decode("utf-16le", "replace").split("\0")[0]
            out.append(dict(sid=sid, entry=name, version=ver, original_size=size, deleted_utc=filetime_to_iso(ts), original_path=path,
                            data_file=f"/$Recycle.Bin/{sid}/$R{name[2:]}", data_exists=session.exists(f"/$Recycle.Bin/{sid}/$R{name[2:]}")))
    return out


def logfile_summary(session: FilesystemSession) -> dict:
    """Signature-level check of $LogFile (restart + record pages). Transaction replay/analysis is NOT implemented."""
    try:
        f = session.fs.open_meta(inode=2)
    except OSError as e:
        return dict(present=False, error=str(e))
    size = f.info.meta.size
    head = session.read(f, 0, 8192)
    return dict(present=True, size=size, restart_areas_valid=head[:4] == b"RSTR" and head[4096:4100] == b"RSTR",
                first_record_page=session.read(f, 8192, 4) == b"RCRD",
                limitation="Only structural signatures are verified; $LogFile transaction contents are not decoded.")
