"""Filesystem-aware examination through The Sleuth Kit (pytsk3). Read-only, lazy traversal, malformed-metadata tolerant."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Iterator, Optional

from ..constants import MAX_DIR_DEPTH
from ..exceptions import DependencyError, FilesystemError, UnsupportedFormatError
from ..utils.formatting import epoch_to_iso, filetime_to_iso
from ..utils.logger import get_logger
from .image_handler import ImageHandle
from .partition_parser import Partition

log = get_logger("fs")
try:
    import pytsk3  # type: ignore
except Exception:  # pragma: no cover
    pytsk3 = None

_TYPE_NAMES: dict[int, str] = {}
if pytsk3:
    for _n, _label in (("REG", "file"), ("DIR", "dir"), ("LNK", "symlink"), ("FIFO", "fifo"), ("CHR", "chardev"), ("BLK", "blockdev"),
                       ("SOCK", "socket"), ("VIRT", "virtual"), ("WHT", "whiteout"), ("UNDEF", "undefined")):
        _TYPE_NAMES[getattr(pytsk3, f"TSK_FS_META_TYPE_{_n}", -99)] = _label
_FSTYPE_NAMES: dict[int, str] = {}
if pytsk3:
    for _name in dir(pytsk3):
        if _name.startswith("TSK_FS_TYPE_") and not any(x in _name for x in ("DETECT", "UNSUPP")):
            _FSTYPE_NAMES.setdefault(getattr(pytsk3, _name), _name[12:])

TZ_UTC = "UTC"
TZ_FAT = "local-time-unknown-zone (FAT stores local time; values shown unadjusted)"
TZ_EXFAT = "exFAT local time (zone offset not applied by parser; verify)"


@dataclass
class FsEntry:
    path: str
    name: str
    inode: str
    entry_type: str
    allocated: bool
    deleted: bool
    size: int = 0
    mode: str = ""
    uid: Optional[int] = None
    gid: Optional[int] = None
    nlink: Optional[int] = None
    crtime: Optional[str] = None
    mtime: Optional[str] = None
    atime: Optional[str] = None
    ctime: Optional[str] = None
    tz_basis: str = TZ_UTC
    is_hidden: Optional[bool] = None
    is_system: Optional[bool] = None
    is_ads: bool = False
    parent_inode: Optional[int] = None
    recoverability: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def addr(self) -> int:
        return int(self.inode.split("-")[0])

    def asdict(self) -> dict:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        return d

    def db_row(self, evidence_pk: int, partition_idx: int) -> dict:
        d = self.asdict()
        d.update(evidence_pk=evidence_pk, partition_idx=partition_idx, allocated=int(self.allocated), deleted=int(self.deleted),
                 is_hidden=None if self.is_hidden is None else int(self.is_hidden),
                 is_system=None if self.is_system is None else int(self.is_system), is_ads=int(self.is_ads))
        d["entry_type"] = self.entry_type
        d.pop("parent_inode", None)
        return d


class FilesystemSession:
    """Open filesystem inside a partition (or whole image) at its byte offset."""

    def __init__(self, handle: ImageHandle, partition: Partition):
        if pytsk3 is None:
            raise DependencyError("pytsk3 is required for filesystem analysis (pip install pytsk3; apt install sleuthkit).")
        self.handle, self.partition = handle, partition
        self._img = handle.tsk_img()
        fsname = partition.filesystem
        if partition.fs is not None and not partition.fs.tsk_supported:
            raise UnsupportedFormatError(f"Partition {partition.index}: filesystem '{fsname}' is not supported by the Sleuth Kit backend"
                                         + (f" ({'; '.join(partition.fs.warnings)})" if partition.fs.warnings else ""))
        try:
            self.fs = pytsk3.FS_Info(self._img, offset=partition.byte_offset)
        except OSError as e:
            raise FilesystemError(f"Sleuth Kit could not open filesystem at offset {partition.byte_offset} (partition {partition.index}, "
                                  f"detected '{fsname}'): {e}. The filesystem may be corrupted or unsupported.") from e
        info = self.fs.info
        self.tsk_type = _FSTYPE_NAMES.get(info.ftype, f"type{info.ftype}")
        self.family = "ntfs" if "NTFS" in self.tsk_type else "exfat" if "EXFAT" in self.tsk_type else "fat" if "FAT" in self.tsk_type \
            else "ext" if "EXT" in self.tsk_type else "other"
        self.block_size = info.block_size
        self.block_count = info.block_count
        self.root_inode = info.root_inum
        self.errors: list[str] = []
        self._fat_attrs: Optional[dict[int, int]] = None
        self._fat_attrs_tried = False
        self.tz_basis = TZ_FAT if self.family == "fat" else TZ_EXFAT if self.family == "exfat" else TZ_UTC

    # ---------------------------------------------------------------- traversal
    def iter_entries(self, start: str = "/", recurse: bool = True, include_allocated: bool = True, include_deleted: bool = True,
                     deep_attrs: bool = True, max_depth: int = MAX_DIR_DEPTH, alloc_map=None) -> Iterator[FsEntry]:
        """Lazily yield FsEntry for every name below *start*. Errors are recorded in self.errors, never swallowed silently."""
        try:
            d0 = self.fs.open_dir(path=start)
        except OSError as e:
            raise FilesystemError(f"Cannot open directory {start!r}: {e}") from e
        base = "" if start in ("/", "") else start.rstrip("/")
        stack: list[tuple[object, str, int, int]] = [(d0, base, 0, self.root_inode)]
        visited: set[int] = set()
        while stack:
            dirobj, dpath, depth, dino = stack.pop()
            try:
                children = list(dirobj)
            except OSError as e:
                self._err(f"Directory listing failed in {dpath or '/'}: {e}")
                continue
            subdirs = []
            for f in children:
                try:
                    for ent in self._entries_for(f, dpath, dino, deep_attrs, alloc_map):
                        if (ent.deleted and not include_deleted) or (not ent.deleted and not include_allocated):
                            continue
                        yield ent
                    sub = self._subdir_target(f, depth, visited, recurse, include_deleted)
                    if sub is not None:
                        subdirs.append((sub[0], dpath + "/" + sub[1], depth + 1, sub[2]))
                except Exception as e:  # malformed metadata must not abort traversal
                    nm = getattr(getattr(f.info, "name", None), "name", b"?")
                    self._err(f"Entry parse failure in {dpath or '/'} ({nm!r}): {type(e).__name__}: {e}")
            stack.extend(reversed(subdirs))

    def _fat_attr(self, inode: int) -> Optional[int]:
        """FAT hidden/system flags come from raw directory entries (pytsk3 does not expose them). FAT32 only."""
        if not self._fat_attrs_tried:
            self._fat_attrs_tried = True
            try:
                from ..analyzers.fat import build_attributes
                self._fat_attrs = build_attributes(self)
            except NotImplementedError:
                self._fat_attrs = None
            except Exception as e:  # never hide: record the limitation
                self._err(f"FAT attribute map unavailable: {e}")
        return None if self._fat_attrs is None else self._fat_attrs.get(inode)

    def _err(self, msg: str) -> None:
        log.warning(msg)
        if len(self.errors) < 5000:
            self.errors.append(msg)

    def _subdir_target(self, f, depth: int, visited: set[int], recurse: bool, include_deleted: bool):
        if not recurse or depth + 1 >= MAX_DIR_DEPTH:
            return None
        name = f.info.name
        meta = f.info.meta
        nm = name.name.decode("utf-8", "replace")
        if nm in (".", ".."):
            return None
        is_dir = (meta is not None and meta.type == pytsk3.TSK_FS_META_TYPE_DIR) or (meta is None and name.type == pytsk3.TSK_FS_NAME_TYPE_DIR)
        if not is_dir:
            return None
        addr = meta.addr if meta is not None else name.meta_addr
        if addr in visited:
            return None
        deleted = bool(name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
        if deleted and not include_deleted:
            return None
        visited.add(addr)
        try:
            return self.fs.open_dir(inode=addr), nm, addr
        except OSError as e:
            self._err(f"Cannot descend into {nm!r} (inode {addr}): {e}")
            return None

    def _entries_for(self, f, dpath: str, dino: int, deep: bool, alloc_map) -> Iterator[FsEntry]:
        name = f.info.name
        nm_raw: bytes = name.name
        nm = nm_raw.decode("utf-8", "replace")
        if nm in (".", ".."):
            return
        unalloc_name = bool(name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
        meta = f.info.meta
        reused = False
        if meta is None and name.meta_addr:
            try:
                f = self.fs.open_meta(inode=name.meta_addr)
                meta = f.info.meta
                if meta is not None and unalloc_name and meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC:
                    reused = True  # the inode now belongs to another file; its metadata does not describe this name
            except OSError:
                meta = None
        path = f"{dpath}/{nm}"
        if meta is None or reused:
            yield FsEntry(path=path, name=nm, inode=str(name.meta_addr), entry_type=_TYPE_NAMES.get(name.type, "undefined") if False else "unknown",
                          allocated=False, deleted=True, tz_basis=self.tz_basis, parent_inode=dino,
                          recoverability="metadata_unavailable" if meta is None else "inode_reused",
                          extra=dict(note="Directory entry only; inode metadata unavailable or reassigned to another file",
                                     raw_name_hex=nm_raw.hex() if nm_raw.decode("utf-8", "ignore").encode() != nm_raw else None))
            return
        etype = _TYPE_NAMES.get(meta.type, "undefined")
        allocated = bool(meta.flags & pytsk3.TSK_FS_META_FLAG_ALLOC) and not unalloc_name
        deleted = unalloc_name or bool(meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC)
        ent = FsEntry(path=path, name=nm, inode=str(meta.addr), entry_type=etype, allocated=allocated, deleted=deleted, size=meta.size or 0,
                      mode=oct(meta.mode)[2:] if meta.mode else "", uid=meta.uid, gid=meta.gid, nlink=meta.nlink,
                      crtime=epoch_to_iso(meta.crtime, getattr(meta, "crtime_nano", 0)), mtime=epoch_to_iso(meta.mtime, getattr(meta, "mtime_nano", 0)),
                      atime=epoch_to_iso(meta.atime, getattr(meta, "atime_nano", 0)), ctime=epoch_to_iso(meta.ctime, getattr(meta, "ctime_nano", 0)),
                      tz_basis=self.tz_basis, parent_inode=dino)
        if nm_raw.decode("utf-8", "ignore").encode() != nm_raw:
            ent.extra["raw_name_hex"] = nm_raw.hex()
        if self.family == "ext":
            ent.is_hidden = nm.startswith(".")
            ent.is_system = False
        elif self.family == "ntfs":
            ent.is_system = nm.startswith("$") and meta.addr < 24
            ent.is_hidden = False
        elif self.family == "fat":
            attr = self._fat_attr(meta.addr)
            if attr is not None:
                ent.is_hidden, ent.is_system = bool(attr & 2), bool(attr & 4)
                ent.extra["fat_attributes"] = hex(attr)
        need_attrs = (self.family == "ntfs" and deep) or (deleted and etype == "file")
        ads: list[FsEntry] = []
        if need_attrs:
            try:
                self._inspect_attrs(f, meta, ent, ads, deep, alloc_map)
            except OSError as e:
                self._err(f"Attribute inspection failed for {path}: {e}")
        if ent.deleted and not ent.recoverability:
            ent.recoverability = "not_applicable" if etype != "file" else "unknown"
        yield ent
        for a in ads:
            yield a

    def _inspect_attrs(self, f, meta, ent: FsEntry, ads: list[FsEntry], deep: bool, alloc_map) -> None:
        default_runs: Optional[list[tuple[int, int, bool]]] = None
        default_attr = None
        resident = False
        for a in f:
            at, aid, an = a.info.type, a.info.id, a.info.name
            aname = an.decode("utf-8", "replace") if an else ""
            if self.family == "ntfs":
                if at == 16 and deep:  # $STANDARD_INFORMATION
                    si = self._read_attr(f, a, 72)
                    if len(si) >= 36:
                        flags = struct.unpack_from("<I", si, 32)[0]
                        ent.is_hidden = bool(flags & 0x2)
                        ent.is_system = bool(flags & 0x4) or bool(ent.is_system)
                        ent.extra["ntfs_attr_flags"] = hex(flags)
                        ent.extra["si_times"] = {k: filetime_to_iso(v) for k, v in zip(("created", "modified", "mft_modified", "accessed"), struct.unpack_from("<4Q", si, 0))}
                elif at == 48 and deep:  # $FILE_NAME (use the long-name entry for timestomp comparison)
                    fn = self._read_attr(f, a, 66)
                    if len(fn) >= 66:
                        ns = fn[65]
                        if ns != 2 or "fn_times" not in ent.extra:
                            ent.extra["fn_times"] = {k: filetime_to_iso(v) for k, v in zip(("created", "modified", "mft_modified", "accessed"), struct.unpack_from("<4Q", fn, 8))}
                            ent.extra["fn_parent_mft"] = struct.unpack_from("<Q", fn, 0)[0] & 0xFFFFFFFFFFFF
                elif at == 128 and aname:
                    if meta.addr >= 24 or aname not in ("$Bad", "$SDS", "$Max", "$J"):
                        ent.extra.setdefault("ads", []).append(aname)
                    ads.append(FsEntry(path=f"{ent.path}:{aname}", name=f"{ent.name}:{aname}", inode=f"{meta.addr}-{at}-{aid}", entry_type="file",
                                       allocated=ent.allocated, deleted=ent.deleted, size=a.info.size or 0, mode=ent.mode,
                                       crtime=ent.crtime, mtime=ent.mtime, atime=ent.atime, ctime=ent.ctime, tz_basis=ent.tz_basis,
                                       is_ads=True, is_hidden=True, is_system=ent.is_system, parent_inode=ent.parent_inode,
                                       extra=dict(parent_file=ent.path, stream=aname, resident=bool(a.info.flags & 4))))
                    continue
            is_default = (self.family == "ntfs" and at == 128 and not aname) or (self.family != "ntfs" and at == getattr(pytsk3, "TSK_FS_ATTR_TYPE_DEFAULT", 1) and not aname)
            if is_default and default_attr is None:
                default_attr = a
                resident = bool(a.info.flags & 4)
                fl = a.info.flags
                for nm_, label in (("TSK_FS_ATTR_COMP", "compressed"), ("TSK_FS_ATTR_ENC", "encrypted"), ("TSK_FS_ATTR_SPARSE", "sparse")):
                    if fl & getattr(pytsk3, nm_, 0):
                        ent.extra.setdefault("data_flags", []).append(label)
                if not resident and ent.deleted:
                    default_runs = [(r.addr, r.len, bool(r.flags & getattr(pytsk3, "TSK_FS_ATTR_RUN_FLAG_SPARSE", 2))) for r in a]
        if ent.deleted and ent.entry_type == "file":
            ent.recoverability = self._assess(ent, default_attr, resident, default_runs, alloc_map)
        if self.family == "ntfs":
            fn_c, si_c = ent.extra.get("fn_times", {}).get("created"), ent.extra.get("si_times", {}).get("created")
            if fn_c and si_c and si_c < fn_c:
                ent.extra["timestomp_hint"] = f"$STANDARD_INFORMATION created ({si_c}) precedes $FILE_NAME created ({fn_c})"

    @staticmethod
    def _read_attr(f, a, n: int) -> bytes:
        try:
            return f.read_random(0, min(n, a.info.size), a.info.type, a.info.id)
        except OSError:
            return b""

    def _assess(self, ent: FsEntry, attr, resident: bool, runs, alloc_map) -> str:
        if ent.size == 0:
            return "empty_file"
        if attr is None:
            return "no_data_attribute"
        if resident:
            return "resident_in_mft"
        if not runs:
            return "no_data_runs"
        real = [(a, l) for a, l, sp in runs if not sp]
        if not real:
            return "sparse_only"
        if alloc_map is None:
            return "metadata_intact_allocation_unchecked"
        total = sum(l for _a, l in real)
        in_use = sum(alloc_map.count_allocated(a, l) for a, l in real)
        ent.extra["clusters_total"], ent.extra["clusters_reallocated"] = total, in_use
        if in_use == 0:
            return "intact_unallocated"
        if in_use >= total:
            return "overwritten_reallocated"
        return "partially_reallocated"

    # ---------------------------------------------------------------- content access
    def open_inode(self, inode: str):
        """Return (pytsk3.File, attr_type, attr_id) for inode strings 'N' or 'N-type-id' (NTFS stream)."""
        parts = inode.split("-")
        try:
            addr = int(parts[0])
            f = self.fs.open_meta(inode=addr)
        except (ValueError, OSError) as e:
            raise FilesystemError(f"Cannot open inode {inode}: {e}") from e
        if len(parts) == 3:
            return f, int(parts[1]), int(parts[2])
        return f, None, None

    def open_path(self, path: str):
        try:
            return self.fs.open(path)
        except OSError as e:
            raise FilesystemError(f"Path not found: {path} ({e})") from e

    def file_size(self, f, atype: Optional[int], aid: Optional[int]) -> int:
        if atype is not None:
            for a in f:
                if a.info.type == atype and a.info.id == aid:
                    return a.info.size or 0
        return f.info.meta.size or 0

    def read(self, f, offset: int, length: int, atype: Optional[int] = None, aid: Optional[int] = None) -> bytes:
        try:
            if atype is not None:
                return f.read_random(offset, length, atype, aid)
            return f.read_random(offset, length)
        except OSError as e:
            raise FilesystemError(f"Read failed at offset {offset}: {e}") from e

    def iter_content(self, f, size: int, chunk: int = 4 << 20, atype: Optional[int] = None, aid: Optional[int] = None) -> Iterator[bytes]:
        pos = 0
        while pos < size:
            data = self.read(f, pos, min(chunk, size - pos), atype, aid)
            if not data:
                raise FilesystemError(f"Short read at offset {pos} of {size} bytes")
            yield data
            pos += len(data)

    def read_path(self, path: str, max_size: int = 256 << 20) -> bytes:
        """Read a whole (size-limited) file by path."""
        f = self.open_path(path)
        size = f.info.meta.size or 0
        if size > max_size:
            raise FilesystemError(f"{path} is {size} bytes, above limit {max_size}")
        return b"".join(self.iter_content(f, size))

    def exists(self, path: str) -> bool:
        try:
            self.fs.open(path)
            return True
        except OSError:
            return False

    def list_dir(self, path: str) -> list[str]:
        try:
            return [x.info.name.name.decode("utf-8", "replace") for x in self.fs.open_dir(path=path)
                    if x.info.name.name not in (b".", b"..") and not x.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC]
        except OSError:
            return []

    def stat(self, inode: str) -> dict:
        """Detailed metadata for one inode including attributes (NTFS) and data runs."""
        f, at, aid = self.open_inode(inode)
        m = f.info.meta
        out = dict(inode=m.addr, type=_TYPE_NAMES.get(m.type, "undefined"), size=m.size, mode=oct(m.mode), uid=m.uid, gid=m.gid, nlink=m.nlink,
                   sequence=m.seq, allocated=bool(m.flags & pytsk3.TSK_FS_META_FLAG_ALLOC), flags=m.flags,
                   crtime=epoch_to_iso(m.crtime, getattr(m, "crtime_nano", 0)), mtime=epoch_to_iso(m.mtime, getattr(m, "mtime_nano", 0)),
                   atime=epoch_to_iso(m.atime, getattr(m, "atime_nano", 0)), ctime=epoch_to_iso(m.ctime, getattr(m, "ctime_nano", 0)),
                   tz_basis=self.tz_basis, attributes=[])
        try:
            for a in f:
                runs = [(r.addr, r.len) for r in a][:64]
                out["attributes"].append(dict(type=a.info.type, id=a.info.id, name=a.info.name.decode("utf-8", "replace") if a.info.name else "",
                                              size=a.info.size, resident=bool(a.info.flags & 4), runs=runs))
        except OSError as e:
            out["attribute_error"] = str(e)
        return out

    def volume_info(self) -> dict:
        i = self.fs.info
        return dict(tsk_type=self.tsk_type, block_size=i.block_size, block_count=i.block_count, first_block=i.first_block, last_block=i.last_block,
                    first_inode=i.first_inum, last_inode=i.last_inum, root_inode=i.root_inum, dev_bsize=i.dev_bsize)

    def close(self) -> None:
        self.fs = None
