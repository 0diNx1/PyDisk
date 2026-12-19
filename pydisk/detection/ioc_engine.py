"""IOC import and offline matching. No network or external API is used."""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

from ..core import hash_engine
from ..core.filesystem_engine import FilesystemSession, FsEntry
from ..exceptions import ValidationError
from ..search import content_search as cs
from ..search.regex_search import valid_ip

HEX = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.I)
TYPES = ("sha256", "sha1", "md5", "ipv4", "domain", "url", "filename", "path", "email")


@dataclass
class IocSet:
    items: dict[str, set[str]] = field(default_factory=lambda: {t: set() for t in TYPES})
    rejected: list[str] = field(default_factory=list)

    def add(self, typ: str, value: str) -> None:
        self.items[typ].add(value.lower() if typ in ("sha256", "sha1", "md5", "domain", "email", "filename") else value)

    def __len__(self) -> int:
        return sum(len(v) for v in self.items.values())

    def counts(self) -> dict[str, int]:
        return {k: len(v) for k, v in self.items.items() if v}


def classify(v: str) -> Optional[str]:
    v = v.strip()
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in HEX:
        return HEX[len(v)]
    if re.match(r"^https?://", v, re.I):
        return "url"
    if valid_ip(v.encode()):
        return "ipv4"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", v):
        return "email"
    if "/" in v or "\\" in v or re.match(r"^[A-Za-z]:", v):
        return "path"
    if DOMAIN_RE.match(v) and not re.search(r"\.(exe|dll|sys|bat|ps1|txt|doc|docx|pdf|zip|jpg|png|js|vbs|tmp|dat|lnk)$", v, re.I):
        return "domain"
    if "." in v and " " not in v:
        return "filename"
    return None


def load_iocs(path: Path) -> IocSet:
    """Load a text/CSV IOC list. Lines may be 'value' (auto-typed), 'type:value', or CSV 'type,value'. '#' starts a comment."""
    path = Path(path)
    if not path.is_file():
        raise ValidationError(f"IOC file not found: {path}")
    s = IocSet()
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        typ, val = None, line
        m = re.match(r"^(sha256|sha1|md5|ipv4|ip|domain|url|filename|path|email)\s*[:,]\s*(.+)$", line, re.I)
        if m:
            typ, val = m.group(1).lower().replace("ip", "ipv4") if m.group(1).lower() == "ip" else m.group(1).lower(), m.group(2).strip().strip('"')
        if typ is None or typ not in TYPES:
            typ = classify(val)
        if typ is None:
            s.rejected.append(raw)
            continue
        s.add(typ, val)
    return s


def _alt(values: Iterable[str], flags: int = re.I) -> list[tuple[str, str, re.Pattern]]:
    return cs.compile_terms(values, regex=False, ignore_case=bool(flags))


def match_entries(session: FilesystemSession, entries: Iterable[FsEntry], iocs: IocSet, max_file_size: int, chunk: int, errors: list[str],
                  content: bool = True) -> Iterator[dict]:
    """Yield IOC matches: filename/path (metadata), hashes (content), and network indicators (content, ASCII+UTF-16LE)."""
    need_hash = any(iocs.items[t] for t in ("sha256", "sha1", "md5"))
    net_terms = sorted(iocs.items["ipv4"] | iocs.items["domain"] | iocs.items["url"] | iocs.items["email"])
    pats = []
    meta = {}
    if net_terms and content:
        for i in range(0, len(net_terms), 2000):
            pats += cs.compile_terms(net_terms[i:i + 2000], ignore_case=True)
        # classify term -> ioc type
        for t in net_terms:
            meta[t] = next(k for k in ("url", "email", "ipv4", "domain") if t in iocs.items[k])
    names = iocs.items["filename"]
    paths = [p.replace("\\", "/").lower() for p in iocs.items["path"]]
    for e in entries:
        low_path = e.path.lower()
        if e.name.lower() in names:
            yield dict(ioc_type="filename", ioc_value=e.name.lower(), location="filesystem-name", path=e.path, inode=e.inode, byte_offset=None, context=f"deleted={e.deleted}")
        for p in paths:
            pp = re.sub(r"^[a-z]:", "", p)
            if low_path == pp or low_path.endswith(pp):
                yield dict(ioc_type="path", ioc_value=p, location="filesystem-path", path=e.path, inode=e.inode, byte_offset=None, context=f"deleted={e.deleted}")
        if e.entry_type != "file" or e.size == 0 or e.size > max_file_size or not (need_hash or pats):
            if e.entry_type == "file" and e.size > max_file_size and (need_hash or pats):
                errors.append(f"IOC content scan skipped {e.path}: exceeds max file size")
            continue
        try:
            f, at, aid = session.open_inode(e.inode)
            rd = lambda o, n, f=f, at=at, aid=aid: session.read(f, o, n, at, aid)  # noqa: E731
            if need_hash:
                d = hash_engine.hash_reader(rd, e.size, ("md5", "sha1", "sha256"), chunk)
                for algo, v in d.items():
                    if v in iocs.items[algo]:
                        yield dict(ioc_type=algo, ioc_value=v, location="file-hash", path=e.path, inode=e.inode, byte_offset=None, context=f"deleted={e.deleted}")
            if pats:
                for term, enc, off, ctx in cs.search_reader(rd, e.size, pats, False, chunk, 50):
                    yield dict(ioc_type=meta[term], ioc_value=term, location=f"file-content({enc})", path=e.path, inode=e.inode, byte_offset=off, context=ctx)
        except Exception as ex:
            errors.append(f"{e.path}: {type(ex).__name__}: {ex}")
