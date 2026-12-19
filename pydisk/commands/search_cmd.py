"""pydisk search ... (top-level command)"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Optional

import typer

from ..analyzers.unallocated_analyzer import unallocated_byte_extents
from ..core import hash_engine
from ..core.sector_reader import SectorReader
from ..detection import ioc_engine
from ..search import content_search as cs, filename_search
from ..search.regex_search import DEFAULT_KEYWORDS
from ..utils.formatting import utc_now
from ..utils.validators import validate_hash
from ._common import (CaseOpt, EvidenceOpt, ImageOpt, PartitionOpt, console, emit, get_alloc_map, get_app, handle_errors, note, open_target, parse_ext_list, show_table)


@handle_errors
def search(ctx: typer.Context, image: ImageOpt = None, case: CaseOpt = None, evidence: EvidenceOpt = None, partition: PartitionOpt = None,
           term: Annotated[Optional[list[str]], typer.Option("--term", "-t", help="Literal term (repeatable); searched as UTF-8/ASCII and UTF-16LE, case-insensitive")] = None,
           regex: Annotated[Optional[list[str]], typer.Option("--regex", help="Regular expression (repeatable)")] = None,
           ioc: Annotated[Optional[Path], typer.Option("--ioc", help="IOC list file (hashes, IPs, domains, URLs, filenames, paths)")] = None,
           keywords: Annotated[bool, typer.Option("--keywords", help="Search the default suspicious keyword list")] = False,
           filename: Annotated[Optional[str], typer.Option("--filename", help="Search file names / paths (includes deleted entries)")] = None,
           ext: Annotated[Optional[str], typer.Option(help="Restrict to extensions")] = None, sha256: Annotated[Optional[str], typer.Option(help="Find files with this SHA-256")] = None,
           ips: Annotated[bool, typer.Option("--ips", help="Extract IPv4 addresses from content")] = False, domains: Annotated[bool, typer.Option("--domains")] = False,
           emails: Annotated[bool, typer.Option("--emails")] = False, urls: Annotated[bool, typer.Option("--urls")] = False,
           deleted: Annotated[bool, typer.Option("--deleted/--no-deleted", help="Include deleted files")] = True, unallocated: Annotated[bool, typer.Option("--unallocated", help="Also search unallocated space")] = False,
           raw: Annotated[bool, typer.Option("--raw", help="Search the raw image bytes only")] = False,
           case_sensitive: Annotated[bool, typer.Option("--case-sensitive")] = False, max_size: Annotated[Optional[int], typer.Option(help="Max file size to search")] = None,
           limit: Annotated[int, typer.Option(help="Maximum results shown")] = 500) -> None:
    """Search names, paths, contents (ASCII/UTF-8/UTF-16LE), hashes, regexes, IOCs and network indicators."""
    a = get_app(ctx)
    t0 = time.monotonic()
    terms = list(term or []) + (DEFAULT_KEYWORDS if keywords else [])
    if not any([terms, regex, ioc, filename, sha256, ips, domains, emails, urls, ext]):
        raise typer.BadParameter("Give at least one of --term/--regex/--ioc/--keywords/--filename/--sha256/--ips/--domains/--emails/--urls/--ext")
    maxs = max_size or a.settings.max_file_size
    errors: list[str] = []
    results: list[dict] = []
    ci = not case_sensitive
    pats = cs.compile_terms(terms, False, ci) if terms else []
    rpats = cs.compile_terms(regex, True, ci) if regex else []
    kinds = [k for k, on in (("ipv4", ips), ("domain", domains), ("email", emails), ("url", urls)) if on]
    with open_target(a, image, case, evidence, partition, need_fs=not raw, need_partition=False, op="search", verify=a.settings.final_verification) as t:
        if raw or t.session is None:
            rdr = SectorReader(t.handle, a.settings.chunk_size)
            for hit in cs.search_raw(rdr, pats + rpats, bool(rpats), None, "raw-image", limit):
                results.append(dict(hit.asdict(), kind="content"))
        else:
            s = t.session
            ents = list(s.iter_entries(include_deleted=deleted, deep_attrs=False))
            if filename or ext:
                for e in filename_search.search_entries(ents, filename, None, parse_ext_list(ext), True, False, deleted, ci):
                    results.append(dict(kind="name", path=e.path, inode=e.inode, deleted=e.deleted, size=e.size, source="filesystem"))
            files = [e for e in ents if e.entry_type == "file" and not e.path.startswith("/$Extend")]
            if sha256:
                want = validate_hash(sha256, "sha256")
                for e in files:
                    if 0 < e.size <= maxs:
                        try:
                            f, at, aid = s.open_inode(e.inode)
                            if hash_engine.hash_reader(lambda o, n: s.read(f, o, n, at, aid), e.size, ("sha256",))["sha256"] == want:
                                results.append(dict(kind="sha256", path=e.path, inode=e.inode, deleted=e.deleted, size=e.size, source="file"))
                        except Exception as ex:
                            errors.append(f"{e.path}: {ex}")
            if pats or rpats:
                with a.progress("Searching file contents", None, bytes_mode=False) as adv:
                    for hit in cs.search_files(s, files, pats + rpats, bool(rpats), maxs, a.settings.chunk_size, errors=errors):
                        results.append(dict(hit.asdict(), kind="content")); adv(1)
                        if len(results) >= limit * 4:
                            break
            if kinds:
                seen = set()
                for e in files:
                    if e.size == 0 or e.size > maxs:
                        continue
                    try:
                        f, at, aid = s.open_inode(e.inode)
                        for k, v, off in cs.extract_indicators(lambda o, n: s.read(f, o, n, at, aid), e.size, kinds, a.settings.chunk_size):
                            results.append(dict(kind=k, term=v, path=e.path, offset=off, deleted=e.deleted, inode=e.inode, source="file", encoding="", context=""))
                    except Exception as ex:
                        errors.append(f"{e.path}: {ex}")
            if ioc:
                iocs = ioc_engine.load_iocs(ioc)
                for m in ioc_engine.match_entries(s, ents, iocs, maxs, a.settings.chunk_size, errors):
                    results.append(dict(kind=f"ioc:{m['ioc_type']}", term=m["ioc_value"], path=m["path"], offset=m["byte_offset"], inode=m["inode"], context=m["context"], source=m["location"], encoding="", deleted=False))
            if unallocated and (pats or rpats):
                amap = get_alloc_map(a, s)
                if amap:
                    rdr = SectorReader(t.handle, a.settings.chunk_size)
                    for hit in cs.search_raw(rdr, pats + rpats, bool(rpats), unallocated_byte_extents(s, amap), "unallocated", limit):
                        results.append(dict(hit.asdict(), kind="content"))
        if t.ev and any(r["kind"].startswith("ioc:") for r in results):
            a.repo.insert_many("ioc_matches", [dict(evidence_pk=t.ev.pk, ioc_type=r["kind"][4:], ioc_value=r["term"], location=r["source"], path=r["path"], inode=r.get("inode"), byte_offset=r.get("offset"), context=r.get("context", ""), matched_utc=utc_now())
                                               for r in results if r["kind"].startswith("ioc:")])
        t.log("search", "warning" if errors else "ok", dict(terms=terms, regex=regex, ioc=str(ioc) if ioc else None), "; ".join(errors[:30]), t0)
        shown = results[:limit]
        emit(a, dict(count=len(results), results=shown, errors=errors[:100]),
             lambda: (show_table(f"{len(results)} result(s)" + (f" (showing {limit})" if len(results) > limit else ""), ["Kind", "Term / match", "Enc", "Path / source", "Offset", "Del", "Context"],
                                 [[r["kind"], r.get("term", ""), r.get("encoding", ""), r.get("path") or r.get("source", ""), r.get("offset", ""), "D" if r.get("deleted") else "", (r.get("context") or "")[:70]] for r in shown]),
                      [note(a, f"search error: {e}", "yellow") for e in errors[:5]]))
