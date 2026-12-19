# Forensic methodology and limitations

## Evidence handling
1. Registration (`evidence add` or first `--case` use): format, size, stat snapshot, SHA-256 (+SHA-1/MD5 optional) of the container files; for E01 also the media stream hash compared with the hash stored by the acquisition tool.
2. Operations open the image read-only. After each case operation the size/mtime snapshot is compared (`--final-verification full` re-hashes). `image analyze` and `report generate` always re-hash. A stat-only check cannot detect an attacker who restores mtime; the hash check does (covered by tests).
3. Every action is appended to a **hash-chained** chain-of-custody table; `case custody` verifies the chain.
4. Operation logs store parameters, tool versions and the effective configuration (reproducibility).

## Classification vocabulary
* *Confirmed observation* – a fact read directly from the evidence (partition table values, a registry value, a file's hash).
* *Suspicious indicator* – an artifact matching an explainable rule (e.g. executable in a Startup folder, PE with RWX section). Needs investigation.
* *Analytical interpretation* – correlation of artifacts (e.g. persistence target created shortly before the entry). Co-occurrence, not causation.
* *Unverified hypothesis* – only examiner-authored (`findings add`); PyDisk never generates hypotheses.
Process execution is **never inferred from file timestamps**; only execution artifacts (UserAssist, 4688/Sysmon events) count as execution evidence.

## Recoverability
Deleted entries are classified by whether their clusters are still unallocated (`intact_unallocated`) according to the filesystem's own allocation structures. This shows the clusters were not reallocated; it does **not** prove the bytes are unchanged (TRIM, secure erase) – recovered files carry that caveat, and all-zero recoveries are flagged. ext4 normally clears extents on real deletion; fixtures here were deleted with `debugfs rm`, which keeps them, so real-world ext4 recovery usually requires carving or journal analysis.

## Timestamps
NTFS/ext: UTC. FAT: local time of the writing system, zone unknown → UTC left empty unless `--assume-tz` is supplied (recorded as an assumption). exFAT: reported as local with the caveat. Registry key last-write times are UTC but refer to the *key*. SAM/UserAssist FILETIMEs are UTC. EVTX SystemTime is UTC. Browser times are converted from WebKit/PRTime (UTC). `origin` distinguishes filesystem metadata from content-embedded timestamps.

## Known limitations (also written into every report)
* AFF/AFF4/VMDK/VHD/VHDX/QCOW are not supported; convert to RAW/E01. Split RAW (`.001`) is not joined.
* BitLocker/LUKS/APFS/Btrfs/XFS are identified but not analysed. Compressed/encrypted NTFS streams: compression handled by TSK, EFS yields ciphertext (flagged).
* Registry: hive transaction logs are not replayed (dirty hives produce a warning); SAM/SECURITY secrets and password hashes are deliberately not extracted; ShellBag names are decoded heuristically.
* NTFS `$LogFile` is only signature-checked; `$UsnJrnl:$J` is parsed from non-sparse stream ranges. FAT12/16 attribute (hidden/system) mapping is unverified. ext `META_BG` layouts are unsupported by the allocation map (ext journal parsing is a summary, not replay).
* Carving relies on signatures and format structure; fragmented files, MP3 without ID3, and files lacking end markers are reported `incomplete`/low confidence. Only first-level nested objects are suppressed by default.
* Prefetch, LNK/Jump List, Amcache/ShimCache, SRUM and thumbcache parsing are **not implemented**. WMI persistence detection is a string scan of `OBJECTS.DATA`.
* E01 was tested with libewf-written single-segment images; split-segment handling relies on `pyewf.glob` and was not exercised with a multi-segment fixture.
* Parsers (libtsk, libewf, YARA) run in-process. Treat hostile images as you would malware samples: analyse in an isolated VM.
