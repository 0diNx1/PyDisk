# PyDisk Forensics

A read-only, command-line digital forensics framework for Kali Linux (Python 3). It analyzes disk images, parses NTFS / FAT / exFAT / EXT2-4
filesystems through The Sleuth Kit (`pytsk3`), recovers and carves deleted data, examines Windows artifacts (registry, event logs, persistence),
scans with YARA and IOCs, builds a unified timeline, stores everything in a SQLite case database and produces HTML / JSON / CSV / PDF reports.

```
pydisk case create --case CASE-001 --investigator "A. Examiner"
pydisk image analyze   --image /evidence/disk.raw --case CASE-001
pydisk fs deleted      --image /evidence/disk.raw --partition 2
pydisk recover deleted --image /evidence/disk.raw --partition 2 --output ./recovered/
pydisk yara scan       --image /evidence/disk.raw --rules ./rules/yara/
pydisk windows persistence --image /evidence/windows.raw --case CASE-001
pydisk report generate --case CASE-001 --format html
```

## Principles
* **Evidence is never written.** Images are opened `O_RDONLY`; all outputs go to a separate directory (enforced). SHA-256 is computed on registration and re-verified after analysis; modification is detected and reported (exit code 3).
* **No fabricated results.** Every command calls a real backend. Failures are reported, never replaced by placeholder output; parse errors and limitations appear in the report.
* **Findings are labelled.** Confirmed observations / suspicious indicators / analytical interpretations / unverified hypotheses. Nothing is called "malicious"; persistence and correlation findings list reasons, benign considerations and confidence.
* **Timestamps are honest.** FAT/exFAT local times are never silently treated as UTC (UTC column stays empty unless you pass `--assume-tz`); filesystem timestamps and timestamps embedded in content are distinguished (`origin` column).
* **Hostile input.** Malformed metadata is tolerated (fuzz tests), recovery paths are sanitised (no traversal, no symlink writes), nothing from the evidence is executed or mounted.

## What is implemented and verified (see `docs/FORENSIC_METHODOLOGY.md` for details)
| Area | Status (verified by automated tests on real images) |
|---|---|
| Images | RAW/DD/IMG, E01 (single and split via libewf; stored MD5 verified). **Not supported:** AFF/AFF4, VMDK/VHD/VHDX/QCOW (clear error + `qemu-img` advice). |
| Partition tables | MBR, extended/logical (EBR), GPT (CRC-validated, backup header fallback), protective MBR, unpartitioned filesystems, damaged tables reported |
| Filesystems | NTFS, FAT32, exFAT, EXT2/3/4 (tested on real mkntfs/mkfs.vfat/mkfs.exfat/mkfs.ext4 images). FAT12/16: detected and listed through TSK, hidden/system attribute mapping only verified for FAT32. |
| Deleted files | Directory-entry based (all fs), MFT-reuse detection, ext orphan inodes, allocation-map based recoverability (`intact_unallocated`, `partially_reallocated`, ...) |
| Carving | JPG PNG GIF PDF ZIP DOCX XLSX PPTX EXE DLL ELF MP3(ID3) MP4 SQLite RAR(4/5) 7Z with structure-aware end detection, confidence, duplicates, nesting |
| Windows | Registry (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER/UsrClass), EVTX with detection rules, persistence (Run/RunOnce, Winlogon, IFEO, AppInit, services, Startup, scheduled tasks, WMI string scan) |
| Detection | YARA (allocated/deleted/unallocated/raw/recovered), IOC import/matching, correlation rules |
| Reports | HTML, JSON, CSV, PDF |

Known limitations are listed in `docs/FORENSIC_METHODOLOGY.md` and in every report (registry transaction logs are not replayed, `$LogFile` is signature-checked only, carving of fragmented files, BitLocker/LUKS volumes are identified but not decrypted, Windows Prefetch/LNK/Jump-list parsing is not implemented, ...).

## Install
```
./scripts/install.sh        # apt packages + isolated venv + ~/.local/bin/pydisk
pydisk doctor
```
Details: `docs/INSTALLATION.md`. Usage: `docs/USAGE.md`. Architecture: `docs/ARCHITECTURE.md`. Problems: `docs/TROUBLESHOOTING.md`.

## Tests
```
make dev && make cov        # ~200 tests, real synthetic NTFS/EXT4/FAT32/exFAT/GPT/E01 images in tests/fixtures
```
