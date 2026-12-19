# Architecture

```
commands/ (Typer CLI)  ->  core/ + analyzers/ + detection/ + search/ + timeline/  ->  database/ (SQLite)  ->  reports/
```
* `core/image_handler.py` – the only place evidence is opened (`os.open(O_RDONLY)`, `pread`; libewf for E01). Exposes `read(offset,len)` and a `pytsk3.Img_Info` adapter so Sleuth Kit reads go through the same counted, read-only path.
* `core/partition_parser.py` – MBR/EBR/GPT parsing with `struct` (+CRC validation) and filesystem identification (BPB/superblock checks).
* `core/filesystem_engine.py` – lazy `pytsk3` traversal (`FilesystemSession.iter_entries`), deleted-entry handling (reopen by `open_meta`), NTFS `$SI/$FN` times and ADS, timestamp basis labelling, content streaming.
* `analyzers/unallocated_analyzer.py` – allocation maps parsed from `$Bitmap`, FAT, ext block bitmaps, exFAT bitmap → recoverability and unallocated extents.
* `analyzers/{ntfs,fat,ext}.py` – boot-sector health, MFT record parsing, USN, Recycle Bin, ext orphan inodes and jbd2 summary, FAT attribute map.
* `core/{carving,recovery}_engine.py` – streaming carving with per-format sizers; metadata-based recovery with sanitised output paths.
* `analyzers/windows_*.py` – registry (python-registry), EVTX (python-evtx), persistence rules.
* `detection/` – YARA, IOC, rule files (JSON), correlation, findings persistence.
* `timeline/` – normalisation (UTC only when the zone is known), MACB, browser/registry/event/MFT/USN sources, burst detection.
* `database/` – `Database` (WAL, FK, migrations), `Repository` (column-whitelisted inserts, hash-chained custody log, checkpoints).
* `reports/` – `collect()` builds a single report model; HTML (Jinja2), JSON, CSV, PDF (reportlab) writers; sidecar SHA-256 files.
* `commands/_common.py` – `open_target()` registers/hashes evidence, opens the image and partition, and re-verifies integrity on exit.

Concurrency: scanning is deliberately single-threaded and streaming (bounded memory); `--workers` is reserved for future parallel stages. Memory is bounded by `--chunk-size` (default 4 MiB) and `--max-file-size`; large images were tested with a 2 GiB image under a 150 MiB growth ceiling.

Resumability: carving stores a byte-offset checkpoint; `recover deleted` skips already recovered inodes; `image analyze` skips completed partitions (`--force` to redo). Other stages are fast re-runs.

Isolation: PyDisk parses untrusted structures in-process with Python-level validation and size/time limits (YARA timeouts, file size caps, directory depth/cycle limits). It does **not** sandbox `libtsk`/`libewf` in a separate process; run it in a VM/container if you consider the image actively hostile (see TROUBLESHOOTING).
