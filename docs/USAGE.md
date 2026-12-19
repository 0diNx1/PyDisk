# Usage

Global options precede the command: `pydisk [--json] [-v|--debug|-q] [--home DIR] [--config FILE] [--chunk-size N] [--workers N] [--max-file-size N] <group> <command> ...`

Common command options: `--image/-i`, `--case/-c`, `--evidence/-e`, `--partition/-p`, `--output/-o`. With `--case`, results are stored in the case database, the image is
registered/hashed on first use and its integrity is re-checked afterwards. Without `--case` commands run ad hoc and store nothing.

## Cases and evidence
```
pydisk case create --case CASE-001 --investigator "Dana" --name "Laptop 12" --organization ACME
pydisk case list | show --case CASE-001 | custody --case CASE-001      # custody log is hash-chained; tampering is detected
pydisk evidence add    --case CASE-001 --image /ev/disk.E01 --description "Suspect laptop"
pydisk evidence info   --case CASE-001
pydisk evidence hash   --image /ev/disk.raw [--sha256-only]
pydisk evidence verify --case CASE-001 [--quick]                        # exit 3 if modified
pydisk evidence list
```
## Images
```
pydisk image info        --image disk.raw
pydisk image partitions  --image disk.raw
pydisk image filesystem  --image disk.raw --partition 2               # boot sector fields + structural health
pydisk image analyze     --image disk.raw --case CASE-001            # hash, partitions, health, full inventory in DB (+final re-hash)
pydisk image hexdump     --image disk.raw --sector 0 --length 512
```
## Filesystem
```
pydisk fs tree|list|stats|mismatch --image disk.raw --partition 2 [--path /Users]
pydisk fs search   --image disk.raw --term invoice [--regex RX] [--ext exe,dll] [--deleted-only]
pydisk fs metadata --image disk.raw --fs-path /Users/bob/a.txt      # or --inode 123 / 123-128-4 (NTFS stream)
pydisk fs deleted  --image disk.raw --partition 2 [--ext docx] [--min-size N]
```
`fs list` flags: `D` deleted, `H` hidden, `S` system, `A` alternate data stream.
Recoverability values: `intact_unallocated`, `partially_reallocated`, `overwritten_reallocated`, `resident_in_mft`, `no_data_runs`, `empty_file`, `metadata_unavailable`, `inode_reused`, `metadata_intact_allocation_unchecked`.

## Recovery and carving
```
pydisk recover deleted      --image disk.raw --partition 2 --output ./recovered/ [--ext jpg --min-size 1000 --include-unrecoverable]
pydisk recover by-extension docx,pdf --image disk.raw --output ./r
pydisk recover inode --inode 14 --image disk.raw --output ./r
pydisk recover carve --image disk.raw --partition 2 --output ./carved [--types jpg,png,pdf] [--whole-image] [--max-size N] [--unaligned]
pydisk recover report --case CASE-001
```
Output contains `files/<original path>`, `recovery_manifest.json|csv` (SHA-256, status, notes, original metadata) or `carve_manifest.json` (offset, sector, confidence, complete, notes).
Statuses: `complete`, `incomplete`, `suspect_zero_filled`, `failed`, `skipped`. Re-running with `--case` skips inodes already recovered. Carving resumes from its checkpoint.

## Files
```
pydisk file info|hash|signature|entropy|pe|elf  --file /path        # host file
pydisk file info --image disk.raw --partition 1 --fs-path /Windows/x.exe   # file inside evidence
pydisk file scan --image disk.raw --case CASE-001                    # analyze every file; stores file_metadata
```
## YARA / IOC / search
```
pydisk yara scan --image disk.raw --rules ./my-rules/ [--deleted] [--unallocated] [--raw] [--recovered ./recovered] [--exclude-ext log] [--max-size N] [--export out.json]
pydisk ioc scan  --image disk.raw --ioc iocs.txt --case CASE-001
pydisk search --image disk.raw --term mimikatz --term password
pydisk search --image disk.raw --regex "https?://[^ ]+" --ips --domains --emails --urls
pydisk search --image disk.raw --ioc iocs.txt | --keywords | --filename NAME | --sha256 HASH | --unallocated | --raw
```
IOC files: one per line, `value`, `type:value` or auto-detected (sha256/sha1/md5/IPv4/domain/URL/e-mail/filename/path); `#` comments.
## Windows
```
pydisk windows registry    --image win.raw --case CASE-001 [--hive SYSTEM] [--type usb_device|service|run_key|userassist|shellbag|installed_application|user_account|...]
pydisk windows eventlogs   --image win.raw --case CASE-001 [--ids 4624,4625] [--log Security] [--rules custom.json] [--all]
pydisk windows persistence --image win.raw --case CASE-001 [--min-confidence medium]
```
## Timeline, findings, reports
```
pydisk timeline generate --case CASE-001 [--assume-tz America/Chicago]
pydisk timeline search   --case CASE-001 --start 2023-11-14T00:00:00Z --types event_,registry_ --user bob --suspicious
pydisk timeline export   --case CASE-001 --output tl.csv|tl.json|tl.html
pydisk findings correlate --case CASE-001            # after persistence/eventlogs/file scan
pydisk findings list --case CASE-001 [--category persistence] [--min-confidence medium] [--details]
pydisk findings add  --case CASE-001 --title "..." --text "..." [--classification unverified_hypothesis]   # examiner-authored notes
pydisk report generate --case CASE-001 --format html|json|csv|pdf [--output DIR] [--no-verify]
pydisk doctor
```
## Typical investigation
`case create` → `image analyze` → `fs deleted` / `recover deleted` → `file scan` → `windows persistence` + `eventlogs` → `yara scan` → `ioc scan` → `findings correlate` → `timeline generate` → `report generate`.

## Plugins
Trusted Python files in `<home>/plugins/*.py` (subclass `pydisk.plugins.base.Plugin`) or entry point group `pydisk.plugins`: `pydisk plugins list|run NAME --image ...`.

## Exit codes
0 ok · 1 unexpected error / required dependency missing · 2 handled error (invalid input, unsupported evidence, ...) · 3 evidence integrity failure · 130 interrupted.
