# Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `pydisk: command not found` | Add `~/.local/bin` to `PATH` or run `~/.local/share/pydisk/venv/bin/pydisk`. |
| `error: externally-managed-environment` | Do not pip-install system-wide; use `scripts/install.sh` (venv). |
| `DependencyError: E01 support requires libewf-python` | `sudo apt install libewf2 ewf-tools` and `pip install libewf-python` in the venv. |
| `UnsupportedFormatError: VMDK/AFF...` | Convert: `qemu-img convert -O raw in.vmdk out.raw` or `affcat in.aff > out.raw`. |
| `No partition with a supported filesystem was found` | Run `pydisk image partitions`; wiped/damaged tables are reported with warnings. Use `pydisk recover carve --whole-image`. |
| `Multiple filesystem partitions found; choose one with --partition` | Pass `--partition N`. |
| `Sleuth Kit could not open filesystem ...` | The filesystem is damaged or unsupported; check `image filesystem` health output; carve instead. |
| `Evidence modified during ...` / exit code 3 | The image changed after registration. Do not continue: restore from the verified copy; the custody log records the failure. |
| Dirty hive warning | Transaction logs are not replayed; recent registry changes may be missing. Replay with an external tool if needed. |
| `Output directory must be separate from the evidence location` | Choose another `--output`. |
| `Insufficient disk space` | Free space or lower the reserve (`min_free_space_bytes` in config). |
| `Allocation map unavailable` | Filesystem not supported by the allocation reader (e.g. ext META_BG); recoverability shows `..._allocation_unchecked`, carving falls back to the whole partition. |
| Table headers wrap | Piped output uses width 150; set `COLUMNS` or use `--json`. |
| Fixtures cannot be rebuilt | `make fixtures` needs root, FUSE (ntfs-3g), mkntfs, mkfs.ext4/vfat/exfat, ewfacquire. Prebuilt compressed images are in `tests/fixtures`. |

Debugging: `pydisk --debug ...` (tracebacks) and `~/.pydisk/pydisk.log`.
