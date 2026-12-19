#!/usr/bin/env bash
# Quick dependency report. For the full diagnostic run: pydisk doctor
ok() { printf '  %-14s %s\n' "$1" "$2"; }
echo "System tools (optional; PyDisk uses pytsk3 bindings, CLI tools are only used for diagnostics/fixtures):"
for t in mmls fsstat fls icat istat blkls blkcat ewfinfo ewfverify ewfmount yara mkntfs mkfs.ext4 mkfs.vfat mkfs.exfat; do
  if command -v "$t" >/dev/null 2>&1; then ok "$t" "$(command -v "$t")"; else ok "$t" "MISSING"; fi
done
echo "Python:"; python3 --version
if command -v pydisk >/dev/null 2>&1; then echo; pydisk doctor; else echo "pydisk is not on PATH (run scripts/install.sh)"; fi
