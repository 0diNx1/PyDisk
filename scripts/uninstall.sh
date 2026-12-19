#!/usr/bin/env bash
# Remove the PyDisk virtual environment and launcher. Case data (~/.pydisk) is KEPT unless --purge is given.
set -euo pipefail
PREFIX="${PYDISK_PREFIX:-$HOME/.local/share/pydisk}"
BIN_DIR="${PYDISK_BIN_DIR:-$HOME/.local/bin}"
PURGE=0
for a in "$@"; do case "$a" in --purge) PURGE=1 ;; --prefix) shift; PREFIX="$1" ;; esac; done
rm -f "$BIN_DIR/pydisk"
rm -rf "$PREFIX"
echo "Removed $PREFIX and $BIN_DIR/pydisk"
if [[ $PURGE -eq 1 ]]; then
  read -r -p "This DELETES all cases, evidence records and recovered files under ${PYDISK_HOME:-$HOME/.pydisk}. Type 'delete' to confirm: " ans
  [[ "$ans" == "delete" ]] && rm -rf "${PYDISK_HOME:-$HOME/.pydisk}" && echo "Purged workspace." || echo "Workspace kept."
else
  echo "Workspace ${PYDISK_HOME:-$HOME/.pydisk} kept (use --purge to remove)."
fi
