#!/usr/bin/env bash
# PyDisk Forensics installer for Kali Linux / Debian-based systems.
# Creates an isolated virtual environment (Kali's system Python is "externally managed"; we never use --break-system-packages).
# Usage: ./scripts/install.sh [--prefix DIR] [--no-apt] [--bin-dir DIR]
set -euo pipefail

PREFIX="${PYDISK_PREFIX:-$HOME/.local/share/pydisk}"
BIN_DIR="${PYDISK_BIN_DIR:-$HOME/.local/bin}"
DO_APT=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --no-apt) DO_APT=0; shift ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUDO=""; [[ $EUID -ne 0 ]] && SUDO="sudo"

say() { printf '\033[1;36m[pydisk]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[pydisk] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

if [[ $DO_APT -eq 1 ]]; then
  command -v apt-get >/dev/null || die "apt-get not found. Re-run with --no-apt after installing dependencies manually (see docs/INSTALLATION.md)."
  say "Installing system packages (needs root/sudo)..."
  $SUDO apt-get update
  # libewf2/ewf-tools: E01 support; sleuthkit: TSK + CLI tools; libmagic1: file typing; yara/libyara: rules; build deps for pytsk3/yara-python wheels fallback
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-pip python3-venv python3-dev sleuthkit libtsk-dev libewf-dev libewf2 ewf-tools \
      libmagic1 yara libyara-dev libssl-dev libfuse-dev sqlite3 git build-essential pkg-config
  # optional (test fixture generation): ignore failures
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y ntfs-3g dosfstools exfatprogs e2fsprogs gdisk >/dev/null 2>&1 || say "optional fixture tools not installed (only needed for 'make fixtures')"
fi

PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python >= 3.9 required (found $PYV)"

say "Creating virtual environment in $PREFIX/venv"
mkdir -p "$PREFIX"
python3 -m venv "$PREFIX/venv"
# shellcheck disable=SC1091
source "$PREFIX/venv/bin/activate"
pip install --upgrade pip wheel "setuptools<81" >/dev/null
say "Installing PyDisk Forensics and Python dependencies"
pip install "$SRC"
pip install libewf-python lief pyfatfs 2>&1 | tail -2 || say "optional Python packages (libewf-python/lief/pyfatfs) failed to install; E01 support or Authenticode details may be unavailable"

mkdir -p "$BIN_DIR"
ln -sf "$PREFIX/venv/bin/pydisk" "$BIN_DIR/pydisk"
say "Linked $BIN_DIR/pydisk"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) say "NOTE: add $BIN_DIR to PATH:  export PATH=\"$BIN_DIR:\$PATH\"" ;; esac

say "Running diagnostics"
"$PREFIX/venv/bin/pydisk" --version
"$PREFIX/venv/bin/pydisk" doctor || die "pydisk doctor reported missing REQUIRED dependencies (see above)."
say "Installation complete. Try: pydisk --help"
