# Installation

## Kali Linux (recommended)
```
git clone <repo> pydisk-forensics && cd pydisk-forensics
./scripts/install.sh
pydisk --version && pydisk doctor
```
`install.sh` runs `apt install` for: `python3 python3-venv python3-pip python3-dev sleuthkit libtsk-dev libewf-dev libewf2 ewf-tools libmagic1 yara libyara-dev sqlite3 git build-essential`,
creates a virtual environment under `~/.local/share/pydisk/venv` (Kali's system Python is *externally managed*; PyDisk never uses `--break-system-packages`), installs the package and
links `~/.local/bin/pydisk`. Options: `--prefix DIR`, `--bin-dir DIR`, `--no-apt`.

Default rules are installed to `<venv>/share/pydisk/rules/{yara,ioc,detection}`. Override with `PYDISK_RULES_DIR`.

## Development install
```
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test,e01,lief]"
pytest
```

## Dependencies
Required Python: typer, rich, pydantic, jinja2, pytsk3, yara-python, python-magic, pefile, python-registry, python-evtx, pyelftools, numpy, pandas, matplotlib, reportlab.
Optional: libewf-python (E01; needs libewf2), lief (Authenticode signer names), pyfatfs (fixtures), pytest.
`pydisk doctor` lists every check and distinguishes required from optional items; the exit code is non-zero if a required dependency is missing.

## Uninstall
`./scripts/uninstall.sh` (keeps `~/.pydisk`; `--purge` asks for confirmation before deleting case data).

## Workspace
`~/.pydisk` (override with `--home`/`PYDISK_HOME`): `pydisk.db` (SQLite, WAL), `pydisk.log`, `cases/<CASE>/output/...`, `cases/<CASE>/reports/`. Settings: `--config file.json` (see `docs/example_config.json`).
