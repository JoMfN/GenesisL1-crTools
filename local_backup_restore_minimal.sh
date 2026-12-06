#!/usr/bin/env bash
# Restore a trusted local GenesisL1 snapshot containing a top-level data/.
# The local data/priv_validator_state.json is never intentionally removed
# or extracted from the snapshot. Stop the node before restoring.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: local_backup_restore_minimal.sh -i FILE [options]
  -i, --input FILE         Local .tar.lz4 snapshot (required)
  -H, --home-dir DIR       Genesis home (default: $HOME/.genesis)
  -d, --daemon NAME        Systemd service (default: genesisd)
  -s, --stop-start         Stop service before restore; start on success
  -r, --remove-existing    Remove old data contents EXCEPT validator state
  -n, --dry-run            Print planned actions only
  -h, --help               Show help

Without -s, stop the node manually before restoring.
Use -r for a clean database replacement; without it files are overlaid.
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }

INPUT=""
HOME_DIR="${HOME}/.genesis"
DAEMON="genesisd"
DO_STOP_START=0
REMOVE_EXISTING=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -i|--input|-H|--home-dir|-d|--daemon)
      [[ $# -ge 2 && -n "$2" ]] || die "Missing value for $1"
      case "$1" in
        -i|--input) INPUT="$2" ;;
        -H|--home-dir) HOME_DIR="$2" ;;
        -d|--daemon) DAEMON="$2" ;;
      esac
      shift 2 ;;
    -s|--stop-start) DO_STOP_START=1; shift ;;
    -r|--remove-existing) REMOVE_EXISTING=1; shift ;;
    -n|--dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ -n "$INPUT" && -f "$INPUT" ]] || die "Input snapshot not found; use -i FILE."
for cmd in lz4 tar realpath rm; do
  command -v "$cmd" >/dev/null 2>&1 || die "$cmd not found in PATH"
done
if (( DO_STOP_START )); then
  command -v systemctl >/dev/null 2>&1 || die "systemctl not found"
fi

INPUT="$(realpath -e -- "$INPUT")"
HOME_DIR="$(realpath -e -- "$HOME_DIR")"
[[ "$HOME_DIR" != / ]] || die "Refusing to use / as Genesis home."
DATA_DIR="${HOME_DIR}/data"
PV_STATE="${DATA_DIR}/priv_validator_state.json"

# Do not delete the archive as part of a clean restore.
if (( REMOVE_EXISTING )) && [[ "$INPUT" == "$DATA_DIR/"* ]]; then
  die "Move the input snapshot outside data/ before using -r."
fi

check_state() {
  [[ -d "$DATA_DIR" && ! -L "$DATA_DIR" ]] ||
    die "data/ must be an existing, non-symlink directory."
  [[ -f "$PV_STATE" && ! -L "$PV_STATE" && -s "$PV_STATE" ]] ||
    die "Missing, empty or non-regular validator signing state: $PV_STATE"
}

echo "==> Local snapshot: $INPUT"
echo "    Genesis home: $HOME_DIR"
echo "    Preserve:     $PV_STATE"
echo "    Clean restore: $REMOVE_EXISTING"

check_state

if (( DRY_RUN )); then
  if (( DO_STOP_START )); then
    echo "[dry-run] Stop $DAEMON"
  else
    echo "[dry-run] Node must be stopped manually."
  fi
  if (( REMOVE_EXISTING )); then
    echo "[dry-run] Remove all entries in $DATA_DIR except priv_validator_state.json"
  fi
  echo "[dry-run] Stream snapshot with validator state excluded"
  if (( DO_STOP_START )); then
    echo "[dry-run] Start $DAEMON only on success"
  fi
  exit 0
fi

if (( DO_STOP_START )); then
  systemctl stop "$DAEMON"
else
  # Best-effort check; manually launched nodes are not detected here.
  if command -v systemctl >/dev/null 2>&1 &&
     systemctl is-active --quiet "$DAEMON"; then
    die "Service $DAEMON is active; stop it first or use -s."
  fi
  echo "WARNING: Without -s, you must ensure the node is stopped."
fi

# Check again after stopping the daemon.
check_state

# Never remove the data directory itself or the local signing state.
if (( REMOVE_EXISTING )); then
  echo "==> Removing old data, preserving priv_validator_state.json"
  (
    unset GLOBIGNORE
    shopt -s dotglob nullglob
    for entry in "$DATA_DIR"/*; do
      [[ "$entry" == "$PV_STATE" ]] && continue
      rm -rf -- "$entry"
    done
  )
fi

# GNU tar's unanchored exclusion matches the basename at any depth,
# including both data/ and ./data/ archive layouts.
echo "==> Extracting snapshot (validator state excluded)"
lz4 -dc "$INPUT" | tar -xvf - \
  --exclude='priv_validator_state.json' \
  --no-overwrite-dir \
  -C "$HOME_DIR"

check_state

# set -e and pipefail prevent restart after a failed extraction.
if (( DO_STOP_START )); then
  systemctl start "$DAEMON"
fi

echo "==> Done. Local validator signing state retained."
