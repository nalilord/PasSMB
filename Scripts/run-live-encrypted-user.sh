#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -lt 4 ]]; then
  printf 'Usage: %s <dialect> <host> <share> <path>\n' "$0" >&2
  exit 2
fi

"$ROOT_DIR/build-wsl-generic.sh" Examples/00_LiveSmoke/PasSMB.LiveSmoke.dpr Win64
/mnt/c/Windows/System32/cmd.exe /c Scripts\\run-live-encrypted-user.cmd "$@"
