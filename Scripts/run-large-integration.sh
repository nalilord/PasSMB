#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 ]]; then
  printf 'Usage: %s <host> <share> <path> [min-size]\n' "$0" >&2
  exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT_DIR/build-wsl-generic.sh" Tests/Integration/PasSMB.Integration.LargeRead.dpr Win64
/mnt/c/Windows/System32/cmd.exe /c Scripts\\run-large-integration.cmd "$@"
