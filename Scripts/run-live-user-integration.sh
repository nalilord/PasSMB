#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -lt 3 ]]; then
  printf 'Usage: %s <host> <share> <path> [expected-size]\n' "$0" >&2
  exit 2
fi

"$ROOT_DIR/build-wsl-generic.sh" Tests/Integration/PasSMB.Integration.LiveUser.dpr Win64
/mnt/c/Windows/System32/cmd.exe /c Scripts\\run-live-user-integration.cmd "$@"
