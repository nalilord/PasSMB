#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

"$ROOT_DIR/build-wsl-generic.sh" Tests/Integration/PasSMB.Integration.LivePublic.dpr Win64
"$ROOT_DIR/build-wsl-generic.sh" Tests/Integration/PasSMB.Integration.LiveUser.dpr Win64
"$ROOT_DIR/build-wsl-generic.sh" Tests/Integration/PasSMB.Integration.LargeRead.dpr Win64
"$ROOT_DIR/build-wsl-generic.sh" Examples/00_LiveSmoke/PasSMB.LiveSmoke.dpr Win64

export PASMB_PUBLIC_SAMBA_HOST="${PASMB_PUBLIC_SAMBA_HOST:-}"
export PASMB_PUBLIC_WINDOWS_HOST="${PASMB_PUBLIC_WINDOWS_HOST:-}"
export PASMB_PUBLIC_SHARE="${PASMB_PUBLIC_SHARE:-}"
export PASMB_USER_HOST="${PASMB_USER_HOST:-}"
export PASMB_USER_SHARE="${PASMB_USER_SHARE:-}"
export PASMB_SMALL_PATH="${PASMB_SMALL_PATH:-}"
export PASMB_SMALL_SIZE="${PASMB_SMALL_SIZE:-}"
export PASMB_LARGE_PATH="${PASMB_LARGE_PATH:-}"
export PASMB_LARGE_MIN_SIZE="${PASMB_LARGE_MIN_SIZE:-}"
export PASMB_MIN_PROTOCOL="${PASMB_MIN_PROTOCOL:-}"
export PASMB_MAX_PROTOCOL="${PASMB_MAX_PROTOCOL:-}"
export PASMB_TEST_DOMAIN="${PASMB_TEST_DOMAIN:-}"
export PASMB_TEST_USERNAME="${PASMB_TEST_USERNAME:-}"
export PASMB_TEST_PASSWORD="${PASMB_TEST_PASSWORD:-}"

PASMB_WSLENV_VARS=(
  PASMB_PUBLIC_SAMBA_HOST
  PASMB_PUBLIC_WINDOWS_HOST
  PASMB_PUBLIC_SHARE
  PASMB_USER_HOST
  PASMB_USER_SHARE
  PASMB_SMALL_PATH
  PASMB_SMALL_SIZE
  PASMB_LARGE_PATH
  PASMB_LARGE_MIN_SIZE
  PASMB_MIN_PROTOCOL
  PASMB_MAX_PROTOCOL
  PASMB_TEST_DOMAIN
  PASMB_TEST_USERNAME
  PASMB_TEST_PASSWORD
)

for PASMB_WSLENV_VAR in "${PASMB_WSLENV_VARS[@]}"; do
  case ":${WSLENV:-}:" in
    *":${PASMB_WSLENV_VAR}/w:"*) ;;
    *) export WSLENV="${WSLENV:+$WSLENV:}${PASMB_WSLENV_VAR}/w" ;;
  esac
done

/mnt/c/Windows/System32/cmd.exe /c Scripts\\run-all-live.cmd
