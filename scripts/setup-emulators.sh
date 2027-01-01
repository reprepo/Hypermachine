#!/usr/bin/env bash
# IsoVM (Hypermachine) — Portable Console Emulator Setup Wrapper (Linux/macOS)
#
# Usage:
#   ./scripts/setup-emulators.sh --check
#   ./scripts/setup-emulators.sh --target all
#   ./scripts/setup-emulators.sh --target web-cores,libretro-cores
#   ./scripts/setup-emulators.sh --target nes --target gamecube
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_SCRIPT="${SCRIPT_DIR}/setup-emulators.py"

if [ ! -f "${PY_SCRIPT}" ]; then
  echo "Error: ${PY_SCRIPT} not found." >&2
  exit 1
fi

PYTHON_BIN=""
for cand in python3 python; do
  if command -v "${cand}" >/dev/null 2>&1; then
    PYTHON_BIN="${cand}"
    break
  fi
done

if [ -z "${PYTHON_BIN}" ]; then
  echo "Error: Python 3.8+ is required to run setup-emulators.py." >&2
  exit 1
fi

exec "${PYTHON_BIN}" "${PY_SCRIPT}" "$@"
