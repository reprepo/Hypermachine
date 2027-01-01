#!/usr/bin/env bash
# Build a self-contained unified portable Windows x86_64 distribution folder
# (ready to copy to USB or compress into a ZIP archive).
#
# Usage:
#   ./scripts/build-portable.sh [--skip-build] [DIST_DIR]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SKIP_BUILD=0
DIST_DIR=""

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--skip-build] [DIST_DIR]"
      exit 0
      ;;
    -*)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
    *)
      if [ -z "${DIST_DIR}" ]; then
        DIST_DIR="$1"
      else
        echo "Unexpected argument: $1" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

DIST_DIR="${DIST_DIR:-${REPO_ROOT}/dist/IsoVM-windows-x86_64}"

echo "=== Building IsoVM Unified Portable Windows Bundle ==="
cd "${REPO_ROOT}"

WIN_BIN="target/x86_64-pc-windows-gnullvm/release/isovm.exe"
if [ "${SKIP_BUILD}" -eq 0 ]; then
  echo "[1/3] Building Windows native binary (${WIN_BIN})..."
  CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli

  if [ ! -f "portable/isovm.html" ] || [ ! -f "portable/isovm.py" ]; then
    echo "[2/3] Building non-exe WebAssembly HTML + Python bundle..."
    bash "${REPO_ROOT}/scripts/build-non-exe.sh"
  else
    echo "[2/3] Reusing existing portable/isovm.html and portable/isovm.py."
  fi
else
  echo "[1/3] Skipping build (--skip-build)."
fi

if [ ! -f "${WIN_BIN}" ]; then
  echo "error: Windows binary missing: ${WIN_BIN}" >&2
  exit 1
fi

echo "[3/3] Staging unified portable layout in ${DIST_DIR}..."
rm -rf "${DIST_DIR}"
mkdir -p \
  "${DIST_DIR}/bin" \
  "${DIST_DIR}/images" \
  "${DIST_DIR}/scripts" \
  "${DIST_DIR}/vms/default/snapshots"

# Native binary
cp -f "${WIN_BIN}" "${DIST_DIR}/bin/isovm.exe"

# Unified Windows launchers
for launcher in isovm.bat Run-IsoVM.bat; do
  if [ ! -f "installer/${launcher}" ]; then
    echo "error: missing installer/${launcher}" >&2
    exit 1
  fi
  cp -f "installer/${launcher}" "${DIST_DIR}/${launcher}"
done

# Web / Python engine
if [ -f "portable/isovm.py" ]; then
  cp -f "portable/isovm.py" "${DIST_DIR}/isovm.py"
fi
if [ -f "portable/isovm.html" ]; then
  cp -f "portable/isovm.html" "${DIST_DIR}/isovm.html"
fi

# Guest images
for img in fw_jump.bin linux-rv64-Image initramfs.cpio.gz; do
  if [ -f "images/${img}" ]; then
    cp -f "images/${img}" "${DIST_DIR}/images/${img}"
  else
    echo "Warning: guest image missing: images/${img}" >&2
  fi
done

# Helper script
if [ -f "scripts/setup-x86.ps1" ]; then
  cp -f "scripts/setup-x86.ps1" "${DIST_DIR}/scripts/setup-x86.ps1"
fi

# Default VM configuration
if [ -f "installer/default-vm.toml" ]; then
  cp -f "installer/default-vm.toml" "${DIST_DIR}/vms/default/vm.toml"
else
  cat << 'EOF' > "${DIST_DIR}/vms/default/vm.toml"
[vm]
name = "default"
ram_mb = "auto"
cpu_mode = "jit"
backend = "rv64"

[network]
enabled = false
block_lan = true

[display]
headless = false
width = 1024
height = 768

[sandbox]
enabled = true
two_process = true
EOF
fi

# Documentation
if [ -f "README.md" ]; then
  cp -f "README.md" "${DIST_DIR}/README.md"
fi

cat << 'EOF' > "${DIST_DIR}/README.txt"
IsoVM Portable (Windows 10/11 x86_64 — Zero Admin Rights)
=========================================================
No installation, no drivers, no administrator privileges required.

Quick Start:
  1. Double-click Run-IsoVM.bat (or run isovm.bat) to open the unified launcher menu:
       - Browser / Multi-OS mode (isovm.py + isovm.html)
       - Native 2D GUI window (bin\isovm.exe)
       - Headless serial Linux console
       - Direct offline browser version (isovm.html)
  2. CLI shortcuts:
       isovm.bat --web        (Browser / Multi-OS mode)
       isovm.bat --gui        (2D GUI window)
       isovm.bat --headless   (Serial console)
       isovm.bat --html       (Open isovm.html directly)
  3. Adjust RAM anytime via the menu or vms\default\vm.toml.
  4. Controls:
       GUI toolbar / hotkeys: F5 Snapshot, F6 Restore, F7 Toggle Network, F8 Reset
       Headless serial:       Ctrl+A then x (Quit), s (Snapshot), r (Restore), n (Toggle Net)
EOF

echo "Portable bundle ready at: ${DIST_DIR}"
ls -lh "${DIST_DIR}"
