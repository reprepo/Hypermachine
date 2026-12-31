#!/usr/bin/env bash
# Build a self-contained portable Windows x86_64 distribution folder (ready to copy to USB or ZIP).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${1:-${REPO_ROOT}/dist/IsoVM-windows-x86_64}"

echo "=== Building IsoVM Portable Windows Bundle ==="
cd "${REPO_ROOT}"

CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}/images" "${DIST_DIR}/vms/default/snapshots"

cp -f target/x86_64-pc-windows-gnullvm/release/isovm.exe "${DIST_DIR}/isovm.exe"
cp -f scripts/install.ps1 "${DIST_DIR}/install.ps1"

for img in fw_jump.bin linux-rv64-Image initramfs.cpio.gz; do
  if [ -f "images/${img}" ]; then
    cp -f "images/${img}" "${DIST_DIR}/images/${img}"
  fi
done

cat << 'EOF' > "${DIST_DIR}/vms/default/vm.toml"
[vm]
name = "default"
ram_mb = 512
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

cat << 'EOF' > "${DIST_DIR}/Run-IsoVM.bat"
@echo off
cd /d "%~dp0"
isovm.exe run --config vms\default\vm.toml --firmware images\fw_jump.bin --kernel images\linux-rv64-Image --initrd images\initramfs.cpio.gz %*
pause
EOF

cat << 'EOF' > "${DIST_DIR}/Run-IsoVM-Headless.bat"
@echo off
cd /d "%~dp0"
isovm.exe run --headless --config vms\default\vm.toml --firmware images\fw_jump.bin --kernel images\linux-rv64-Image --initrd images\initramfs.cpio.gz %*
EOF

cat << 'EOF' > "${DIST_DIR}/README.txt"
IsoVM Portable (Windows 10/11 x86_64 — Zero Admin Rights)
=========================================================
No installation, no drivers, no administrator privileges required.

Quick Start:
  1. Double-click Run-IsoVM-Headless.bat (serial Linux console)
     or Run-IsoVM.bat (2D graphical window + toolbar).
  2. Adjust RAM anytime via vms\default\vm.toml or CLI:
       isovm.exe run --ram 1G --headless --firmware images\fw_jump.bin --kernel images\linux-rv64-Image --initrd images\initramfs.cpio.gz
  3. Controls:
       GUI toolbar / hotkeys: F5 Snapshot, F6 Restore, F7 Toggle Network, F8 Reset
       Headless serial:       Ctrl+A then x (Quit), s (Snapshot), r (Restore), n (Toggle Net)
EOF

echo "Portable bundle ready at: ${DIST_DIR}"
ls -lh "${DIST_DIR}"
