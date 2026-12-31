#!/usr/bin/env bash
# IsoVM Zero-Admin Installer for Linux (works on any user account, no sudo/root required).
# Usage:
#   ./scripts/install.sh [--dir ~/.local/share/isovm] [--ram 512M] [--skip-images]
set -euo pipefail

INSTALL_DIR="${HOME}/.local/share/isovm"
BIN_DIR="${HOME}/.local/bin"
RAM="512M"
SKIP_IMAGES=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --ram) RAM="$2"; shift 2 ;;
    --skip-images) SKIP_IMAGES=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--dir PATH] [--ram 512M] [--skip-images]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

echo "=== IsoVM Zero-Admin Installer (Linux) ==="
echo "Install directory: ${INSTALL_DIR}"

mkdir -p "${INSTALL_DIR}/images" "${INSTALL_DIR}/vms/default/snapshots" "${BIN_DIR}"

if [ -x "${REPO_ROOT}/target/release/isovm" ]; then
  echo "[1/4] Installing existing release binary..."
  cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/isovm"
elif command -v cargo >/dev/null 2>&1; then
  echo "[1/4] Building release binary from source..."
  (cd "${REPO_ROOT}" && cargo build --release -p isovm-cli)
  cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/isovm"
else
  echo "error: cargo not found and no prebuilt binary present" >&2
  exit 1
fi
chmod +x "${INSTALL_DIR}/isovm"

if [ "${SKIP_IMAGES}" -eq 0 ]; then
  if [ -f "${REPO_ROOT}/images/fw_jump.bin" ] && [ -f "${REPO_ROOT}/images/linux-rv64-Image" ] && [ -f "${REPO_ROOT}/images/initramfs.cpio.gz" ]; then
    echo "[2/4] Copying existing guest images..."
    cp -f "${REPO_ROOT}/images/fw_jump.bin" "${REPO_ROOT}/images/linux-rv64-Image" "${REPO_ROOT}/images/initramfs.cpio.gz" "${INSTALL_DIR}/images/"
  else
    echo "[2/4] Fetching OpenSBI + Alpine RISC-V Linux + initramfs..."
    bash "${SCRIPT_DIR}/fetch-images.sh" "${INSTALL_DIR}/images"
  fi
else
  echo "[2/4] Skipping guest images (--skip-images)."
fi

echo "[3/4] Initializing default VM profile (RAM=${RAM})..."
if [ ! -f "${INSTALL_DIR}/vms/default/vm.toml" ]; then
  "${INSTALL_DIR}/isovm" --ram "${RAM}" init "${INSTALL_DIR}/vms/default"
fi

echo "[4/4] Linking ${BIN_DIR}/isovm and creating launcher..."
ln -sf "${INSTALL_DIR}/isovm" "${BIN_DIR}/isovm"
cat << EOF > "${INSTALL_DIR}/run-isovm.sh"
#!/usr/bin/env bash
exec "${INSTALL_DIR}/isovm" run \\
  --config "${INSTALL_DIR}/vms/default/vm.toml" \\
  --firmware "${INSTALL_DIR}/images/fw_jump.bin" \\
  --kernel "${INSTALL_DIR}/images/linux-rv64-Image" \\
  --initrd "${INSTALL_DIR}/images/initramfs.cpio.gz" \\
  --disk "${INSTALL_DIR}/vms/default/disk.isodisk" \\
  "\$@"
EOF
chmod +x "${INSTALL_DIR}/run-isovm.sh"

echo ""
echo "IsoVM installed successfully!"
echo "  Run headless: ${INSTALL_DIR}/run-isovm.sh --headless"
echo "  Run GUI:      ${INSTALL_DIR}/run-isovm.sh"
echo "  CLI binary:   ${BIN_DIR}/isovm"
