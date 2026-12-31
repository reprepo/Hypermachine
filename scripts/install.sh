#!/usr/bin/env bash
# IsoVM (Hypermachine) — One-Command Zero-Admin Installer for Linux (no sudo/root needed).
#
# Quick install from anywhere (no Rust or Git required):
#   curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash
#
# Local install from a cloned repo:
#   ./scripts/install.sh [--dir ~/.local/share/isovm] [--ram 512M] [--skip-images]
set -euo pipefail

INSTALL_DIR="${HOME}/.local/share/isovm"
BIN_DIR="${HOME}/.local/bin"
REPO="${ISOVM_REPO:-reprepo/Hypermachine}"
RAM="512M"
SKIP_IMAGES=0

SCRIPT_DIR=""
REPO_ROOT=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -f "${SCRIPT_DIR}/../Cargo.toml" ]; then
    REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  fi
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --ram) RAM="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --skip-images) SKIP_IMAGES=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--dir PATH] [--ram 512M] [--repo OWNER/REPO] [--skip-images]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

echo "=== IsoVM (Hypermachine) Zero-Admin Installer (Linux) ==="
echo "Install directory: ${INSTALL_DIR}"

mkdir -p "${INSTALL_DIR}/images" "${INSTALL_DIR}/vms/default/snapshots" "${BIN_DIR}"

INSTALLED_FROM_RELEASE=0

if [ -n "${REPO_ROOT}" ] && [ -x "${REPO_ROOT}/target/release/isovm" ]; then
  echo "[1/4] Installing local release binary..."
  cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/isovm"
elif [ -n "${REPO_ROOT}" ] && command -v cargo >/dev/null 2>&1; then
  echo "[1/4] Building release binary from local source..."
  (cd "${REPO_ROOT}" && cargo build --release -p isovm-cli)
  cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/isovm"
else
  echo "[1/4] Downloading latest self-contained Linux release from GitHub (${REPO})..."
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  ASSET_URL="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | grep -oE 'https://[^"]+isovm-linux-x86_64\.tar\.gz' | head -n 1 || true)"
  if [ -z "${ASSET_URL}" ]; then
    echo "error: could not find isovm-linux-x86_64.tar.gz in latest release of ${REPO}" >&2
    exit 1
  fi
  curl -fSL "${ASSET_URL}" -o "${TMP_DIR}/isovm.tar.gz"
  tar -xzf "${TMP_DIR}/isovm.tar.gz" -C "${TMP_DIR}"
  cp -f "${TMP_DIR}/isovm-linux-x86_64/isovm" "${INSTALL_DIR}/isovm"
  if [ "${SKIP_IMAGES}" -eq 0 ] && [ -d "${TMP_DIR}/isovm-linux-x86_64/images" ]; then
    cp -f "${TMP_DIR}/isovm-linux-x86_64/images/"* "${INSTALL_DIR}/images/" 2>/dev/null || true
  fi
  INSTALLED_FROM_RELEASE=1
fi
chmod +x "${INSTALL_DIR}/isovm"

if [ "${SKIP_IMAGES}" -eq 0 ] && [ "${INSTALLED_FROM_RELEASE}" -eq 0 ]; then
  if [ -n "${REPO_ROOT}" ] && [ -f "${REPO_ROOT}/images/fw_jump.bin" ] && [ -f "${REPO_ROOT}/images/linux-rv64-Image" ] && [ -f "${REPO_ROOT}/images/initramfs.cpio.gz" ]; then
    echo "[2/4] Copying local guest images..."
    cp -f "${REPO_ROOT}/images/fw_jump.bin" "${REPO_ROOT}/images/linux-rv64-Image" "${REPO_ROOT}/images/initramfs.cpio.gz" "${INSTALL_DIR}/images/"
  elif [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/fetch-images.sh" ]; then
    echo "[2/4] Fetching OpenSBI + Alpine RISC-V Linux + initramfs..."
    bash "${SCRIPT_DIR}/fetch-images.sh" "${INSTALL_DIR}/images"
  fi
else
  echo "[2/4] Guest images bundled with release."
fi

echo "[3/4] Initializing default VM profile (RAM=${RAM}, 16 GiB sparse CoW disk)..."
if [ ! -f "${INSTALL_DIR}/vms/default/vm.toml" ]; then
  "${INSTALL_DIR}/isovm" --ram "${RAM}" init "${INSTALL_DIR}/vms/default"
elif [ ! -f "${INSTALL_DIR}/vms/default/disk.isodisk" ]; then
  "${INSTALL_DIR}/isovm" disk create "${INSTALL_DIR}/vms/default/disk.isodisk" --size-gb 16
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
echo "IsoVM installed successfully! (0 root/sudo rights used)"
echo "  Run headless: ${INSTALL_DIR}/run-isovm.sh --headless"
echo "  Run GUI:      ${INSTALL_DIR}/run-isovm.sh"
echo "  CLI binary:   ${BIN_DIR}/isovm"
