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
  RELEASE_JSON="${TMP_DIR}/release.json"
  curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" -o "${RELEASE_JSON}"
  ASSET_URL="$(grep -oE '"browser_download_url"[[:space:]]*:[[:space:]]*"https://[^"]+isovm-linux-x86_64\.tar\.gz"' "${RELEASE_JSON}" \
    | grep -oE 'https://[^"]+' | head -n 1 || true)"
  if [ -z "${ASSET_URL}" ]; then
    echo "error: could not find isovm-linux-x86_64.tar.gz in latest release of ${REPO}" >&2
    exit 1
  fi
  ASSET_NAME="$(basename "${ASSET_URL}")"
  ARCHIVE_PATH="${TMP_DIR}/${ASSET_NAME}"
  curl -fSL "${ASSET_URL}" -o "${ARCHIVE_PATH}"

  SUMS_URL="$(grep -oE '"browser_download_url"[[:space:]]*:[[:space:]]*"https://[^"]+/SHA256SUMS\.txt"' "${RELEASE_JSON}" \
    | grep -oE 'https://[^"]+' | head -n 1 || true)"
  if [ -n "${SUMS_URL}" ]; then
    SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
    curl -fsSL "${SUMS_URL}" -o "${SUMS_PATH}"
    EXPECTED_HASH="$(awk -v target="${ASSET_NAME}" '
      {
        sub(/\r$/, "")
        if (length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ && NF >= 2) {
          file = $2
          sub(/^\*/, "", file)
          sub(/^.*\//, "", file)
          if (file == target) {
            print tolower($1)
            exit
          }
        }
      }
    ' "${SUMS_PATH}")"
    if [ -n "${EXPECTED_HASH}" ]; then
      if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH="$(sha256sum "${ARCHIVE_PATH}" | awk '{print tolower($1)}')"
      elif command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH="$(shasum -a 256 "${ARCHIVE_PATH}" | awk '{print tolower($1)}')"
      else
        echo "      Warning: neither sha256sum nor shasum found; skipping SHA-256 verification." >&2
        ACTUAL_HASH=""
      fi
      if [ -n "${ACTUAL_HASH}" ]; then
        if [ "${ACTUAL_HASH}" = "${EXPECTED_HASH}" ]; then
          echo "      SHA-256 tarkistettu / verified: ${ACTUAL_HASH:0:16}... (${ASSET_NAME})"
        else
          rm -f "${ARCHIVE_PATH}"
          echo "error: SHA-256 checksum mismatch for ${ASSET_NAME}!" >&2
          echo "  expected: ${EXPECTED_HASH}" >&2
          echo "  actual:   ${ACTUAL_HASH}" >&2
          echo "Deleted downloaded archive and aborted installation." >&2
          exit 1
        fi
      fi
    else
      echo "      Warning: SHA256SUMS.txt did not contain an entry for ${ASSET_NAME}; skipping checksum verification." >&2
    fi
  else
    echo "      Warning: SHA256SUMS.txt not found in latest release of ${REPO}; skipping checksum verification." >&2
  fi

  tar -xzf "${ARCHIVE_PATH}" -C "${TMP_DIR}"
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
