#!/usr/bin/env bash
# Build IsoVM non-.exe single-file bundles (portable/isovm.html, dist/isovm-web.html, dist/isovm-standalone.py).
# Requires only Rust (wasm32-unknown-unknown target) + Python 3.8+ stdlib. Zero pip packages, zero .exe files.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== Building IsoVM Non-EXE Bundles (Wasm HTML + Python) ==="
cd "${REPO_ROOT}"

if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
    echo "[IsoVM] Installing rustup target wasm32-unknown-unknown..."
    rustup target add wasm32-unknown-unknown
  fi
fi

echo "[IsoVM] Compiling crates/isovm-wasm -> wasm32-unknown-unknown (release)..."
cargo build --target wasm32-unknown-unknown --release -p isovm-wasm

MISSING_IMAGES=0
for img in fw_jump.bin linux-rv64-Image initramfs.cpio.gz; do
  if [ ! -f "${REPO_ROOT}/images/${img}" ]; then
    MISSING_IMAGES=1
  fi
done

if [ "${MISSING_IMAGES}" -eq 1 ]; then
  echo "[IsoVM] Guest images missing in images/; fetching via scripts/fetch-images.sh..."
  bash "${REPO_ROOT}/scripts/fetch-images.sh" "${REPO_ROOT}/images"
fi

echo "[IsoVM] Bundling portable/isovm.html, dist/isovm-web.html, and dist/isovm-standalone.py..."
python3 "${REPO_ROOT}/scripts/bundle_non_exe.py" "$@"

echo "=== Non-EXE build complete ==="
echo "  Browser (double-click): portable/isovm.html"
echo "  Python runner         : python3 portable/isovm.py"
echo "  Standalone Python     : python3 dist/isovm-standalone.py"
