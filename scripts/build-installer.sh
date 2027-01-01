#!/usr/bin/env bash
# Stage, compile (Inno Setup 6 via native iscc or Wine), and Authenticode-sign
# the IsoVM Windows Setup installer (dist/IsoVM-Setup-x86_64.exe).
#
# Usage:
#   ./scripts/build-installer.sh [OPTIONS]
#
# Options:
#   --skip-build     Skip building isovm.exe, non-exe bundles, and fetching images
#   --no-sign        Skip Authenticode signing of bin/isovm.exe and Setup .exe
#   --offline        Pass --offline to scripts/sign-windows.sh (no TSA timestamp)
#   --stage-only     Only populate dist/installer-stage/ and exit 0
#   --iscc PATH      Explicit path to ISCC.exe or native iscc wrapper
#   --version VER    Override installer version (default: workspace version in Cargo.toml)
#   -h, --help       Show this help message
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

SKIP_BUILD=0
NO_SIGN=0
OFFLINE=0
STAGE_ONLY=0
ISCC_PATH="${INNO_ISCC:-}"
VERSION=""

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

read_cargo_version() {
  awk '
    /^\[workspace\.package\]/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^[[:space:]]*version[[:space:]]*=/ {
      gsub(/^[^"]*"/, "")
      gsub(/".*$/, "")
      print
      exit
    }
  ' "${REPO_ROOT}/Cargo.toml"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1; shift ;;
    --no-sign)    NO_SIGN=1; shift ;;
    --offline)    OFFLINE=1; shift ;;
    --stage-only) STAGE_ONLY=1; shift ;;
    --iscc)
      [ $# -ge 2 ] || { echo "error: --iscc requires a path" >&2; exit 1; }
      ISCC_PATH="$2"; shift 2 ;;
    --version)
      [ $# -ge 2 ] || { echo "error: --version requires a version string" >&2; exit 1; }
      VERSION="$2"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [ -z "${VERSION}" ]; then
  VERSION="$(read_cargo_version)"
  if [ -z "${VERSION}" ]; then
    echo "error: could not determine version from Cargo.toml" >&2
    exit 1
  fi
fi

WIN_BIN="${REPO_ROOT}/target/x86_64-pc-windows-gnullvm/release/isovm.exe"
STAGE_DIR="${REPO_ROOT}/dist/installer-stage"
OUTPUT_DIR="${REPO_ROOT}/dist"
OUTPUT_BASE="IsoVM-Setup-x86_64"
OUTPUT_EXE="${OUTPUT_DIR}/${OUTPUT_BASE}.exe"
ISS_FILE="${REPO_ROOT}/installer/isovm.iss"

echo "=== Building IsoVM Windows Installer (v${VERSION}) ==="

cd "${REPO_ROOT}"

# ---------------------------------------------------------------------------
# 1. Ensure build artifacts & guest images exist
# ---------------------------------------------------------------------------
if [ "${SKIP_BUILD}" -eq 0 ]; then
  if [ ! -f "${WIN_BIN}" ]; then
    echo "[1/5] Building Windows native binary (${WIN_BIN})..."
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}" cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli
  else
    echo "[1/5] Using existing Windows binary: ${WIN_BIN}"
  fi

  if [ ! -f "${REPO_ROOT}/images/fw_jump.bin" ] || [ ! -f "${REPO_ROOT}/images/linux-rv64-Image" ] || [ ! -f "${REPO_ROOT}/images/initramfs.cpio.gz" ]; then
    echo "[2/5] Fetching guest images via scripts/fetch-images.sh..."
    bash "${REPO_ROOT}/scripts/fetch-images.sh" "${REPO_ROOT}/images"
  else
    echo "[2/5] Using existing guest images in images/."
  fi

  if [ ! -f "${REPO_ROOT}/portable/isovm.html" ] || [ ! -f "${REPO_ROOT}/portable/isovm.py" ]; then
    echo "[3/5] Building non-exe bundle via scripts/build-non-exe.sh..."
    bash "${REPO_ROOT}/scripts/build-non-exe.sh"
  else
    echo "[3/5] Using existing portable/isovm.html and portable/isovm.py."
  fi
else
  echo "[1/5] Skipping builds (--skip-build)."
fi

require_file() {
  local path="$1"
  local hint="${2:-}"
  if [ ! -f "${path}" ]; then
    echo "error: required file missing: ${path}" >&2
    [ -n "${hint}" ] && echo "  Hint: ${hint}" >&2
    exit 1
  fi
}

require_file "${WIN_BIN}" "Build with: cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli"
require_file "${REPO_ROOT}/installer/isovm.bat"
require_file "${REPO_ROOT}/installer/Run-IsoVM.bat"
require_file "${REPO_ROOT}/portable/isovm.html" "Build with: bash scripts/build-non-exe.sh"
require_file "${REPO_ROOT}/portable/isovm.py"
require_file "${REPO_ROOT}/images/fw_jump.bin" "Fetch with: bash scripts/fetch-images.sh images"
require_file "${REPO_ROOT}/images/linux-rv64-Image" "Fetch with: bash scripts/fetch-images.sh images"
require_file "${REPO_ROOT}/images/initramfs.cpio.gz" "Fetch with: bash scripts/fetch-images.sh images"
require_file "${REPO_ROOT}/scripts/setup-x86.ps1"
require_file "${REPO_ROOT}/README.md"

# ---------------------------------------------------------------------------
# 2. Stage installer payload in dist/installer-stage/
# ---------------------------------------------------------------------------
echo "[4/5] Staging installer files into ${STAGE_DIR}..."
rm -rf "${STAGE_DIR}"
mkdir -p \
  "${STAGE_DIR}/bin" \
  "${STAGE_DIR}/images" \
  "${STAGE_DIR}/scripts" \
  "${STAGE_DIR}/vms/default/snapshots"

cp -f "${REPO_ROOT}/installer/isovm.bat" "${STAGE_DIR}/isovm.bat"
cp -f "${REPO_ROOT}/installer/Run-IsoVM.bat" "${STAGE_DIR}/Run-IsoVM.bat"
cp -f "${REPO_ROOT}/portable/isovm.html" "${STAGE_DIR}/isovm.html"
cp -f "${REPO_ROOT}/portable/isovm.py" "${STAGE_DIR}/isovm.py"
cp -f "${REPO_ROOT}/images/fw_jump.bin" \
      "${REPO_ROOT}/images/linux-rv64-Image" \
      "${REPO_ROOT}/images/initramfs.cpio.gz" \
      "${STAGE_DIR}/images/"
cp -f "${REPO_ROOT}/scripts/setup-x86.ps1" "${STAGE_DIR}/scripts/setup-x86.ps1"
cp -f "${WIN_BIN}" "${STAGE_DIR}/bin/isovm.exe"
cp -f "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"

if [ -f "${REPO_ROOT}/installer/default-vm.toml" ]; then
  cp -f "${REPO_ROOT}/installer/default-vm.toml" "${STAGE_DIR}/vms/default/vm.toml"
else
  cat << 'EOF' > "${STAGE_DIR}/vms/default/vm.toml"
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

# Generate 8 KiB sparse 16 GiB .isodisk template (used by installer when native exe is unselected)
python3 "${REPO_ROOT}/portable/isovm.py" disk create "${STAGE_DIR}/vms/default/disk.isodisk.template" --size-gb 16 --force >/dev/null

SIGN_ARGS=()
if [ "${OFFLINE}" -eq 1 ]; then
  SIGN_ARGS+=(--offline)
fi

if [ "${NO_SIGN}" -eq 0 ]; then
  echo "      Authenticode-signing staged bin/isovm.exe..."
  bash "${REPO_ROOT}/scripts/sign-windows.sh" "${STAGE_DIR}/bin/isovm.exe" "${SIGN_ARGS[@]}"
fi

if [ "${STAGE_ONLY}" -eq 1 ]; then
  echo ""
  echo "Staging complete (--stage-only): ${STAGE_DIR}"
  ls -lh "${STAGE_DIR}"
  exit 0
fi

# ---------------------------------------------------------------------------
# 3. Locate Inno Setup 6 compiler (native iscc or Wine ISCC.exe)
# ---------------------------------------------------------------------------
find_iscc() {
  if [ -n "${ISCC_PATH}" ]; then
    if [ -f "${ISCC_PATH}" ] || command -v "${ISCC_PATH}" >/dev/null 2>&1; then
      echo "${ISCC_PATH}"
      return 0
    fi
    echo "error: specified --iscc / INNO_ISCC not found: ${ISCC_PATH}" >&2
    return 1
  fi

  if command -v iscc >/dev/null 2>&1; then
    command -v iscc
    return 0
  fi

  local wine_prefix="${WINEPREFIX:-${HOME}/.wine}"
  local candidate
  local candidates=(
    "${wine_prefix}/drive_c/Program Files/Inno Setup 7/ISCC.exe"
    "${wine_prefix}/drive_c/Program Files (x86)/Inno Setup 7/ISCC.exe"
    "${wine_prefix}/drive_c/Program Files (x86)/Inno Setup 6/ISCC.exe"
    "${wine_prefix}/drive_c/Program Files/Inno Setup 6/ISCC.exe"
  )
  for candidate in "${candidates[@]}"; do
    if [ -f "${candidate}" ]; then
      echo "${candidate}"
      return 0
    fi
  done

  shopt -s nullglob
  for candidate in \
    "${wine_prefix}"/drive_c/users/*/AppData/Local/Programs/"Inno Setup 7"/ISCC.exe \
    "${wine_prefix}"/drive_c/users/*/AppData/Local/Programs/"Inno Setup 6"/ISCC.exe; do
    if [ -f "${candidate}" ]; then
      shopt -u nullglob
      echo "${candidate}"
      return 0
    fi
  done
  shopt -u nullglob

  return 1
}

RESOLVED_ISCC=""
if ! RESOLVED_ISCC="$(find_iscc)"; then
  echo "" >&2
  echo "ERROR: Inno Setup 6 compiler (ISCC) was not found." >&2
  echo "" >&2
  echo "The installer payload is ALREADY staged and ready at:" >&2
  echo "  ${STAGE_DIR}" >&2
  echo "" >&2
  echo "To compile ${OUTPUT_EXE}, choose one of:" >&2
  echo "  1. Install Inno Setup 6 in Wine (Linux/macOS):" >&2
  echo "       wget https://jrsoftware.org/download.php/is.exe -O /tmp/innosetup.exe" >&2
  echo "       wine /tmp/innosetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART" >&2
  echo "     Then re-run: bash scripts/build-installer.sh --skip-build" >&2
  echo "     (Or point directly to ISCC.exe via --iscc PATH or INNO_ISCC=PATH.)" >&2
  echo "  2. Build on Windows with PowerShell:" >&2
  echo "       winget install JRSoftware.InnoSetup" >&2
  echo "       .\\scripts\\build-installer.ps1 -Version ${VERSION}" >&2
  exit 2
fi

require_file "${ISS_FILE}" "Create installer/isovm.iss before compiling the installer."

mkdir -p "${OUTPUT_DIR}"

# ---------------------------------------------------------------------------
# 4. Compile installer with ISCC
# ---------------------------------------------------------------------------
echo "[5/5] Compiling Inno Setup installer with: ${RESOLVED_ISCC}"

if [[ "${RESOLVED_ISCC,,}" == *.exe ]]; then
  if ! command -v wine >/dev/null 2>&1 || ! command -v winepath >/dev/null 2>&1; then
    echo "error: ${RESOLVED_ISCC} is a Windows executable, but wine / winepath was not found in PATH." >&2
    exit 2
  fi
  WIN_STAGE_DIR="$(winepath -w "${STAGE_DIR}")"
  WIN_OUTPUT_DIR="$(winepath -w "${OUTPUT_DIR}")"
  WIN_ISS_FILE="$(winepath -w "${ISS_FILE}")"
  wine "${RESOLVED_ISCC}" \
    "/DMyAppVersion=${VERSION}" \
    "/DStageDir=${WIN_STAGE_DIR}" \
    "/DOutputDir=${WIN_OUTPUT_DIR}" \
    "/DOutputBaseName=${OUTPUT_BASE}" \
    "${WIN_ISS_FILE}"
else
  "${RESOLVED_ISCC}" \
    "/DMyAppVersion=${VERSION}" \
    "/DStageDir=${STAGE_DIR}" \
    "/DOutputDir=${OUTPUT_DIR}" \
    "/DOutputBaseName=${OUTPUT_BASE}" \
    "${ISS_FILE}"
fi

if [ ! -f "${OUTPUT_EXE}" ]; then
  echo "error: expected installer output not found: ${OUTPUT_EXE}" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 5. Authenticode-sign the resulting Setup executable
# ---------------------------------------------------------------------------
if [ "${NO_SIGN}" -eq 0 ]; then
  echo "      Authenticode-signing ${OUTPUT_EXE}..."
  bash "${REPO_ROOT}/scripts/sign-windows.sh" "${OUTPUT_EXE}" "${SIGN_ARGS[@]}"
fi

echo ""
echo "Windows installer built successfully:"
ls -lh "${OUTPUT_EXE}"
