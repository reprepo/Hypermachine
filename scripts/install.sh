#!/usr/bin/env bash
# IsoVM (Hypermachine) — Unified Zero-Admin Installer for Linux (no sudo/root needed).
#
# Quick install from anywhere (no Rust or Git required):
#   curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash
#
# Web/Python-only install (no native Rust binary):
#   curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash -s -- --no-native
#
# Local install from a cloned repo:
#   ./scripts/install.sh [--dir ~/.local/share/isovm] [--bin-dir ~/.local/bin] [--ram 512M] [--no-native] [--skip-images]
set -euo pipefail

INSTALL_DIR="${HOME}/.local/share/isovm"
BIN_DIR="${HOME}/.local/bin"
REPO="${ISOVM_REPO:-reprepo/Hypermachine}"
RAM="auto"
SKIP_IMAGES=0
NO_NATIVE=0
ALLOW_UNVERIFIED=0

SCRIPT_DIR=""
REPO_ROOT=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -f "${SCRIPT_DIR}/../Cargo.toml" ]; then
    REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  fi
fi

usage() {
  cat << EOF
Usage: $0 [OPTIONS]

Options:
  --dir PATH        Install directory (default: ~/.local/share/isovm)
  --bin-dir PATH    PATH symlink directory (default: ~/.local/bin)
  --ram SIZE        Default VM RAM size (default: auto = half of host RAM)
  --repo OWNER/REPO GitHub repository for release downloads (default: ${REPO})
  --skip-images       Skip downloading/copying guest images
  --no-native         Install without native Rust binary (Web/Python engine only)
  --allow-unverified  Allow remote downloads when SHA256SUMS.txt or an entry is missing
  -h, --help          Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dir)
      [ $# -ge 2 ] || { echo "error: --dir requires a path" >&2; exit 1; }
      INSTALL_DIR="$2"; shift 2 ;;
    --bin-dir)
      [ $# -ge 2 ] || { echo "error: --bin-dir requires a path" >&2; exit 1; }
      BIN_DIR="$2"; shift 2 ;;
    --ram)
      [ $# -ge 2 ] || { echo "error: --ram requires a value" >&2; exit 1; }
      RAM="$2"; shift 2 ;;
    --repo)
      [ $# -ge 2 ] || { echo "error: --repo requires OWNER/REPO" >&2; exit 1; }
      REPO="$2"; shift 2 ;;
    --skip-images)      SKIP_IMAGES=1; shift ;;
    --no-native)        NO_NATIVE=1; shift ;;
    --allow-unverified) ALLOW_UNVERIFIED=1; shift ;;
    -h|--help)          usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python)"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

RELEASE_JSON=""
RELEASE_TAG=""
SUMS_PATH=""
RELEASE_EXTRACTED_DIR=""

ensure_release_metadata() {
  if [ -n "${RELEASE_JSON}" ]; then
    return 0
  fi
  RELEASE_JSON="${TMP_DIR}/release.json"
  echo "      Fetching latest release metadata from GitHub (${REPO})..."
  curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" -o "${RELEASE_JSON}"

  RELEASE_TAG="$(grep -oE '"tag_name"[[:space:]]*:[[:space:]]*"[^"]+"' "${RELEASE_JSON}" \
    | head -n 1 | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/' || true)"

  local sums_url
  sums_url="$(grep -oE '"browser_download_url"[[:space:]]*:[[:space:]]*"https://[^"]+/SHA256SUMS\.txt"' "${RELEASE_JSON}" \
    | grep -oE 'https://[^"]+' | head -n 1 || true)"
  if [ -n "${sums_url}" ]; then
    SUMS_PATH="${TMP_DIR}/SHA256SUMS.txt"
    curl -fsSL "${sums_url}" -o "${SUMS_PATH}"
  else
    SUMS_PATH=""
    if [ "${ALLOW_UNVERIFIED}" -eq 1 ]; then
      echo "      Warning: SHA256SUMS.txt not found in latest release of ${REPO}; proceeding because --allow-unverified was specified." >&2
    else
      echo "error: SHA256SUMS.txt not found in latest release of ${REPO}." >&2
      echo "Refusing to install unverified remote assets (pass --allow-unverified to override)." >&2
      exit 1
    fi
  fi
}

find_release_asset_url() {
  local suffix_regex="$1"
  grep -oE "\"browser_download_url\"[[:space:]]*:[[:space:]]*\"https://[^\"]+${suffix_regex}\"" "${RELEASE_JSON}" \
    | grep -oE 'https://[^"]+' | head -n 1 || true
}

lookup_sha256_entry() {
  local asset_name="$1"
  if [ -z "${SUMS_PATH}" ] || [ ! -f "${SUMS_PATH}" ]; then
    return 0
  fi
  awk -v target="${asset_name}" '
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
  ' "${SUMS_PATH}"
}

verify_sha256_file() {
  local file_path="$1"
  local asset_name="$2"
  if [ -z "${SUMS_PATH}" ] || [ ! -f "${SUMS_PATH}" ]; then
    if [ "${ALLOW_UNVERIFIED}" -eq 1 ]; then
      echo "      Warning: SHA256SUMS.txt unavailable for ${asset_name}; proceeding because --allow-unverified was specified." >&2
      return 0
    fi
    rm -f "${file_path}"
    echo "error: SHA256SUMS.txt unavailable; refusing unverified asset ${asset_name} (pass --allow-unverified to override)." >&2
    exit 1
  fi

  local expected_hash actual_hash=""
  expected_hash="$(lookup_sha256_entry "${asset_name}")"

  if [ -z "${expected_hash}" ]; then
    if [ "${ALLOW_UNVERIFIED}" -eq 1 ]; then
      echo "      Warning: SHA256SUMS.txt did not contain an entry for ${asset_name}; proceeding because --allow-unverified was specified." >&2
      return 0
    fi
    rm -f "${file_path}"
    echo "error: SHA256SUMS.txt does not contain a checksum entry for ${asset_name}." >&2
    echo "Refusing to install unverified remote asset (pass --allow-unverified to override)." >&2
    exit 1
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    actual_hash="$(sha256sum "${file_path}" | awk '{print tolower($1)}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual_hash="$(shasum -a 256 "${file_path}" | awk '{print tolower($1)}')"
  elif [ -n "${PYTHON_BIN}" ]; then
    actual_hash="$("${PYTHON_BIN}" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "${file_path}")"
  else
    if [ "${ALLOW_UNVERIFIED}" -eq 1 ]; then
      echo "      Warning: neither sha256sum nor shasum found; proceeding because --allow-unverified was specified." >&2
      return 0
    fi
    rm -f "${file_path}"
    echo "error: neither sha256sum nor shasum found; cannot verify SHA-256 for ${asset_name} (pass --allow-unverified to override)." >&2
    exit 1
  fi

  if [ "${actual_hash}" = "${expected_hash}" ]; then
    echo "      SHA-256 tarkistettu / verified: ${actual_hash:0:16}... (${asset_name})"
  else
    rm -f "${file_path}"
    echo "error: SHA-256 checksum mismatch for ${asset_name}!" >&2
    echo "  expected: ${expected_hash}" >&2
    echo "  actual:   ${actual_hash}" >&2
    echo "Deleted downloaded file and aborted installation." >&2
    exit 1
  fi
}

download_release_asset() {
  local suffix_regex="$1"
  local dest_path="$2"
  ensure_release_metadata
  local url asset_name
  url="$(find_release_asset_url "${suffix_regex}")"
  if [ -z "${url}" ]; then
    return 1
  fi
  asset_name="$(basename "${url}")"
  if ! curl -fSL "${url}" -o "${dest_path}"; then
    rm -f "${dest_path}"
    echo "error: failed to download release asset ${asset_name} (${url})." >&2
    exit 1
  fi
  verify_sha256_file "${dest_path}" "${asset_name}"
  return 0
}

download_release_or_tagged_file() {
  local suffix_regex="$1"
  local repo_rel_path="$2"
  local dest_path="$3"
  local required="${4:-1}"
  local asset_name
  asset_name="$(basename "${repo_rel_path}")"

  if download_release_asset "${suffix_regex}" "${dest_path}"; then
    return 0
  fi

  ensure_release_metadata
  if [ -z "${RELEASE_TAG}" ] || [[ ! "${RELEASE_TAG}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    if [ "${required}" -eq 1 ]; then
      echo "error: latest release of ${REPO} did not expose a valid tag_name for ${asset_name}." >&2
      exit 1
    fi
    return 1
  fi

  if [ "${required}" -eq 0 ] && [ "${ALLOW_UNVERIFIED}" -eq 0 ]; then
    if [ -z "$(lookup_sha256_entry "${asset_name}")" ]; then
      echo "      Skipping optional ${asset_name} (not listed in SHA256SUMS.txt; pass --allow-unverified to fetch from tag ${RELEASE_TAG})." >&2
      return 1
    fi
  fi

  local tagged_url="https://raw.githubusercontent.com/${REPO}/${RELEASE_TAG}/${repo_rel_path}"
  local tmp_file="${TMP_DIR}/${asset_name}.download"
  if ! curl -fsSL "${tagged_url}" -o "${tmp_file}"; then
    rm -f "${tmp_file}"
    if [ "${required}" -eq 1 ]; then
      echo "error: failed to download ${asset_name} from release tag ${RELEASE_TAG} (${tagged_url})." >&2
      exit 1
    fi
    return 1
  fi

  verify_sha256_file "${tmp_file}" "${asset_name}"
  mv -f "${tmp_file}" "${dest_path}"
  return 0
}

parse_ram_to_mb() {
  local raw="${1^^}"
  raw="${raw// /}"
  if [ "${raw}" = "AUTO" ] || [ -z "${raw}" ]; then
    local kb=""
    if [ -r /proc/meminfo ]; then
      kb="$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null || true)"
    fi
    if [[ "${kb}" =~ ^[0-9]+$ ]] && [ "${kb}" -gt 0 ]; then
      local mb=$(( kb / 2048 ))
      if [ "${mb}" -lt 64 ]; then mb=64; fi
      if [ "${mb}" -gt 32768 ]; then mb=32768; fi
      echo "${mb}"
      return 0
    fi
    echo "512"
  elif [[ "${raw}" =~ ^([0-9]+)(GIB|GB|G)$ ]]; then
    echo $(( ${BASH_REMATCH[1]} * 1024 ))
  elif [[ "${raw}" =~ ^([0-9]+)(MIB|MB|M)?$ ]]; then
    echo "${BASH_REMATCH[1]}"
  else
    echo "512"
  fi
}

echo "=== IsoVM (Hypermachine) Unified Zero-Admin Installer (Linux) ==="
echo "Install directory : ${INSTALL_DIR}"
echo "Bin symlink dir   : ${BIN_DIR}"
if [ "${NO_NATIVE}" -eq 1 ]; then
  echo "Mode              : Web/Python only (--no-native)"
else
  echo "Mode              : Full (native bin/isovm + Web/Python)"
fi

mkdir -p "${INSTALL_DIR}/images" "${INSTALL_DIR}/vms/default/snapshots" "${INSTALL_DIR}/scripts" "${BIN_DIR}"

# ---------------------------------------------------------------------------
# [1/5] Native binary (optional; skipped with --no-native)
# ---------------------------------------------------------------------------
if [ "${NO_NATIVE}" -eq 1 ]; then
  echo "[1/5] Skipping native Rust binary (--no-native)."
  rm -f "${INSTALL_DIR}/bin/isovm"
else
  mkdir -p "${INSTALL_DIR}/bin"
  if [ -n "${REPO_ROOT}" ] && [ -x "${REPO_ROOT}/target/release/isovm" ]; then
    echo "[1/5] Installing local native release binary -> bin/isovm..."
    cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/bin/isovm"
  elif [ -n "${REPO_ROOT}" ] && command -v cargo >/dev/null 2>&1; then
    echo "[1/5] Building native release binary from local source..."
    (cd "${REPO_ROOT}" && cargo build --release -p isovm-cli)
    cp -f "${REPO_ROOT}/target/release/isovm" "${INSTALL_DIR}/bin/isovm"
  else
    echo "[1/5] Downloading latest Linux release archive from GitHub (${REPO})..."
    ARCHIVE_PATH="${TMP_DIR}/isovm-linux-x86_64.tar.gz"
    if ! download_release_asset "isovm-linux-x86_64\\.tar\\.gz" "${ARCHIVE_PATH}"; then
      echo "error: could not find isovm-linux-x86_64.tar.gz in latest release of ${REPO}" >&2
      exit 1
    fi
    tar -xzf "${ARCHIVE_PATH}" -C "${TMP_DIR}"
    RELEASE_EXTRACTED_DIR="${TMP_DIR}/isovm-linux-x86_64"
    if [ -x "${RELEASE_EXTRACTED_DIR}/bin/isovm" ]; then
      cp -f "${RELEASE_EXTRACTED_DIR}/bin/isovm" "${INSTALL_DIR}/bin/isovm"
    elif [ -x "${RELEASE_EXTRACTED_DIR}/isovm" ]; then
      cp -f "${RELEASE_EXTRACTED_DIR}/isovm" "${INSTALL_DIR}/bin/isovm"
    else
      echo "error: extracted archive did not contain bin/isovm or isovm" >&2
      exit 1
    fi
  fi
  chmod +x "${INSTALL_DIR}/bin/isovm"
fi

# ---------------------------------------------------------------------------
# [2/5] Core launcher (isovm.sh), Web/Python engine (isovm.py, isovm.html),
#       and helper scripts (scripts/setup-x86.sh)
# ---------------------------------------------------------------------------
echo "[2/5] Installing unified launcher and Web/Python engine..."

# isovm.sh
if [ -n "${REPO_ROOT}" ] && [ -f "${REPO_ROOT}/installer/isovm.sh" ]; then
  cp -f "${REPO_ROOT}/installer/isovm.sh" "${INSTALL_DIR}/isovm.sh"
elif [ -n "${RELEASE_EXTRACTED_DIR}" ] && [ -f "${RELEASE_EXTRACTED_DIR}/isovm.sh" ]; then
  cp -f "${RELEASE_EXTRACTED_DIR}/isovm.sh" "${INSTALL_DIR}/isovm.sh"
else
  download_release_or_tagged_file "/isovm\\.sh" "installer/isovm.sh" "${INSTALL_DIR}/isovm.sh" 1
fi
chmod +x "${INSTALL_DIR}/isovm.sh"

# isovm.py & isovm.html
if [ -n "${REPO_ROOT}" ]; then
  if [ ! -f "${REPO_ROOT}/portable/isovm.html" ] && [ -f "${REPO_ROOT}/scripts/build-non-exe.sh" ] && command -v cargo >/dev/null 2>&1 && [ -n "${PYTHON_BIN}" ]; then
    echo "      portable/isovm.html not found; building non-exe bundle..."
    bash "${REPO_ROOT}/scripts/build-non-exe.sh"
  fi
  if [ -f "${REPO_ROOT}/portable/isovm.py" ]; then
    cp -f "${REPO_ROOT}/portable/isovm.py" "${INSTALL_DIR}/isovm.py"
    chmod +x "${INSTALL_DIR}/isovm.py"
  fi
  if [ -f "${REPO_ROOT}/portable/isovm.html" ]; then
    cp -f "${REPO_ROOT}/portable/isovm.html" "${INSTALL_DIR}/isovm.html"
  fi
  if [ -f "${REPO_ROOT}/scripts/setup-x86.sh" ]; then
    cp -f "${REPO_ROOT}/scripts/setup-x86.sh" "${INSTALL_DIR}/scripts/setup-x86.sh"
    chmod +x "${INSTALL_DIR}/scripts/setup-x86.sh"
  fi
else
  if [ -n "${RELEASE_EXTRACTED_DIR}" ] && [ -f "${RELEASE_EXTRACTED_DIR}/isovm.py" ]; then
    cp -f "${RELEASE_EXTRACTED_DIR}/isovm.py" "${INSTALL_DIR}/isovm.py"
  else
    download_release_asset "/isovm\\.py" "${INSTALL_DIR}/isovm.py" || true
  fi
  [ -f "${INSTALL_DIR}/isovm.py" ] && chmod +x "${INSTALL_DIR}/isovm.py"

  if [ -n "${RELEASE_EXTRACTED_DIR}" ] && [ -f "${RELEASE_EXTRACTED_DIR}/isovm.html" ]; then
    cp -f "${RELEASE_EXTRACTED_DIR}/isovm.html" "${INSTALL_DIR}/isovm.html"
  else
    download_release_asset "/isovm\\.html" "${INSTALL_DIR}/isovm.html" || true
  fi

  if [ -n "${RELEASE_EXTRACTED_DIR}" ] && [ -f "${RELEASE_EXTRACTED_DIR}/scripts/setup-x86.sh" ]; then
    cp -f "${RELEASE_EXTRACTED_DIR}/scripts/setup-x86.sh" "${INSTALL_DIR}/scripts/setup-x86.sh"
    chmod +x "${INSTALL_DIR}/scripts/setup-x86.sh"
  elif [ -n "${RELEASE_EXTRACTED_DIR}" ] && [ -f "${RELEASE_EXTRACTED_DIR}/setup-x86.sh" ]; then
    cp -f "${RELEASE_EXTRACTED_DIR}/setup-x86.sh" "${INSTALL_DIR}/scripts/setup-x86.sh"
    chmod +x "${INSTALL_DIR}/scripts/setup-x86.sh"
  elif download_release_or_tagged_file "/setup-x86\\.sh" "scripts/setup-x86.sh" "${INSTALL_DIR}/scripts/setup-x86.sh" 0; then
    chmod +x "${INSTALL_DIR}/scripts/setup-x86.sh"
  fi
fi

# ---------------------------------------------------------------------------
# [3/5] Guest images (fw_jump.bin, linux-rv64-Image, initramfs.cpio.gz)
# ---------------------------------------------------------------------------
has_all_images() {
  local dir="$1"
  [ -f "${dir}/fw_jump.bin" ] && [ -f "${dir}/linux-rv64-Image" ] && [ -f "${dir}/initramfs.cpio.gz" ]
}

if [ "${SKIP_IMAGES}" -eq 1 ]; then
  echo "[3/5] Skipping guest images (--skip-images)."
elif [ -n "${RELEASE_EXTRACTED_DIR}" ] && has_all_images "${RELEASE_EXTRACTED_DIR}/images"; then
  echo "[3/5] Installing guest images from release archive..."
  cp -f "${RELEASE_EXTRACTED_DIR}/images/fw_jump.bin" \
        "${RELEASE_EXTRACTED_DIR}/images/linux-rv64-Image" \
        "${RELEASE_EXTRACTED_DIR}/images/initramfs.cpio.gz" \
        "${INSTALL_DIR}/images/"
elif [ -n "${REPO_ROOT}" ] && has_all_images "${REPO_ROOT}/images"; then
  echo "[3/5] Copying local guest images..."
  cp -f "${REPO_ROOT}/images/fw_jump.bin" \
        "${REPO_ROOT}/images/linux-rv64-Image" \
        "${REPO_ROOT}/images/initramfs.cpio.gz" \
        "${INSTALL_DIR}/images/"
elif [ -n "${PYTHON_BIN}" ] && [ -f "${INSTALL_DIR}/isovm.py" ] && [ -f "${INSTALL_DIR}/isovm.html" ]; then
  echo "[3/5] Extracting guest images from isovm.html..."
  EXTRACT_DIR="${TMP_DIR}/extracted-images"
  mkdir -p "${EXTRACT_DIR}"
  if "${PYTHON_BIN}" "${INSTALL_DIR}/isovm.py" extract --html "${INSTALL_DIR}/isovm.html" --out "${EXTRACT_DIR}" >/dev/null 2>&1 \
     && has_all_images "${EXTRACT_DIR}"; then
    cp -f "${EXTRACT_DIR}/fw_jump.bin" \
          "${EXTRACT_DIR}/linux-rv64-Image" \
          "${EXTRACT_DIR}/initramfs.cpio.gz" \
          "${INSTALL_DIR}/images/"
  elif [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/fetch-images.sh" ]; then
    echo "      Falling back to fetch-images.sh..."
    bash "${SCRIPT_DIR}/fetch-images.sh" "${INSTALL_DIR}/images"
  else
    echo "      Warning: could not extract guest images automatically." >&2
  fi
elif [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/fetch-images.sh" ]; then
  echo "[3/5] Fetching OpenSBI + Alpine RISC-V Linux + initramfs..."
  bash "${SCRIPT_DIR}/fetch-images.sh" "${INSTALL_DIR}/images"
else
  echo "[3/5] Warning: guest images not available locally; run scripts/fetch-images.sh if needed." >&2
fi

# ---------------------------------------------------------------------------
# [4/5] Default VM profile (vm.toml + 16 GiB sparse CoW disk.isodisk)
# ---------------------------------------------------------------------------
echo "[4/5] Initializing default VM profile (RAM=${RAM}, 16 GiB sparse CoW disk)..."
VM_DIR="${INSTALL_DIR}/vms/default"
VM_TOML="${VM_DIR}/vm.toml"
DISK_IMG="${VM_DIR}/disk.isodisk"

write_default_vm_toml() {
  local target="$1"
  local ram_arg="$2"
  local ram_upper="${ram_arg^^}"
  ram_upper="${ram_upper// /}"
  local ram_toml_val
  if [ "${ram_upper}" = "AUTO" ] || [ -z "${ram_upper}" ]; then
    ram_toml_val='"auto"'
  else
    ram_toml_val="$(parse_ram_to_mb "${ram_arg}")"
  fi
  cat << EOF > "${target}"
[vm]
name = "default"
ram_mb = ${ram_toml_val}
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
}

if [ ! -f "${VM_TOML}" ]; then
  write_default_vm_toml "${VM_TOML}" "${RAM}"
fi

if [ ! -f "${DISK_IMG}" ]; then
  if [ -x "${INSTALL_DIR}/bin/isovm" ]; then
    "${INSTALL_DIR}/bin/isovm" disk create "${DISK_IMG}" --size-gb 16
  elif [ -n "${PYTHON_BIN}" ] && [ -f "${INSTALL_DIR}/isovm.py" ]; then
    "${PYTHON_BIN}" "${INSTALL_DIR}/isovm.py" disk create "${DISK_IMG}" --size-gb 16
  else
    echo "      Warning: neither bin/isovm nor Python 3 found; disk.isodisk will be created on first launch." >&2
  fi
fi

# ---------------------------------------------------------------------------
# [5/5] Link ${BIN_DIR}/isovm -> ${INSTALL_DIR}/isovm.sh & compat wrapper
# ---------------------------------------------------------------------------
echo "[5/5] Linking ${BIN_DIR}/isovm -> ${INSTALL_DIR}/isovm.sh..."
ln -sf "${INSTALL_DIR}/isovm.sh" "${BIN_DIR}/isovm"

cat << EOF > "${INSTALL_DIR}/run-isovm.sh"
#!/usr/bin/env bash
exec "${INSTALL_DIR}/isovm.sh" "\$@"
EOF
chmod +x "${INSTALL_DIR}/run-isovm.sh"

echo ""
echo "IsoVM installed successfully! (0 root/sudo rights used)"
echo "  Interactive menu : isovm"
echo "  Web / Multi-OS   : isovm --web"
echo "  Graphical 2D GUI : isovm --gui"
echo "  Headless console : isovm --headless"
echo "  Offline HTML     : isovm --html"
echo "  Launcher path    : ${BIN_DIR}/isovm -> ${INSTALL_DIR}/isovm.sh"

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "Note: ${BIN_DIR} is not currently in your PATH. Add it with:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
