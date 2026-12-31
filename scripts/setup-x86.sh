#!/usr/bin/env bash
# IsoVM (Hypermachine) — x86_64 / Windows 10 & 11 Guest Runtime Setup for Linux.
#
# Checks QEMU x86_64, qemu-img, OVMF UEFI firmware, swtpm (TPM 2.0), and /dev/kvm.
# Supports system package installation (--install-apt), 0-sudo portable extraction
# (--portable), and optional ReactOS LiveCD download (--fetch-reactos).
#
# Usage:
#   ./scripts/setup-x86.sh
#   ./scripts/setup-x86.sh --install-apt
#   ./scripts/setup-x86.sh --portable
#   ./scripts/setup-x86.sh --fetch-reactos
#   ./scripts/setup-x86.sh --fetch-virtio
set -euo pipefail

PORTABLE_DIR="${ISOVM_QEMU_DIR:-${HOME}/.local/share/isovm/qemu}"
VIRTIO_WIN_URL="https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"

SCRIPT_DIR=""
REPO_ROOT=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -f "${SCRIPT_DIR}/../Cargo.toml" ]; then
    REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
  fi
fi

if [ -n "${REPO_ROOT}" ]; then
  IMAGES_DIR="${REPO_ROOT}/images"
else
  IMAGES_DIR="$(pwd)/images"
fi

DO_INSTALL_APT=0
DO_PORTABLE=0
DO_FETCH_REACTOS=0
DO_FETCH_VIRTIO=0

usage() {
  cat << 'EOF'
IsoVM (Hypermachine) - x86_64 & Windows Guest Setup (Linux)

Usage:
  ./scripts/setup-x86.sh [OPTIONS]

Options:
  --install-apt       Install QEMU x86_64, qemu-img, OVMF, and swtpm via system package
                      manager (apt-get on Debian/Ubuntu, dnf on Fedora, pacman on Arch).
  --portable          Zero-sudo mode: download and extract qemu-system-x86, qemu-utils,
                      and ovmf locally into ~/.local/share/isovm/qemu/ (requires apt-get
                      download + dpkg-deb), or print exact distro commands.
  --portable-dir DIR  Override portable QEMU directory (default: ~/.local/share/isovm/qemu).
  --fetch-reactos     Download free open-source ReactOS LiveCD into images/reactos-live.iso
                      for instant zero-license x86_64 Windows-compatible testing.
  --fetch-virtio      Download stable VirtIO Windows drivers ISO into images/virtio-win.iso.
  --images-dir DIR    Override output directory for downloaded ISOs (default: ./images).
  -h, --help          Show this help message.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --install-apt|--install) DO_INSTALL_APT=1; shift ;;
    --portable) DO_PORTABLE=1; shift ;;
    --portable-dir)
      [ $# -ge 2 ] || { echo "error: --portable-dir requires a path" >&2; exit 1; }
      PORTABLE_DIR="$2"; shift 2 ;;
    --fetch-reactos) DO_FETCH_REACTOS=1; shift ;;
    --fetch-virtio) DO_FETCH_VIRTIO=1; shift ;;
    --images-dir)
      [ $# -ge 2 ] || { echo "error: --images-dir requires a path" >&2; exit 1; }
      IMAGES_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1 (use --help for usage)" >&2; exit 1 ;;
  esac
done

find_tool() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    command -v "$name"
    return 0
  fi
  local cand
  for cand in \
    "${PORTABLE_DIR}/bin/${name}" \
    "${PORTABLE_DIR}/usr/bin/${name}" \
    "${PORTABLE_DIR}/${name}"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

find_ovmf() {
  local cand
  for cand in \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
    /usr/share/edk2/ovmf/OVMF_CODE.fd \
    /usr/share/edk2/x64/OVMF_CODE.4m.fd \
    /usr/share/edk2/x64/OVMF_CODE.fd \
    /usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd \
    /usr/share/edk2-ovmf/x64/OVMF_CODE.fd \
    /usr/share/qemu/ovmf-x86_64-code.bin \
    /usr/share/qemu/OVMF.fd \
    "${PORTABLE_DIR}/ovmf/OVMF_CODE_4M.fd" \
    "${PORTABLE_DIR}/ovmf/OVMF_CODE.fd" \
    "${PORTABLE_DIR}/usr/share/OVMF/OVMF_CODE_4M.fd" \
    "${PORTABLE_DIR}/usr/share/OVMF/OVMF_CODE.fd"; do
    if [ -f "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

print_distro_commands() {
  cat << 'EOF'
Install QEMU x86_64, OVMF UEFI firmware, and swtpm using your distro package manager:
  Debian / Ubuntu:
    sudo apt-get update && sudo apt-get install -y qemu-system-x86 qemu-utils ovmf swtpm
  Fedora / RHEL / CentOS:
    sudo dnf install -y qemu-system-x86 qemu-img edk2-ovmf swtpm
  Arch / Manjaro:
    sudo pacman -S --needed qemu-desktop edk2-ovmf swtpm
  openSUSE:
    sudo zypper install -y qemu-x86 qemu-tools qemu-ovmf-x86_64 swtpm
EOF
}

run_system_install() {
  local sudo_prefix=""
  if [ "$(id -u)" -ne 0 ]; then
    sudo_prefix="sudo"
  fi

  if command -v apt-get >/dev/null 2>&1; then
    echo "[install] Detected Debian/Ubuntu (apt-get)."
    echo "Running: ${sudo_prefix} apt-get update && ${sudo_prefix} apt-get install -y qemu-system-x86 qemu-utils ovmf swtpm"
    ${sudo_prefix} apt-get update
    ${sudo_prefix} apt-get install -y qemu-system-x86 qemu-utils ovmf swtpm
  elif command -v dnf >/dev/null 2>&1; then
    echo "[install] Detected Fedora/RHEL (dnf)."
    echo "Running: ${sudo_prefix} dnf install -y qemu-system-x86 qemu-img edk2-ovmf swtpm"
    ${sudo_prefix} dnf install -y qemu-system-x86 qemu-img edk2-ovmf swtpm
  elif command -v pacman >/dev/null 2>&1; then
    echo "[install] Detected Arch Linux (pacman)."
    echo "Running: ${sudo_prefix} pacman -S --needed qemu-desktop edk2-ovmf swtpm"
    ${sudo_prefix} pacman -S --needed qemu-desktop edk2-ovmf swtpm
  elif command -v zypper >/dev/null 2>&1; then
    echo "[install] Detected openSUSE (zypper)."
    echo "Running: ${sudo_prefix} zypper install -y qemu-x86 qemu-tools qemu-ovmf-x86_64 swtpm"
    ${sudo_prefix} zypper install -y qemu-x86 qemu-tools qemu-ovmf-x86_64 swtpm
  else
    echo "[install] Could not detect apt-get, dnf, pacman, or zypper." >&2
    print_distro_commands
    return 1
  fi
}

run_portable_install() {
  echo "[portable] Zero-sudo portable QEMU setup -> ${PORTABLE_DIR}"
  if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "[portable] apt-get download + dpkg-deb are not available on this distro."
    echo ""
    print_distro_commands
    echo ""
    echo "Alternatively, copy prebuilt qemu-system-x86_64, qemu-img, and OVMF_CODE.fd into:"
    echo "  ${PORTABLE_DIR}/bin/  and  ${PORTABLE_DIR}/ovmf/"
    return 0
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"' RETURN

  mkdir -p "${PORTABLE_DIR}/bin" "${PORTABLE_DIR}/ovmf"

  local core_pkgs=(qemu-system-x86 qemu-utils ovmf)
  local opt_pkgs=(qemu-system-common qemu-system-data seabios ipxe-qemu swtpm swtpm-tools)

  echo "[portable] Downloading core packages (no sudo required)..."
  (
    cd "${tmp_dir}"
    for pkg in "${core_pkgs[@]}"; do
      echo "  - apt-get download ${pkg}"
      if ! apt-get download "${pkg}" >/dev/null 2>&1; then
        echo "    [WARN] Failed to download ${pkg} (try running apt-get update or check repo config)." >&2
      fi
    done
    for pkg in "${opt_pkgs[@]}"; do
      if apt-get download "${pkg}" >/dev/null 2>&1; then
        echo "  - downloaded optional package: ${pkg}"
      fi
    done
  )

  local deb_count=0
  local deb
  for deb in "${tmp_dir}"/*.deb; do
    if [ -f "$deb" ]; then
      echo "  - extracting $(basename "$deb")..."
      dpkg-deb -x "$deb" "${PORTABLE_DIR}"
      deb_count=$((deb_count + 1))
    fi
  done

  if [ "${deb_count}" -eq 0 ]; then
    echo "[portable] No .deb packages were downloaded." >&2
    print_distro_commands
    return 1
  fi

  # Collect extracted library paths for wrapper scripts
  local lib_paths=""
  local lib_dir
  for lib_dir in \
    "${PORTABLE_DIR}/usr/lib/x86_64-linux-gnu" \
    "${PORTABLE_DIR}/usr/lib/x86_64-linux-gnu/qemu" \
    "${PORTABLE_DIR}/usr/lib" \
    "${PORTABLE_DIR}/lib/x86_64-linux-gnu"; do
    if [ -d "${lib_dir}" ]; then
      lib_paths="${lib_paths:+${lib_paths}:}${lib_dir}"
    fi
  done

  if [ -x "${PORTABLE_DIR}/usr/bin/qemu-system-x86_64" ]; then
    cat << EOF > "${PORTABLE_DIR}/bin/qemu-system-x86_64"
#!/usr/bin/env bash
export LD_LIBRARY_PATH="${lib_paths}\${LD_LIBRARY_PATH:+:\${LD_LIBRARY_PATH}}"
EXTRA_ARGS=()
if [ -d "${PORTABLE_DIR}/usr/share/qemu" ]; then
  EXTRA_ARGS+=(-L "${PORTABLE_DIR}/usr/share/qemu")
fi
if [ -d "${PORTABLE_DIR}/usr/share/seabios" ]; then
  EXTRA_ARGS+=(-L "${PORTABLE_DIR}/usr/share/seabios")
fi
exec "${PORTABLE_DIR}/usr/bin/qemu-system-x86_64" "\${EXTRA_ARGS[@]}" "\$@"
EOF
    chmod +x "${PORTABLE_DIR}/bin/qemu-system-x86_64"
  fi

  if [ -x "${PORTABLE_DIR}/usr/bin/qemu-img" ]; then
    cat << EOF > "${PORTABLE_DIR}/bin/qemu-img"
#!/usr/bin/env bash
export LD_LIBRARY_PATH="${lib_paths}\${LD_LIBRARY_PATH:+:\${LD_LIBRARY_PATH}}"
exec "${PORTABLE_DIR}/usr/bin/qemu-img" "\$@"
EOF
    chmod +x "${PORTABLE_DIR}/bin/qemu-img"
  fi

  if [ -x "${PORTABLE_DIR}/usr/bin/swtpm" ]; then
    cat << EOF > "${PORTABLE_DIR}/bin/swtpm"
#!/usr/bin/env bash
export LD_LIBRARY_PATH="${lib_paths}\${LD_LIBRARY_PATH:+:\${LD_LIBRARY_PATH}}"
exec "${PORTABLE_DIR}/usr/bin/swtpm" "\$@"
EOF
    chmod +x "${PORTABLE_DIR}/bin/swtpm"
  fi

  # Symlink OVMF firmware files into ${PORTABLE_DIR}/ovmf/
  local fw
  for fw in "${PORTABLE_DIR}"/usr/share/OVMF/*.fd "${PORTABLE_DIR}"/usr/share/qemu/OVMF*.fd; do
    if [ -f "$fw" ]; then
      ln -sf "$fw" "${PORTABLE_DIR}/ovmf/$(basename "$fw")"
    fi
  done

  echo "[portable] Extracted ${deb_count} package(s) into ${PORTABLE_DIR}."
  echo "           Add to PATH for this shell: export PATH=\"${PORTABLE_DIR}/bin:\$PATH\""
  echo "           Note: If qemu-system-x86_64 reports missing shared libraries on a minimal"
  echo "           host, install the distro packages with: $0 --install-apt"
}

fetch_reactos() {
  mkdir -p "${IMAGES_DIR}"
  local out_iso="${IMAGES_DIR}/reactos-live.iso"
  echo "[reactos] Fetching free open-source ReactOS LiveCD -> ${out_iso}"

  if ! command -v curl >/dev/null 2>&1; then
    echo "error: curl is required to download ReactOS LiveCD" >&2
    return 1
  fi

  local download_url="${REACTOS_URL:-}"
  if [ -z "${download_url}" ]; then
    # 1. Check ReactOS GitHub latest release for a livecd zip/iso asset
    download_url="$(curl -fsSL "https://api.github.com/repos/reactos/reactos/releases/latest" 2>/dev/null \
      | grep -oE 'https://[^"]+[Ll]ive[^"]*\.(zip|iso)' | head -n 1 || true)"
  fi
  if [ -z "${download_url}" ]; then
    # 2. Check SourceForge RSS feed for newest ReactOS LiveCD release ZIP
    download_url="$(curl -fsSL "https://sourceforge.net/projects/reactos/rss?path=/ReactOS" 2>/dev/null \
      | grep -oE 'https://sourceforge\.net/projects/reactos/files/ReactOS/[^"<]+live[^"<]*\.zip/download' \
      | head -n 1 || true)"
  fi
  if [ -z "${download_url}" ]; then
    # 3. Stable known SourceForge release fallback
    download_url="https://sourceforge.net/projects/reactos/files/ReactOS/0.4.14/ReactOS-0.4.14-release-0-ge627a07-live.zip/download"
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "${tmp_dir:-}"' RETURN

  echo "  Downloading: ${download_url}"
  local dl_file="${tmp_dir}/reactos_download"
  if ! curl -fSL --retry 2 -A "IsoVM-Setup/1.0" "${download_url}" -o "${dl_file}"; then
    echo "error: Failed to download ReactOS LiveCD from ${download_url}" >&2
    echo "       You can manually download ReactOS LiveCD from https://reactos.org/download/" >&2
    echo "       and place the .iso at: ${out_iso}" >&2
    return 1
  fi

  # Detect whether downloaded payload is a ZIP archive or raw ISO
  if head -c 4 "${dl_file}" | grep -q $'PK\x03\x04' 2>/dev/null || [[ "${download_url}" == *".zip"* ]]; then
    echo "  Extracting .iso from ZIP archive..."
    if command -v unzip >/dev/null 2>&1; then
      unzip -oq "${dl_file}" -d "${tmp_dir}/extracted"
    elif command -v python3 >/dev/null 2>&1; then
      python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "${dl_file}" "${tmp_dir}/extracted"
    else
      echo "error: unzip or python3 is required to extract ReactOS LiveCD zip" >&2
      return 1
    fi
    local found_iso
    found_iso="$(find "${tmp_dir}/extracted" -type f -iname '*.iso' | head -n 1 || true)"
    if [ -z "${found_iso}" ]; then
      echo "error: no .iso file found inside downloaded ReactOS archive" >&2
      return 1
    fi
    mv -f "${found_iso}" "${out_iso}"
  else
    mv -f "${dl_file}" "${out_iso}"
  fi

  echo "[reactos] Ready: ${out_iso} ($(du -h "${out_iso}" | awk '{print $1}'))"
}

fetch_virtio() {
  mkdir -p "${IMAGES_DIR}"
  local out_iso="${IMAGES_DIR}/virtio-win.iso"
  echo "[virtio] Downloading stable VirtIO Windows drivers ISO -> ${out_iso}"
  echo "  URL: ${VIRTIO_WIN_URL}"
  curl -fSL "${VIRTIO_WIN_URL}" -o "${out_iso}.part"
  mv -f "${out_iso}.part" "${out_iso}"
  echo "[virtio] Ready: ${out_iso} ($(du -h "${out_iso}" | awk '{print $1}'))"
}

check_environment() {
  echo "=== IsoVM (Hypermachine) x86_64 / Windows Guest Environment Check ==="
  local missing=0

  local qemu_bin=""
  if qemu_bin="$(find_tool qemu-system-x86_64)"; then
    local qver
    qver="$("${qemu_bin}" --version 2>/dev/null | head -n 1 || echo "detected")"
    echo "  [OK]   qemu-system-x86_64: ${qemu_bin} (${qver})"
  else
    echo "  [MISS] qemu-system-x86_64: not found in PATH or ${PORTABLE_DIR}"
    missing=1
  fi

  local qimg_bin=""
  if qimg_bin="$(find_tool qemu-img)"; then
    echo "  [OK]   qemu-img:           ${qimg_bin}"
  else
    echo "  [MISS] qemu-img:           not found in PATH or ${PORTABLE_DIR}"
    missing=1
  fi

  local ovmf_path=""
  if ovmf_path="$(find_ovmf)"; then
    echo "  [OK]   OVMF UEFI firmware: ${ovmf_path}"
  else
    echo "  [MISS] OVMF_CODE.fd:       not found (required for UEFI / Windows 11)"
    missing=1
  fi

  local swtpm_bin=""
  if swtpm_bin="$(find_tool swtpm)"; then
    echo "  [OK]   swtpm (TPM 2.0):    ${swtpm_bin}"
  else
    echo "  [WARN] swtpm:              not found (needed for Windows 11 TPM 2.0; optional for Win10/ReactOS)"
  fi

  if [ -e /dev/kvm ]; then
    if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
      echo "  [OK]   /dev/kvm:           accessible (near-native KVM hardware acceleration!)"
    else
      echo "  [WARN] /dev/kvm:           present, but current user (${USER:-unknown}) lacks r/w permission"
      echo "         Fix (optional):     sudo usermod -aG kvm \"\${USER}\" && newgrp kvm"
      echo "         Note:               IsoVM automatically falls back to QEMU TCG without KVM."
    fi
  else
    echo "  [INFO] /dev/kvm:           not present (IsoVM will automatically use QEMU TCG fallback)"
  fi

  if [ "${missing}" -ne 0 ]; then
    echo ""
    echo "Missing required components detected. Run one of:"
    echo "  ./scripts/setup-x86.sh --install-apt   # Install via system package manager"
    echo "  ./scripts/setup-x86.sh --portable      # 0-sudo local extraction into ~/.local/share/isovm/qemu"
  fi
}

print_next_steps() {
  cat << EOF

=== Official Guest ISOs & VirtIO Drivers ===
  * Windows 11 Official ISO (Microsoft):
      https://www.microsoft.com/software-download/windows11
  * Windows 10 Official ISO (Microsoft):
      https://www.microsoft.com/software-download/windows10ISO
  * VirtIO Windows Drivers ISO (fast disk & network drivers during Windows Setup):
      ${VIRTIO_WIN_URL}
      (Or run: ./scripts/setup-x86.sh --fetch-virtio)
  * Free Open-Source Windows-Compatible OS (ReactOS LiveCD, 0 license needed):
      ./scripts/setup-x86.sh --fetch-reactos

=== Quick Start with IsoVM ===
  # 1. Verify runtime dependencies from IsoVM
  isovm windows check

  # 2. Initialize a Windows 11 VM (UEFI + TPM 2.0, 4 GiB RAM, 4 vCPUs, 64 GiB disk)
  isovm windows init vms/win11 --profile win11 --iso ~/Downloads/Win11.iso --ram 4G --cpus 4 --disk-gb 64

  #    Optional: attach VirtIO drivers ISO for fast storage & networking
  isovm windows init vms/win11 --profile win11 --iso ~/Downloads/Win11.iso --drivers-iso images/virtio-win.iso --ram 4G --cpus 4 --disk-gb 64

  # 3. Or initialize Windows 10 / free ReactOS LiveCD
  isovm windows init vms/win10 --profile win10 --iso ~/Downloads/Win10.iso --ram 2G --cpus 2
  isovm windows init vms/reactos --profile legacy --iso images/reactos-live.iso

  # 4. Run in native desktop window (auto KVM acceleration + TCG fallback)
  isovm run --config vms/win11/vm.toml

  #    Or run headless over VNC (port 5900)
  isovm run --config vms/win11/vm.toml --vnc 127.0.0.1:0
EOF
}

if [ "${DO_INSTALL_APT}" -eq 1 ]; then
  run_system_install
  echo ""
fi

if [ "${DO_PORTABLE}" -eq 1 ]; then
  run_portable_install
  echo ""
fi

if [ "${DO_FETCH_REACTOS}" -eq 1 ]; then
  fetch_reactos
  echo ""
fi

if [ "${DO_FETCH_VIRTIO}" -eq 1 ]; then
  fetch_virtio
  echo ""
fi

check_environment
print_next_steps
