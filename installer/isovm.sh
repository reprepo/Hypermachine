#!/usr/bin/env bash
# IsoVM (Hypermachine) — Unified Linux Launcher & Interactive Menu
# Supports both CLI arguments and an interactive Finnish terminal menu.
set -euo pipefail

# ---------------------------------------------------------------------------
# Resolve real installation directory (works through symlinks such as
# ~/.local/bin/isovm -> ~/.local/share/isovm/isovm.sh)
# ---------------------------------------------------------------------------
resolve_script_dir() {
  local src="${BASH_SOURCE[0]}"
  if command -v readlink >/dev/null 2>&1; then
    local resolved
    if resolved="$(readlink -f "$src" 2>/dev/null)" && [ -n "$resolved" ]; then
      cd "$(dirname "$resolved")" && pwd
      return 0
    fi
  fi
  while [ -L "$src" ]; do
    local dir link
    dir="$(cd -P "$(dirname "$src")" && pwd)"
    link="$(readlink "$src")"
    case "$link" in
      /*) src="$link" ;;
      *)  src="${dir}/${link}" ;;
    esac
  done
  cd -P "$(dirname "$src")" && pwd
}

APP_DIR="$(resolve_script_dir)"

# Detect optional native Rust binary and Python interpreter
NATIVE_BIN=""
if [ -x "${APP_DIR}/bin/isovm" ]; then
  NATIVE_BIN="${APP_DIR}/bin/isovm"
fi

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python)"
fi

HTML_FILE="${APP_DIR}/isovm.html"
PY_FILE="${APP_DIR}/isovm.py"
FW_IMG="${APP_DIR}/images/fw_jump.bin"
KERNEL_IMG="${APP_DIR}/images/linux-rv64-Image"
INITRD_IMG="${APP_DIR}/images/initramfs.cpio.gz"
SETUP_X86_SCRIPT="${APP_DIR}/scripts/setup-x86.sh"

# Auto-detect writable DATA_DIR
is_dir_writable() {
  local d="$1"
  [ -d "$d" ] && [ -w "$d" ] || return 1
  if [ -e "${d}/vms" ] && [ ! -w "${d}/vms" ]; then
    return 1
  fi
  if [ -e "${d}/vms/default" ] && [ ! -w "${d}/vms/default" ]; then
    return 1
  fi
  return 0
}

if [ -n "${ISOVM_DATA_DIR:-}" ]; then
  DATA_DIR="${ISOVM_DATA_DIR}"
elif is_dir_writable "${APP_DIR}"; then
  DATA_DIR="${APP_DIR}"
else
  DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/isovm"
fi

VM_DIR="${DATA_DIR}/vms/default"
VM_CONFIG="${VM_DIR}/vm.toml"
DISK_PATH="${VM_DIR}/disk.isodisk"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
write_default_vm_toml() {
  local target="$1"
  if [ -f "${APP_DIR}/vms/default/vm.toml" ] && [ "${APP_DIR}/vms/default/vm.toml" != "${target}" ]; then
    cp -f "${APP_DIR}/vms/default/vm.toml" "${target}"
    return 0
  fi
  if [ -f "${APP_DIR}/default-vm.toml" ]; then
    cp -f "${APP_DIR}/default-vm.toml" "${target}"
    return 0
  fi
  cat << 'EOF' > "${target}"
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
}

create_default_disk() {
  local target="$1"
  local size_gb="${2:-16}"
  mkdir -p "$(dirname "$target")"
  if [ -n "${NATIVE_BIN}" ]; then
    "${NATIVE_BIN}" disk create "${target}" --size-gb "${size_gb}" >/dev/null
    return 0
  elif [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
    "${PYTHON_BIN}" "${PY_FILE}" disk create "${target}" --size-gb "${size_gb}" >/dev/null
    return 0
  fi
  return 1
}

ensure_data_dir() {
  mkdir -p "${VM_DIR}/snapshots"
  if [ ! -f "${VM_CONFIG}" ]; then
    write_default_vm_toml "${VM_CONFIG}"
  fi
  if [ ! -f "${DISK_PATH}" ]; then
    if ! create_default_disk "${DISK_PATH}" 16; then
      echo "Varoitus: disk.isodisk-levya ei voitu luoda automaattisesti (bin/isovm tai python3 + isovm.py puuttuvat)." >&2
    fi
  fi
}

detect_host_half_ram_mb() {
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
}

get_vm_ram_mb() {
  if [ -f "${VM_CONFIG}" ]; then
    local raw
    raw="$(awk -F= '/^[[:space:]]*ram_mb[[:space:]]*=/{gsub(/["'\''[:space:]]/,"",$2); print tolower($2); exit}' "${VM_CONFIG}" 2>/dev/null || true)"
    if [[ "${raw}" =~ ^[0-9]+$ ]] && [ "${raw}" -gt 0 ]; then
      echo "${raw}"
      return 0
    fi
  fi
  detect_host_half_ram_mb
}

set_vm_ram_mb() {
  local raw="$1"
  local upper="${raw^^}"
  local mb=""
  local is_auto=0
  upper="${upper// /}"
  if [ "${upper}" = "AUTO" ]; then
    is_auto=1
  elif [[ "${upper}" =~ ^([0-9]+)(GIB|GB|G)$ ]]; then
    mb=$(( ${BASH_REMATCH[1]} * 1024 ))
  elif [[ "${upper}" =~ ^([0-9]+)(MIB|MB|M)?$ ]]; then
    mb="${BASH_REMATCH[1]}"
  else
    echo "Virheellinen RAM-arvo: '${raw}'. Anna esim. auto, 512, 1024MiB, 2GiB tai 4096." >&2
    return 1
  fi
  if [ "${is_auto}" -eq 0 ] && { [ "${mb}" -lt 64 ] || [ "${mb}" -gt 32768 ]; }; then
    echo "RAM-maaran taytyy olla valilla 64 - 32768 MiB (annettiin ${mb} MiB)." >&2
    return 1
  fi
  local toml_val="${mb}"
  if [ "${is_auto}" -eq 1 ]; then
    toml_val='"auto"'
  fi
  ensure_data_dir
  local tmp_cfg
  tmp_cfg="$(mktemp "${VM_DIR}/.vm.toml.XXXXXX")"
  if grep -qE '^[[:space:]]*ram_mb[[:space:]]*=' "${VM_CONFIG}"; then
    awk -v ram="${toml_val}" '
      /^[[:space:]]*ram_mb[[:space:]]*=/ && !done {
        print "ram_mb = " ram
        done = 1
        next
      }
      { print }
    ' "${VM_CONFIG}" > "${tmp_cfg}"
  else
    awk -v ram="${toml_val}" '
      /^\[vm\]/ {
        print
        print "ram_mb = " ram
        inserted = 1
        next
      }
      { print }
      END {
        if (!inserted) {
          print "[vm]"
          print "ram_mb = " ram
        }
      }
    ' "${VM_CONFIG}" > "${tmp_cfg}"
  fi
  mv -f "${tmp_cfg}" "${VM_CONFIG}"
  if [ "${is_auto}" -eq 1 ]; then
    echo "RAM paivitetty: auto ($(detect_host_half_ram_mb) MiB, puolet koneen muistista) (${VM_CONFIG})"
  else
    echo "RAM paivitetty: ${mb} MiB (${VM_CONFIG})"
  fi
}

format_file_size() {
  local f="$1"
  if [ ! -f "$f" ]; then
    echo "ei luotu"
    return
  fi
  if command -v stat >/dev/null 2>&1; then
    local bytes
    bytes="$(stat -c '%s' "$f" 2>/dev/null || stat -f '%z' "$f" 2>/dev/null || echo 0)"
    if [ "${bytes}" -ge 1073741824 ]; then
      awk -v b="${bytes}" 'BEGIN { printf "%.1f GiB", b / 1073741824 }'
    elif [ "${bytes}" -ge 1048576 ]; then
      awk -v b="${bytes}" 'BEGIN { printf "%.1f MiB", b / 1048576 }'
    elif [ "${bytes}" -ge 1024 ]; then
      awk -v b="${bytes}" 'BEGIN { printf "%.1f KiB", b / 1024 }'
    else
      echo "${bytes} B"
    fi
  else
    echo "olemassa"
  fi
}

open_html_direct() {
  if [ ! -f "${HTML_FILE}" ]; then
    echo "Virhe: offline-selainversiota ei loytynyt: ${HTML_FILE}" >&2
    return 1
  fi
  local url="file://${HTML_FILE}"
  if command -v xdg-open >/dev/null 2>&1 && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
    echo "Avataan selaimessa: ${url}"
    nohup xdg-open "${HTML_FILE}" >/dev/null 2>&1 &
  elif command -v open >/dev/null 2>&1; then
    echo "Avataan selaimessa: ${url}"
    open "${HTML_FILE}" >/dev/null 2>&1 &
  else
    echo "Avaa tama osoite selaimessa:"
    echo "  ${url}"
  fi
}

launch_web() {
  ensure_data_dir
  if [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
    local args=(--mode web --data-dir "${VM_DIR}" --disk "${DISK_PATH}")
    if [ -f "${HTML_FILE}" ]; then
      args+=(--html "${HTML_FILE}")
    elif [ -d "${APP_DIR}/images" ]; then
      args+=(--images-dir "${APP_DIR}/images")
    fi
    "${PYTHON_BIN}" "${PY_FILE}" "${args[@]}" "$@"
  elif [ -f "${HTML_FILE}" ]; then
    echo "Huom: Python 3 ei loytynyt; avataan offline-selainversio suoraan (isovm.html)." >&2
    open_html_direct
  else
    echo "Virhe: isovm.py ja isovm.html puuttuvat hakemistosta ${APP_DIR}." >&2
    return 1
  fi
}

launch_gui() {
  ensure_data_dir
  if [ -n "${NATIVE_BIN}" ]; then
    "${NATIVE_BIN}" run \
      --config "${VM_CONFIG}" \
      --firmware "${FW_IMG}" \
      --kernel "${KERNEL_IMG}" \
      --initrd "${INITRD_IMG}" \
      --disk "${DISK_PATH}" \
      "$@"
  elif [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
    local args=(--mode tk --data-dir "${VM_DIR}" --disk "${DISK_PATH}")
    if [ -f "${HTML_FILE}" ]; then
      args+=(--html "${HTML_FILE}")
    elif [ -d "${APP_DIR}/images" ]; then
      args+=(--images-dir "${APP_DIR}/images")
    fi
    "${PYTHON_BIN}" "${PY_FILE}" "${args[@]}" "$@"
  else
    echo "Virhe: GUI-tilaa varten tarvitaan joko bin/isovm tai Python 3 + isovm.py." >&2
    return 1
  fi
}

launch_headless() {
  ensure_data_dir
  if [ -n "${NATIVE_BIN}" ]; then
    "${NATIVE_BIN}" run --headless \
      --config "${VM_CONFIG}" \
      --firmware "${FW_IMG}" \
      --kernel "${KERNEL_IMG}" \
      --initrd "${INITRD_IMG}" \
      --disk "${DISK_PATH}" \
      "$@"
  elif [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
    local args=(--mode headless --data-dir "${VM_DIR}" --disk "${DISK_PATH}")
    if [ -f "${HTML_FILE}" ]; then
      args+=(--html "${HTML_FILE}")
    elif [ -d "${APP_DIR}/images" ]; then
      args+=(--images-dir "${APP_DIR}/images")
    fi
    "${PYTHON_BIN}" "${PY_FILE}" "${args[@]}" "$@"
  else
    echo "Virhe: headless-tilaa varten tarvitaan joko bin/isovm tai Python 3 + isovm.py." >&2
    return 1
  fi
}

show_help() {
  cat << EOF
IsoVM (Hypermachine) — Unified Linux Launcher

Kaytto / Usage:
  isovm                         Avaa interaktiivinen valikko / Open interactive menu
  isovm --menu | menu           Avaa interaktiivinen valikko
  isovm --web  | web  [args]    Avaa selaimessa (Selain / Moni-OS: isovm.py --mode web)
  isovm --html | html           Avaa offline HTML suoraan selaimessa (isovm.html)
  isovm --gui  | gui  [args]    Avaa erillisessa ikkunassa (2D GUI: bin/isovm tai Python Tk)
  isovm --headless | headless   Headless-sarjakonsoli (terminaali)
  isovm -h | --help | help      Nayta tama ohje

Alikomennot / Subcommands:
  run, info, init, disk, init-disk, snapshot, windows, extract
  (Suorittaa bin/isovm:n kun asennettu; muutoin delegoi isovm.py:lle.)

Polut / Paths:
  Asennushakemisto : ${APP_DIR}
  Datahakemisto    : ${DATA_DIR} (ylikirjoita: ISOVM_DATA_DIR=...)
  Natiivi bin/isovm: ${NATIVE_BIN:-ei asennettu}
  Python           : ${PYTHON_BIN:-ei loytynyt}
EOF
}

pause_enter() {
  echo ""
  read -r -p "Paina Enter jatkaaksesi..." _ || true
}

# ---------------------------------------------------------------------------
# Interactive Menu (Finnish, matching installer/isovm.bat)
# ---------------------------------------------------------------------------
run_settings_menu() {
  while true; do
    local ram_mb disk_info
    ram_mb="$(get_vm_ram_mb)"
    disk_info="$(format_file_size "${DISK_PATH}")"

    echo ""
    echo "============================================================"
    echo "  IsoVM — Asetukset ja tyokalut"
    echo "============================================================"
    echo "  Asetustiedosto : ${VM_CONFIG} (RAM: ${ram_mb} MiB)"
    echo "  Levykuva       : ${DISK_PATH} (${disk_info})"
    echo "------------------------------------------------------------"
    echo "  [1] Muuta RAM-muistia (vm.toml)"
    echo "  [2] Alusta / luo uusi disk.isodisk (16 GiB)"
    echo "  [3] Jarjestelmatiedot (info)"
    echo "  [4] Tarkista x86_64 / QEMU-tuki (setup-x86.sh)"
    echo "  [0] Takaisin"
    echo "============================================================"
    local choice=""
    if ! read -r -p "Valinta [0-4]: " choice; then
      return 0
    fi
    case "${choice}" in
      1)
        echo ""
        echo "Nykyinen RAM: ${ram_mb} MiB (esim. 256, 512, 1024, 2G, 4G)"
        local new_ram=""
        if read -r -p "Uusi RAM-maara (tyhja peruuttaa): " new_ram && [ -n "${new_ram}" ]; then
          set_vm_ram_mb "${new_ram}" || true
        fi
        pause_enter
        ;;
      2)
        echo ""
        if [ -f "${DISK_PATH}" ]; then
          local confirm=""
          read -r -p "VAROITUS: ${DISK_PATH} on jo olemassa. Ylikirjoitetaanko? [k/E]: " confirm || true
          case "${confirm}" in
            k|K|y|Y)
              rm -f "${DISK_PATH}"
              ;;
            *)
              echo "Peruttu."
              pause_enter
              continue
              ;;
          esac
        fi
        if create_default_disk "${DISK_PATH}" 16; then
          echo "Luotu uusi 16 GiB sparse CoW -levy: ${DISK_PATH}"
        else
          echo "Virhe: levyn luonti epaonnistui." >&2
        fi
        pause_enter
        ;;
      3)
        echo ""
        ensure_data_dir
        if [ -n "${NATIVE_BIN}" ]; then
          "${NATIVE_BIN}" --config "${VM_CONFIG}" info || true
          echo ""
        fi
        if [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
          "${PYTHON_BIN}" "${PY_FILE}" info --data-dir "${VM_DIR}" || true
        elif [ -z "${NATIVE_BIN}" ]; then
          echo "Ei natiivia bin/isovm-binaaria eika Python-tulkkia saatavilla."
        fi
        pause_enter
        ;;
      4)
        echo ""
        if [ -n "${NATIVE_BIN}" ]; then
          "${NATIVE_BIN}" windows check || true
          echo ""
        fi
        if [ -f "${SETUP_X86_SCRIPT}" ]; then
          local run_setup=""
          read -r -p "Ajetaanko ${SETUP_X86_SCRIPT}? [k/E]: " run_setup || true
          case "${run_setup}" in
            k|K|y|Y)
              bash "${SETUP_X86_SCRIPT}" || true
              ;;
            *)
              echo "Voit ajaa sen myohemmin komennolla: bash \"${SETUP_X86_SCRIPT}\""
              ;;
          esac
        else
          echo "setup-x86.sh ei loytynyt polusta: ${SETUP_X86_SCRIPT}"
        fi
        pause_enter
        ;;
      0|"")
        return 0
        ;;
      *)
        echo "Tuntematon valinta: ${choice}"
        ;;
    esac
  done
}

run_menu() {
  ensure_data_dir
  while true; do
    local native_status python_status disk_status ram_mb
    if [ -n "${NATIVE_BIN}" ]; then
      native_status="Asennettu (${NATIVE_BIN})"
    else
      native_status="Ei asennettu (Web/Python-tila)"
    fi
    if [ -n "${PYTHON_BIN}" ]; then
      python_status="$("${PYTHON_BIN}" --version 2>&1 | head -n 1)"
    else
      python_status="Ei loytynyt"
    fi
    disk_status="$(format_file_size "${DISK_PATH}")"
    ram_mb="$(get_vm_ram_mb)"

    echo ""
    echo "============================================================"
    echo "  IsoVM (Hypermachine) — Linux-kaynnistin"
    echo "============================================================"
    echo "  Asennus : ${APP_DIR}"
    echo "  Data    : ${DATA_DIR}"
    echo "  Natiivi : ${native_status}"
    echo "  Python  : ${python_status}"
    echo "  Levy    : ${DISK_PATH} (${disk_status}) | RAM: ${ram_mb} MiB"
    echo "------------------------------------------------------------"
    echo "  [1] Avaa selaimessa (Selain / Moni-OS: Alpine RV64 + Ubuntu + Windows, suositeltu)"
    echo "  [2] Avaa erillisessa ikkunassa (2D GUI-ikkuna — natiivi isovm tai Python Tk)"
    echo "  [3] Headless-sarjakonsoli (terminaali)"
    echo "  [4] Avaa offline HTML suoraan selaimessa (isovm.html)"
    echo "  [5] Asetukset ja tyokalut"
    echo "  [0] Lopeta"
    echo "============================================================"

    local choice=""
    if ! read -r -p "Valinta [0-5]: " choice; then
      echo ""
      exit 0
    fi
    case "${choice}" in
      1)
        launch_web || true
        pause_enter
        ;;
      2)
        launch_gui || true
        pause_enter
        ;;
      3)
        launch_headless || true
        pause_enter
        ;;
      4)
        open_html_direct || true
        pause_enter
        ;;
      5)
        run_settings_menu
        ;;
      0)
        exit 0
        ;;
      *)
        echo "Tuntematon valinta: ${choice}"
        ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# CLI Argument Dispatch
# ---------------------------------------------------------------------------
if [ $# -eq 0 ]; then
  run_menu
  exit 0
fi

case "$1" in
  --menu|menu)
    shift
    run_menu
    ;;
  --web|web)
    shift
    launch_web "$@"
    ;;
  --html|html)
    open_html_direct
    ;;
  --gui|gui)
    shift
    launch_gui "$@"
    ;;
  --headless|headless)
    shift
    launch_headless "$@"
    ;;
  -h|--help|help)
    show_help
    ;;
  extract|init-disk)
    if [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
      exec "${PYTHON_BIN}" "${PY_FILE}" "$@"
    else
      echo "Virhe: alikomento '$1' vaatii Python 3:n ja tiedoston ${PY_FILE}." >&2
      exit 1
    fi
    ;;
  info)
    shift
    has_config=0
    has_data_dir=0
    has_html=0
    for arg in "$@"; do
      case "${arg}" in
        --config|--config=*|-c|-c*) has_config=1 ;;
        --data-dir|--data-dir=*)    has_data_dir=1 ;;
        --html|--html=*)            has_html=1 ;;
      esac
    done
    if [ -n "${NATIVE_BIN}" ]; then
      if [ "${has_config}" -eq 0 ] && [ -f "${VM_CONFIG}" ]; then
        exec "${NATIVE_BIN}" --config "${VM_CONFIG}" info "$@"
      fi
      exec "${NATIVE_BIN}" info "$@"
    elif [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
      extra_args=()
      if [ "${has_data_dir}" -eq 0 ]; then
        extra_args+=(--data-dir "${VM_DIR}")
      fi
      if [ "${has_html}" -eq 0 ] && [ -f "${HTML_FILE}" ]; then
        extra_args+=(--html "${HTML_FILE}")
      fi
      exec "${PYTHON_BIN}" "${PY_FILE}" info "${extra_args[@]}" "$@"
    else
      echo "Virhe: bin/isovm puuttuu eika Python 3 / ${PY_FILE} ole saatavilla." >&2
      exit 1
    fi
    ;;
  run|init|disk|snapshot|windows)
    if [ -n "${NATIVE_BIN}" ]; then
      exec "${NATIVE_BIN}" "$@"
    fi
    case "$1" in
      windows|snapshot)
        echo "Virhe: alikomento '$1' vaatii natiivin bin/isovm-binaarin (ei asennettu)." >&2
        echo "Asenna natiivimoottori ilman --no-native-lippua tai kayta selain-/Python-tilaa (isovm --web)." >&2
        exit 1
        ;;
      init|disk|run)
        if [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
          exec "${PYTHON_BIN}" "${PY_FILE}" "$@"
        else
          echo "Virhe: bin/isovm puuttuu eika Python 3 / ${PY_FILE} ole saatavilla." >&2
          exit 1
        fi
        ;;
    esac
    ;;
  *)
    if [ -n "${NATIVE_BIN}" ]; then
      exec "${NATIVE_BIN}" "$@"
    elif [ -n "${PYTHON_BIN}" ] && [ -f "${PY_FILE}" ]; then
      exec "${PYTHON_BIN}" "${PY_FILE}" "$@"
    else
      echo "Tuntematon argumentti: $1" >&2
      echo "Katso ohjeet: isovm --help" >&2
      exit 1
    fi
    ;;
esac
