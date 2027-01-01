#!/usr/bin/env bash
# Regression test suite for installers and non-emulator scripts:
#   - installer/isovm.bat (tested live under wine cmd)
#   - installer/isovm.sh
#   - scripts/install.sh
#   - scripts/sign-windows.sh
#   - scripts/setup-x86.ps1
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK="/tmp/isovm-qa-fix4"

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  echo "  [PASS] $1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  echo "  [FAIL] $1" >&2
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if printf '%s\n' "${haystack}" | grep -Fq -- "${needle}"; then
    pass "${label}"
  else
    fail "${label} (missing: ${needle})"
    echo "    --- output ---" >&2
    printf '%s\n' "${haystack}" >&2
    echo "    --------------" >&2
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if ! printf '%s\n' "${haystack}" | grep -Fq -- "${needle}"; then
    pass "${label}"
  else
    fail "${label} (unexpectedly contained: ${needle})"
  fi
}

cleanup() {
  if command -v wineserver >/dev/null 2>&1; then
    wineserver -k >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK}"
}
trap cleanup EXIT

rm -rf "${WORK}"
mkdir -p "${WORK}/home"

# ===========================================================================
# 1. Bash syntax check
# ===========================================================================
echo "=== [1/5] Bash syntax check ==="
if bash -n "${REPO_ROOT}"/scripts/*.sh "${REPO_ROOT}/installer/isovm.sh"; then
  pass "bash -n scripts/*.sh installer/isovm.sh"
else
  fail "bash -n scripts/*.sh installer/isovm.sh"
fi

# ===========================================================================
# 2. installer/isovm.bat live tests under wine cmd + :settings_ram verification
# ===========================================================================
echo "=== [2/5] installer/isovm.bat (Wine CMD & :settings_ram) ==="

# 2a. Verify :settings_ram PowerShell snippet inserts under [vm], not [sandbox]
python3 - "${REPO_ROOT}/installer/isovm.bat" << 'PYEOF'
import re, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    bat = f.read()

assert ":write_ram_to_toml" in bat, "missing :write_ram_to_toml helper"
assert r"(?m)^[ \t]*\[vm\][ \t]*(?:\r?\n|$)" in bat, "missing [vm] section insertion regex"
assert r"$c='[vm]' + $nl + $line" in bat, "missing [vm] prepend fallback"
assert "$c=$c + $nl + 'ram_mb = '" not in bat, "stale EOF append still present"

# Mirror exact regex replacement semantics from :write_ram_to_toml
def ps_update_ram(content: str, val: str, nl: str = "\r\n") -> str:
    line = "ram_mb = " + val
    if re.search(r"(?m)^[ \t]*ram_mb\s*=", content):
        return re.sub(r"(?m)^[ \t]*ram_mb\s*=[^\r\n]*", line, content, count=1)
    elif re.search(r"(?m)^[ \t]*\[vm\][ \t]*(?:\r?\n|$)", content):
        return re.sub(r"(?m)^([ \t]*\[vm\][ \t]*)(?:\r?\n|$)", r"\1" + nl + line + nl, content, count=1)
    else:
        return "[vm]" + nl + line + nl + nl + content

# Case 1: missing ram_mb with [vm] and [sandbox] -> must land under [vm], before [sandbox]
src1 = "[vm]\r\nname = \"default\"\r\n\r\n[sandbox]\r\nenabled = true\r\n"
out1 = ps_update_ram(src1, "4096")
assert out1.index("ram_mb = 4096") > out1.index("[vm]"), out1
assert out1.index("ram_mb = 4096") < out1.index("[sandbox]"), out1

# Case 2: missing [vm] completely -> must prepend [vm] + ram_mb
src2 = "[sandbox]\r\nenabled = true\r\n"
out2 = ps_update_ram(src2, '"auto"')
assert out2.startswith('[vm]\r\nram_mb = "auto"\r\n'), out2
assert out2.index('ram_mb = "auto"') < out2.index("[sandbox]"), out2

# Case 3: existing ram_mb -> updated in-place under [vm]
src3 = "[vm]\r\nram_mb = 512\r\n[sandbox]\r\nenabled = true\r\n"
out3 = ps_update_ram(src3, '"auto"')
assert 'ram_mb = "auto"' in out3 and "512" not in out3, out3
assert out3.index('ram_mb = "auto"') < out3.index("[sandbox]"), out3
PYEOF
pass "isovm.bat :settings_ram inserts ram_mb under [vm] (never under [sandbox])"

# 2b. Live Wine CMD tests
if command -v wine >/dev/null 2>&1 && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  cat > "${WORK}/dump_argv.c" << 'EOF'
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>

static void print_utf8_arg(const char *prefix, int idx, const wchar_t *warg) {
    int n = WideCharToMultiByte(CP_UTF8, 0, warg, -1, NULL, 0, NULL, NULL);
    char *buf = (char *)malloc((size_t)(n > 0 ? n : 1));
    if (!buf) return;
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, warg, -1, buf, n, NULL, NULL);
    else buf[0] = '\0';
    printf("%s[%d]=<%s>\n", prefix, idx, buf);
    free(buf);
}

int main(void) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    for (int i = 1; i < argc; i++) {
        print_utf8_arg("ARG", i, argv[i]);
    }
    LocalFree(argv);
    return 0;
}
EOF
  x86_64-w64-mingw32-gcc -O2 "${WORK}/dump_argv.c" -lshell32 -o "${WORK}/dump_argv.exe"

  # Also build a mock python.exe that supports `-c "import sys; assert sys.version_info[0] >= 3"`
  # and dumps UTF-8 argv for any other invocation!
  cat > "${WORK}/mock_python.c" << 'EOF'
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static void print_utf8_arg(const char *prefix, int idx, const wchar_t *warg) {
    int n = WideCharToMultiByte(CP_UTF8, 0, warg, -1, NULL, 0, NULL, NULL);
    char *buf = (char *)malloc((size_t)(n > 0 ? n : 1));
    if (!buf) return;
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, warg, -1, buf, n, NULL, NULL);
    else buf[0] = '\0';
    printf("%s[%d]=<%s>\n", prefix, idx, buf);
    free(buf);
}

int main(void) {
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;
    if (argc >= 3 && wcscmp(argv[1], L"-c") == 0) {
        LocalFree(argv);
        return 0;
    }
    for (int i = 1; i < argc; i++) {
        print_utf8_arg("PYARG", i, argv[i]);
    }
    LocalFree(argv);
    return 0;
}
EOF
  x86_64-w64-mingw32-gcc -O2 "${WORK}/mock_python.c" -lshell32 -o "${WORK}/python.exe"

  WIN_APP="${WORK}/IsoVM & ^ ! ÄÖ"
  mkdir -p "${WIN_APP}/bin" "${WIN_APP}/vms/default"
  cp "${REPO_ROOT}/installer/isovm.bat" "${WIN_APP}/isovm.bat"
  cp "${WORK}/dump_argv.exe" "${WIN_APP}/bin/isovm.exe"
  cat > "${WIN_APP}/vms/default/vm.toml" << 'EOF'
[vm]
name = "default"
ram_mb = 777
cpu_mode = "jit"
backend = "rv64"
EOF

  WIN_BAT="Z:$(printf '%s' "${WIN_APP}/isovm.bat" | sed 's|/|\\|g')"

  # Python-only test dir (no bin/isovm.exe)
  WIN_PY_APP="${WORK}/IsoVM Py & ! ÄÖ"
  mkdir -p "${WIN_PY_APP}/vms/default" "${WORK}/winbin"
  cp "${REPO_ROOT}/installer/isovm.bat" "${WIN_PY_APP}/isovm.bat"
  cp "${WORK}/python.exe" "${WORK}/winbin/python.exe"
  printf '# mock isovm.py\n' > "${WIN_PY_APP}/isovm.py"
  printf '<html></html>\n' > "${WIN_PY_APP}/isovm.html"
  WIN_PY_BAT="Z:$(printf '%s' "${WIN_PY_APP}/isovm.bat" | sed 's|/|\\|g')"
  WIN_BIN_DIR="Z:$(printf '%s' "${WORK}/winbin" | sed 's|/|\\|g')"

  python3 - "${WORK}/driver.bat" "${WIN_BAT}" "${WIN_PY_BAT}" "${WIN_BIN_DIR}" << 'PYEOF'
import sys
out_path, win_bat, win_py_bat, win_bin_dir = sys.argv[1:5]
bat = f"""@echo off
chcp 65001 >nul 2>&1
setlocal EnableExtensions DisableDelayedExpansion

echo ===CASE1_BANG_FORWARD===
call "{win_bat}" run --bootargs "hello!world! !APP_DIR!"

echo ===CASE2_EMPTY_AND_SPECIAL_HEADLESS===
call "{win_bat}" --headless --bootargs "" --ram 2G --tag "a & b ^ c !APP_DIR! ÄÖ"

echo ===CASE3_INFO_DEFAULT_CONFIG===
call "{win_bat}" info

echo ===CASE4_INFO_EXPLICIT_CONFIG===
call "{win_bat}" info --config custom.toml

echo ===CASE5_INFO_SHORT_C===
call "{win_bat}" info -c short.toml

echo ===CASE6_INFO_EQ_CONFIG===
call "{win_bat}" info --config=eq.toml

set "PATH={win_bin_dir};%PATH%"
echo ===CASE7_PY_INFO_DEFAULT_DATADIR===
call "{win_py_bat}" info

echo ===CASE8_PY_INFO_EXPLICIT_DATADIR===
call "{win_py_bat}" info --data-dir custom_dir
"""
with open(out_path, "wb") as f:
    f.write(bat.replace("\n", "\r\n").encode("utf-8"))
PYEOF

  WINE_OUT="$(WINEDEBUG=-all wine cmd /c "Z:\\tmp\\isovm-qa-fix4\\driver.bat" | tr -d '\r')"

  CASE1="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE1_BANG_FORWARD===/,/===CASE2_EMPTY_AND_SPECIAL_HEADLESS===/p')"
  assert_contains "${CASE1}" "ARG[3]=<hello!world! !APP_DIR!>" "isovm.bat forward preserves ! and !APP_DIR!"

  CASE2="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE2_EMPTY_AND_SPECIAL_HEADLESS===/,/===CASE3_INFO_DEFAULT_CONFIG===/p')"
  assert_contains "${CASE2}" "ARG[4]=<Z:\\tmp\\isovm-qa-fix4\\IsoVM & ^ ! ÄÖ\\vms\\default\\vm.toml>" "isovm.bat preserves spaces, &, ^, !, ÄÖ in APP_DIR"
  assert_contains "${CASE2}" "ARG[13]=<--bootargs>" "isovm.bat preserves --bootargs before empty string"
  assert_contains "${CASE2}" "ARG[14]=<>" "isovm.bat preserves empty quoted string arg"
  assert_contains "${CASE2}" "ARG[15]=<--ram>" "isovm.bat does not drop flags after empty quoted string"
  assert_contains "${CASE2}" "ARG[16]=<2G>" "isovm.bat preserves value after empty quoted string"
  assert_contains "${CASE2}" "ARG[18]=<a & b ^ c !APP_DIR! ÄÖ>" "isovm.bat --headless preserves &, ^, !APP_DIR!, ÄÖ"

  CASE3="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE3_INFO_DEFAULT_CONFIG===/,/===CASE4_INFO_EXPLICIT_CONFIG===/p')"
  assert_contains "${CASE3}" "ARG[1]=<--config>" "isovm.bat info passes --config by default"
  assert_contains "${CASE3}" "ARG[2]=<Z:\\tmp\\isovm-qa-fix4\\IsoVM & ^ ! ÄÖ\\vms\\default\\vm.toml>" "isovm.bat info passes installed vms\\default\\vm.toml"
  assert_contains "${CASE3}" "ARG[3]=<info>" "isovm.bat info forwards info subcommand"

  CASE4="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE4_INFO_EXPLICIT_CONFIG===/,/===CASE5_INFO_SHORT_C===/p')"
  assert_contains "${CASE4}" "ARG[3]=<custom.toml>" "isovm.bat info preserves explicit --config"
  assert_not_contains "${CASE4}" "vms\\default\\vm.toml" "isovm.bat info does not override explicit --config"

  CASE5="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE5_INFO_SHORT_C===/,/===CASE6_INFO_EQ_CONFIG===/p')"
  assert_contains "${CASE5}" "ARG[3]=<short.toml>" "isovm.bat info preserves explicit -c"
  assert_not_contains "${CASE5}" "vms\\default\\vm.toml" "isovm.bat info does not override explicit -c"

  CASE6="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE6_INFO_EQ_CONFIG===/,/===CASE7_PY_INFO_DEFAULT_DATADIR===/p')"
  assert_contains "${CASE6}" "ARG[2]=<--config=eq.toml>" "isovm.bat info preserves explicit --config="
  assert_not_contains "${CASE6}" "vms\\default\\vm.toml" "isovm.bat info does not override explicit --config="

  CASE7="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE7_PY_INFO_DEFAULT_DATADIR===/,/===CASE8_PY_INFO_EXPLICIT_DATADIR===/p')"
  assert_contains "${CASE7}" "--data-dir>" "isovm.bat Python info passes --data-dir"
  assert_contains "${CASE7}" "IsoVM Py & ! ÄÖ\\vms\\default>" "isovm.bat Python info passes VM_DIR"

  CASE8="$(printf '%s\n' "${WINE_OUT}" | sed -n '/===CASE8_PY_INFO_EXPLICIT_DATADIR===/,$p')"
  assert_contains "${CASE8}" "<custom_dir>" "isovm.bat Python info preserves explicit --data-dir"
  assert_not_contains "${CASE8}" "IsoVM Py & ! ÄÖ\\vms\\default>" "isovm.bat Python info does not duplicate --data-dir"

  # 2c. Test with real native Windows isovm.exe inside a path with spaces, &, ^, !, ÄÖ
  if [ -f "${REPO_ROOT}/target/x86_64-pc-windows-gnullvm/release/isovm.exe" ]; then
    REAL_WIN_APP="${WORK}/Real & ^ ! ÄÖ"
    mkdir -p "${REAL_WIN_APP}/bin" "${REAL_WIN_APP}/vms/default"
    cp "${REPO_ROOT}/installer/isovm.bat" "${REAL_WIN_APP}/isovm.bat"
    cp "${REPO_ROOT}/target/x86_64-pc-windows-gnullvm/release/isovm.exe" "${REAL_WIN_APP}/bin/isovm.exe"
    cat > "${REAL_WIN_APP}/vms/default/vm.toml" << 'EOF'
[vm]
name = "default"
ram_mb = 777
cpu_mode = "jit"
backend = "rv64"
EOF
    REAL_WIN_BAT="Z:$(printf '%s' "${REAL_WIN_APP}/isovm.bat" | sed 's|/|\\|g')"
    python3 - "${WORK}/real_driver.bat" "${REAL_WIN_BAT}" << 'PYEOF'
import sys
out_path, real_bat = sys.argv[1:3]
bat = f'@echo off\nchcp 65001 >nul 2>&1\ncall "{real_bat}" info\n'
with open(out_path, "wb") as f:
    f.write(bat.replace("\n", "\r\n").encode("utf-8"))
PYEOF
    REAL_INFO="$(WINEDEBUG=-all wine cmd /c "Z:\\tmp\\isovm-qa-fix4\\real_driver.bat" | tr -d '\r')"
    assert_contains "${REAL_INFO}" "Guest RAM:        777 MiB" "real Windows isovm.exe info reads vms\\default\\vm.toml RAM (path with & ^ ! ÄÖ)"
    assert_contains "${REAL_INFO}" "CPU Mode:         jit" "real Windows isovm.exe info reads vms\\default\\vm.toml cpu_mode (path with & ^ ! ÄÖ)"
  fi
  wineserver -k >/dev/null 2>&1 || true
else
  echo "  [SKIP] wine or x86_64-w64-mingw32-gcc not available"
fi

# ===========================================================================
# 3. installer/isovm.sh tests (GiB/MiB & isovm info)
# ===========================================================================
echo "=== [3/5] installer/isovm.sh (GiB/MiB & info) ==="

SH_APP="${WORK}/sh-app"
mkdir -p "${SH_APP}/bin" "${SH_APP}/vms/default"
cp "${REPO_ROOT}/installer/isovm.sh" "${SH_APP}/isovm.sh"
chmod +x "${SH_APP}/isovm.sh"

# Mock native binary printing args
cat > "${SH_APP}/bin/isovm" << 'EOF'
#!/usr/bin/env bash
for a in "$@"; do
  printf 'NARG=<%s>\n' "$a"
done
EOF
chmod +x "${SH_APP}/bin/isovm"

cat > "${SH_APP}/vms/default/vm.toml" << 'EOF'
[vm]
name = "default"
ram_mb = 777
cpu_mode = "jit"
backend = "rv64"
EOF

# 3a. Test isovm.sh info forwarding (native)
SH_INFO_DEF="$(HOME="${WORK}/home" "${SH_APP}/isovm.sh" info)"
assert_contains "${SH_INFO_DEF}" "NARG=<--config>" "isovm.sh info passes --config to native binary"
assert_contains "${SH_INFO_DEF}" "NARG=<${SH_APP}/vms/default/vm.toml>" "isovm.sh info passes installed vm.toml path"
assert_contains "${SH_INFO_DEF}" "NARG=<info>" "isovm.sh info forwards info subcommand"

SH_INFO_EXP="$(HOME="${WORK}/home" "${SH_APP}/isovm.sh" info --config /tmp/other.toml)"
assert_contains "${SH_INFO_EXP}" "NARG=</tmp/other.toml>" "isovm.sh info keeps explicit --config"
assert_not_contains "${SH_INFO_EXP}" "${SH_APP}/vms/default/vm.toml" "isovm.sh info does not override explicit --config"

SH_INFO_SHORT="$(HOME="${WORK}/home" "${SH_APP}/isovm.sh" info -c /tmp/short.toml)"
assert_not_contains "${SH_INFO_SHORT}" "${SH_APP}/vms/default/vm.toml" "isovm.sh info does not override explicit -c"

# 3b. Test isovm.sh info forwarding (Python-only mode)
SH_PY_APP="${WORK}/sh-py-app"
mkdir -p "${SH_PY_APP}/vms/default"
cp "${REPO_ROOT}/installer/isovm.sh" "${SH_PY_APP}/isovm.sh"
chmod +x "${SH_PY_APP}/isovm.sh"
cat > "${SH_PY_APP}/isovm.py" << 'EOF'
import sys
for a in sys.argv[1:]:
    print(f"PYARG=<{a}>")
EOF
printf '<html></html>\n' > "${SH_PY_APP}/isovm.html"

SH_PY_INFO="$(HOME="${WORK}/home" "${SH_PY_APP}/isovm.sh" info)"
assert_contains "${SH_PY_INFO}" "PYARG=<--data-dir>" "isovm.sh Python info passes --data-dir"
assert_contains "${SH_PY_INFO}" "PYARG=<${SH_PY_APP}/vms/default>" "isovm.sh Python info passes VM_DIR"
assert_contains "${SH_PY_INFO}" "PYARG=<--html>" "isovm.sh Python info passes --html"

SH_PY_INFO_EXP="$(HOME="${WORK}/home" "${SH_PY_APP}/isovm.sh" info --data-dir /tmp/custom-vm)"
assert_contains "${SH_PY_INFO_EXP}" "PYARG=</tmp/custom-vm>" "isovm.sh Python info keeps explicit --data-dir"
assert_not_contains "${SH_PY_INFO_EXP}" "${SH_PY_APP}/vms/default" "isovm.sh Python info does not duplicate --data-dir"

# 3c. Test set_vm_ram_mb with GiB / MiB / GB / M / auto / invalid
# Feed interactive menu choices: 5 (Settings) -> 1 (Change RAM) -> <val> -> Enter -> 0 -> 0
run_ram_setting() {
  local val="$1"
  printf '5\n1\n%s\n\n0\n0\n' "${val}" | HOME="${WORK}/home" "${SH_APP}/isovm.sh" --menu >/dev/null 2>&1 || true
}

# Pre-create disk so ensure_data_dir doesn't touch mock native binary
touch "${SH_APP}/vms/default/disk.isodisk"

run_ram_setting "2GiB"
assert_contains "$(cat "${SH_APP}/vms/default/vm.toml")" "ram_mb = 2048" "isovm.sh set_vm_ram_mb accepts 2GiB -> 2048"

run_ram_setting "512MiB"
assert_contains "$(cat "${SH_APP}/vms/default/vm.toml")" "ram_mb = 512" "isovm.sh set_vm_ram_mb accepts 512MiB -> 512"

run_ram_setting "auto"
assert_contains "$(cat "${SH_APP}/vms/default/vm.toml")" 'ram_mb = "auto"' "isovm.sh set_vm_ram_mb accepts auto -> \"auto\""

# Invalid value should NOT overwrite ram_mb
run_ram_setting "999TiB"
assert_contains "$(cat "${SH_APP}/vms/default/vm.toml")" 'ram_mb = "auto"' "isovm.sh set_vm_ram_mb rejects invalid 999TiB"

# ===========================================================================
# 4. scripts/install.sh tests (local full, --no-native, remote checksum & tag)
# ===========================================================================
echo "=== [4/5] scripts/install.sh (vm.toml consistency, fail-closed SHA-256, tag pinning) ==="

# 4a. Local full install in isolated HOME
if [ -x "${REPO_ROOT}/target/release/isovm" ]; then
  HOME="${WORK}/home" bash "${REPO_ROOT}/scripts/install.sh" \
    --dir "${WORK}/home/.local/share/isovm-full" \
    --bin-dir "${WORK}/home/.local/bin" \
    --ram auto \
    --skip-images >/dev/null

  FULL_TOML="$(cat "${WORK}/home/.local/share/isovm-full/vms/default/vm.toml")"
  assert_contains "${FULL_TOML}" 'cpu_mode = "jit"' "install.sh full install writes cpu_mode = \"jit\""
  assert_contains "${FULL_TOML}" 'ram_mb = "auto"' "install.sh full install writes ram_mb = \"auto\" for --ram auto"

  FULL_INFO="$(HOME="${WORK}/home" "${WORK}/home/.local/bin/isovm" info)"
  assert_contains "${FULL_INFO}" "CPU Mode:         jit" "installed native isovm info reads vm.toml cpu_mode = jit"
fi

# 4b. Local --no-native install with --ram 2GiB
HOME="${WORK}/home" bash "${REPO_ROOT}/scripts/install.sh" \
  --dir "${WORK}/home/.local/share/isovm-nonative" \
  --bin-dir "${WORK}/home/.local/bin-nonative" \
  --no-native \
  --ram 2GiB \
  --skip-images >/dev/null

NN_TOML="$(cat "${WORK}/home/.local/share/isovm-nonative/vms/default/vm.toml")"
assert_contains "${NN_TOML}" 'cpu_mode = "jit"' "install.sh --no-native writes cpu_mode = \"jit\""
assert_contains "${NN_TOML}" "ram_mb = 2048" "install.sh --no-native writes ram_mb = 2048 for --ram 2GiB"

# 4c. Simulated remote --no-native installs with mock curl (copied outside repo so REPO_ROOT is empty)
REMOTE_DIR="${WORK}/remote-sim"
mkdir -p "${REMOTE_DIR}/bin" "${REMOTE_DIR}/files"
cp "${REPO_ROOT}/scripts/install.sh" "${REMOTE_DIR}/install.sh"
chmod +x "${REMOTE_DIR}/install.sh"

# Sample remote payloads
cp "${REPO_ROOT}/installer/isovm.sh" "${REMOTE_DIR}/files/isovm.sh"
cp "${REPO_ROOT}/scripts/setup-x86.sh" "${REMOTE_DIR}/files/setup-x86.sh"
printf '#!/usr/bin/env python3\nimport sys\nprint("mock isovm.py", sys.argv[1:])\n' > "${REMOTE_DIR}/files/isovm.py"
printf '<html>mock</html>\n' > "${REMOTE_DIR}/files/isovm.html"

H_PY="$(sha256sum "${REMOTE_DIR}/files/isovm.py" | awk '{print $1}')"
H_HTML="$(sha256sum "${REMOTE_DIR}/files/isovm.html" | awk '{print $1}')"
H_SH="$(sha256sum "${REMOTE_DIR}/files/isovm.sh" | awk '{print $1}')"
H_X86="$(sha256sum "${REMOTE_DIR}/files/setup-x86.sh" | awk '{print $1}')"

cat > "${REMOTE_DIR}/bin/curl" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
printf '%s\n' "${url}" >> "${MOCK_CURL_LOG}"
case "${url}" in
  */releases/latest)
    cp -f "${MOCK_RELEASE_JSON}" "${out}"
    ;;
  */SHA256SUMS.txt)
    cp -f "${MOCK_SUMS_FILE}" "${out}"
    ;;
  */isovm.py)
    cp -f "${MOCK_FILES_DIR}/isovm.py" "${out}"
    ;;
  */isovm.html)
    cp -f "${MOCK_FILES_DIR}/isovm.html" "${out}"
    ;;
  */v9.9.9/installer/isovm.sh|*/isovm.sh)
    cp -f "${MOCK_FILES_DIR}/isovm.sh" "${out}"
    ;;
  */v9.9.9/scripts/setup-x86.sh|*/setup-x86.sh)
    cp -f "${MOCK_FILES_DIR}/setup-x86.sh" "${out}"
    ;;
  *)
    echo "mock curl: unexpected URL: ${url}" >&2
    exit 22
    ;;
esac
EOF
chmod +x "${REMOTE_DIR}/bin/curl"

# Release JSON WITHOUT SHA256SUMS.txt
cat > "${REMOTE_DIR}/release-nosums.json" << 'EOF'
{
  "tag_name": "v9.9.9",
  "assets": [
    {"browser_download_url": "https://github.com/reprepo/Hypermachine/releases/download/v9.9.9/isovm.py"},
    {"browser_download_url": "https://github.com/reprepo/Hypermachine/releases/download/v9.9.9/isovm.html"}
  ]
}
EOF

# Release JSON WITH SHA256SUMS.txt
cat > "${REMOTE_DIR}/release-withsums.json" << 'EOF'
{
  "tag_name": "v9.9.9",
  "assets": [
    {"browser_download_url": "https://github.com/reprepo/Hypermachine/releases/download/v9.9.9/SHA256SUMS.txt"},
    {"browser_download_url": "https://github.com/reprepo/Hypermachine/releases/download/v9.9.9/isovm.py"},
    {"browser_download_url": "https://github.com/reprepo/Hypermachine/releases/download/v9.9.9/isovm.html"}
  ]
}
EOF

# Case A: Missing SHA256SUMS.txt -> MUST fail closed
LOG_A="${REMOTE_DIR}/log-a.txt"
: > "${LOG_A}"
if PATH="${REMOTE_DIR}/bin:${PATH}" \
   HOME="${WORK}/home" \
   MOCK_CURL_LOG="${LOG_A}" \
   MOCK_RELEASE_JSON="${REMOTE_DIR}/release-nosums.json" \
   MOCK_FILES_DIR="${REMOTE_DIR}/files" \
   bash "${REMOTE_DIR}/install.sh" --dir "${REMOTE_DIR}/inst-a" --bin-dir "${REMOTE_DIR}/bin-a" --no-native --skip-images >/dev/null 2>&1; then
  fail "install.sh must fail closed when SHA256SUMS.txt is missing"
else
  pass "install.sh fails closed when SHA256SUMS.txt is missing"
fi

# Case B: Missing SHA256SUMS.txt WITH --allow-unverified -> succeeds and pins to tag v9.9.9 (never main)
LOG_B="${REMOTE_DIR}/log-b.txt"
: > "${LOG_B}"
if PATH="${REMOTE_DIR}/bin:${PATH}" \
   HOME="${WORK}/home" \
   MOCK_CURL_LOG="${LOG_B}" \
   MOCK_RELEASE_JSON="${REMOTE_DIR}/release-nosums.json" \
   MOCK_FILES_DIR="${REMOTE_DIR}/files" \
   bash "${REMOTE_DIR}/install.sh" --dir "${REMOTE_DIR}/inst-b" --bin-dir "${REMOTE_DIR}/bin-b" --no-native --skip-images --allow-unverified >/dev/null 2>&1; then
  pass "install.sh --allow-unverified succeeds when SHA256SUMS.txt is missing"
else
  fail "install.sh --allow-unverified should succeed when SHA256SUMS.txt is missing"
fi
URLS_B="$(cat "${LOG_B}")"
assert_contains "${URLS_B}" "/v9.9.9/installer/isovm.sh" "remote --no-native fetches isovm.sh from pinned release tag v9.9.9"
assert_contains "${URLS_B}" "/v9.9.9/scripts/setup-x86.sh" "remote --no-native fetches setup-x86.sh from pinned release tag v9.9.9"
assert_not_contains "${URLS_B}" "/main/" "remote --no-native NEVER fetches from mutable main branch"

# Case C: SHA256SUMS.txt missing entry for isovm.sh -> MUST fail closed
cat > "${REMOTE_DIR}/sums-partial.txt" << EOF
${H_PY}  isovm.py
${H_HTML}  isovm.html
EOF
LOG_C="${REMOTE_DIR}/log-c.txt"
: > "${LOG_C}"
if PATH="${REMOTE_DIR}/bin:${PATH}" \
   HOME="${WORK}/home" \
   MOCK_CURL_LOG="${LOG_C}" \
   MOCK_RELEASE_JSON="${REMOTE_DIR}/release-withsums.json" \
   MOCK_SUMS_FILE="${REMOTE_DIR}/sums-partial.txt" \
   MOCK_FILES_DIR="${REMOTE_DIR}/files" \
   bash "${REMOTE_DIR}/install.sh" --dir "${REMOTE_DIR}/inst-c" --bin-dir "${REMOTE_DIR}/bin-c" --no-native --skip-images >/dev/null 2>&1; then
  fail "install.sh must fail closed when SHA256SUMS.txt lacks an entry for isovm.sh"
else
  pass "install.sh fails closed when SHA256SUMS.txt lacks an entry for isovm.sh"
fi

# Case D: SHA256SUMS.txt complete -> succeeds WITHOUT --allow-unverified and verifies all files
cat > "${REMOTE_DIR}/sums-full.txt" << EOF
${H_PY}  isovm.py
${H_HTML}  isovm.html
${H_SH}  isovm.sh
${H_X86}  setup-x86.sh
EOF
LOG_D="${REMOTE_DIR}/log-d.txt"
: > "${LOG_D}"
if PATH="${REMOTE_DIR}/bin:${PATH}" \
   HOME="${WORK}/home" \
   MOCK_CURL_LOG="${LOG_D}" \
   MOCK_RELEASE_JSON="${REMOTE_DIR}/release-withsums.json" \
   MOCK_SUMS_FILE="${REMOTE_DIR}/sums-full.txt" \
   MOCK_FILES_DIR="${REMOTE_DIR}/files" \
   bash "${REMOTE_DIR}/install.sh" --dir "${REMOTE_DIR}/inst-d" --bin-dir "${REMOTE_DIR}/bin-d" --no-native --skip-images >/dev/null 2>&1; then
  pass "install.sh remote --no-native succeeds with complete SHA256SUMS.txt"
else
  fail "install.sh remote --no-native failed with valid SHA256SUMS.txt"
fi
URLS_D="$(cat "${LOG_D}")"
assert_contains "${URLS_D}" "/v9.9.9/installer/isovm.sh" "verified remote --no-native fetches isovm.sh from tag v9.9.9"
assert_contains "${URLS_D}" "/v9.9.9/scripts/setup-x86.sh" "verified remote --no-native fetches setup-x86.sh from tag v9.9.9"
assert_not_contains "${URLS_D}" "/main/" "verified remote --no-native NEVER fetches from main"
if [ -x "${REMOTE_DIR}/inst-d/isovm.sh" ] && [ -x "${REMOTE_DIR}/inst-d/scripts/setup-x86.sh" ]; then
  pass "verified remote --no-native installs executable isovm.sh and scripts/setup-x86.sh"
else
  fail "verified remote --no-native missing executable isovm.sh or scripts/setup-x86.sh"
fi

# Case E: Tampered checksum -> MUST fail closed EVEN with --allow-unverified
cat > "${REMOTE_DIR}/sums-tampered.txt" << EOF
0000000000000000000000000000000000000000000000000000000000000000  isovm.py
${H_HTML}  isovm.html
${H_SH}  isovm.sh
${H_X86}  setup-x86.sh
EOF
LOG_E="${REMOTE_DIR}/log-e.txt"
: > "${LOG_E}"
if PATH="${REMOTE_DIR}/bin:${PATH}" \
   HOME="${WORK}/home" \
   MOCK_CURL_LOG="${LOG_E}" \
   MOCK_RELEASE_JSON="${REMOTE_DIR}/release-withsums.json" \
   MOCK_SUMS_FILE="${REMOTE_DIR}/sums-tampered.txt" \
   MOCK_FILES_DIR="${REMOTE_DIR}/files" \
   bash "${REMOTE_DIR}/install.sh" --dir "${REMOTE_DIR}/inst-e" --bin-dir "${REMOTE_DIR}/bin-e" --no-native --skip-images --allow-unverified >/dev/null 2>&1; then
  fail "install.sh must fail closed on tampered SHA-256 even with --allow-unverified"
else
  pass "install.sh fails closed on tampered SHA-256 even with --allow-unverified"
fi

# ===========================================================================
# 5. scripts/sign-windows.sh & scripts/setup-x86.ps1 checks
# ===========================================================================
echo "=== [5/5] scripts/sign-windows.sh & scripts/setup-x86.ps1 ==="

SIGN_CONTENT="$(cat "${REPO_ROOT}/scripts/sign-windows.sh")"
assert_contains "${SIGN_CONTENT}" 'APP_URL="${APP_URL:-https://github.com/reprepo/Hypermachine}"' "sign-windows.sh uses https://github.com/reprepo/Hypermachine"
assert_not_contains "${SIGN_CONTENT}" "https://github.com/isovm" "sign-windows.sh has no stale https://github.com/isovm URL"

PS1_CONTENT="$(cat "${REPO_ROOT}/scripts/setup-x86.ps1")"
assert_contains "${PS1_CONTENT}" "--no-tpm" "setup-x86.ps1 documents --no-tpm for Windows 11 on Windows hosts"
assert_contains "${PS1_CONTENT}" "swtpm" "setup-x86.ps1 clearly notes swtpm/TPM status on Windows hosts"

echo ""
echo "=== Summary: ${PASS_COUNT} passed, ${FAIL_COUNT} failed ==="
[ "${FAIL_COUNT}" -eq 0 ]
