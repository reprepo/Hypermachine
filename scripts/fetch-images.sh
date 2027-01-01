#!/usr/bin/env bash
# Fetch official OpenSBI v1.10 firmware, Alpine RISC-V 64-bit Linux kernel, and build initramfs.cpio.gz.
# Zero root/admin permissions required. Output directory defaults to ./images.
set -euo pipefail

OUT_DIR="${1:-$(pwd)/images}"
OPENSBI_VER="${OPENSBI_VER:-1.10}"
ALPINE_BRANCH="${ALPINE_BRANCH:-latest-stable}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

echo "[IsoVM] Fetching OpenSBI v${OPENSBI_VER} (fw_jump.bin)..."
OPENSBI_URL="https://github.com/riscv-software-src/opensbi/releases/download/v${OPENSBI_VER}/opensbi-${OPENSBI_VER}-rv-bin.tar.xz"
curl -fsSL "$OPENSBI_URL" -o "$TMP_DIR/opensbi.tar.xz"
FW_ENTRY="$(tar -tJf "$TMP_DIR/opensbi.tar.xz" | grep 'lp64/generic/firmware/fw_jump.bin$' | head -n 1)"
tar -xJf "$TMP_DIR/opensbi.tar.xz" "$FW_ENTRY" -O > "$OUT_DIR/fw_jump.bin"
rm -f "$TMP_DIR/opensbi.tar.xz"

echo "[IsoVM] Fetching Alpine RISC-V 64-bit Linux kernel..."
APK_NAME="$(curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/main/riscv64/" \
  | grep -oE 'linux-(virt|lts)-[0-9][^"]+\.apk' | head -n 1)"
if [ -z "$APK_NAME" ]; then
  echo "error: could not locate Alpine riscv64 kernel apk" >&2
  exit 1
fi
curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/main/riscv64/${APK_NAME}" -o "$TMP_DIR/linux.apk"
VMLINUZ_ENTRY="$(tar --warning=no-unknown-keyword -tzf "$TMP_DIR/linux.apk" 2>/dev/null | grep -E '^\.?/?boot/vmlinuz-' | head -n 1)"
tar --warning=no-unknown-keyword -xzf "$TMP_DIR/linux.apk" "$VMLINUZ_ENTRY" -O > "$TMP_DIR/vmlinuz" 2>/dev/null
rm -f "$TMP_DIR/linux.apk"
if gzip -t "$TMP_DIR/vmlinuz" 2>/dev/null; then
  gunzip -c "$TMP_DIR/vmlinuz" > "$OUT_DIR/linux-rv64-Image"
else
  mv "$TMP_DIR/vmlinuz" "$OUT_DIR/linux-rv64-Image"
fi
rm -f "$TMP_DIR/vmlinuz"

echo "[IsoVM] Fetching Alpine minirootfs and building initramfs.cpio.gz..."
ROOTFS_FILE="$(curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/riscv64/latest-releases.yaml" \
  | grep -E 'file: alpine-minirootfs-.*-riscv64\.tar\.gz' | head -n 1 | awk '{print $2}')"
curl -fsSL "https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/riscv64/${ROOTFS_FILE}" -o "$TMP_DIR/minirootfs.tar.gz"
mkdir -p "$TMP_DIR/rootfs"
tar -xzf "$TMP_DIR/minirootfs.tar.gz" -C "$TMP_DIR/rootfs"
rm -f "$TMP_DIR/minirootfs.tar.gz"

cat << 'EOF' > "$TMP_DIR/rootfs/init"
#!/bin/sh
mount -t proc none /proc
mount -t sysfs none /sys
mount -t devtmpfs none /dev 2>/dev/null || true
mkdir -p /dev/pts /tmp /run
mount -t devpts devpts /dev/pts 2>/dev/null || true
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export TERM="${TERM:-xterm-256color}"
echo ""
echo "========================================="
echo "  Welcome to IsoVM RISC-V 64-bit Linux!"
echo "========================================="
uname -a
free -m
while true; do
  if command -v setsid >/dev/null 2>&1 && command -v cttyhack >/dev/null 2>&1; then
    setsid cttyhack /bin/sh
  elif [ -c /dev/ttyS0 ] && command -v setsid >/dev/null 2>&1; then
    setsid /bin/sh -c 'exec /bin/sh </dev/ttyS0 >/dev/ttyS0 2>&1'
  else
    /bin/sh +m
  fi
  echo ""
  echo "[IsoVM] Shell exited; restarting..."
done
EOF
chmod +x "$TMP_DIR/rootfs/init"

(cd "$TMP_DIR/rootfs" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$OUT_DIR/initramfs.cpio.gz")

echo "[IsoVM] Guest images ready in $OUT_DIR:"
ls -lh "$OUT_DIR/fw_jump.bin" "$OUT_DIR/linux-rv64-Image" "$OUT_DIR/initramfs.cpio.gz"
