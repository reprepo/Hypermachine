#!/usr/bin/env python3
"""IsoVM (Hypermachine) cross-platform Python runner — 0 .exe files, 0 required pip deps.

Works out-of-the-box on Windows 11 and Linux with Python 3.8+ standard library.

Modes:
  --mode web       (default) Local 127.0.0.1 persistence server + browser WebAssembly VM.
                   Requires ZERO pip packages! Double-clicking isovm.py launches this mode.
  --mode headless  Native interactive UART serial console via optional `pip install wasmtime`.
  --mode tk        Native 2D VirtIO-GPU Tkinter window via optional `pip install wasmtime`.

Subcommands (optional; default is `run`):
  run              Boot IsoVM (default when invoked with no arguments).
  info             Display available engines, payload source/sizes, and data directory.
  extract --out D  Extract isovm_wasm.wasm, fw_jump.bin, linux-rv64-Image, initramfs.cpio.gz.
  init [dir]       Initialize a VM profile directory (vm.toml, snapshots/, disk.isodisk).
  init-disk PATH   Create a binary-compatible sparse .isodisk image.
  disk create PATH Alias for `init-disk` compatible with `isovm disk create`.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import gzip
import hashlib
import http.server
import importlib.util
import json
import os
import re
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Embedded payloads (populated automatically in dist/isovm-standalone.py)
# ---------------------------------------------------------------------------
EMBEDDED_HTML_TEMPLATE_GZ_B64 = ""  # __ISOVM_STANDALONE_TEMPLATE__
EMBEDDED_WASM_GZ_B64 = ""  # __ISOVM_STANDALONE_WASM__
EMBEDDED_FW_GZ_B64 = ""  # __ISOVM_STANDALONE_FW__
EMBEDDED_KERNEL_GZ_B64 = ""  # __ISOVM_STANDALONE_KERNEL__
EMBEDDED_INITRD_B64 = ""  # __ISOVM_STANDALONE_INITRD__

PAYLOAD_PLACEHOLDERS = {
    "wasm": "__ISOVM_WASM_GZ_B64__",
    "fw": "__ISOVM_FW_GZ_B64__",
    "kernel": "__ISOVM_KERNEL_GZ_B64__",
    "initrd": "__ISOVM_INITRD_B64__",
}

PAYLOAD_SCRIPT_IDS = {
    "isovm-payload-wasm": "wasm",
    "isovm-payload-fw": "fw",
    "isovm-payload-kernel": "kernel",
    "isovm-payload-initrd": "initrd",
}

SCRIPT_TAG_RE = re.compile(
    r"""<script\b[^>]*\bid=["'](isovm-payload-(?:wasm|fw|kernel|initrd))["'][^>]*>(.*?)</script>""",
    re.IGNORECASE | re.DOTALL,
)

SAFE_SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
SAFE_PROFILE_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
SAFE_SENDKEY_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety limit for disk/snapshot
MAX_MEDIA_UPLOAD_BYTES = 16 * 1024 * 1024 * 1024  # 16 GiB limit for ISO uploads
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ---------------------------------------------------------------------------
# Helpers: paths, formatting, atomic file writes
# ---------------------------------------------------------------------------
def default_data_dir() -> Path:
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "IsoVM"
        return Path.home() / "IsoVM"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "isovm"
    return Path.home() / ".local" / "share" / "isovm"


def detect_host_memory_info() -> Dict[str, Optional[int]]:
    """Detect host total, available physical, and available commit RAM in MiB (stdlib only)."""
    info: Dict[str, Optional[int]] = {
        "total_mb": None,
        "avail_phys_mb": None,
        "avail_commit_mb": None,
    }

    # Linux: /proc/meminfo
    try:
        if os.path.isfile("/proc/meminfo"):
            meminfo: Dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].endswith(":"):
                        try:
                            meminfo[parts[0][:-1]] = int(parts[1])
                        except ValueError:
                            pass
            total_kb = meminfo.get("MemTotal", 0)
            if total_kb > 0:
                info["total_mb"] = total_kb // 1024
            avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            if avail_kb > 0:
                info["avail_phys_mb"] = avail_kb // 1024
            swap_free_kb = meminfo.get("SwapFree", 0)
            commit_kb = avail_kb + max(0, swap_free_kb)
            # If Linux strict overcommit (vm.overcommit_memory == 2) is enabled, respect CommitLimit.
            try:
                with open("/proc/sys/vm/overcommit_memory", "r", encoding="ascii") as oc_fh:
                    if oc_fh.read().strip() == "2":
                        cl = meminfo.get("CommitLimit", 0)
                        ca = meminfo.get("Committed_AS", 0)
                        if cl > 0:
                            commit_kb = max(0, cl - ca)
            except OSError:
                pass
            if commit_kb > 0:
                info["avail_commit_mb"] = commit_kb // 1024
            if info["total_mb"] is not None:
                return info
    except OSError:
        pass

    # Windows: GlobalMemoryStatusEx via kernel32
    if sys.platform == "win32":
        try:
            class _MemoryStatusEx(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_uint32),
                    ("dwMemoryLoad", ctypes.c_uint32),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            st = _MemoryStatusEx()
            st.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                total_mb = int(st.ullTotalPhys // (1024 * 1024))
                avail_phys_mb = int(st.ullAvailPhys // (1024 * 1024))
                avail_commit_mb = int(st.ullAvailPageFile // (1024 * 1024))
                if total_mb > 0:
                    info["total_mb"] = total_mb
                if avail_phys_mb >= 0:
                    info["avail_phys_mb"] = avail_phys_mb
                if avail_commit_mb >= 0:
                    info["avail_commit_mb"] = avail_commit_mb
                if info["total_mb"] is not None:
                    return info
        except Exception:
            pass

    # macOS: sysctl -n hw.memsize
    if sys.platform == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], timeout=2)
            mb = int(out.decode("ascii").strip()) // (1024 * 1024)
            if mb > 0:
                info["total_mb"] = mb
                return info
        except Exception:
            pass

    # POSIX fallback: os.sysconf
    try:
        if hasattr(os, "sysconf"):
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
                mb = (pages * page_size) // (1024 * 1024)
                if mb > 0:
                    info["total_mb"] = mb
                    return info
    except Exception:
        pass

    return info


def detect_host_ram_mb() -> Optional[int]:
    """Detect total physical host RAM in MiB using Python stdlib only."""
    return detect_host_memory_info().get("total_mb")


def is_pe_32bit(exe_path: Optional[Path]) -> bool:
    """Return True if exe_path is a 32-bit Windows PE (x86) executable."""
    if exe_path is None or not exe_path.is_file():
        return False
    try:
        with exe_path.open("rb") as fh:
            dos = fh.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return False
            pe_offset = struct.unpack_from("<I", dos, 60)[0]
            fh.seek(pe_offset)
            pe_hdr = fh.read(6)
            if len(pe_hdr) < 6 or pe_hdr[:4] != b"PE\x00\x00":
                return False
            machine = struct.unpack_from("<H", pe_hdr, 4)[0]
            return machine == 0x014C  # IMAGE_FILE_MACHINE_I386
    except OSError:
        return False


def compute_max_safe_x86_ram_mb(
    mem_info: Optional[Dict[str, Optional[int]]] = None,
    *,
    qemu_is_32bit: bool = False,
) -> Optional[int]:
    """Compute a conservative upper bound (MiB) for QEMU guest RAM that fits host memory."""
    info = mem_info if mem_info is not None else detect_host_memory_info()
    total_mb = info.get("total_mb")
    avail_commit_mb = info.get("avail_commit_mb")

    limits: List[int] = []
    if qemu_is_32bit:
        # 32-bit Windows processes cannot allocate >= 2 GiB contiguous guest RAM safely.
        limits.append(1536)
    if total_mb is not None and total_mb > 0:
        # Leave at least 1536 MiB or 25% of physical RAM for host OS and browser.
        limits.append(max(512, min(int(total_mb * 0.75), total_mb - 1536)))
    if avail_commit_mb is not None and avail_commit_mb > 0:
        # QEMU commits the entire pc.ram upfront on Windows (VirtualAlloc MEM_COMMIT).
        # Reserve headroom for QEMU itself + host stability.
        headroom = max(512, min(1536, avail_commit_mb // 6))
        limits.append(max(512, avail_commit_mb - headroom))

    if not limits:
        return None
    # Round down to 256 MiB boundary (minimum 512 MiB).
    raw_cap = min(limits)
    return max(512, (raw_cap // 256) * 256)


def _is_qemu_ram_alloc_error(err_text: str) -> bool:
    low = (err_text or "").lower()
    if "guest memory" in low and ("pc.ram" in low or "cannot set up" in low or "cannot allocate" in low):
        return True
    if "cannot set up" in low and "memory" in low:
        return True
    if "cannot allocate memory" in low:
        return True
    return False


def _build_x86_ram_fallback_steps(requested_mb: int, min_mb: int = 512) -> List[int]:
    """Build descending fallback RAM sizes strictly smaller than requested_mb."""
    standard_steps = [16384, 12288, 8192, 6144, 4096, 3072, 2048, 1536, 1024, 512]
    steps = [s for s in standard_steps if min_mb <= s < requested_mb]
    if not steps and requested_mb > min_mb:
        steps = [min_mb]
    return steps


def _escape_qemu_opt(val: object) -> str:
    """Escape commas for QEMU comma-separated option values (e.g. -drive file=...)."""
    return str(val).replace(",", ",,")


def default_host_half_ram_mb(
    min_mb: int = 64,
    max_mb: int = 32768,
    fallback_mb: int = 512,
) -> int:
    """Return half of the host machine's physical RAM in MiB, clamped to [min_mb, max_mb]."""
    total_mb = detect_host_ram_mb()
    if total_mb is None or total_mb <= 0:
        return fallback_mb
    half_mb = total_mb // 2
    return max(min_mb, min(max_mb, half_mb))


def default_wasm_ram_mb() -> int:
    """Return half of host RAM clamped to a safe 32-bit WebAssembly linear memory ceiling (1024 MiB)."""
    return default_host_half_ram_mb(min_mb=128, max_mb=1024, fallback_mb=512)


def parse_ram_mb(raw: str, *, wasm: bool = False) -> int:
    text = str(raw).strip().upper()
    if text in ("AUTO", ""):
        return default_wasm_ram_mb() if wasm else default_host_half_ram_mb()
    if text.endswith("GIB"):
        mb = int(float(text[:-3]) * 1024)
    elif text.endswith("GB"):
        mb = int(float(text[:-2]) * 1024)
    elif text.endswith("G"):
        mb = int(float(text[:-1]) * 1024)
    elif text.endswith("MIB"):
        mb = int(float(text[:-3]))
    elif text.endswith("MB"):
        mb = int(float(text[:-2]))
    elif text.endswith("M"):
        mb = int(float(text[:-1]))
    else:
        mb = int(text)
    return max(16, mb)


def format_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if val < 1024.0 or unit == "GiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".isovm-tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


ISODISK_MAGIC = b"ISODISK\0"
ISODISK_VERSION = 1
ISODISK_BLOCK_SIZE = 65536
ISODISK_HEADER_SIZE = 4096
ISODISK_L2_ENTRIES = ISODISK_BLOCK_SIZE // 8  # 8192


def create_sparse_isodisk(path: Path, size_gb: int = 16, force: bool = False) -> bool:
    """Create a binary-compatible sparse CoW .isodisk image using only Python stdlib.

    Matches the on-disk format of `crates/vm-storage/src/cow_disk.rs` byte-for-byte.
    Returns True if created/overwritten, or False if the file already existed and
    `force` is False.
    """
    if size_gb <= 0:
        raise ValueError("--size-gb must be greater than zero")

    target = Path(path)
    if target.exists() and not force:
        return False

    virtual_size = int(size_gb) * 1024 * 1024 * 1024
    num_blocks = (virtual_size + ISODISK_BLOCK_SIZE - 1) // ISODISK_BLOCK_SIZE
    l1_entries = (num_blocks + ISODISK_L2_ENTRIES - 1) // ISODISK_L2_ENTRIES
    if l1_entries > 0xFFFFFFFF:
        raise ValueError("virtual disk size exceeds L1 capacity")

    l1_offset = ISODISK_HEADER_SIZE
    l1_raw_bytes = l1_entries * 8
    l1_min_bytes = max(l1_raw_bytes, ISODISK_HEADER_SIZE)
    l1_disk_size = (l1_min_bytes + ISODISK_HEADER_SIZE - 1) & ~(ISODISK_HEADER_SIZE - 1)

    header = bytearray(ISODISK_HEADER_SIZE)
    struct.pack_into(
        "<8sIIQQIII",
        header,
        0,
        ISODISK_MAGIC,
        ISODISK_VERSION,
        ISODISK_BLOCK_SIZE,
        virtual_size,
        l1_offset,
        l1_entries,
        0,  # flags
        0,  # backing_path_len
    )
    crc = zlib.crc32(memoryview(header)[: ISODISK_HEADER_SIZE - 4]) & 0xFFFFFFFF
    struct.pack_into("<I", header, ISODISK_HEADER_SIZE - 4, crc)

    atomic_write_bytes(target, bytes(header) + (b"\x00" * l1_disk_size))
    return True


def atomic_write_stream(path: Path, rfile, content_length: int) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".isovm-tmp-", dir=str(path.parent))
    written = 0
    try:
        with os.fdopen(fd, "wb") as fh:
            remaining = content_length
            while remaining > 0:
                chunk = rfile.read(min(remaining, 1024 * 1024))
                if not chunk:
                    break
                fh.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        if written != content_length:
            raise IOError(f"incomplete upload: expected {content_length} bytes, got {written}")
        os.replace(tmp_name, str(path))
        return written
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def sanitize_snapshot_name(raw_name: str) -> Optional[str]:
    name = urllib.parse.unquote(raw_name).strip()
    if not name or name in (".", ".."):
        return None
    if "/" in name or "\\" in name or "\x00" in name:
        return None
    if not SAFE_SNAPSHOT_NAME_RE.match(name):
        return None
    return name


def sanitize_shared_filename(raw_name: str) -> Optional[str]:
    """Sanitize a user-uploaded filename for the shared transfer folder."""
    name = urllib.parse.unquote(raw_name).strip()
    name = name.replace("\\", "/").split("/")[-1].strip()
    if not name or name in (".", ".."):
        return None
    cleaned = "".join(
        ch if (32 <= ord(ch) < 127 and ch not in '<>:"/\\|?*') else "_"
        for ch in name
    ).strip(". ")
    if not cleaned:
        return None
    return cleaned[:180]


def detect_host_audio_driver() -> str:
    """Detect the best native QEMU -audiodev driver for the host OS."""
    if sys.platform.startswith("linux"):
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        if xdg:
            base = Path(xdg)
            if (base / "pipewire-0").exists():
                return "pipewire"
            if (base / "pulse" / "native").exists():
                return "pa"
        return "alsa"
    if os.name == "nt":
        return "dsound"
    if sys.platform == "darwin":
        return "coreaudio"
    return "none"


def parse_multipart_single_file(content_type: str, body: bytes) -> Optional[Tuple[str, bytes]]:
    """Minimal stdlib-only multipart/form-data parser for single file uploads (Python 3.8-3.13+)."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^\s;]+))', content_type, re.IGNORECASE)
    if not m:
        return None
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delim = b"--" + boundary
    parts = body.split(delim)
    for part in parts[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        hdr_end = part.find(b"\r\n\r\n")
        if hdr_end < 0:
            continue
        headers_raw = part[:hdr_end].decode("utf-8", errors="replace")
        payload = part[hdr_end + 4 :]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        fn_match = re.search(r'filename="([^"]+)"', headers_raw)
        if fn_match:
            return fn_match.group(1), payload
    return None


def resolve_inside(base_dir: Path, filename: str) -> Optional[Path]:
    base_resolved = base_dir.resolve()
    target = (base_resolved / filename).resolve()
    try:
        if os.path.commonpath([str(base_resolved), str(target)]) != str(base_resolved):
            return None
    except ValueError:
        return None
    if target == base_resolved:
        return None
    return target


# ---------------------------------------------------------------------------
# Payload discovery & decoding
# ---------------------------------------------------------------------------
class PayloadBundle:
    """Locates and decodes IsoVM payloads from embedded data, isovm.html, or loose files."""

    def __init__(
        self,
        source_kind: str,
        source_desc: str,
        html_path: Optional[Path] = None,
        wasm_path: Optional[Path] = None,
        images_dir: Optional[Path] = None,
        b64_payloads: Optional[Dict[str, str]] = None,
        html_template_gz_b64: str = "",
    ) -> None:
        self.source_kind = source_kind
        self.source_desc = source_desc
        self.html_path = html_path
        self.wasm_path = wasm_path
        self.images_dir = images_dir
        self._b64 = b64_payloads or {}
        self._html_template_gz_b64 = html_template_gz_b64
        self._html_text_cache: Optional[str] = None

    @staticmethod
    def _strip_ws(s: str) -> str:
        return "".join(s.split())

    @staticmethod
    def _is_placeholder(val: str) -> bool:
        s = val.strip()
        return s.startswith("__ISOVM_") and s.endswith("__")

    @classmethod
    def extract_b64_from_html(cls, html_text: str) -> Dict[str, str]:
        found: Dict[str, str] = {}
        for match in SCRIPT_TAG_RE.finditer(html_text):
            tag_id = match.group(1).lower()
            key = PAYLOAD_SCRIPT_IDS.get(tag_id)
            if not key:
                continue
            val = match.group(2).strip()
            if val and not cls._is_placeholder(val):
                found[key] = val
        return found

    def _ensure_b64_from_html(self) -> None:
        if self._b64 or not self.html_path:
            return
        if self._html_text_cache is None:
            self._html_text_cache = self.html_path.read_text(encoding="utf-8")
        self._b64 = self.extract_b64_from_html(self._html_text_cache)

    def has_all_components(self) -> bool:
        if self.source_kind == "loose":
            return bool(
                self.wasm_path
                and self.wasm_path.is_file()
                and self.images_dir
                and (self.images_dir / "fw_jump.bin").is_file()
                and (self.images_dir / "linux-rv64-Image").is_file()
                and (self.images_dir / "initramfs.cpio.gz").is_file()
            )
        self._ensure_b64_from_html()
        return all(k in self._b64 and bool(self._b64[k]) for k in ("wasm", "fw", "kernel", "initrd"))

    def component_encoded_sizes(self) -> Dict[str, int]:
        if self.source_kind == "loose":
            sizes: Dict[str, int] = {}
            if self.wasm_path and self.wasm_path.is_file():
                sizes["wasm"] = self.wasm_path.stat().st_size
            if self.images_dir:
                for key, fname in (
                    ("fw", "fw_jump.bin"),
                    ("kernel", "linux-rv64-Image"),
                    ("initrd", "initramfs.cpio.gz"),
                ):
                    p = self.images_dir / fname
                    if p.is_file():
                        sizes[key] = p.stat().st_size
            return sizes
        self._ensure_b64_from_html()
        sizes = {}
        for key in ("wasm", "fw", "kernel", "initrd"):
            raw_b64 = self._b64.get(key, "")
            if raw_b64:
                clean_len = len(self._strip_ws(raw_b64))
                sizes[key] = (clean_len * 3) // 4
        return sizes

    def load_binaries(self) -> Dict[str, bytes]:
        """Return decompressed raw binaries: wasm, fw, kernel, initrd."""
        if self.source_kind == "loose":
            if not self.wasm_path or not self.wasm_path.is_file():
                raise FileNotFoundError(f"Wasm module not found: {self.wasm_path}")
            if not self.images_dir:
                raise FileNotFoundError("Guest images directory not found")
            fw_path = self.images_dir / "fw_jump.bin"
            kernel_path = self.images_dir / "linux-rv64-Image"
            initrd_path = self.images_dir / "initramfs.cpio.gz"
            for p in (fw_path, kernel_path, initrd_path):
                if not p.is_file():
                    raise FileNotFoundError(f"Guest image not found: {p}")
            return {
                "wasm": self.wasm_path.read_bytes(),
                "fw": fw_path.read_bytes(),
                "kernel": kernel_path.read_bytes(),
                "initrd": initrd_path.read_bytes(),
            }

        self._ensure_b64_from_html()
        missing = [k for k in ("wasm", "fw", "kernel", "initrd") if not self._b64.get(k)]
        if missing:
            raise ValueError(
                f"Payload source ({self.source_desc}) is missing components: {', '.join(missing)}"
            )

        out: Dict[str, bytes] = {}
        for key in ("wasm", "fw", "kernel"):
            gz_bytes = base64.b64decode(self._b64[key])
            out[key] = gzip.decompress(gz_bytes)
        # initrd is already initramfs.cpio.gz (raw base64, NOT double-gzipped)
        out["initrd"] = base64.b64decode(self._b64["initrd"])
        return out

    def render_html_bytes(self) -> bytes:
        """Return complete self-contained isovm.html UTF-8 bytes for `--mode web`."""
        if self.source_kind == "html" and self.html_path:
            if self._html_text_cache is not None:
                return self._html_text_cache.encode("utf-8")
            return self.html_path.read_bytes()

        if self.source_kind == "embedded":
            if self._html_template_gz_b64:
                tpl = gzip.decompress(base64.b64decode(self._html_template_gz_b64)).decode("utf-8")
                for key, placeholder in PAYLOAD_PLACEHOLDERS.items():
                    tpl = tpl.replace(placeholder, self._strip_ws(self._b64[key]), 1)
                return tpl.encode("utf-8")
            # Fallback if only embedded payloads exist without template: look for repo template
            tpl_path = _find_repo_template()
            if tpl_path:
                tpl = tpl_path.read_text(encoding="utf-8")
                for key, placeholder in PAYLOAD_PLACEHOLDERS.items():
                    tpl = tpl.replace(placeholder, self._strip_ws(self._b64[key]), 1)
                return tpl.encode("utf-8")
            raise FileNotFoundError(
                "Embedded payloads found, but no HTML template is embedded or nearby."
            )

        if self.source_kind == "loose":
            tpl_path = _find_repo_template()
            if not tpl_path:
                raise FileNotFoundError(
                    "Cannot run --mode web from loose files without web/isovm-template.html or isovm.html.\n"
                    "Build portable/isovm.html first with: ./scripts/build-non-exe.sh"
                )
            bins = self.load_binaries()
            tpl = tpl_path.read_text(encoding="utf-8")
            encoded = {
                "wasm": base64.b64encode(gzip.compress(bins["wasm"], compresslevel=6, mtime=0)).decode("ascii"),
                "fw": base64.b64encode(gzip.compress(bins["fw"], compresslevel=6, mtime=0)).decode("ascii"),
                "kernel": base64.b64encode(gzip.compress(bins["kernel"], compresslevel=6, mtime=0)).decode("ascii"),
                "initrd": base64.b64encode(bins["initrd"]).decode("ascii"),
            }
            for key, placeholder in PAYLOAD_PLACEHOLDERS.items():
                tpl = tpl.replace(placeholder, encoded[key], 1)
            return tpl.encode("utf-8")

        raise FileNotFoundError("No IsoVM payload source found.")


def _script_dir() -> Path:
    return Path(__file__).resolve().parent


def _repo_root_candidates() -> List[Path]:
    sd = _script_dir()
    return [sd, sd.parent, Path.cwd()]


def _find_repo_template() -> Optional[Path]:
    for root in _repo_root_candidates():
        candidate = root / "web" / "isovm-template.html"
        if candidate.is_file():
            return candidate
    return None


def _has_embedded_payloads() -> bool:
    return bool(
        EMBEDDED_WASM_GZ_B64
        and EMBEDDED_FW_GZ_B64
        and EMBEDDED_KERNEL_GZ_B64
        and EMBEDDED_INITRD_B64
    )


def discover_payloads(
    html_arg: Optional[str] = None,
    wasm_arg: Optional[str] = None,
    images_dir_arg: Optional[str] = None,
) -> Optional[PayloadBundle]:
    """Locate IsoVM payloads using explicit overrides or priority order (a) -> (b) -> (c)."""
    # Explicit CLI overrides first
    if html_arg:
        hp = Path(html_arg).expanduser().resolve()
        if not hp.is_file():
            raise FileNotFoundError(f"HTML bundle not found: {hp}")
        return PayloadBundle("html", f"HTML bundle ({hp})", html_path=hp)

    if wasm_arg or images_dir_arg:
        wasm_p = Path(wasm_arg).expanduser().resolve() if wasm_arg else None
        img_d = Path(images_dir_arg).expanduser().resolve() if images_dir_arg else None
        if wasm_p is None:
            for root in _repo_root_candidates():
                c = root / "target" / "wasm32-unknown-unknown" / "release" / "isovm_wasm.wasm"
                if c.is_file():
                    wasm_p = c
                    break
        if img_d is None:
            for root in _repo_root_candidates():
                c = root / "images"
                if c.is_dir():
                    img_d = c
                    break
        return PayloadBundle(
            "loose",
            f"Loose files (wasm={wasm_p}, images={img_d})",
            wasm_path=wasm_p,
            images_dir=img_d,
        )

    # Priority (a): Embedded constants directly inside isovm.py (dist/isovm-standalone.py)
    if _has_embedded_payloads():
        return PayloadBundle(
            "embedded",
            f"Embedded standalone payloads ({Path(__file__).name})",
            b64_payloads={
                "wasm": EMBEDDED_WASM_GZ_B64,
                "fw": EMBEDDED_FW_GZ_B64,
                "kernel": EMBEDDED_KERNEL_GZ_B64,
                "initrd": EMBEDDED_INITRD_B64,
            },
            html_template_gz_b64=EMBEDDED_HTML_TEMPLATE_GZ_B64,
        )

    # Priority (b): Adjacent isovm.html (same dir as isovm.py, or portable/isovm.html, or cwd)
    sd = _script_dir()
    html_candidates = [
        sd / "isovm.html",
        sd / "portable" / "isovm.html",
        sd.parent / "portable" / "isovm.html",
        Path.cwd() / "isovm.html",
        Path.cwd() / "portable" / "isovm.html",
        sd.parent / "dist" / "isovm-web.html",
    ]
    seen = set()
    for cand in html_candidates:
        resolved = cand.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.is_file():
            return PayloadBundle("html", f"Adjacent HTML ({resolved})", html_path=resolved)

    # Priority (c): Loose repo files (target/wasm32-unknown-unknown/release/isovm_wasm.wasm + images/)
    for root in _repo_root_candidates():
        wasm_p = root / "target" / "wasm32-unknown-unknown" / "release" / "isovm_wasm.wasm"
        img_d = root / "images"
        if wasm_p.is_file() and img_d.is_dir():
            return PayloadBundle(
                "loose",
                f"Loose repo files ({wasm_p} + {img_d})",
                wasm_path=wasm_p,
                images_dir=img_d,
            )

    return None


# ---------------------------------------------------------------------------
# Engine probing
# ---------------------------------------------------------------------------
def probe_wasmtime() -> Tuple[bool, str]:
    if importlib.util.find_spec("wasmtime") is None:
        return False, "not installed (optional: pip install wasmtime)"
    try:
        import wasmtime  # type: ignore

        ver = getattr(wasmtime, "__version__", "installed")
        return True, f"installed ({ver})"
    except Exception as exc:
        return False, f"import error ({exc})"


def probe_tkinter() -> Tuple[bool, str]:
    if importlib.util.find_spec("tkinter") is None:
        return False, "not installed (Linux: apt/dnf install python3-tk)"
    try:
        import tkinter as tk  # type: ignore

        ver = getattr(tk, "TkVersion", "available")
        return True, f"installed (Tk {ver})"
    except Exception as exc:
        return False, f"import error ({exc})"


# ---------------------------------------------------------------------------
# x86_64 QEMU Bridge, Multi-OS Profiles & WebSocket-to-VNC Proxy (0 pip deps)
# ---------------------------------------------------------------------------
def _portable_qemu_dirs(data_dir: Path) -> List[Path]:
    dirs: List[Path] = []
    sd = _script_dir()
    for base in (sd, sd.parent, data_dir):
        dirs.append(base / "qemu" / "bin")
        dirs.append(base / "qemu")
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            base = Path(local_app) / "IsoVM" / "qemu"
            dirs.extend([base / "bin", base])
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            up = Path(user_profile)
            dirs.extend([
                up / "scoop" / "apps" / "qemu" / "current",
                up / "scoop" / "shims",
            ])
        dirs.extend([
            Path(r"C:\Program Files\qemu"),
            Path(r"C:\Program Files (x86)\qemu"),
        ])
    else:
        home_base = Path.home() / ".local" / "share" / "isovm" / "qemu"
        dirs.extend([home_base / "bin", home_base / "usr" / "bin", home_base])
    return dirs


def find_x86_tool(base_name: str, data_dir: Path) -> Optional[Path]:
    exe_name = f"{base_name}.exe" if os.name == "nt" and not base_name.endswith(".exe") else base_name
    for d in _portable_qemu_dirs(data_dir):
        cand = d / exe_name
        if cand.is_file():
            return cand
        if os.name == "nt" and exe_name != base_name:
            plain = d / base_name
            if plain.is_file():
                return plain
    found = shutil.which(exe_name) or shutil.which(base_name)
    return Path(found) if found else None


def _find_sibling_ovmf_vars(code_path: Path, primary_vars: Optional[Path]) -> Optional[Path]:
    if primary_vars is not None and primary_vars.is_file():
        return primary_vars
    parent = code_path.parent
    name = code_path.name
    lower = name.lower()
    sibling_names: List[str] = []
    if "edk2-x86_64" in lower:
        sibling_names.extend(["edk2-i386-vars.fd", "edk2-x86_64-vars.fd"])
    if "4m" in lower:
        sibling_names.extend(["OVMF_VARS_4M.fd", "OVMF_VARS.4m.fd"])
    if "CODE" in name:
        sibling_names.append(name.replace("CODE", "VARS"))
    sibling_names.extend(["OVMF_VARS.fd", "OVMF_VARS_4M.fd", "edk2-i386-vars.fd", "edk2-x86_64-vars.fd"])
    for cand_name in sibling_names:
        cand = parent / cand_name
        if cand.is_file() and cand != code_path:
            return cand
    return None


def find_ovmf_pair(qemu_bin: Optional[Path], data_dir: Path) -> Tuple[Optional[Path], Optional[Path]]:
    candidates: List[Tuple[Path, Optional[Path]]] = []
    if qemu_bin is not None:
        qdir = qemu_bin.parent
        candidates.extend([
            (qdir / "share" / "edk2-x86_64-code.fd", qdir / "share" / "edk2-i386-vars.fd"),
            (qdir / "share" / "qemu" / "edk2-x86_64-code.fd", qdir / "share" / "qemu" / "edk2-i386-vars.fd"),
            (qdir / "OVMF_CODE_4M.fd", qdir / "OVMF_VARS_4M.fd"),
            (qdir / "OVMF_CODE.fd", qdir / "OVMF_VARS.fd"),
        ])
    for d in _portable_qemu_dirs(data_dir):
        candidates.extend([
            (d / "share" / "edk2-x86_64-code.fd", d / "share" / "edk2-i386-vars.fd"),
            (d / "ovmf" / "OVMF_CODE_4M.fd", d / "ovmf" / "OVMF_VARS_4M.fd"),
            (d / "ovmf" / "OVMF_CODE.fd", d / "ovmf" / "OVMF_VARS.fd"),
            (d / "OVMF_CODE_4M.fd", d / "OVMF_VARS_4M.fd"),
            (d / "OVMF_CODE.fd", d / "OVMF_VARS.fd"),
        ])
    if os.name != "nt":
        candidates.extend([
            (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
            (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
            (Path("/usr/share/edk2/ovmf/OVMF_CODE.fd"), Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")),
            (Path("/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd"), Path("/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd")),
            (Path("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd"), Path("/usr/share/edk2-ovmf/x64/OVMF_VARS.fd")),
            (Path("/usr/share/qemu/edk2-x86_64-code.fd"), Path("/usr/share/qemu/edk2-i386-vars.fd")),
            (Path("/usr/share/qemu/OVMF.fd"), None),
        ])
    else:
        candidates.extend([
            (
                Path(r"C:\Program Files\qemu\share\edk2-x86_64-code.fd"),
                Path(r"C:\Program Files\qemu\share\edk2-i386-vars.fd"),
            ),
            (
                Path(r"C:\Program Files (x86)\qemu\share\edk2-x86_64-code.fd"),
                Path(r"C:\Program Files (x86)\qemu\share\edk2-i386-vars.fd"),
            ),
        ])
    for code, vars_p in candidates:
        if code.is_file():
            valid_vars = _find_sibling_ovmf_vars(code, vars_p)
            return code, valid_vars
    return None, None


def is_kvm_available() -> bool:
    if sys.platform.startswith("linux"):
        try:
            with open("/dev/kvm", "r+b", buffering=0):
                return True
        except OSError:
            return False
    return False


def probe_x86_capabilities(data_dir: Path) -> Dict[str, object]:
    qemu_bin = find_x86_tool("qemu-system-x86_64", data_dir)
    qemu_img = find_x86_tool("qemu-img", data_dir)
    swtpm = find_x86_tool("swtpm", data_dir)
    ovmf_code, ovmf_vars = find_ovmf_pair(qemu_bin, data_dir)
    kvm_ok = is_kvm_available()
    mem_info = detect_host_memory_info()
    qemu_32bit = is_pe_32bit(qemu_bin) if os.name == "nt" else False
    max_safe_ram = compute_max_safe_x86_ram_mb(mem_info, qemu_is_32bit=qemu_32bit)

    if sys.platform.startswith("linux"):
        accel = "kvm" if kvm_ok else "tcg"
    elif os.name == "nt":
        accel = "whpx" if Path(r"C:\Windows\System32\WinHvPlatform.dll").is_file() else "tcg"
    elif sys.platform == "darwin":
        accel = "hvf"
    else:
        accel = "tcg"

    return {
        "available": qemu_bin is not None,
        "qemu_x86_64": str(qemu_bin) if qemu_bin else None,
        "qemu_img": str(qemu_img) if qemu_img else None,
        "swtpm": str(swtpm) if swtpm else None,
        "ovmf_code": str(ovmf_code) if ovmf_code else None,
        "ovmf_vars": str(ovmf_vars) if ovmf_vars else None,
        "kvm_available": kvm_ok,
        "recommended_accel": accel,
        "qemu_is_32bit": qemu_32bit,
        "host_ram_mb": mem_info.get("total_mb"),
        "host_avail_ram_mb": mem_info.get("avail_phys_mb"),
        "host_avail_commit_mb": mem_info.get("avail_commit_mb"),
        "max_safe_ram_mb": max_safe_ram,
    }


def detect_disk_format(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            magic = fh.read(8)
        if len(magic) >= 4 and magic[:4] == b"QFI\xfb":
            return "qcow2"
        if len(magic) >= 8 and magic[:8] == b"vhdxfile":
            return "vhdx"
        if len(magic) >= 4 and magic[:4] == b"KDMV":
            return "vmdk"
    except OSError:
        pass
    ext = path.suffix.lower()
    if ext == ".qcow2":
        return "qcow2"
    if ext == ".vhdx":
        return "vhdx"
    if ext == ".vmdk":
        return "vmdk"
    return "raw"


def _alloc_free_tcp_port(start: int = 0, end: int = 0) -> int:
    if start > 0 and end >= start:
        for port in range(start, end + 1):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
            finally:
                s.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def default_os_profiles(data_dir: Path) -> Dict[str, Dict[str, object]]:
    profiles_root = data_dir / "profiles"
    wasm_ram_mb = default_wasm_ram_mb()
    # Cap automatic x86_64 defaults to 4096 MiB (and safe host headroom) so Windows commit limits
    # are not exceeded out of the box on 8-16 GiB machines.
    safe_cap = compute_max_safe_x86_ram_mb()
    ubuntu_cap = min(4096, safe_cap) if safe_cap is not None else 4096
    windows_cap = min(4096, safe_cap) if safe_cap is not None else 4096
    ubuntu_ram_mb = default_host_half_ram_mb(min_mb=512, max_mb=max(512, ubuntu_cap), fallback_mb=2048)
    windows_ram_mb = default_host_half_ram_mb(min_mb=1024, max_mb=max(1024, windows_cap), fallback_mb=4096)
    return {
        "alpine": {
            "id": "alpine",
            "name": "Alpine Linux (RV64)",
            "engine": "wasm-rv64",
            "guest_os": "linux",
            "preset": "alpine-rv64",
            "ram_mb": wasm_ram_mb,
            "cpus": 1,
            "disk_gb": 16,
            "disk_path": str(data_dir / "disk.isodisk"),
            "iso_path": "",
            "drivers_iso_path": "",
            "firmware": "opensbi",
            "disk_bus": "virtio",
            "nic_model": "virtio",
            "tpm_enabled": False,
            "net_enabled": False,
            "accel": "wasm",
            "boot_order": "auto",
        },
        "ubuntu": {
            "id": "ubuntu",
            "name": "Ubuntu (x86_64)",
            "engine": "qemu-x86_64",
            "guest_os": "linux",
            "preset": "ubuntu",
            "ram_mb": ubuntu_ram_mb,
            "cpus": 2,
            "disk_gb": 32,
            "disk_path": str(profiles_root / "ubuntu" / "disk.qcow2"),
            "iso_path": "",
            "drivers_iso_path": "",
            "firmware": "uefi",
            "disk_bus": "virtio",
            "nic_model": "virtio",
            "tpm_enabled": False,
            "net_enabled": True,
            "accel": "auto",
            "boot_order": "auto",
            "audio_mode": "browser",
            "vga_model": "virtio",
        },
        "windows": {
            "id": "windows",
            "name": "Windows (x86_64)",
            "engine": "qemu-x86_64",
            "guest_os": "windows",
            "preset": "win11",
            "ram_mb": windows_ram_mb,
            "cpus": 4,
            "disk_gb": 64,
            "disk_path": str(profiles_root / "windows" / "disk.qcow2"),
            "iso_path": "",
            "drivers_iso_path": "",
            "firmware": "uefi",
            "disk_bus": "sata",
            "nic_model": "e1000e",
            "tpm_enabled": True,
            "net_enabled": True,
            "accel": "auto",
            "boot_order": "auto",
            "audio_mode": "browser",
            "vga_model": "std",
        },
    }


def scan_local_media(data_dir: Path) -> List[Dict[str, object]]:
    """Discover local .iso and x86 disk images in common user/project directories."""
    allowed_exts = {".iso", ".qcow2", ".img", ".raw", ".vmdk", ".vhdx"}
    search_roots = [
        data_dir / "isos",
        data_dir / "profiles",
        Path.home() / "Downloads",
        Path.home() / "ISOs",
        Path.home() / "isos",
    ]
    for root in _repo_root_candidates():
        search_roots.append(root / "images")
        search_roots.append(root / "vms")

    results: List[Dict[str, object]] = []
    seen: set = set()

    def _visit(directory: Path, depth: int) -> None:
        if depth > 2 or not directory.is_dir():
            return
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            try:
                if entry.is_dir() and not entry.is_symlink():
                    if depth < 2 and not entry.name.startswith("."):
                        _visit(entry, depth + 1)
                elif entry.is_file():
                    ext = entry.suffix.lower()
                    if ext not in allowed_exts:
                        continue
                    resolved = str(entry.resolve())
                    if resolved in seen:
                        continue
                    seen.add(resolved)
                    st = entry.stat()
                    results.append({
                        "name": entry.name,
                        "path": resolved,
                        "size": st.st_size,
                        "kind": "iso" if ext == ".iso" else "disk",
                    })
                    if len(results) >= 120:
                        return
            except OSError:
                continue

    for base in search_roots:
        _visit(base, 0)
        if len(results) >= 120:
            break

    return results


class QemuX86Manager:
    """Manages an x86_64 QEMU guest (Ubuntu, Windows 10/11, ReactOS) with VNC + HMP + Serial + Internet."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.lock = threading.RLock()
        self.proc: Optional[subprocess.Popen] = None
        self.swtpm_proc: Optional[subprocess.Popen] = None
        self.tpm_sock_path: Optional[Path] = None
        self.active_profile_id: Optional[str] = None
        self.active_profile: Optional[Dict[str, object]] = None
        self.vnc_port: Optional[int] = None
        self.monitor_port: Optional[int] = None
        self.serial_port: Optional[int] = None
        self.started_at: float = 0.0
        self.paused: bool = False
        self.net_enabled: bool = True
        self.accel_used: str = "tcg"
        self.audio_mode_used: str = "browser"
        self.vga_model_used: str = "std"
        self.ram_mb_used: int = 0
        self.ram_adjusted_from_mb: Optional[int] = None
        self.last_error: str = ""
        self._serial_sock: Optional[socket.socket] = None
        self._log_buf = bytearray()
        self._log_lock = threading.Lock()
        self._stop_threads = threading.Event()
        self._reader_threads: List[threading.Thread] = []

    def _append_log(self, data: bytes) -> None:
        if not data:
            return
        with self._log_lock:
            self._log_buf.extend(data)
            if len(self._log_buf) > 512 * 1024:
                del self._log_buf[: len(self._log_buf) - 512 * 1024]

    def append_log_line(self, text: str) -> None:
        self._append_log((text + "\r\n").encode("utf-8", errors="replace"))

    def read_console(self, offset: int = 0) -> Tuple[str, int]:
        with self._log_lock:
            total = len(self._log_buf)
            if offset < 0 or offset > total:
                offset = 0
            chunk = bytes(self._log_buf[offset:total])
            return chunk.decode("utf-8", errors="replace"), total

    def write_console(self, data: bytes) -> bool:
        with self.lock:
            sock = self._serial_sock
        if sock is None or not data:
            return False
        try:
            sock.sendall(data)
            return True
        except OSError:
            return False

    def is_running(self) -> bool:
        with self.lock:
            if self.proc is None:
                return False
            if self.proc.poll() is not None:
                rc = self.proc.returncode
                self.proc = None
                self._cleanup_helpers()
                self.append_log_line(f"[IsoVM x86_64] QEMU prosessi päättyi (exit code {rc}).")
                return False
            return True

    def status_dict(self) -> Dict[str, object]:
        with self.lock:
            running = self.is_running()
            disk_bytes = 0
            disk_path_str = ""
            iso_path_str = ""
            if self.active_profile:
                disk_path_str = str(self.active_profile.get("disk_path") or "")
                iso_path_str = str(self.active_profile.get("iso_path") or "")
                if disk_path_str:
                    dp = Path(disk_path_str)
                    if dp.is_file():
                        disk_bytes = dp.stat().st_size
            return {
                "running": running,
                "profile_id": self.active_profile_id if running else None,
                "paused": self.paused if running else False,
                "net_enabled": self.net_enabled,
                "vnc_ready": bool(running and self.vnc_port is not None),
                "vnc_port": self.vnc_port if running else None,
                "accel": self.accel_used if running else None,
                "audio_mode": self.audio_mode_used if running else None,
                "vga_model": self.vga_model_used if running else None,
                "ram_mb": self.ram_mb_used if running else None,
                "ram_adjusted_from_mb": self.ram_adjusted_from_mb if running else None,
                "pid": self.proc.pid if (running and self.proc) else None,
                "uptime_sec": round(time.time() - self.started_at, 1) if running else 0.0,
                "disk_path": disk_path_str,
                "disk_bytes": disk_bytes,
                "iso_path": iso_path_str,
                "last_error": self.last_error,
            }

    def ensure_disk(self, disk_path: Path, disk_gb: int, qemu_img: Optional[Path]) -> str:
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        if disk_path.is_file() and disk_path.stat().st_size > 0:
            return detect_disk_format(disk_path)

        size_gb = max(1, int(disk_gb))
        prefer_qcow2 = disk_path.suffix.lower() == ".qcow2" or disk_path.suffix == ""
        if prefer_qcow2 and qemu_img is not None:
            res = subprocess.run(
                [str(qemu_img), "create", "-f", "qcow2", str(disk_path), f"{size_gb}G"],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0:
                self.append_log_line(f"[IsoVM x86_64] Luotiin QCOW2-levy ({size_gb} GiB): {disk_path}")
                return "qcow2"
            self.append_log_line(
                f"[IsoVM x86_64] qemu-img varoitus ({res.stderr.strip()}), luodaan sparse raw -levy."
            )

        with disk_path.open("wb") as fh:
            fh.truncate(size_gb * 1024 * 1024 * 1024)
        self.append_log_line(f"[IsoVM x86_64] Luotiin sparse raw -levy ({size_gb} GiB): {disk_path}")
        return "raw"

    def _start_swtpm(self, profile_dir: Path, swtpm_bin: Path) -> Optional[Path]:
        if os.name == "nt":
            return None
        tpm_dir = profile_dir / "tpm"
        tpm_dir.mkdir(parents=True, exist_ok=True)
        sock_path = tpm_dir / "swtpm-sock"
        try:
            sock_path.unlink()
        except OSError:
            pass
        proc = subprocess.Popen(
            [
                str(swtpm_bin),
                "socket",
                "--tpmstate",
                f"dir={tpm_dir}",
                "--ctrl",
                f"type=unixio,path={sock_path}",
                "--tpm2",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 2.0
        while not sock_path.exists():
            if proc.poll() is not None:
                err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                self.append_log_line(f"[IsoVM x86_64] swtpm käynnistys epäonnistui: {err.strip()}")
                return None
            if time.monotonic() >= deadline:
                proc.terminate()
                self.append_log_line("[IsoVM x86_64] swtpm aikakatkaisu — jatketaan ilman TPM 2.0:aa.")
                return None
            time.sleep(0.03)
        self.swtpm_proc = proc
        self.tpm_sock_path = sock_path
        return sock_path

    def _cleanup_helpers(self) -> None:
        self._stop_threads.set()
        if self._serial_sock is not None:
            try:
                self._serial_sock.close()
            except OSError:
                pass
            self._serial_sock = None
        if self.swtpm_proc is not None:
            try:
                self.swtpm_proc.terminate()
                self.swtpm_proc.wait(timeout=2.0)
            except Exception:
                try:
                    self.swtpm_proc.kill()
                except Exception:
                    pass
            self.swtpm_proc = None
        if self.tpm_sock_path is not None:
            try:
                self.tpm_sock_path.unlink()
            except OSError:
                pass
            self.tpm_sock_path = None
        self.vnc_port = None
        self.monitor_port = None
        self.serial_port = None
        self.paused = False

    def stop(self) -> None:
        with self.lock:
            proc = self.proc
            self.proc = None
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=4.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=2.0)
                except Exception:
                    pass
            self._cleanup_helpers()
            self.active_profile_id = None

    def send_hmp(self, cmd: str, timeout: float = 4.0) -> Tuple[bool, str]:
        with self.lock:
            if not self.is_running() or self.monitor_port is None:
                return False, "x86_64 VM ei ole käynnissä."
            port = self.monitor_port
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
                s.settimeout(0.4)
                # Drain initial QEMU monitor banner
                try:
                    s.recv(4096)
                except socket.timeout:
                    pass
                s.sendall((cmd.strip() + "\n").encode("utf-8"))
                chunks: List[bytes] = []
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    try:
                        data = s.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                        if b"(qemu) " in data:
                            break
                    except socket.timeout:
                        if chunks:
                            break
                out = b"".join(chunks).decode("utf-8", errors="replace")
                return True, out.strip()
        except OSError as exc:
            return False, f"QEMU monitor -virhe: {exc}"

    def start(self, profile: Dict[str, object]) -> Dict[str, object]:
        with self.lock:
            self.stop()
            self.last_error = ""
            with self._log_lock:
                self._log_buf.clear()

            caps = probe_x86_capabilities(self.data_dir)
            qemu_bin_str = caps.get("qemu_x86_64")
            if not qemu_bin_str:
                msg = (
                    "qemu-system-x86_64 ei löytynyt. Asenna se ilman sudoa tai pakettienhallinnalla:\n"
                    "  Linux  : ./scripts/setup-x86.sh --install-apt  (tai --portable)\n"
                    "  Windows: ./scripts/setup-x86.ps1  (tai: scoop install qemu)"
                )
                self.last_error = msg
                raise RuntimeError(msg)

            qemu_bin = Path(str(qemu_bin_str))
            qemu_img = Path(str(caps["qemu_img"])) if caps.get("qemu_img") else None
            swtpm_bin = Path(str(caps["swtpm"])) if caps.get("swtpm") else None
            ovmf_code = Path(str(caps["ovmf_code"])) if caps.get("ovmf_code") else None
            ovmf_vars_tpl = Path(str(caps["ovmf_vars"])) if caps.get("ovmf_vars") else None

            profile_id = str(profile.get("id") or "x86")
            profile_dir = self.data_dir / "profiles" / profile_id
            profile_dir.mkdir(parents=True, exist_ok=True)

            disk_path = Path(
                str(profile.get("disk_path") or (profile_dir / "disk.qcow2"))
            ).expanduser()
            disk_gb = max(1, int(profile.get("disk_gb") or 32))
            disk_fmt = self.ensure_disk(disk_path, disk_gb, qemu_img)

            iso_raw = str(profile.get("iso_path") or "").strip()
            iso_path = Path(iso_raw).expanduser() if iso_raw else None
            if iso_path is not None and not iso_path.is_file():
                msg = f"ISO-tiedostoa ei löytynyt: {iso_path}"
                self.last_error = msg
                raise FileNotFoundError(msg)

            drv_raw = str(profile.get("drivers_iso_path") or "").strip()
            drv_path = Path(drv_raw).expanduser() if drv_raw else None
            if drv_path is not None and not drv_path.is_file():
                msg = f"Ajuri-ISO-tiedostoa ei löytynyt: {drv_path}"
                self.last_error = msg
                raise FileNotFoundError(msg)

            is_windows = str(profile.get("guest_os") or "linux").lower() == "windows"
            requested_ram_mb = max(256, int(profile.get("ram_mb") or (4096 if is_windows else 2048)))
            ram_mb = requested_ram_mb
            ram_adjusted_from_mb: Optional[int] = None
            cpus = max(1, min(32, int(profile.get("cpus") or 2)))
            firmware = str(profile.get("firmware") or "uefi").lower()
            disk_bus = str(profile.get("disk_bus") or ("sata" if is_windows else "virtio")).lower()
            nic_model = str(profile.get("nic_model") or ("e1000e" if is_windows else "virtio")).lower()
            tpm_req = bool(profile.get("tpm_enabled", False))
            net_enabled = bool(profile.get("net_enabled", True))
            boot_order = str(profile.get("boot_order") or "auto").lower()
            accel_req = str(profile.get("accel") or "auto").lower()

            qemu_32bit = bool(caps.get("qemu_is_32bit"))
            max_safe_ram = caps.get("max_safe_ram_mb")
            avail_commit_mb = caps.get("host_avail_commit_mb")

            if qemu_32bit and ram_mb > 1536:
                ram_adjusted_from_mb = requested_ram_mb
                ram_mb = 1536
                self.append_log_line(
                    f"[IsoVM x86_64] Varoitus: 32-bittinen QEMU havaittu — rajataan RAM "
                    f"{requested_ram_mb} MiB -> {ram_mb} MiB."
                )
            elif (
                isinstance(avail_commit_mb, int)
                and avail_commit_mb > 0
                and ram_mb > max(512, avail_commit_mb - 256)
            ):
                clamped = max_safe_ram if isinstance(max_safe_ram, int) else max(512, ((avail_commit_mb - 512) // 256) * 256)
                clamped = max(512, min(ram_mb, clamped))
                if clamped < ram_mb:
                    ram_adjusted_from_mb = requested_ram_mb
                    ram_mb = clamped
                    self.append_log_line(
                        f"[IsoVM x86_64] Varoitus: Isäntäkoneen vapaa commit-muisti (~{avail_commit_mb} MiB) "
                        f"ei riitä {requested_ram_mb} MiB RAM-muistille — pienennetään automaattisesti {ram_mb} MiB:iin."
                    )

            rec_accel = str(caps.get("recommended_accel") or "tcg")
            effective_accel = rec_accel if accel_req == "auto" else accel_req

            audio_mode = str(profile.get("audio_mode") or "browser").lower()
            if audio_mode not in ("browser", "host", "off"):
                audio_mode = "browser"
            vga_model = str(profile.get("vga_model") or ("std" if is_windows else "virtio")).lower()
            if vga_model not in ("std", "virtio", "qxl"):
                vga_model = "std"

            # Prepare persistent OVMF_VARS once before launch attempts
            fw_pflash_args: List[str] = []
            if firmware == "uefi" and ovmf_code is not None:
                if ovmf_vars_tpl is not None:
                    vars_qcow2 = profile_dir / "OVMF_VARS.qcow2"
                    vars_raw = profile_dir / "OVMF_VARS.fd"
                    vars_fmt = "raw"
                    vars_path = vars_raw
                    if vars_qcow2.is_file():
                        vars_fmt = "qcow2"
                        vars_path = vars_qcow2
                    elif qemu_img is not None and not vars_raw.is_file():
                        conv = subprocess.run(
                            [str(qemu_img), "convert", "-f", "raw", "-O", "qcow2", str(ovmf_vars_tpl), str(vars_qcow2)],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        if conv.returncode == 0 and vars_qcow2.is_file():
                            vars_fmt = "qcow2"
                            vars_path = vars_qcow2
                    if vars_fmt == "raw" and not vars_raw.is_file():
                        shutil.copyfile(ovmf_vars_tpl, vars_raw)
                    fw_pflash_args = [
                        "-drive",
                        f"if=pflash,format=raw,readonly=on,file={_escape_qemu_opt(ovmf_code)}",
                        "-drive",
                        f"if=pflash,format={vars_fmt},file={_escape_qemu_opt(vars_path)}",
                    ]
                else:
                    # Modern split EDK2/OVMF code images (e.g. edk2-x86_64-code.fd, 3.6 MiB)
                    # MUST be loaded via pflash, NOT `-bios` (which fails with "could not load PC BIOS").
                    fw_pflash_args = [
                        "-drive",
                        f"if=pflash,format=raw,readonly=on,file={_escape_qemu_opt(ovmf_code)}",
                    ]
                    self.append_log_line(
                        "[IsoVM x86_64] Huom: OVMF_VARS-pohjaa ei löytynyt — käynnistetään UEFI readonly-pflash-tilassa."
                    )
            elif firmware == "uefi":
                self.append_log_line(
                    "[IsoVM x86_64] Varoitus: OVMF UEFI -firmwarea ei löytynyt, käytetään SeaBIOSia."
                )

            # Boot priority indices
            if iso_path is not None:
                if boot_order == "disk":
                    disk_boot_idx, cd_boot_idx = 1, 2
                else:
                    # "auto" or "cd": CD first (Windows ISO prompts "Press any key...", falls through to disk)
                    cd_boot_idx, disk_boot_idx = 1, 2
            else:
                disk_boot_idx, cd_boot_idx = 1, 2

            def _build_args(attempt_ram_mb: int, vnc_disp: int, mon_port: int, ser_port: int, tpm_sock: Optional[Path]) -> List[str]:
                cmd: List[str] = [str(qemu_bin)]

                # 1. Accelerator with safe TCG fallback
                if effective_accel == "kvm":
                    cmd += ["-accel", "kvm", "-accel", "tcg"]
                elif effective_accel == "whpx":
                    cmd += ["-accel", "whpx,kernel-irqchip=off", "-accel", "tcg"]
                elif effective_accel == "hvf":
                    cmd += ["-accel", "hvf", "-accel", "tcg"]
                else:
                    cmd += ["-accel", "tcg"]

                # 2. Machine, RAM, CPU, RTC
                cmd += ["-machine", "q35", "-m", f"{attempt_ram_mb}M"]
                if cpus > 1:
                    cmd += ["-smp", f"{cpus},sockets=1,cores={cpus},threads=1"]

                if is_windows:
                    if effective_accel == "kvm":
                        cmd += [
                            "-cpu",
                            "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer",
                        ]
                    else:
                        cmd += ["-cpu", "max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"]
                    cmd += ["-rtc", "base=localtime,clock=host"]
                else:
                    cmd += ["-cpu", "host" if effective_accel == "kvm" else "max"]
                    cmd += ["-rtc", "base=utc,clock=host"]

                cmd += ["-boot", "menu=on"]

                # 3. Firmware (UEFI OVMF via pflash or default SeaBIOS)
                if fw_pflash_args:
                    cmd += fw_pflash_args

                # 5. Primary virtual disk
                cmd += ["-drive", f"id=disk0,if=none,format={disk_fmt},file={_escape_qemu_opt(disk_path)}"]
                if disk_bus == "virtio":
                    cmd += ["-device", f"virtio-blk-pci,drive=disk0,bootindex={disk_boot_idx}"]
                else:
                    cmd += ["-device", f"ide-hd,drive=disk0,bus=ide.0,bootindex={disk_boot_idx}"]

                # 6. Installation ISO & optional drivers ISO
                if iso_path is not None:
                    cmd += [
                        "-drive",
                        f"id=cd0,if=none,media=cdrom,readonly=on,file={_escape_qemu_opt(iso_path)}",
                        "-device",
                        f"ide-cd,drive=cd0,bus=ide.1,bootindex={cd_boot_idx}",
                    ]
                if drv_path is not None:
                    cmd += [
                        "-drive",
                        f"id=cd1,if=none,media=cdrom,readonly=on,file={_escape_qemu_opt(drv_path)}",
                        "-device",
                        "ide-cd,drive=cd1,bus=ide.2",
                    ]

                # 7. Networking — SLIRP user-mode NAT for real internet (0 admin rights)
                cmd += ["-netdev", "user,id=net0"]
                if nic_model == "virtio":
                    cmd += ["-device", "virtio-net-pci,netdev=net0,id=nic0"]
                else:
                    cmd += ["-device", "e1000e,netdev=net0,id=nic0"]

                # 8. Graphics (VNC loopback) + Audio + USB input
                if vga_model == "virtio":
                    cmd += ["-device", "virtio-vga"]
                elif vga_model == "qxl":
                    cmd += ["-device", "qxl-vga"]
                else:
                    cmd += ["-vga", "std"]

                cmd += [
                    "-device", "qemu-xhci",
                    "-device", "usb-tablet",
                    "-device", "usb-kbd",
                ]

                vnc_target = f"127.0.0.1:{vnc_disp}"
                if audio_mode == "browser":
                    cmd += [
                        "-audiodev", "none,id=snd0",
                        "-device", "ich9-intel-hda",
                        "-device", "hda-duplex,audiodev=snd0",
                    ]
                    vnc_target = f"127.0.0.1:{vnc_disp},audiodev=snd0"
                elif audio_mode == "host":
                    host_drv = detect_host_audio_driver()
                    cmd += [
                        "-audiodev", f"{host_drv},id=snd0",
                        "-device", "ich9-intel-hda",
                        "-device", "hda-duplex,audiodev=snd0",
                    ]

                cmd += [
                    "-vnc", vnc_target,
                    "-monitor", f"tcp:127.0.0.1:{mon_port},server=on,wait=off",
                    "-serial", f"tcp:127.0.0.1:{ser_port},server=on,wait=off",
                ]

                # 9. Optional software TPM 2.0 (for Windows 11)
                if tpm_sock is not None:
                    cmd += [
                        "-chardev", f"socket,id=chrtpm,path={_escape_qemu_opt(tpm_sock)}",
                        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                        "-device", "tpm-tis,tpmdev=tpm0",
                    ]
                return cmd

            if effective_accel not in ("kvm", "whpx", "hvf"):
                effective_accel = "tcg"

            ram_attempts = [ram_mb] + _build_x86_ram_fallback_steps(ram_mb, min_mb=512)
            ram_attempts = ram_attempts[:5]

            proc: Optional[subprocess.Popen] = None
            vnc_port = 0
            mon_port = 0
            ser_port = 0
            vnc_ready = False
            final_ram_mb = ram_mb

            for idx, attempt_ram_mb in enumerate(ram_attempts):
                vnc_port = _alloc_free_tcp_port(5910, 5999)
                vnc_disp = vnc_port - 5900
                mon_port = _alloc_free_tcp_port()
                ser_port = _alloc_free_tcp_port()

                tpm_sock: Optional[Path] = None
                if tpm_req:
                    if swtpm_bin is not None and os.name != "nt":
                        tpm_sock = self._start_swtpm(profile_dir, swtpm_bin)
                    elif idx == 0:
                        self.append_log_line(
                            "[IsoVM x86_64] Varoitus: swtpm (TPM 2.0) ei saatavilla, käynnistetään ilman TPM:ää."
                        )

                args = _build_args(attempt_ram_mb, vnc_disp, mon_port, ser_port, tpm_sock)

                self.append_log_line(
                    f"[IsoVM x86_64] Käynnistetään {profile.get('name', profile_id)} "
                    f"({attempt_ram_mb} MiB RAM · {cpus} vCPU · {effective_accel.upper()} · "
                    f"Internet: {'Päällä (NAT)' if net_enabled else 'Air-gap'})"
                )
                if idx == 0:
                    if iso_path is not None:
                        self.append_log_line(f"[IsoVM x86_64] ISO: {iso_path}")
                    self.append_log_line(f"[IsoVM x86_64] Levy: {disk_path} ({disk_fmt}, {disk_gb} GiB)")

                try:
                    proc = subprocess.Popen(
                        args,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                    )
                except OSError as exc:
                    self._cleanup_helpers()
                    self.last_error = f"QEMU käynnistys epäonnistui: {exc}"
                    raise RuntimeError(self.last_error) from exc

                # Wait for VNC socket or early exit (up to 5s to catch slower Windows VirtualAlloc failures)
                deadline = time.monotonic() + 5.0
                vnc_ready = False
                early_err: Optional[str] = None
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        err_text = ""
                        if proc.stderr is not None:
                            try:
                                err_text = proc.stderr.read().decode("utf-8", errors="replace").strip()
                            except Exception:
                                pass
                        early_err = err_text or f"QEMU pysähtyi heti (exit {proc.returncode})"
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", vnc_port), timeout=0.15):
                            vnc_ready = True
                            break
                    except OSError:
                        time.sleep(0.08)

                # Brief post-VNC liveness check in case QEMU failed right after binding VNC
                if early_err is None and vnc_ready:
                    time.sleep(0.15)
                    if proc.poll() is not None:
                        err_text = ""
                        if proc.stderr is not None:
                            try:
                                err_text = proc.stderr.read().decode("utf-8", errors="replace").strip()
                            except Exception:
                                pass
                        early_err = err_text or f"QEMU pysähtyi heti (exit {proc.returncode})"
                        vnc_ready = False

                if early_err is not None:
                    self._cleanup_helpers()
                    proc = None
                    if _is_qemu_ram_alloc_error(early_err) and idx + 1 < len(ram_attempts):
                        next_ram = ram_attempts[idx + 1]
                        if ram_adjusted_from_mb is None:
                            ram_adjusted_from_mb = requested_ram_mb
                        self.append_log_line(
                            f"[IsoVM x86_64] Varoitus: {attempt_ram_mb} MiB RAM-muistin varaus epäonnistui (pc.ram). "
                            f"Yritetään uudelleen {next_ram} MiB RAM:lla..."
                        )
                        continue
                    if _is_qemu_ram_alloc_error(early_err):
                        early_err = (
                            f"{early_err}\n"
                            "Vinkki: Isäntäkoneen vapaa muisti tai Windowsin sivutustiedosto (Commit Limit) ei riittänyt. "
                            "Pienennä RAM-asetusta (esim. 2 GiB) tai sulje raskaita ohjelmia."
                        )
                    self.last_error = early_err
                    self.append_log_line(f"[IsoVM x86_64 virhe] {self.last_error}")
                    raise RuntimeError(self.last_error)

                final_ram_mb = attempt_ram_mb
                if final_ram_mb != requested_ram_mb and ram_adjusted_from_mb is None:
                    ram_adjusted_from_mb = requested_ram_mb
                break

            assert proc is not None
            self.proc = proc
            self.active_profile_id = profile_id
            self.active_profile = dict(profile)
            self.active_profile["disk_path"] = str(disk_path)
            self.active_profile["ram_mb"] = final_ram_mb
            self.vnc_port = vnc_port
            self.monitor_port = mon_port
            self.serial_port = ser_port
            self.started_at = time.time()
            self.paused = False
            self.net_enabled = net_enabled
            self.accel_used = effective_accel
            self.audio_mode_used = audio_mode
            self.vga_model_used = vga_model
            self.ram_mb_used = final_ram_mb
            self.ram_adjusted_from_mb = ram_adjusted_from_mb
            self._stop_threads.clear()

            # Background stderr reader
            def _stderr_pump(p: subprocess.Popen) -> None:
                if p.stderr is None:
                    return
                try:
                    for raw_line in iter(p.stderr.readline, b""):
                        if not raw_line:
                            break
                        self._append_log(b"[QEMU] " + raw_line.replace(b"\n", b"\r\n"))
                except Exception:
                    pass

            # Background serial TCP reader
            def _serial_pump(port: int) -> None:
                sock: Optional[socket.socket] = None
                for _ in range(30):
                    if self._stop_threads.is_set():
                        return
                    try:
                        sock = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                        sock.settimeout(0.5)
                        break
                    except OSError:
                        time.sleep(0.1)
                if sock is None:
                    return
                with self.lock:
                    self._serial_sock = sock
                try:
                    while not self._stop_threads.is_set():
                        try:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            self._append_log(chunk)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                finally:
                    try:
                        sock.close()
                    except OSError:
                        pass

            t_err = threading.Thread(target=_stderr_pump, args=(proc,), daemon=True)
            t_ser = threading.Thread(target=_serial_pump, args=(ser_port,), daemon=True)
            t_err.start()
            t_ser.start()
            self._reader_threads = [t_err, t_ser]

            # If profile asked for air-gap initially, disable NIC link via HMP
            if not net_enabled:
                self.send_hmp("set_link nic0 off", timeout=2.0)

            if vnc_ready:
                self.append_log_line(f"[IsoVM x86_64] VNC-näyttö valmis (127.0.0.1:{vnc_port}).")
            return self.status_dict()

    def set_network_enabled(self, enabled: bool) -> Tuple[bool, str]:
        with self.lock:
            self.net_enabled = bool(enabled)
            if not self.is_running():
                return True, "updated"
        ok, out = self.send_hmp(f"set_link nic0 {'on' if enabled else 'off'}")
        if ok:
            self.append_log_line(
                f"[IsoVM x86_64] Verkko: {'Internet PÄÄLLÄ (NAT)' if enabled else 'Air-gap (ESTETTY)'}."
            )
        return ok, out

    def set_paused(self, paused: bool) -> Tuple[bool, str]:
        ok, out = self.send_hmp("stop" if paused else "cont")
        if ok:
            with self.lock:
                self.paused = bool(paused)
            self.append_log_line(f"[IsoVM x86_64] {'Tauolla.' if paused else 'Jatkettu.'}")
        return ok, out

    def reset(self) -> Tuple[bool, str]:
        ok, out = self.send_hmp("system_reset")
        if ok:
            with self.lock:
                self.paused = False
            self.append_log_line("[IsoVM x86_64] Järjestelmä resetoitu (F8).")
        return ok, out


def _ws_send_frame(sock: socket.socket, opcode: int, payload: bytes) -> None:
    n = len(payload)
    header = bytearray([0x80 | (opcode & 0x0F)])
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    sock.sendall(bytes(header) + payload)


class _WsFrameParser:
    """Incremental RFC 6455 client-to-server WebSocket frame parser."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.frag_opcode: Optional[int] = None
        self.frag_chunks: List[bytes] = []

    def feed(self, data: bytes) -> List[Tuple[int, bytes]]:
        self.buf.extend(data)
        frames: List[Tuple[int, bytes]] = []
        while True:
            if len(self.buf) < 2:
                break
            b0 = self.buf[0]
            b1 = self.buf[1]
            fin = (b0 & 0x80) != 0
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            length = b1 & 0x7F
            idx = 2
            if length == 126:
                if len(self.buf) < 4:
                    break
                length = struct.unpack("!H", self.buf[2:4])[0]
                idx = 4
            elif length == 127:
                if len(self.buf) < 10:
                    break
                length = struct.unpack("!Q", self.buf[2:10])[0]
                idx = 10
            mask_len = 4 if masked else 0
            total = idx + mask_len + length
            if len(self.buf) < total:
                break
            if masked:
                mask = self.buf[idx : idx + 4]
                raw = self.buf[idx + 4 : total]
                payload = bytes(raw[i] ^ mask[i & 3] for i in range(length))
            else:
                payload = bytes(self.buf[idx:total])
            del self.buf[:total]

            # Control frames (Close=8, Ping=9, Pong=10) are never fragmented
            if opcode >= 8:
                frames.append((opcode, payload))
            elif opcode != 0:
                if fin:
                    frames.append((opcode, payload))
                else:
                    self.frag_opcode = opcode
                    self.frag_chunks = [payload]
            else:
                if self.frag_opcode is not None:
                    self.frag_chunks.append(payload)
                    if fin:
                        frames.append((self.frag_opcode, b"".join(self.frag_chunks)))
                        self.frag_opcode = None
                        self.frag_chunks = []
        return frames


def proxy_websocket_to_vnc(client_sock: socket.socket, vnc_port: int) -> None:
    """Bidirectional RFC 6455 binary WebSocket <-> local QEMU VNC TCP proxy."""
    vnc_sock: Optional[socket.socket] = None
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        try:
            vnc_sock = socket.create_connection(("127.0.0.1", vnc_port), timeout=0.5)
            break
        except OSError:
            time.sleep(0.08)

    if vnc_sock is None:
        try:
            _ws_send_frame(client_sock, 0x8, struct.pack("!H", 1011) + b"VNC unavailable")
        except OSError:
            pass
        return

    try:
        client_sock.setblocking(False)
        vnc_sock.setblocking(False)
        try:
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            vnc_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        parser = _WsFrameParser()
        while True:
            readable, _, errored = select.select(
                [client_sock, vnc_sock], [], [client_sock, vnc_sock], 1.0
            )
            if errored:
                break
            if vnc_sock in readable:
                try:
                    data = vnc_sock.recv(65536)
                except BlockingIOError:
                    data = b""
                except OSError:
                    break
                if not data:
                    break
                client_sock.setblocking(True)
                try:
                    _ws_send_frame(client_sock, 0x2, data)
                finally:
                    client_sock.setblocking(False)
            if client_sock in readable:
                try:
                    ws_raw = client_sock.recv(65536)
                except BlockingIOError:
                    ws_raw = b""
                except OSError:
                    break
                if not ws_raw:
                    break
                for opcode, payload in parser.feed(ws_raw):
                    if opcode == 0x8:  # Close
                        try:
                            client_sock.setblocking(True)
                            _ws_send_frame(client_sock, 0x8, b"")
                        except OSError:
                            pass
                        return
                    elif opcode == 0x9:  # Ping -> Pong
                        client_sock.setblocking(True)
                        try:
                            _ws_send_frame(client_sock, 0xA, payload)
                        finally:
                            client_sock.setblocking(False)
                    elif opcode in (0x1, 0x2) and payload:
                        vnc_sock.setblocking(True)
                        try:
                            vnc_sock.sendall(payload)
                        finally:
                            vnc_sock.setblocking(False)
    except OSError:
        pass
    finally:
        try:
            vnc_sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Mode 1: Local Web Server (`--mode web`, 100% Python stdlib, 0 pip deps)
# ---------------------------------------------------------------------------
class LocalWebState:
    def __init__(
        self,
        html_bytes: bytes,
        data_dir: Path,
        disk_path: Path,
        config_dict: Dict[str, object],
    ) -> None:
        self.html_bytes = html_bytes
        self.data_dir = data_dir
        self.disk_path = disk_path
        self.snapshots_dir = data_dir / "snapshots"
        self.isos_dir = data_dir / "isos"
        self.shared_dir = data_dir / "shared"
        self.profiles_file = data_dir / "profiles.json"
        self.config_dict = config_dict
        self.server_port: int = 0
        self.lock = threading.Lock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.isos_dir.mkdir(parents=True, exist_ok=True)
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        self.profiles: Dict[str, Dict[str, object]] = self._load_profiles()
        self.x86 = QemuX86Manager(data_dir)

    def _load_profiles(self) -> Dict[str, Dict[str, object]]:
        defaults = default_os_profiles(self.data_dir)
        defaults["alpine"]["disk_path"] = str(self.disk_path)
        if self.profiles_file.is_file():
            try:
                saved = json.loads(self.profiles_file.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    for pid, pdata in saved.items():
                        if pid in defaults and isinstance(pdata, dict):
                            merged = dict(defaults[pid])
                            merged.update(pdata)
                            merged["id"] = pid
                            merged["engine"] = defaults[pid]["engine"]
                            defaults[pid] = merged
            except Exception:
                pass
        return defaults

    def save_profiles(self) -> None:
        raw = json.dumps(self.profiles, indent=2).encode("utf-8")
        atomic_write_bytes(self.profiles_file, raw)

    def profiles_with_runtime(self) -> Dict[str, Dict[str, object]]:
        out: Dict[str, Dict[str, object]] = {}
        for pid, prof in self.profiles.items():
            p = dict(prof)
            dp = Path(str(p.get("disk_path") or "")) if p.get("disk_path") else None
            p["disk_exists"] = bool(dp and dp.is_file())
            p["disk_bytes"] = dp.stat().st_size if (dp and dp.is_file()) else 0
            ip = Path(str(p.get("iso_path") or "")) if p.get("iso_path") else None
            p["iso_exists"] = bool(ip and ip.is_file())
            out[pid] = p
        return out

    def update_profile(self, pid: str, updates: Dict[str, object]) -> Dict[str, object]:
        if pid not in self.profiles:
            raise KeyError(f"Unknown OS profile: {pid}")
        allowed = {
            "name", "preset", "ram_mb", "cpus", "disk_gb", "disk_path",
            "iso_path", "drivers_iso_path", "firmware", "disk_bus",
            "nic_model", "tpm_enabled", "net_enabled", "accel", "boot_order",
            "cpu_mode", "audio_mode", "vga_model",
        }
        prof = self.profiles[pid]
        for k, v in updates.items():
            if k in allowed:
                prof[k] = v
        self.save_profiles()
        return self.profiles_with_runtime()[pid]

    def list_snapshots(self) -> List[str]:
        if not self.snapshots_dir.is_dir():
            return []
        names = []
        for entry in sorted(self.snapshots_dir.iterdir()):
            if entry.is_file() and entry.name.endswith(".isosnap"):
                names.append(entry.name)
        return names

    def list_shared_files(self) -> List[Dict[str, object]]:
        if not self.shared_dir.is_dir():
            return []
        items: List[Dict[str, object]] = []
        for entry in sorted(self.shared_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_file() and not entry.name.startswith("."):
                try:
                    st = entry.stat()
                    items.append({
                        "name": entry.name,
                        "size": st.st_size,
                        "mtime": int(st.st_mtime),
                        "url": f"/shared/{urllib.parse.quote(entry.name)}",
                    })
                except OSError:
                    continue
        return items

    def shared_urls(self) -> Dict[str, str]:
        port = self.server_port
        return {
            "guest_url": f"http://10.0.2.2:{port}/shared/" if port else "/shared/",
            "host_url": f"http://127.0.0.1:{port}/shared/" if port else "/shared/",
        }


def make_web_handler(state: LocalWebState):
    class IsoVMRequestHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            # Keep console clean; only log API writes or errors
            if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
                sys.stderr.write(f"[IsoVM HTTP] {self.address_string()} - {fmt % args}\n")

        def _is_loopback(self) -> bool:
            host = self.client_address[0]
            return host in ("127.0.0.1", "::1")

        def _send_json(self, status: int, payload: object) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_file(self, path: Path, download_name: Optional[str] = None) -> None:
            if not path.is_file():
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            size = path.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            if download_name:
                safe_disp = download_name.replace('"', "_")
                self.send_header("Content-Disposition", f'attachment; filename="{safe_disp}"')
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with path.open("rb") as fh:
                shutil.copyfileobj(fh, self.wfile, length=1024 * 1024)

        def _render_shared_html(self) -> bytes:
            import html as html_mod

            with state.lock:
                files = state.list_shared_files()
                urls = state.shared_urls()
            rows = []
            for f in files:
                name_esc = html_mod.escape(str(f["name"]))
                href = html_mod.escape(str(f["url"]))
                sz = html_mod.escape(format_bytes(int(f["size"])))
                rows.append(
                    f'<tr><td><a href="{href}">{name_esc}</a></td>'
                    f'<td style="text-align:right;color:#94a3b8">{sz}</td></tr>'
                )
            table_body = (
                "\n".join(rows)
                if rows
                else '<tr><td colspan="2" style="color:#94a3b8">Ei jaettuja tiedostoja vielä. Pudota tiedostoja Hypermachine-selainikkunaan tai lähetä alta.</td></tr>'
            )
            page = f"""<!DOCTYPE html>
<html lang="fi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hypermachine — Jaetut tiedostot</title>
<style>
body{{margin:0;padding:24px;background:#0a0e17;color:#e6eef9;font-family:system-ui,sans-serif;max-width:760px;margin:0 auto}}
h1{{font-size:20px;margin:0 0 6px}}p{{color:#8fa1bc;font-size:13px}}
.card{{background:#111827;border:1px solid #243046;border-radius:8px;padding:16px;margin:14px 0}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:8px 6px;border-bottom:1px solid #1e293b;font-size:13px}}
a{{color:#38bdf8;text-decoration:none}}a:hover{{text-decoration:underline}}
input[type=file]{{color:#cbd5e1;margin-right:8px}}
button{{background:#0284c7;color:#fff;border:0;border-radius:6px;padding:7px 14px;font-weight:600;cursor:pointer}}
</style></head><body>
<h1>Hypermachine — Live-jakokansio</h1>
<p>Kaksisuuntainen tiedostonsiirto isäntäkoneen ja virtuaalikoneen välillä (ei vaadi ajureita).<br>
Vierasosoite (QEMU NAT): <code>{html_mod.escape(urls["guest_url"])}</code></p>
<div class="card">
<h2 style="font-size:15px;margin:0 0 10px">Lähetä tiedosto isäntäkoneelle</h2>
<form method="POST" action="/shared/upload" enctype="multipart/form-data">
<input type="file" name="file" required>
<button type="submit">Lähetä</button>
</form>
</div>
<div class="card">
<h2 style="font-size:15px;margin:0 0 10px">Jaetut tiedostot ({len(files)})</h2>
<table><thead><tr><th style="text-align:left">Tiedosto</th><th style="text-align:right">Koko</th></tr></thead>
<tbody>{table_body}</tbody></table>
</div>
</body></html>"""
            return page.encode("utf-8")

        def _read_json_body(self, max_bytes: int = 256 * 1024) -> Dict[str, object]:
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return {}
            length = int(raw_len)
            if length < 0 or length > max_bytes:
                raise ValueError("JSON body too large")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object")
            return data

        def _handle_vnc_websocket(self) -> None:
            ws_key = self.headers.get("Sec-WebSocket-Key")
            if not ws_key:
                self._send_json(400, {"ok": False, "error": "missing Sec-WebSocket-Key"})
                return
            status = state.x86.status_dict()
            vnc_port = status.get("vnc_port")
            if not status.get("running") or not isinstance(vnc_port, int):
                self._send_json(409, {"ok": False, "error": "x86_64 VM is not running"})
                return
            accept = base64.b64encode(
                hashlib.sha1((ws_key.strip() + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                "\r\n"
            ).encode("ascii")
            self.connection.sendall(resp)
            self.close_connection = True
            proxy_websocket_to_vnc(self.connection, vnc_port)

        def do_GET(self) -> None:
            if not self._is_loopback():
                self._send_json(403, {"ok": False, "error": "loopback only"})
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path == "/api/x86/vnc" and self.headers.get("Upgrade", "").lower() == "websocket":
                self._handle_vnc_websocket()
                return

            if path in ("/", "/index.html", "/isovm.html"):
                self._send_bytes(200, "text/html; charset=utf-8", state.html_bytes)
                return

            if path in ("/shared", "/shared/"):
                self._send_bytes(200, "text/html; charset=utf-8", self._render_shared_html())
                return

            if path.startswith("/shared/"):
                raw_name = path[len("/shared/") :]
                safe_name = sanitize_shared_filename(raw_name)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid shared filename"})
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid shared path"})
                    return
                with state.lock:
                    self._send_file(target, download_name=safe_name)
                return

            if path == "/api/shared/files":
                with state.lock:
                    files = state.list_shared_files()
                    urls = state.shared_urls()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "files": files,
                        "guest_url": urls["guest_url"],
                        "host_url": urls["host_url"],
                        "shared_dir": str(state.shared_dir),
                    },
                )
                return

            if path == "/api/status":
                with state.lock:
                    disk_exists = state.disk_path.is_file()
                    disk_size = state.disk_path.stat().st_size if disk_exists else 0
                    snaps = state.list_snapshots()
                    profiles = state.profiles_with_runtime()
                    shared_files = state.list_shared_files()
                    shared_urls = state.shared_urls()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "mode": "python-local",
                        "disk_exists": disk_exists,
                        "disk_bytes": disk_size,
                        "disk_path": str(state.disk_path),
                        "snapshots": snaps,
                        "config": state.config_dict,
                        "host_ram_mb": detect_host_ram_mb(),
                        "default_ram_mb": default_host_half_ram_mb(),
                        "default_wasm_ram_mb": default_wasm_ram_mb(),
                        "x86_caps": probe_x86_capabilities(state.data_dir),
                        "profiles": profiles,
                        "active_x86": state.x86.status_dict(),
                        "shared": {
                            "files": shared_files,
                            "guest_url": shared_urls["guest_url"],
                            "host_url": shared_urls["host_url"],
                            "shared_dir": str(state.shared_dir),
                        },
                    },
                )
                return

            if path == "/api/profiles":
                with state.lock:
                    profiles = state.profiles_with_runtime()
                self._send_json(200, {"ok": True, "profiles": profiles})
                return

            if path == "/api/x86/status":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "x86_caps": probe_x86_capabilities(state.data_dir),
                        "active_x86": state.x86.status_dict(),
                    },
                )
                return

            if path == "/api/x86/scan-media":
                media = scan_local_media(state.data_dir)
                self._send_json(200, {"ok": True, "media": media})
                return

            if path == "/api/x86/console":
                try:
                    offset = int(qs.get("offset", ["0"])[0])
                except ValueError:
                    offset = 0
                text, next_offset = state.x86.read_console(offset)
                self._send_json(200, {"ok": True, "text": text, "offset": next_offset})
                return

            if path == "/api/disk":
                with state.lock:
                    if not state.disk_path.is_file():
                        self._send_json(404, {"ok": False, "error": "disk not created yet"})
                        return
                    self._send_file(state.disk_path)
                return

            if path == "/api/snapshots":
                with state.lock:
                    snaps = state.list_snapshots()
                self._send_json(200, snaps)
                return

            if path.startswith("/api/snapshots/"):
                raw_name = path[len("/api/snapshots/") :]
                safe_name = sanitize_snapshot_name(raw_name)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid snapshot name"})
                    return
                target = resolve_inside(state.snapshots_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid snapshot path"})
                    return
                with state.lock:
                    self._send_file(target)
                return

            self._send_json(404, {"ok": False, "error": "unknown endpoint"})

        def do_POST(self) -> None:
            if not self._is_loopback():
                self._send_json(403, {"ok": False, "error": "loopback only"})
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            # Guest browser multipart upload to /shared/upload (bidirectional transfer)
            if path == "/shared/upload":
                raw_len = self.headers.get("Content-Length")
                ctype = self.headers.get("Content-Type", "")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length <= 0 or content_length > 512 * 1024 * 1024:
                    self._send_json(413, {"ok": False, "error": "file too large (max 512 MiB via browser form)"})
                    return
                body = self.rfile.read(content_length)
                parsed_file = parse_multipart_single_file(ctype, body)
                if parsed_file is None:
                    self._send_json(400, {"ok": False, "error": "invalid multipart upload"})
                    return
                orig_name, file_data = parsed_file
                safe_name = sanitize_shared_filename(orig_name) or "upload.bin"
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid filename"})
                    return
                try:
                    with state.lock:
                        atomic_write_bytes(target, file_data)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self.send_response(303)
                self.send_header("Location", "/shared/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # Host Web UI streaming upload to shared transfer folder (Drag & Drop)
            if path == "/api/shared/upload":
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
                    self._send_json(413, {"ok": False, "error": "file too large"})
                    return
                raw_name = qs.get("name", ["shared-file.bin"])[0]
                safe_name = sanitize_shared_filename(raw_name)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid filename"})
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid path"})
                    return
                try:
                    with state.lock:
                        written = atomic_write_stream(target, self.rfile, content_length)
                        files = state.list_shared_files()
                        urls = state.shared_urls()
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "name": safe_name,
                        "bytes": written,
                        "files": files,
                        "guest_url": urls["guest_url"],
                        "host_url": urls["host_url"],
                    },
                )
                return

            if path == "/api/shared/delete":
                try:
                    body = self._read_json_body()
                    safe_name = sanitize_shared_filename(str(body.get("name") or ""))
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid filename"})
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid path"})
                    return
                with state.lock:
                    if target.is_file():
                        target.unlink()
                    files = state.list_shared_files()
                self._send_json(200, {"ok": True, "files": files})
                return

            # Streaming media upload endpoint (supports large ISO/disk files up to 16 GiB)
            if path == "/api/x86/upload-media":
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length <= 0 or content_length > MAX_MEDIA_UPLOAD_BYTES:
                    self._send_json(413, {"ok": False, "error": "invalid media size"})
                    return

                pid = (qs.get("profile", [""])[0] or "").strip()
                kind = (qs.get("kind", ["iso"])[0] or "iso").strip()
                raw_name = qs.get("name", ["media.iso"])[0]
                safe_name = sanitize_snapshot_name(raw_name)
                if not safe_name:
                    safe_name = f"{pid or 'guest'}-{kind}.iso"
                if kind not in ("iso", "drivers_iso", "disk"):
                    self._send_json(400, {"ok": False, "error": "invalid media kind"})
                    return

                if kind == "disk" and pid in state.profiles:
                    target = Path(str(state.profiles[pid]["disk_path"])).expanduser()
                else:
                    target_opt = resolve_inside(state.isos_dir, safe_name)
                    if target_opt is None:
                        self._send_json(400, {"ok": False, "error": "invalid media filename"})
                        return
                    target = target_opt

                try:
                    written = atomic_write_stream(target, self.rfile, content_length)
                    updated_profile = None
                    if pid in state.profiles:
                        field = "iso_path" if kind == "iso" else ("drivers_iso_path" if kind == "drivers_iso" else "disk_path")
                        with state.lock:
                            updated_profile = state.update_profile(pid, {field: str(target)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return

                print(f"[IsoVM] Uploaded {kind} -> {target} ({format_bytes(written)})", flush=True)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "path": str(target),
                        "bytes": written,
                        "profile": updated_profile,
                    },
                )
                return

            # JSON / control endpoints for multi-OS profiles and x86_64 QEMU
            if path.startswith("/api/profiles/"):
                pid = path[len("/api/profiles/") :].strip()
                if not SAFE_PROFILE_ID_RE.match(pid):
                    self._send_json(400, {"ok": False, "error": "invalid profile id"})
                    return
                try:
                    body = self._read_json_body()
                    with state.lock:
                        prof = state.update_profile(pid, body)
                except KeyError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "profile": prof})
                return

            if path == "/api/x86/start":
                try:
                    body = self._read_json_body()
                    pid = str(body.get("profile") or "ubuntu").strip()
                    with state.lock:
                        if pid not in state.profiles:
                            self._send_json(404, {"ok": False, "error": f"Unknown profile: {pid}"})
                            return
                        overrides = {k: v for k, v in body.items() if k != "profile"}
                        if overrides:
                            state.update_profile(pid, overrides)
                        prof = dict(state.profiles[pid])
                    if prof.get("engine") != "qemu-x86_64":
                        self._send_json(400, {"ok": False, "error": f"Profile '{pid}' does not use QEMU x86_64"})
                        return
                    st = state.x86.start(prof)
                    with state.lock:
                        if st.get("ram_adjusted_from_mb") and isinstance(st.get("ram_mb"), int):
                            state.update_profile(pid, {"ram_mb": st["ram_mb"]})
                        profiles = state.profiles_with_runtime()
                    self._send_json(200, {"ok": True, "active_x86": st, "profiles": profiles})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if path == "/api/x86/stop":
                try:
                    body = self._read_json_body()
                except Exception:
                    body = {}
                if body.get("acpi"):
                    ok, out = state.x86.send_hmp("system_powerdown")
                    self._send_json(200 if ok else 500, {"ok": ok, "output": out, "active_x86": state.x86.status_dict()})
                    return
                state.x86.stop()
                self._send_json(200, {"ok": True, "active_x86": state.x86.status_dict()})
                return

            if path == "/api/x86/reset":
                ok, out = state.x86.reset()
                self._send_json(200 if ok else 500, {"ok": ok, "output": out, "active_x86": state.x86.status_dict()})
                return

            if path == "/api/x86/pause":
                try:
                    body = self._read_json_body()
                    paused = bool(body.get("paused", True))
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                ok, out = state.x86.set_paused(paused)
                self._send_json(200 if ok else 500, {"ok": ok, "output": out, "active_x86": state.x86.status_dict()})
                return

            if path == "/api/x86/net":
                try:
                    body = self._read_json_body()
                    enabled = bool(body.get("enabled", True))
                    pid = body.get("profile")
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                ok, out = state.x86.set_network_enabled(enabled)
                if isinstance(pid, str) and pid in state.profiles:
                    with state.lock:
                        state.update_profile(pid, {"net_enabled": enabled})
                self._send_json(200 if ok else 500, {"ok": ok, "output": out, "active_x86": state.x86.status_dict()})
                return

            if path == "/api/x86/sendkey":
                try:
                    body = self._read_json_body()
                    keys = str(body.get("keys") or "ctrl-alt-delete").strip().lower()
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if not SAFE_SENDKEY_RE.match(keys):
                    self._send_json(400, {"ok": False, "error": "invalid key combination"})
                    return
                ok, out = state.x86.send_hmp(f"sendkey {keys}")
                self._send_json(200 if ok else 500, {"ok": ok, "output": out})
                return

            if path == "/api/x86/snapshot/save":
                ok, out = state.x86.send_hmp("savevm snap_latest", timeout=20.0)
                if ok and ("Error" in out or "does not support snapshots" in out):
                    self._send_json(500, {"ok": False, "error": out})
                    return
                self._send_json(200 if ok else 500, {"ok": ok, "output": out})
                return

            if path == "/api/x86/snapshot/load":
                ok, out = state.x86.send_hmp("loadvm snap_latest", timeout=20.0)
                if ok and ("Error" in out or "Could not find" in out or "does not support snapshots" in out):
                    self._send_json(500, {"ok": False, "error": out})
                    return
                self._send_json(200 if ok else 500, {"ok": ok, "output": out})
                return

            if path == "/api/x86/disk/reset":
                try:
                    body = self._read_json_body()
                    pid = str(body.get("profile") or "").strip()
                    with state.lock:
                        if pid not in state.profiles:
                            self._send_json(404, {"ok": False, "error": f"Unknown profile: {pid}"})
                            return
                        prof = dict(state.profiles[pid])
                    if state.x86.active_profile_id == pid:
                        state.x86.stop()
                    dp = Path(str(prof["disk_path"])).expanduser()
                    if dp.is_file():
                        dp.unlink()
                    # Also remove per-profile OVMF_VARS so UEFI NVRAM resets cleanly
                    for vname in ("OVMF_VARS.fd", "OVMF_VARS.qcow2"):
                        vars_p = state.data_dir / "profiles" / pid / vname
                        if vars_p.is_file():
                            vars_p.unlink()
                    with state.lock:
                        profiles = state.profiles_with_runtime()
                    self._send_json(200, {"ok": True, "profiles": profiles})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if path == "/api/x86/console":
                try:
                    body = self._read_json_body()
                    txt = str(body.get("text") or "")
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                ok = state.x86.write_console(txt.encode("utf-8"))
                self._send_json(200, {"ok": ok})
                return

            # Legacy binary endpoints (/api/disk and /api/snapshots/*)
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                self._send_json(411, {"ok": False, "error": "Content-Length required"})
                return
            try:
                content_length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return
            if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
                self._send_json(413, {"ok": False, "error": "payload too large"})
                return

            if path == "/api/disk":
                try:
                    with state.lock:
                        written = atomic_write_stream(state.disk_path, self.rfile, content_length)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                print(
                    f"[IsoVM] Saved disk -> {state.disk_path} ({format_bytes(written)})",
                    flush=True,
                )
                self._send_json(
                    200,
                    {"ok": True, "bytes": written, "disk_path": str(state.disk_path)},
                )
                return

            if path.startswith("/api/snapshots/"):
                raw_name = path[len("/api/snapshots/") :]
                safe_name = sanitize_snapshot_name(raw_name)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid snapshot name"})
                    return
                target = resolve_inside(state.snapshots_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid snapshot path"})
                    return
                try:
                    with state.lock:
                        written = atomic_write_stream(target, self.rfile, content_length)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                print(
                    f"[IsoVM] Saved snapshot -> {target} ({format_bytes(written)})",
                    flush=True,
                )
                self._send_json(
                    200,
                    {"ok": True, "name": safe_name, "bytes": written},
                )
                return

            self._send_json(404, {"ok": False, "error": "unknown endpoint"})

    return IsoVMRequestHandler


def run_web_mode(args: argparse.Namespace, bundle: PayloadBundle) -> int:
    html_bytes = bundle.render_html_bytes()
    data_dir = Path(args.data_dir).expanduser().resolve()
    disk_path = (
        Path(args.disk).expanduser().resolve() if args.disk else (data_dir / "disk.isodisk")
    )
    ram_mb = parse_ram_mb(args.ram, wasm=True)

    state = LocalWebState(
        html_bytes=html_bytes,
        data_dir=data_dir,
        disk_path=disk_path,
        config_dict={
            "ram_mb": ram_mb,
            "disk_gb": args.disk_gb,
            "cpu_mode": args.cpu_mode,
            "width": args.width,
            "height": args.height,
            "fullscreen": bool(getattr(args, "fullscreen", False)),
        },
    )

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), make_web_handler(state))
    actual_port = server.server_address[1]
    state.server_port = actual_port
    url = f"http://127.0.0.1:{actual_port}/"

    x86_caps = probe_x86_capabilities(data_dir)
    print("============================================================")
    print("  IsoVM (Hypermachine) — Multi-OS Web Runner (0 .exe)")
    print("============================================================")
    print(f"  URL (Selain / Browser) : {url}")
    print(f"  Payload source         : {bundle.source_desc}")
    print(f"  OS-profiilit           : Alpine (RV64 Wasm), Ubuntu (x86_64), Windows (x86_64)")
    if x86_caps["available"]:
        print(
            f"  QEMU x86_64            : {x86_caps['qemu_x86_64']} "
            f"(accel: {x86_caps['recommended_accel']}, OVMF: {'OK' if x86_caps['ovmf_code'] else 'BIOS'}, "
            f"TPM2: {'OK' if x86_caps['swtpm'] else '--'})"
        )
    else:
        print("  QEMU x86_64            : ei löytynyt (aja ./scripts/setup-x86.sh --portable Ubuntua/Windowsia varten)")
    print(f"  Data dir / Tallennus   : {data_dir}")
    print(f"  Virtual disk (.isodisk): {disk_path}")
    print(f"  Snapshots (.isosnap)   : {state.snapshots_dir}")
    print("  Lopeta / Quit          : Ctrl+C")
    print("============================================================", flush=True)

    if not args.no_browser:
        def _open_browser() -> None:
            time.sleep(0.25)
            try:
                webbrowser.open(url)
            except Exception as exc:
                sys.stderr.write(f"[IsoVM] Could not open browser automatically: {exc}\n")

        threading.Thread(target=_open_browser, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[IsoVM] Suljetaan paikallinen palvelin ja käynnissä olevat VM:t...")
    finally:
        state.x86.stop()
        server.server_close()
    return 0


# ---------------------------------------------------------------------------
# Wasmtime C-ABI Wrapper (shared by `--mode headless` and `--mode tk`)
# ---------------------------------------------------------------------------
def _to_i32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def _to_u32(val: int) -> int:
    return int(val) & 0xFFFFFFFF


class WasmIsoVM:
    """Thin Python wrapper around `crates/isovm-wasm` C-ABI exports via `wasmtime`."""

    def __init__(self, wasm_bytes: bytes) -> None:
        try:
            import wasmtime  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "Optional package 'wasmtime' is required for --mode headless and --mode tk.\n"
                "  Install it for free:  pip install wasmtime\n"
                "  Or run with ZERO pip packages in your browser:\n"
                "                        python isovm.py --mode web"
            ) from exc

        self._store = wasmtime.Store()
        module = wasmtime.Module(self._store.engine, wasm_bytes)
        instance = wasmtime.Instance(self._store, module, [])
        exports = instance.exports(self._store)

        self._mem = exports["memory"]
        self._fn_alloc = exports["isovm_alloc"]
        self._fn_dealloc = exports["isovm_dealloc"]
        self._fn_last_error_ptr = exports["isovm_last_error_ptr"]
        self._fn_last_error_len = exports["isovm_last_error_len"]
        self._fn_clear_staged = exports["isovm_clear_staged"]
        self._fn_stage_firmware = exports["isovm_stage_firmware"]
        self._fn_stage_kernel = exports["isovm_stage_kernel"]
        self._fn_stage_initrd = exports["isovm_stage_initrd"]
        self._fn_stage_disk = exports["isovm_stage_disk"]
        self._fn_create = exports["isovm_create"]
        self._fn_reset = exports["isovm_reset"]
        self._fn_destroy = exports["isovm_destroy"]
        self._fn_step = exports["isovm_step"]
        self._fn_total_lo = exports["isovm_total_instructions_lo"]
        self._fn_total_hi = exports["isovm_total_instructions_hi"]
        self._fn_set_cpu_mode = exports["isovm_set_cpu_mode"]
        self._fn_set_net = exports["isovm_set_network_enabled"]
        self._fn_is_net = exports["isovm_is_network_enabled"]
        self._fn_serial_write = exports["isovm_serial_write"]
        self._fn_serial_read = exports["isovm_serial_read"]
        self._fn_serial_buf_ptr = exports["isovm_serial_buf_ptr"]
        self._fn_fb_width = exports["isovm_fb_width"]
        self._fn_fb_height = exports["isovm_fb_height"]
        self._fn_fb_generation = exports["isovm_fb_generation"]
        self._fn_fb_poll = exports["isovm_fb_poll"]
        self._fn_fb_ptr = exports["isovm_fb_ptr"]
        self._fn_push_key = exports["isovm_push_key"]
        self._fn_push_mouse_abs = exports["isovm_push_mouse_abs"]
        self._fn_push_mouse_button = exports["isovm_push_mouse_button"]
        self._fn_save_snapshot = exports["isovm_save_snapshot"]
        self._fn_snapshot_buf_ptr = exports["isovm_snapshot_buf_ptr"]
        self._fn_snapshot_buf_len = exports["isovm_snapshot_buf_len"]
        self._fn_load_snapshot = exports["isovm_load_snapshot"]
        self._fn_export_disk = exports["isovm_export_disk"]
        self._fn_disk_buf_ptr = exports["isovm_disk_buf_ptr"]
        self._fn_disk_buf_len = exports["isovm_disk_buf_len"]
        self._fn_import_disk = exports["isovm_import_disk"]
        self._fn_disk_alloc_blocks = exports["isovm_disk_allocated_blocks"]

    def _read_mem(self, ptr: int, length: int) -> bytes:
        if length <= 0:
            return b""
        uptr = _to_u32(ptr)
        ulen = _to_u32(length)
        if hasattr(self._mem, "read"):
            return bytes(self._mem.read(self._store, uptr, uptr + ulen))
        base = ctypes.addressof(self._mem.data_ptr(self._store).contents)
        return ctypes.string_at(base + uptr, ulen)

    def _write_mem(self, ptr: int, data: bytes) -> None:
        if not data:
            return
        uptr = _to_u32(ptr)
        if hasattr(self._mem, "write"):
            self._mem.write(self._store, data, uptr)
            return
        base = ctypes.addressof(self._mem.data_ptr(self._store).contents)
        ctypes.memmove(base + uptr, data, len(data))

    def _with_guest_buf(self, data: bytes, fn) -> int:
        if not data:
            return fn(0, 0)
        ptr = _to_u32(self._fn_alloc(self._store, _to_i32(len(data))))
        if ptr == 0:
            raise MemoryError(f"isovm_alloc({len(data)}) failed")
        try:
            self._write_mem(ptr, data)
            res = fn(_to_i32(ptr), _to_i32(len(data)))
            return 0 if res is None else int(res)
        finally:
            self._fn_dealloc(self._store, _to_i32(ptr), _to_i32(len(data)))

    def last_error(self) -> str:
        n = _to_u32(self._fn_last_error_len(self._store))
        if n == 0:
            return ""
        ptr = _to_u32(self._fn_last_error_ptr(self._store))
        return self._read_mem(ptr, n).decode("utf-8", errors="replace")

    def boot(
        self,
        firmware: bytes,
        kernel: bytes,
        initrd: bytes,
        disk_bytes: Optional[bytes],
        ram_mb: int,
        disk_gb: int,
        width: int,
        height: int,
        cpu_mode: str,
    ) -> None:
        self._fn_clear_staged(self._store)
        self._with_guest_buf(firmware, lambda p, n: self._fn_stage_firmware(self._store, p, n))
        self._with_guest_buf(kernel, lambda p, n: self._fn_stage_kernel(self._store, p, n))
        self._with_guest_buf(initrd, lambda p, n: self._fn_stage_initrd(self._store, p, n))
        if disk_bytes:
            rc = self._with_guest_buf(disk_bytes, lambda p, n: self._fn_stage_disk(self._store, p, n))
            if rc != 0:
                raise RuntimeError(f"Failed to stage .isodisk: {self.last_error()}")

        mode_id = 0 if cpu_mode == "interpreter" else 1
        seed = secrets.randbits(64)
        rc = self._fn_create(
            self._store,
            _to_i32(ram_mb),
            _to_i32(disk_gb),
            _to_i32(width),
            _to_i32(height),
            _to_i32(mode_id),
            _to_i32(seed & 0xFFFFFFFF),
            _to_i32((seed >> 32) & 0xFFFFFFFF),
        )
        if rc != 0:
            raise RuntimeError(f"isovm_create failed: {self.last_error()}")

    def step(self, max_instructions: int) -> int:
        return _to_u32(self._fn_step(self._store, _to_i32(max_instructions)))

    def total_instructions(self) -> int:
        lo = _to_u32(self._fn_total_lo(self._store))
        hi = _to_u32(self._fn_total_hi(self._store))
        return lo | (hi << 32)

    def reset(self) -> None:
        rc = int(self._fn_reset(self._store))
        if rc != 0:
            raise RuntimeError(f"isovm_reset failed: {self.last_error()}")

    def destroy(self) -> None:
        self._fn_destroy(self._store)

    def set_cpu_mode(self, cpu_mode: str) -> None:
        mode_id = 0 if cpu_mode == "interpreter" else 1
        self._fn_set_cpu_mode(self._store, _to_i32(mode_id))

    def is_network_enabled(self) -> bool:
        return _to_u32(self._fn_is_net(self._store)) != 0

    def set_network_enabled(self, enabled: bool) -> None:
        self._fn_set_net(self._store, 1 if enabled else 0)

    def serial_write(self, data: bytes) -> None:
        if data:
            self._with_guest_buf(data, lambda p, n: self._fn_serial_write(self._store, p, n))

    def serial_read(self) -> bytes:
        n = _to_u32(self._fn_serial_read(self._store))
        if n == 0:
            return b""
        ptr = _to_u32(self._fn_serial_buf_ptr(self._store))
        return self._read_mem(ptr, n)

    def fb_size(self) -> Tuple[int, int]:
        return (
            _to_u32(self._fn_fb_width(self._store)),
            _to_u32(self._fn_fb_height(self._store)),
        )

    def fb_poll(self, force: bool = False) -> Optional[Tuple[int, int, bytes]]:
        n = _to_u32(self._fn_fb_poll(self._store, 1 if force else 0))
        if n == 0:
            return None
        ptr = _to_u32(self._fn_fb_ptr(self._store))
        w, h = self.fb_size()
        return w, h, self._read_mem(ptr, n)

    def push_key(self, linux_code: int, pressed: bool) -> None:
        self._fn_push_key(self._store, _to_i32(linux_code), 1 if pressed else 0)

    def push_mouse_abs(self, x: int, y: int, max_x: int, max_y: int) -> None:
        self._fn_push_mouse_abs(
            self._store,
            _to_i32(max(0, x)),
            _to_i32(max(0, y)),
            _to_i32(max(1, max_x)),
            _to_i32(max(1, max_y)),
        )

    def push_mouse_button(self, linux_btn: int, pressed: bool) -> None:
        self._fn_push_mouse_button(self._store, _to_i32(linux_btn), 1 if pressed else 0)

    def save_snapshot(self) -> bytes:
        now = int(time.time())
        rc = int(
            self._fn_save_snapshot(
                self._store,
                _to_i32(now & 0xFFFFFFFF),
                _to_i32((now >> 32) & 0xFFFFFFFF),
            )
        )
        if rc != 0:
            raise RuntimeError(f"Snapshot save failed: {self.last_error()}")
        n = _to_u32(self._fn_snapshot_buf_len(self._store))
        ptr = _to_u32(self._fn_snapshot_buf_ptr(self._store))
        return self._read_mem(ptr, n)

    def load_snapshot(self, data: bytes) -> None:
        rc = self._with_guest_buf(data, lambda p, n: self._fn_load_snapshot(self._store, p, n))
        if rc != 0:
            raise RuntimeError(f"Snapshot restore failed: {self.last_error()}")

    def export_disk(self) -> bytes:
        rc = int(self._fn_export_disk(self._store))
        if rc != 0:
            raise RuntimeError(f"Disk export failed: {self.last_error()}")
        n = _to_u32(self._fn_disk_buf_len(self._store))
        ptr = _to_u32(self._fn_disk_buf_ptr(self._store))
        return self._read_mem(ptr, n)

    def import_disk(self, data: bytes) -> None:
        rc = self._with_guest_buf(data, lambda p, n: self._fn_import_disk(self._store, p, n))
        if rc != 0:
            raise RuntimeError(f"Disk import failed: {self.last_error()}")

    def disk_allocated_blocks(self) -> int:
        return _to_u32(self._fn_disk_alloc_blocks(self._store))


def _boot_wasm_vm(
    args: argparse.Namespace, bundle: PayloadBundle
) -> Tuple[WasmIsoVM, Optional[Path], Path]:
    bins = bundle.load_binaries()
    data_dir = Path(args.data_dir).expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "snapshots").mkdir(parents=True, exist_ok=True)

    disk_path = Path(args.disk).expanduser().resolve() if args.disk else None
    snap_path = (
        Path(args.snapshot).expanduser().resolve()
        if args.snapshot
        else (data_dir / "snapshots" / "live.isosnap")
    )

    disk_bytes: Optional[bytes] = None
    if disk_path and disk_path.is_file():
        disk_bytes = disk_path.read_bytes()

    vm = WasmIsoVM(bins["wasm"])
    vm.boot(
        firmware=bins["fw"],
        kernel=bins["kernel"],
        initrd=bins["initrd"],
        disk_bytes=disk_bytes,
        ram_mb=parse_ram_mb(args.ram, wasm=True),
        disk_gb=args.disk_gb,
        width=args.width,
        height=args.height,
        cpu_mode=args.cpu_mode,
    )

    if args.snapshot and snap_path.is_file():
        vm.load_snapshot(snap_path.read_bytes())

    return vm, disk_path, snap_path


# ---------------------------------------------------------------------------
# Mode 2: Native Headless Serial Console (`--mode headless`, via `wasmtime`)
# ---------------------------------------------------------------------------
_WIN_EXTENDED_KEYS = {
    b"H": b"\x1b[A",  # Up
    b"P": b"\x1b[B",  # Down
    b"M": b"\x1b[C",  # Right
    b"K": b"\x1b[D",  # Left
    b"G": b"\x1b[H",  # Home
    b"O": b"\x1b[F",  # End
    b"S": b"\x1b[3~",  # Delete
    b"I": b"\x1b[5~",  # Page Up
    b"Q": b"\x1b[6~",  # Page Down
}


class CrossPlatformStdin:
    """Non-blocking raw stdin reader for Windows (msvcrt) and POSIX (termios/select)."""

    def __init__(self) -> None:
        self._is_windows = os.name == "nt"
        self._fd: Optional[int] = None
        self._orig_termios = None
        self._eof = False

    def __enter__(self) -> "CrossPlatformStdin":
        if not self._is_windows:
            try:
                self._fd = sys.stdin.fileno()
                if os.isatty(self._fd):
                    import termios
                    import tty

                    self._orig_termios = termios.tcgetattr(self._fd)
                    tty.setraw(self._fd)
            except Exception:
                self._fd = None
                self._orig_termios = None
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if not self._is_windows and self._fd is not None and self._orig_termios is not None:
            try:
                import termios

                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._orig_termios)
            except Exception:
                pass

    def poll(self) -> bytes:
        if self._eof:
            return b""
        if self._is_windows:
            import msvcrt

            out = bytearray()
            while msvcrt.kbhit():
                ch = msvcrt.getch()
                if ch in (b"\x00", b"\xe0"):
                    if msvcrt.kbhit():
                        code = msvcrt.getch()
                        out.extend(_WIN_EXTENDED_KEYS.get(code, b""))
                else:
                    out.extend(ch)
            return bytes(out)

        if self._fd is None:
            return b""
        import select

        try:
            ready, _, _ = select.select([self._fd], [], [], 0.0)
        except Exception:
            return b""
        if not ready:
            return b""
        try:
            chunk = os.read(self._fd, 256)
            if not chunk:
                self._eof = True
                return b""
            return chunk
        except OSError:
            return b""


def run_headless_mode(args: argparse.Namespace, bundle: PayloadBundle) -> int:
    print(f"[IsoVM] Loading Wasm VM ({bundle.source_desc})...", flush=True)
    try:
        vm, disk_path, snap_path = _boot_wasm_vm(args, bundle)
    except RuntimeError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    print(
        "[IsoVM] Headless UART ready. Controls: Ctrl+A then "
        "x=quit, s=save snapshot, r=restore snapshot, d=save disk, n=toggle net, a=Ctrl+A",
        flush=True,
    )

    escape_armed = False
    running = True
    stdout_buf = getattr(sys.stdout, "buffer", None)

    def _write_console(text: str) -> None:
        raw = text.replace("\n", "\r\n").encode("utf-8")
        if stdout_buf is not None:
            stdout_buf.write(raw)
            stdout_buf.flush()
        else:
            sys.stdout.write(text)
            sys.stdout.flush()

    def _save_disk_now(silent_if_unset: bool = False) -> None:
        target = disk_path or (Path(args.data_dir).expanduser().resolve() / "disk.isodisk")
        if disk_path is None and silent_if_unset:
            return
        try:
            data = vm.export_disk()
            atomic_write_bytes(target, data)
            _write_console(f"\n[IsoVM] Saved disk -> {target} ({format_bytes(len(data))})\n")
        except Exception as exc:
            _write_console(f"\n[IsoVM] Disk save error: {exc}\n")

    try:
        with CrossPlatformStdin() as kbd:
            while running:
                ran = vm.step(200_000)
                tx = vm.serial_read()
                if tx:
                    if stdout_buf is not None:
                        stdout_buf.write(tx)
                        stdout_buf.flush()
                    else:
                        sys.stdout.write(tx.decode("utf-8", errors="replace"))
                        sys.stdout.flush()

                rx = kbd.poll()
                if rx:
                    forward = bytearray()
                    for b in rx:
                        if escape_armed:
                            escape_armed = False
                            ch = chr(b).lower() if 0 <= b < 128 else ""
                            if ch == "x":
                                running = False
                                break
                            elif ch == "a":
                                forward.append(0x01)
                            elif ch == "s":
                                try:
                                    snap_bytes = vm.save_snapshot()
                                    atomic_write_bytes(snap_path, snap_bytes)
                                    _write_console(
                                        f"\n[IsoVM] Snapshot saved -> {snap_path} "
                                        f"({format_bytes(len(snap_bytes))})\n"
                                    )
                                except Exception as exc:
                                    _write_console(f"\n[IsoVM] Snapshot save error: {exc}\n")
                            elif ch == "r":
                                try:
                                    if not snap_path.is_file():
                                        _write_console(f"\n[IsoVM] Snapshot not found: {snap_path}\n")
                                    else:
                                        vm.load_snapshot(snap_path.read_bytes())
                                        _write_console(f"\n[IsoVM] Snapshot restored <- {snap_path}\n")
                                except Exception as exc:
                                    _write_console(f"\n[IsoVM] Snapshot restore error: {exc}\n")
                            elif ch == "d":
                                _save_disk_now(silent_if_unset=False)
                            elif ch == "n":
                                new_state = not vm.is_network_enabled()
                                vm.set_network_enabled(new_state)
                                _write_console(
                                    f"\n[IsoVM] Virtual network: {'ON' if new_state else 'OFF (air-gap)'}\n"
                                )
                            elif ch in ("h", "?"):
                                _write_console(
                                    "\n[IsoVM] Ctrl+A: x=quit s=save-snap r=restore-snap "
                                    "d=save-disk n=net a=send-Ctrl+A\n"
                                )
                        elif b == 0x01:
                            escape_armed = True
                        else:
                            forward.append(b)
                    if forward:
                        vm.serial_write(bytes(forward))

                if ran == 0 and not tx and not rx:
                    time.sleep(0.005)
    except KeyboardInterrupt:
        pass
    finally:
        if disk_path is not None:
            _save_disk_now(silent_if_unset=True)
        vm.destroy()

    print("\n[IsoVM] Stopped.")
    return 0


# ---------------------------------------------------------------------------
# Mode 3: Native 2D Tkinter GUI (`--mode tk`, via optional `wasmtime` + stdlib tk)
# ---------------------------------------------------------------------------
TK_KEYSYM_TO_EVDEV: Dict[str, int] = {
    "Escape": 1,
    "1": 2, "exclam": 2,
    "2": 3, "at": 3,
    "3": 4, "numbersign": 4,
    "4": 5, "dollar": 5,
    "5": 6, "percent": 6,
    "6": 7, "asciicircum": 7,
    "7": 8, "ampersand": 8,
    "8": 9, "asterisk": 9,
    "9": 10, "parenleft": 10,
    "0": 11, "parenright": 11,
    "minus": 12, "underscore": 12,
    "equal": 13, "plus": 13,
    "BackSpace": 14,
    "Tab": 15, "ISO_Left_Tab": 15,
    "q": 16, "Q": 16, "w": 17, "W": 17, "e": 18, "E": 18, "r": 19, "R": 19,
    "t": 20, "T": 20, "y": 21, "Y": 21, "u": 22, "U": 22, "i": 23, "I": 23,
    "o": 24, "O": 24, "p": 25, "P": 25,
    "bracketleft": 26, "braceleft": 26,
    "bracketright": 27, "braceright": 27,
    "Return": 28, "KP_Enter": 96,
    "Control_L": 29,
    "a": 30, "A": 30, "s": 31, "S": 31, "d": 32, "D": 32, "f": 33, "F": 33,
    "g": 34, "G": 34, "h": 35, "H": 35, "j": 36, "J": 36, "k": 37, "K": 37,
    "l": 38, "L": 38,
    "semicolon": 39, "colon": 39,
    "apostrophe": 40, "quotedbl": 40,
    "grave": 41, "asciitilde": 41,
    "Shift_L": 42,
    "backslash": 43, "bar": 43,
    "z": 44, "Z": 44, "x": 45, "X": 45, "c": 46, "C": 46, "v": 47, "V": 47,
    "b": 48, "B": 48, "n": 49, "N": 49, "m": 50, "M": 50,
    "comma": 51, "less": 51,
    "period": 52, "greater": 52,
    "slash": 53, "question": 53,
    "Shift_R": 54,
    "Alt_L": 56,
    "space": 57,
    "Caps_Lock": 58,
    "F1": 59, "F2": 60, "F3": 61, "F4": 62, "F5": 63, "F6": 64,
    "F7": 65, "F8": 66, "F9": 67, "F10": 68, "F11": 87, "F12": 88,
    "Control_R": 97,
    "Alt_R": 100, "ISO_Level3_Shift": 100,
    "Home": 102, "Up": 103, "Prior": 104,
    "Left": 105, "Right": 106,
    "End": 107, "Down": 108, "Next": 109,
    "Insert": 110, "Delete": 111,
    "Super_L": 125, "Super_R": 126,
}

TK_MOUSE_BTN_TO_EVDEV = {
    1: 0x110,  # BTN_LEFT
    2: 0x112,  # BTN_MIDDLE
    3: 0x111,  # BTN_RIGHT
}


def rgba_to_ppm(width: int, height: int, rgba: bytes) -> bytes:
    """Convert RGBA8888 bytes to binary PPM P6 (zero Pillow dependency)."""
    expected = width * height * 4
    if len(rgba) < expected:
        rgba = rgba + b"\x00" * (expected - len(rgba))
    rgb = bytearray(width * height * 3)
    rgb[0::3] = rgba[0:expected:4]
    rgb[1::3] = rgba[1:expected:4]
    rgb[2::3] = rgba[2:expected:4]
    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    return header + bytes(rgb)


def run_tk_mode(args: argparse.Namespace, bundle: PayloadBundle) -> int:
    try:
        import tkinter as tk  # type: ignore
    except ImportError:
        sys.stderr.write(
            "Error: Python 'tkinter' is not installed.\n"
            "  Linux: sudo apt install python3-tk\n"
            "  Or run in your browser with ZERO dependencies: python isovm.py --mode web\n"
        )
        return 1

    try:
        vm, disk_path, snap_path = _boot_wasm_vm(args, bundle)
    except RuntimeError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    fb_w, fb_h = vm.fb_size()
    fb_w = max(64, fb_w or args.width)
    fb_h = max(64, fb_h or args.height)

    root = tk.Tk()
    root.title("IsoVM (Hypermachine) — RV64GC Linux (Python Tk)")
    root.configure(bg="#11151c")

    # Top toolbar
    toolbar = tk.Frame(root, bg="#1b222c", padx=6, pady=4)
    toolbar.pack(side=tk.TOP, fill=tk.X)

    status_var = tk.StringVar(value="Running...")
    net_btn_text = tk.StringVar(value="Net: OFF (F7)")
    fs_btn_text = tk.StringVar(value="Full (F11)")
    grab_btn_text = tk.StringVar(value="Grab: OFF")
    ui_state = {
        "fullscreen": False,
        "hud_visible": False,
        "captured": False,
        "last_rgba": None,
        "last_w": fb_w,
        "last_h": fb_h,
    }

    def log_console(msg: str) -> None:
        console.configure(state=tk.NORMAL)
        console.insert(tk.END, msg)
        console.see(tk.END)
        console.configure(state=tk.DISABLED)

    def do_save_snapshot(_event=None) -> None:
        try:
            data = vm.save_snapshot()
            atomic_write_bytes(snap_path, data)
            log_console(f"\n[IsoVM] Snapshot saved -> {snap_path} ({format_bytes(len(data))})\n")
        except Exception as exc:
            log_console(f"\n[IsoVM] Snapshot save failed: {exc}\n")

    def do_restore_snapshot(_event=None) -> None:
        try:
            if not snap_path.is_file():
                log_console(f"\n[IsoVM] Snapshot not found: {snap_path}\n")
                return
            vm.load_snapshot(snap_path.read_bytes())
            log_console(f"\n[IsoVM] Snapshot restored <- {snap_path}\n")
            refresh_fb(force=True)
        except Exception as exc:
            log_console(f"\n[IsoVM] Snapshot restore failed: {exc}\n")

    def do_save_disk(_event=None) -> None:
        target = disk_path or (Path(args.data_dir).expanduser().resolve() / "disk.isodisk")
        try:
            data = vm.export_disk()
            atomic_write_bytes(target, data)
            log_console(f"\n[IsoVM] Disk saved -> {target} ({format_bytes(len(data))})\n")
        except Exception as exc:
            log_console(f"\n[IsoVM] Disk save failed: {exc}\n")

    def do_toggle_net(_event=None) -> None:
        new_state = not vm.is_network_enabled()
        vm.set_network_enabled(new_state)
        net_btn_text.set(f"Net: {'ON' if new_state else 'OFF'} (F7)")
        log_console(f"\n[IsoVM] Virtual network: {'ON' if new_state else 'OFF (air-gap)'}\n")

    def do_reset(_event=None) -> None:
        try:
            vm.reset()
            log_console("\n[IsoVM] VM reset.\n")
            refresh_fb(force=True)
        except Exception as exc:
            log_console(f"\n[IsoVM] Reset failed: {exc}\n")

    def do_toggle_capture(_event=None) -> None:
        ui_state["captured"] = not ui_state["captured"]
        grab_btn_text.set("Grab: ON" if ui_state["captured"] else "Grab: OFF")
        log_console(
            f"\n[IsoVM] Keyboard capture: {'ON (R-Ctrl to release)' if ui_state['captured'] else 'OFF'}\n"
        )

    def do_screenshot(_event=None) -> None:
        try:
            shots_dir = Path(args.data_dir).expanduser().resolve() / "screenshots"
            shots_dir.mkdir(parents=True, exist_ok=True)
            shot_path = shots_dir / f"isovm-{int(time.time())}.ppm"
            rgba = ui_state["last_rgba"]
            w, h = ui_state["last_w"], ui_state["last_h"]
            if rgba:
                atomic_write_bytes(shot_path, rgba_to_ppm(w, h, rgba))
                log_console(f"\n[IsoVM] Screenshot saved -> {shot_path}\n")
            else:
                log_console("\n[IsoVM] No framebuffer frame yet to capture.\n")
        except Exception as exc:
            log_console(f"\n[IsoVM] Screenshot failed: {exc}\n")

    def set_fullscreen(enabled: bool) -> None:
        ui_state["fullscreen"] = bool(enabled)
        ui_state["hud_visible"] = False
        fs_btn_text.set("Exit (F11)" if enabled else "Full (F11)")
        try:
            root.attributes("-fullscreen", enabled)
        except Exception:
            pass
        if enabled:
            toolbar.pack_forget()
            toolbar.place_forget()
            console_frame.pack_forget()
            input_frame.pack_forget()
            canvas.pack_forget()
            canvas.configure(highlightthickness=0)
            canvas.pack(expand=True, anchor=tk.CENTER)
            root.configure(bg="#000000")
        else:
            toolbar.place_forget()
            canvas.pack_forget()
            root.configure(bg="#11151c")
            toolbar.pack(side=tk.TOP, fill=tk.X)
            canvas.configure(highlightthickness=1)
            canvas.pack(side=tk.TOP, padx=6, pady=4)
            console_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=6, pady=(0, 4))
            input_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=6, pady=(0, 6))
        canvas.focus_set()

    def do_toggle_fullscreen(_event=None) -> None:
        set_fullscreen(not ui_state["fullscreen"])

    def on_root_motion(event) -> None:
        if not ui_state["fullscreen"]:
            return
        y_root = event.y_root - root.winfo_rooty()
        if not ui_state["hud_visible"] and y_root <= 8:
            ui_state["hud_visible"] = True
            toolbar.place(x=0, y=0, relwidth=1.0)
            toolbar.lift()
        elif ui_state["hud_visible"] and y_root > 40:
            ui_state["hud_visible"] = False
            toolbar.place_forget()

    btn_opts = {
        "bg": "#2b3545",
        "fg": "#e6edf3",
        "activebackground": "#3b475c",
        "activeforeground": "#ffffff",
        "relief": tk.FLAT,
        "padx": 8,
        "pady": 3,
    }
    tk.Button(toolbar, text="Save Snapshot (F5)", command=do_save_snapshot, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, text="Restore (F6)", command=do_restore_snapshot, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, text="Save Disk", command=do_save_disk, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, textvariable=net_btn_text, command=do_toggle_net, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, text="Reset (F8)", command=do_reset, **btn_opts).pack(side=tk.LEFT, padx=3)
    tk.Button(toolbar, textvariable=grab_btn_text, command=do_toggle_capture, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, text="Shot (F12)", command=do_screenshot, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Button(toolbar, textvariable=fs_btn_text, command=do_toggle_fullscreen, **btn_opts).pack(
        side=tk.LEFT, padx=3
    )
    tk.Label(
        toolbar, textvariable=status_var, bg="#1b222c", fg="#9fb3c8", font=("TkFixedFont", 9)
    ).pack(side=tk.RIGHT, padx=6)

    # VirtIO-GPU 2D Canvas
    canvas = tk.Canvas(
        root,
        width=fb_w,
        height=fb_h,
        bg="#000000",
        highlightthickness=1,
        highlightbackground="#2b3545",
        takefocus=True,
    )
    canvas.pack(side=tk.TOP, padx=6, pady=4)

    photo_holder: List[Optional[object]] = [None]
    blank_ppm = f"P6\n{fb_w} {fb_h}\n255\n".encode("ascii") + (b"\x00" * (fb_w * fb_h * 3))
    photo_holder[0] = tk.PhotoImage(data=blank_ppm)
    canvas_img_id = canvas.create_image(0, 0, anchor=tk.NW, image=photo_holder[0])

    # Serial console pane
    console_frame = tk.Frame(root, bg="#11151c")
    console_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True, padx=6, pady=(0, 4))

    scrollbar = tk.Scrollbar(console_frame)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    console = tk.Text(
        console_frame,
        height=12,
        bg="#0b0f14",
        fg="#d2f4d2",
        insertbackground="#d2f4d2",
        font=("TkFixedFont", 10),
        state=tk.DISABLED,
        yscrollcommand=scrollbar.set,
        wrap=tk.CHAR,
    )
    console.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.config(command=console.yview)

    # Serial input bar
    input_frame = tk.Frame(root, bg="#11151c")
    input_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=6, pady=(0, 6))
    tk.Label(input_frame, text="UART >", bg="#11151c", fg="#7aa2f7", font=("TkFixedFont", 10)).pack(
        side=tk.LEFT, padx=(0, 6)
    )
    serial_entry = tk.Entry(
        input_frame,
        bg="#161b22",
        fg="#e6edf3",
        insertbackground="#e6edf3",
        font=("TkFixedFont", 10),
    )
    serial_entry.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def send_serial_line(_event=None) -> None:
        line = serial_entry.get()
        serial_entry.delete(0, tk.END)
        vm.serial_write((line + "\n").encode("utf-8"))

    serial_entry.bind("<Return>", send_serial_line)
    tk.Button(input_frame, text="Send", command=send_serial_line, **btn_opts).pack(
        side=tk.LEFT, padx=(6, 0)
    )

    # Keyboard & Mouse events -> VirtIO-Input (when Canvas is focused)
    def on_key_press(event) -> None:
        if event.keysym == "Control_R":
            do_toggle_capture()
            return
        if not ui_state["captured"]:
            if event.keysym == "F5":
                do_save_snapshot()
                return
            if event.keysym == "F6":
                do_restore_snapshot()
                return
            if event.keysym == "F7":
                do_toggle_net()
                return
            if event.keysym == "F8":
                do_reset()
                return
            if event.keysym == "F11":
                do_toggle_fullscreen()
                return
            if event.keysym == "F12":
                do_screenshot()
                return
        if root.focus_get() is serial_entry:
            return
        code = TK_KEYSYM_TO_EVDEV.get(event.keysym)
        if code is not None:
            vm.push_key(code, True)

    def on_key_release(event) -> None:
        if event.keysym == "Control_R":
            return
        if root.focus_get() is serial_entry:
            return
        code = TK_KEYSYM_TO_EVDEV.get(event.keysym)
        if code is not None:
            vm.push_key(code, False)

    def on_mouse_motion(event) -> None:
        on_root_motion(event)
        w, h = vm.fb_size()
        vm.push_mouse_abs(event.x, event.y, max(1, w - 1), max(1, h - 1))

    def on_mouse_press(event) -> None:
        canvas.focus_set()
        btn = TK_MOUSE_BTN_TO_EVDEV.get(event.num)
        if btn is not None:
            vm.push_mouse_button(btn, True)

    def on_mouse_release(event) -> None:
        btn = TK_MOUSE_BTN_TO_EVDEV.get(event.num)
        if btn is not None:
            vm.push_mouse_button(btn, False)

    root.bind("<KeyPress>", on_key_press)
    root.bind("<KeyRelease>", on_key_release)
    root.bind("<Motion>", on_root_motion)
    canvas.bind("<Motion>", on_mouse_motion)
    canvas.bind("<ButtonPress>", on_mouse_press)
    canvas.bind("<ButtonRelease>", on_mouse_release)
    canvas.focus_set()

    state = {
        "running": True,
        "last_fb": 0.0,
        "last_stat": time.monotonic(),
        "last_insns": 0,
    }

    def refresh_fb(force: bool = False) -> None:
        res = vm.fb_poll(force=force)
        if res is None:
            return
        w, h, rgba = res
        if w <= 0 or h <= 0:
            return
        ui_state["last_rgba"] = rgba
        ui_state["last_w"] = w
        ui_state["last_h"] = h
        ppm = rgba_to_ppm(w, h, rgba)
        photo = tk.PhotoImage(data=ppm)
        photo_holder[0] = photo
        if int(canvas.cget("width")) != w or int(canvas.cget("height")) != h:
            canvas.config(width=w, height=h)
        canvas.itemconfig(canvas_img_id, image=photo)

    def tick() -> None:
        if not state["running"]:
            return
        budget_end = time.monotonic() + 0.012
        while time.monotonic() < budget_end:
            ran = vm.step(100_000)
            if ran == 0:
                break

        tx = vm.serial_read()
        if tx:
            log_console(tx.decode("utf-8", errors="replace"))

        now = time.monotonic()
        if now - state["last_fb"] >= 0.033:
            refresh_fb(force=False)
            state["last_fb"] = now

        if now - state["last_stat"] >= 0.5:
            total = vm.total_instructions()
            dt = max(1e-6, now - state["last_stat"])
            mips = (total - state["last_insns"]) / dt / 1_000_000.0
            blocks = vm.disk_allocated_blocks()
            status_var.set(f"{mips:.1f} MIPS | {total / 1e6:.1f}M insns | disk {blocks * 64} KiB")
            state["last_stat"] = now
            state["last_insns"] = total

        root.after(10, tick)

    def on_close() -> None:
        state["running"] = False
        if disk_path is not None:
            try:
                atomic_write_bytes(disk_path, vm.export_disk())
            except Exception as exc:
                sys.stderr.write(f"[IsoVM] Auto-save disk failed: {exc}\n")
        vm.destroy()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    if getattr(args, "fullscreen", False):
        set_fullscreen(True)
    refresh_fb(force=True)
    root.after(10, tick)
    root.mainloop()
    return 0


# ---------------------------------------------------------------------------
# Subcommands: info & extract
# ---------------------------------------------------------------------------
def cmd_info(args: argparse.Namespace) -> int:
    wt_ok, wt_msg = probe_wasmtime()
    tk_ok, tk_msg = probe_tkinter()
    data_dir = Path(args.data_dir).expanduser().resolve()
    disk_path = data_dir / "disk.isodisk"
    snaps_dir = data_dir / "snapshots"
    snaps = sorted(p.name for p in snaps_dir.glob("*.isosnap")) if snaps_dir.is_dir() else []

    try:
        bundle = discover_payloads(args.html, args.wasm, args.images_dir)
    except FileNotFoundError as exc:
        bundle = None
        bundle_err = str(exc)
    else:
        bundle_err = ""

    print("IsoVM (Hypermachine) — Python Non-EXE Runner Info")
    print("=================================================")
    print(f"Python       : {sys.version.split()[0]} ({sys.platform})")
    print(f"Runner script: {Path(__file__).resolve()}")
    print("")
    x86_caps = probe_x86_capabilities(data_dir)
    print("Engines:")
    print("  [OK]   web      : Always available (Python stdlib HTTP server + browser Wasm, 0 pip deps)")
    print(
        f"  [{'OK' if x86_caps['available'] else '--'}]   qemu-x86 : "
        f"{x86_caps['qemu_x86_64'] or 'not found (Ubuntu/Windows x86_64 requires QEMU; run setup-x86.sh)'}"
    )
    if x86_caps["available"]:
        print(
            f"         x86 opts : accel={x86_caps['recommended_accel']}, "
            f"ovmf={'OK' if x86_caps['ovmf_code'] else 'BIOS'}, "
            f"swtpm={'OK' if x86_caps['swtpm'] else 'missing'}"
        )
    print(f"  [{'OK' if wt_ok else '--'}]   wasmtime : {wt_msg}")
    print(f"  [{'OK' if tk_ok else '--'}]   tkinter  : {tk_msg}")
    print("")
    print("Payload source:")
    if bundle is None:
        print(f"  [MISSING] {bundle_err or 'No embedded payloads, adjacent isovm.html, or loose files found.'}")
        print("            Build with: ./scripts/build-non-exe.sh")
    else:
        print(f"  Kind   : {bundle.source_kind}")
        print(f"  Source : {bundle.source_desc}")
        sizes = bundle.component_encoded_sizes()
        label = "raw" if bundle.source_kind == "loose" else "compressed"
        for key, title in (
            ("wasm", "isovm_wasm.wasm"),
            ("fw", "fw_jump.bin"),
            ("kernel", "linux-rv64-Image"),
            ("initrd", "initramfs.cpio.gz"),
        ):
            sz = sizes.get(key)
            if sz is not None:
                print(f"    - {title:<18}: {format_bytes(sz)} ({label})")
            else:
                print(f"    - {title:<18}: MISSING")
    print("")
    print("Local persistence:")
    print(f"  Data dir  : {data_dir}")
    print(
        f"  Disk      : {disk_path} "
        f"({'exists, ' + format_bytes(disk_path.stat().st_size) if disk_path.is_file() else 'not created yet'})"
    )
    print(f"  Snapshots : {len(snaps)} file(s) in {snaps_dir}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    bundle = discover_payloads(args.html, args.wasm, args.images_dir)
    if bundle is None:
        sys.stderr.write("Error: no IsoVM payload source found.\n")
        return 1
    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[IsoVM] Extracting payloads from {bundle.source_desc} -> {out_dir}")
    bins = bundle.load_binaries()
    mapping = [
        ("wasm", "isovm_wasm.wasm"),
        ("fw", "fw_jump.bin"),
        ("kernel", "linux-rv64-Image"),
        ("initrd", "initramfs.cpio.gz"),
    ]
    for key, filename in mapping:
        dest = out_dir / filename
        atomic_write_bytes(dest, bins[key])
        print(f"  wrote {dest.name:<20} ({format_bytes(len(bins[key]))})")
    return 0


def cmd_init_disk(args: argparse.Namespace) -> int:
    disk_path = Path(args.path).expanduser()
    try:
        created = create_sparse_isodisk(disk_path, size_gb=args.size_gb, force=args.force)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"Error creating disk {disk_path}: {exc}\n")
        return 1

    if not created:
        print(f"Disk already exists (use --force to overwrite): {disk_path}")
        return 0

    print(f"Created sparse CoW disk {disk_path} ({args.size_gb} GiB virtual)")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    ram_raw = str(args.ram).strip()
    is_auto_ram = ram_raw.upper() in ("AUTO", "")
    try:
        ram_mb = parse_ram_mb(ram_raw)
    except ValueError as exc:
        sys.stderr.write(f"Error: invalid --ram value '{args.ram}': {exc}\n")
        return 1

    if args.disk_size_gb < 0:
        sys.stderr.write("Error: --disk-size-gb must be >= 0\n")
        return 1

    vm_dir = Path(args.dir).expanduser()
    snapshots_dir = vm_dir / "snapshots"
    try:
        snapshots_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        sys.stderr.write(f"Error creating directory {snapshots_dir}: {exc}\n")
        return 1

    disk_path = vm_dir / "disk.isodisk"
    if args.disk_size_gb > 0:
        try:
            created_disk = create_sparse_isodisk(disk_path, size_gb=args.disk_size_gb, force=False)
        except (ValueError, OSError) as exc:
            sys.stderr.write(f"Error creating disk {disk_path}: {exc}\n")
            return 1
        if created_disk:
            print(f"Created sparse CoW disk {disk_path} ({args.disk_size_gb} GiB virtual)")
        else:
            print(f"Disk already exists, keeping existing file: {disk_path}")

    toml_path = vm_dir / "vm.toml"
    if toml_path.exists():
        print(f"VM config already exists, keeping existing file: {toml_path}")
    else:
        vm_name = vm_dir.name or "default"
        disk_line = 'disk = "disk.isodisk"\n' if (args.disk_size_gb > 0 or disk_path.exists()) else ""
        ram_toml_val = '"auto"' if is_auto_ram else str(ram_mb)
        toml_content = (
            "[vm]\n"
            f"name = {json.dumps(vm_name)}\n"
            f"ram_mb = {ram_toml_val}\n"
            'cpu_mode = "interpreter"\n'
            'backend = "rv64"\n'
            f"{disk_line}"
            'os = "linux"\n'
            "cpus = 1\n"
            'accel = "auto"\n'
            'firmware_mode = "auto"\n'
            "tpm = false\n"
            "\n"
            "[network]\n"
            "enabled = false\n"
            "block_lan = true\n"
            "\n"
            "[display]\n"
            "headless = false\n"
            "width = 1024\n"
            "height = 768\n"
            "\n"
            "[sandbox]\n"
            "enabled = true\n"
            "two_process = true\n"
        )
        try:
            atomic_write_bytes(toml_path, toml_content.encode("utf-8"))
        except OSError as exc:
            sys.stderr.write(f"Error writing {toml_path}: {exc}\n")
            return 1
        print(f"Initialized IsoVM profile at {toml_path}")

    return 0


def cmd_run(args: argparse.Namespace) -> int:
    bundle = discover_payloads(args.html, args.wasm, args.images_dir)
    if bundle is None:
        sys.stderr.write(
            "Error: could not locate IsoVM payloads (embedded, adjacent isovm.html, or loose files).\n"
            "Build the non-.exe bundles with: ./scripts/build-non-exe.sh\n"
            "Or pass --html /path/to/isovm.html or --wasm /path/to/isovm_wasm.wasm --images-dir ./images\n"
        )
        return 1

    mode = "web" if args.mode == "auto" else args.mode
    if mode == "web":
        return run_web_mode(args, bundle)
    if mode == "headless":
        return run_headless_mode(args, bundle)
    if mode == "tk":
        return run_tk_mode(args, bundle)
    sys.stderr.write(f"Error: unsupported mode: {mode}\n")
    return 2


# ---------------------------------------------------------------------------
# CLI Argument Parser
# ---------------------------------------------------------------------------
def _add_common_source_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--html", default=None, help="Path to bundled isovm.html")
    parser.add_argument("--wasm", default=None, help="Path to loose isovm_wasm.wasm")
    parser.add_argument("--images-dir", default=None, help="Directory with fw_jump.bin, linux-rv64-Image, initramfs.cpio.gz")
    parser.add_argument(
        "--data-dir",
        default=str(default_data_dir()),
        help=f"Local directory for .isodisk and .isosnap files (default: {default_data_dir()})",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="isovm.py",
        description="IsoVM (Hypermachine) cross-platform Python runner — 0 .exe, 0 required pip packages.",
    )
    sub = parser.add_subparsers(dest="command")

    # run (default)
    p_run = sub.add_parser("run", help="Launch IsoVM (default when no subcommand is given)")
    p_run.add_argument(
        "--mode",
        choices=("auto", "web", "headless", "tk"),
        default="web",
        help="Execution mode: web (default, 0 pip deps), headless (wasmtime CLI), tk (wasmtime 2D GUI)",
    )
    p_run.add_argument(
        "--ram",
        default="auto",
        help="Guest RAM in MiB (or auto, 512M, 1G; default: auto = half of host RAM, capped at 1024 MiB for Wasm32)",
    )
    p_run.add_argument("--disk-gb", type=int, default=16, help="Sparse CoW disk size in GiB (default: 16)")
    p_run.add_argument("--disk", default=None, help="Path to persistent .isodisk file")
    p_run.add_argument("--snapshot", default=None, help="Path to .isosnap file to load/save")
    p_run.add_argument("--port", type=int, default=0, help="Localhost port for --mode web (0 = auto free port)")
    p_run.add_argument("--no-browser", action="store_true", help="Do not auto-open the web browser in --mode web")
    p_run.add_argument(
        "--cpu-mode",
        choices=("block-cache", "interpreter"),
        default="block-cache",
        help="RV64 execution mode (default: block-cache)",
    )
    p_run.add_argument("--width", type=int, default=800, help="VirtIO-GPU width in pixels (default: 800)")
    p_run.add_argument("--height", type=int, default=600, help="VirtIO-GPU height in pixels (default: 600)")
    p_run.add_argument("--fullscreen", action="store_true", help="Start display in fullscreen mode (Tk/Web)")
    _add_common_source_args(p_run)
    p_run.set_defaults(func=cmd_run)

    # info
    p_info = sub.add_parser("info", help="Show available engines, payload source, and data directory")
    _add_common_source_args(p_info)
    p_info.set_defaults(func=cmd_info)

    # extract
    p_ext = sub.add_parser("extract", help="Extract wasm and Linux guest images to a directory")
    p_ext.add_argument("--out", required=True, help="Output directory")
    _add_common_source_args(p_ext)
    p_ext.set_defaults(func=cmd_extract)

    # init
    default_vm_dir = str(default_data_dir() / "vms" / "default")
    p_init = sub.add_parser(
        "init",
        help="Initialize a VM profile directory with snapshots/, vm.toml, and optional disk.isodisk",
    )
    p_init.add_argument(
        "dir",
        nargs="?",
        default=default_vm_dir,
        help=f"Target VM profile directory (default: {default_vm_dir})",
    )
    p_init.add_argument(
        "--ram",
        default="auto",
        help="Guest RAM size (e.g. auto, 512M, 1G, 2048; default: auto = half of host RAM)",
    )
    p_init.add_argument(
        "--disk-size-gb",
        type=int,
        default=16,
        help="Initial sparse CoW disk size in GiB (0 to skip creating disk.isodisk; default: 16)",
    )
    p_init.set_defaults(func=cmd_init)

    # init-disk
    p_init_disk = sub.add_parser("init-disk", help="Create a sparse CoW .isodisk image")
    p_init_disk.add_argument("path", help="Output .isodisk file path")
    p_init_disk.add_argument(
        "--size-gb",
        type=int,
        default=16,
        help="Virtual disk size in GiB (default: 16)",
    )
    p_init_disk.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing file if it already exists",
    )
    p_init_disk.set_defaults(func=cmd_init_disk)

    # disk (compatible with `isovm disk create`)
    p_disk = sub.add_parser("disk", help="Manage .isodisk sparse CoW disk images")
    disk_sub = p_disk.add_subparsers(dest="disk_command")
    p_disk_create = disk_sub.add_parser("create", help="Create a sparse CoW .isodisk image")
    p_disk_create.add_argument("path", help="Output .isodisk file path")
    p_disk_create.add_argument(
        "--size-gb",
        type=int,
        default=16,
        help="Virtual disk size in GiB (default: 16)",
    )
    p_disk_create.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing file if it already exists",
    )
    p_disk_create.set_defaults(func=cmd_init_disk)
    p_disk.set_defaults(func=lambda _args, _p=p_disk: (_p.print_help() or 0))

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Allow invoking `python isovm.py` with no arguments OR `python isovm.py --mode headless`
    # without having to type the `run` subcommand explicitly.
    subcommands = {"run", "info", "extract", "init", "init-disk", "disk"}
    if not raw_argv:
        raw_argv = ["run"]
    elif raw_argv[0] not in subcommands and raw_argv[0] not in ("-h", "--help"):
        raw_argv = ["run"] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    # Ensure clean Ctrl+C behavior on POSIX/Windows
    try:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    except Exception:
        pass
    sys.exit(main())
