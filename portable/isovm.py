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
import collections
import ctypes
import getpass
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
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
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


def inspect_isodisk(path: Path) -> Dict[str, object]:
    """Read and validate an .isodisk (or raw disk) file header."""
    target = Path(path).expanduser()
    if not target.is_file():
        raise FileNotFoundError(f"Disk image not found: {target}")
    physical_bytes = target.stat().st_size
    with target.open("rb") as fh:
        header = fh.read(ISODISK_HEADER_SIZE)
    if len(header) >= 8 and header[:8] == ISODISK_MAGIC:
        if len(header) < ISODISK_HEADER_SIZE:
            raise ValueError(f"Truncated .isodisk header ({len(header)} bytes)")
        (
            _magic,
            version,
            block_size,
            virtual_size,
            l1_offset,
            l1_entries,
            flags,
            backing_path_len,
        ) = struct.unpack_from("<8sIIQQIII", header, 0)
        stored_crc = struct.unpack_from("<I", header, ISODISK_HEADER_SIZE - 4)[0]
        calc_crc = zlib.crc32(memoryview(header)[: ISODISK_HEADER_SIZE - 4]) & 0xFFFFFFFF
        if stored_crc != calc_crc:
            raise ValueError(
                f"Corrupt .isodisk header CRC32 (stored=0x{stored_crc:08x}, expected=0x{calc_crc:08x})"
            )
        if version != ISODISK_VERSION:
            raise ValueError(f"Unsupported .isodisk version: {version}")
        if block_size == 0 or (block_size & (block_size - 1)) != 0:
            raise ValueError(f"Invalid .isodisk block_size: {block_size}")
        backing_path = None
        if backing_path_len > 0:
            bp_start = 48
            bp_end = min(ISODISK_HEADER_SIZE - 4, bp_start + backing_path_len)
            backing_path = header[bp_start:bp_end].decode("utf-8", errors="replace").rstrip("\x00")
        allocated_blocks = 0
        try:
            l2_entries_per_table = block_size // 8
            with target.open("rb") as fh:
                fh.seek(l1_offset)
                l1_raw = fh.read(l1_entries * 8)
                for i in range(0, len(l1_raw) - 7, 8):
                    l2_off = struct.unpack_from("<Q", l1_raw, i)[0]
                    if l2_off == 0:
                        continue
                    fh.seek(l2_off)
                    l2_raw = fh.read(l2_entries_per_table * 8)
                    for j in range(0, len(l2_raw) - 7, 8):
                        blk_off = struct.unpack_from("<Q", l2_raw, j)[0]
                        if blk_off != 0:
                            allocated_blocks += 1
        except OSError:
            pass
        return {
            "path": str(target),
            "format": "isodisk",
            "version": version,
            "block_size": block_size,
            "virtual_size": virtual_size,
            "physical_size": physical_bytes,
            "l1_entries": l1_entries,
            "flags": flags,
            "allocated_blocks": allocated_blocks,
            "backing_path": backing_path,
        }
    return {
        "path": str(target),
        "format": "raw",
        "virtual_size": physical_bytes,
        "physical_size": physical_bytes,
        "allocated_blocks": 0,
        "backing_path": None,
    }


def _stream_to_temp_file(parent_dir: Path, rfile, content_length: int) -> Tuple[str, int]:
    """Stream `content_length` bytes from `rfile` to a temp file in `parent_dir` (no lock held)."""
    parent_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".isovm-tmp-", dir=str(parent_dir))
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
        return tmp_name, written
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_stream(path: Path, rfile, content_length: int) -> int:
    tmp_name, written = _stream_to_temp_file(path.parent, rfile, content_length)
    try:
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


def sanitize_shared_filename(raw_name: str, *, allow_path_basename: bool = True) -> Optional[str]:
    """Sanitize a user-uploaded filename for the shared transfer folder (Unicode-safe)."""
    if not isinstance(raw_name, str):
        return None
    if not allow_path_basename:
        if "/" in raw_name or "\\" in raw_name or ".." in raw_name or "\x00" in raw_name:
            return None
    name = urllib.parse.unquote(raw_name).strip()
    if "\x00" in name:
        return None
    if not allow_path_basename:
        if "/" in name or "\\" in name or ".." in name:
            return None
    else:
        name = name.replace("\\", "/").split("/")[-1].strip()
    if not name or name in (".", ".."):
        return None
    cleaned = "".join(
        ch if (
            ord(ch) >= 32
            and ord(ch) != 127
            and ch not in '<>:"/\\|?*'
            and (ch.isalnum() or ch in " ._-()+[]")
        ) else "_"
        for ch in name
    ).strip(". ")
    if not cleaned or cleaned in (".", ".."):
        return None
    return cleaned[:180]


def resolve_path_inside_dir(base_dir: Path, candidate: Path) -> Optional[Path]:
    """Verify that `candidate` resolves strictly inside `base_dir`."""
    try:
        base_resolved = base_dir.expanduser().resolve()
        cand_expanded = candidate.expanduser()
        if not cand_expanded.is_absolute():
            cand_resolved = (base_resolved / cand_expanded).resolve()
        else:
            cand_resolved = cand_expanded.resolve()
        if os.path.commonpath([str(base_resolved), str(cand_resolved)]) != str(base_resolved):
            return None
        if cand_resolved == base_resolved:
            return None
        return cand_resolved
    except (OSError, ValueError):
        return None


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


def find_ovmf_secboot_pair(qemu_bin: Optional[Path], data_dir: Path) -> Tuple[Optional[Path], Optional[Path]]:
    """Locate Secure Boot-enabled OVMF CODE + pre-enrolled Microsoft VARS pair (preferred for Windows 11)."""
    candidates: List[Tuple[Path, Optional[Path]]] = []
    if qemu_bin is not None:
        qdir = qemu_bin.parent
        candidates.extend([
            (qdir / "share" / "edk2-x86_64-secure-code.fd", qdir / "share" / "edk2-i386-vars.fd"),
            (qdir / "share" / "qemu" / "edk2-x86_64-secure-code.fd", qdir / "share" / "qemu" / "edk2-i386-vars.fd"),
            (qdir / "OVMF_CODE_4M.secboot.fd", qdir / "OVMF_VARS_4M.ms.fd"),
            (qdir / "OVMF_CODE.secboot.fd", qdir / "OVMF_VARS.ms.fd"),
        ])
    for d in _portable_qemu_dirs(data_dir):
        candidates.extend([
            (d / "ovmf" / "OVMF_CODE_4M.secboot.fd", d / "ovmf" / "OVMF_VARS_4M.ms.fd"),
            (d / "ovmf" / "OVMF_CODE_4M.secboot.fd", d / "ovmf" / "OVMF_VARS_4M.snakeoil.fd"),
            (d / "ovmf" / "OVMF_CODE.secboot.fd", d / "ovmf" / "OVMF_VARS.ms.fd"),
            (d / "OVMF_CODE_4M.secboot.fd", d / "OVMF_VARS_4M.ms.fd"),
            (d / "OVMF_CODE.secboot.fd", d / "OVMF_VARS.ms.fd"),
        ])
    if os.name != "nt":
        candidates.extend([
            (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")),
            (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd")),
            (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
            (Path("/usr/share/OVMF/OVMF_CODE.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS.ms.fd")),
            (Path("/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd"), Path("/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd")),
            (Path("/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd"), Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")),
            (Path("/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.4m.fd"), Path("/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd")),
            (Path("/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.fd"), Path("/usr/share/edk2-ovmf/x64/OVMF_VARS.fd")),
            (Path("/usr/share/qemu/edk2-x86_64-secure-code.fd"), Path("/usr/share/qemu/edk2-i386-vars.fd")),
        ])
    for code, vars_p in candidates:
        if code.is_file():
            valid_vars = _find_sibling_ovmf_vars(code, vars_p)
            if valid_vars is not None:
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


def is_whpx_available() -> bool:
    """Return True only if Windows Hypervisor Platform (WHPX) is actually active."""
    if os.name != "nt":
        return False
    sys_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    dll_path = sys_root / "System32" / "WinHvPlatform.dll"
    if not dll_path.is_file():
        return False
    try:
        winhv = ctypes.WinDLL(str(dll_path))
        whv_get_cap = winhv.WHvGetCapability
        whv_get_cap.argtypes = [
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        whv_get_cap.restype = ctypes.c_long
        # WHvCapabilityCodeHypervisorPresent = 0x00000000
        cap_buf = ctypes.create_string_buffer(64)
        written = ctypes.c_uint32(0)
        hr = whv_get_cap(0, cap_buf, ctypes.sizeof(cap_buf), ctypes.byref(written))
        if hr != 0 or written.value < 1:
            return False
        return bool(struct.unpack_from("<I", cap_buf.raw, 0)[0])
    except (OSError, AttributeError):
        return False


def probe_x86_capabilities(data_dir: Path) -> Dict[str, object]:
    qemu_bin = find_x86_tool("qemu-system-x86_64", data_dir)
    qemu_img = find_x86_tool("qemu-img", data_dir)
    swtpm = find_x86_tool("swtpm", data_dir)
    ovmf_code, ovmf_vars = find_ovmf_pair(qemu_bin, data_dir)
    kvm_ok = is_kvm_available()
    whpx_ok = is_whpx_available()
    mem_info = detect_host_memory_info()
    qemu_32bit = is_pe_32bit(qemu_bin) if os.name == "nt" else False
    max_safe_ram = compute_max_safe_x86_ram_mb(mem_info, qemu_is_32bit=qemu_32bit)

    if sys.platform.startswith("linux"):
        accel = "kvm" if kvm_ok else "tcg"
    elif os.name == "nt":
        accel = "whpx" if whpx_ok else "tcg"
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
        "whpx_available": whpx_ok,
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


ISOENC_MAGIC = b"ISOENC\x00\x00"
ISODISK_FLAG_ENCRYPTED = 1 << 0


def is_qcow2_encrypted(path: Path) -> bool:
    """Return True if `path` is a QCOW2 image with a non-zero crypt_method (AES/LUKS)."""
    try:
        with path.open("rb") as fh:
            hdr = fh.read(36)
        if len(hdr) < 36 or hdr[:4] != b"QFI\xfb":
            return False
        crypt_method = struct.unpack_from(">I", hdr, 32)[0]
        return crypt_method != 0
    except OSError:
        return False


def is_isodisk_encrypted_bytes(data: bytes) -> bool:
    """Return True if `data` starts with an encrypted .isodisk header."""
    if len(data) < 40 or data[:8] != ISODISK_MAGIC:
        return False
    flags = struct.unpack_from("<I", data, 36)[0]
    return (flags & ISODISK_FLAG_ENCRYPTED) != 0


def is_isosnap_encrypted_bytes(data: bytes) -> bool:
    """Return True if `data` starts with the encrypted .isosnap (ISOENC) magic."""
    return len(data) >= 8 and data[:8] == ISOENC_MAGIC


def resolve_passphrase(
    args: Optional[argparse.Namespace] = None,
    *,
    prompt: str = "IsoVM passphrase: ",
    confirm: bool = False,
    required: bool = False,
) -> Optional[str]:
    """Obtain encryption passphrase safely from env var, file, or echo-free getpass()."""
    env_name = getattr(args, "passphrase_env", None) if args is not None else None
    file_path = getattr(args, "passphrase_file", None) if args is not None else None

    if env_name:
        val = os.environ.get(str(env_name))
        if not val:
            raise ValueError(f"Passphrase environment variable '{env_name}' is not set or empty")
        return val

    if file_path:
        p = Path(str(file_path)).expanduser()
        if not p.is_file():
            raise FileNotFoundError(f"Passphrase file not found: {p}")
        raw = p.read_text(encoding="utf-8")
        val = raw.rstrip("\r\n")
        if not val:
            raise ValueError(f"Passphrase file is empty: {p}")
        return val

    if not required:
        return None

    first = getpass.getpass(prompt)
    if not first:
        raise ValueError("Passphrase cannot be empty")
    if confirm:
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise ValueError("Passphrases do not match")
    return first


def write_temp_secret_file(passphrase: str, directory: Optional[Path] = None) -> Path:
    """Write passphrase bytes into a 0600 temporary file for QEMU --object secret."""
    parent = str(directory) if directory is not None else None
    if parent:
        Path(parent).mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".isovm-sec-", dir=parent)
    path = Path(tmp_name)
    try:
        if os.name != "nt":
            os.chmod(path, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(passphrase.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        return path
    except Exception:
        secure_delete_file(path)
        raise


def secure_delete_file(path: Optional[Path]) -> None:
    """Overwrite a temporary secret file with zeros, fsync, and unlink it."""
    if path is None:
        return
    try:
        if not path.exists() or path.is_symlink() or not path.is_file():
            return
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as fh:
                fh.seek(0)
                fh.write(b"\x00" * size)
                fh.flush()
                os.fsync(fh.fileno())
        path.unlink()
    except OSError:
        try:
            path.unlink()
        except OSError:
            pass


def _tls_cert_is_valid(cert_path: Path, key_path: Path) -> bool:
    """Check whether cert_path and key_path form a valid, non-expired TLS cert/key pair."""
    if not (cert_path.is_file() and key_path.is_file()):
        return False
    if cert_path.stat().st_size == 0 or key_path.stat().st_size == 0:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    except Exception:
        return False
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        res = subprocess.run(
            [openssl_bin, "x509", "-checkend", "86400", "-noout", "-in", str(cert_path)],
            capture_output=True,
            check=False,
        )
        if res.returncode != 0:
            return False
    return True


def _generate_self_signed_tls_cert(cert_path: Path, key_path: Path) -> None:
    """Generate a local self-signed TLS certificate for 127.0.0.1 / localhost (0 pip deps)."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        # Try modern OpenSSL (-addext) first, then fall back to a temporary config file
        cmd_modern = [
            openssl_bin,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "365",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ]
        res = subprocess.run(cmd_modern, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            cfg_fd, cfg_name = tempfile.mkstemp(prefix=".isovm-openssl-", suffix=".cnf", dir=str(cert_path.parent))
            try:
                cfg_text = (
                    "[req]\n"
                    "distinguished_name = dn\n"
                    "x509_extensions = v3_req\n"
                    "prompt = no\n"
                    "[dn]\n"
                    "CN = 127.0.0.1\n"
                    "[v3_req]\n"
                    "subjectAltName = IP:127.0.0.1,DNS:localhost\n"
                )
                with os.fdopen(cfg_fd, "w", encoding="utf-8") as fh:
                    fh.write(cfg_text)
                cmd_compat = [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "365",
                    "-config",
                    cfg_name,
                    "-extensions",
                    "v3_req",
                ]
                res = subprocess.run(cmd_compat, capture_output=True, text=True, check=False)
            finally:
                try:
                    os.unlink(cfg_name)
                except OSError:
                    pass
        if res.returncode != 0:
            raise RuntimeError(f"openssl failed to generate self-signed TLS certificate: {res.stderr.strip()}")
        if os.name != "nt":
            os.chmod(key_path, 0o600)
        return

    if os.name == "nt":
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin:
            # Generate an RSA-2048 self-signed cert in PowerShell and export PEM cert + PKCS#8 key
            ps_script = (
                "$rsa = [System.Security.Cryptography.RSA]::Create(2048);"
                "$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("
                "'CN=127.0.0.1', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, "
                "[System.Security.Cryptography.RSASignaturePadding]::Pkcs1);"
                "$san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new();"
                "$san.AddIpAddress([System.Net.IPAddress]::Loopback);"
                "$san.AddDnsName('localhost');"
                "$req.CertificateExtensions.Add($san.Build());"
                "$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(365));"
                "$certB64 = [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert), 'InsertLineBreaks');"
                "$keyB64 = [Convert]::ToBase64String($rsa.ExportPkcs8PrivateKey(), 'InsertLineBreaks');"
                f"[IO.File]::WriteAllText('{str(cert_path).replace(chr(39), chr(39)*2)}', \"-----BEGIN CERTIFICATE-----`n$certB64`n-----END CERTIFICATE-----`n\");"
                f"[IO.File]::WriteAllText('{str(key_path).replace(chr(39), chr(39)*2)}', \"-----BEGIN PRIVATE KEY-----`n$keyB64`n-----END PRIVATE KEY-----`n\");"
            )
            res = subprocess.run(
                [ps_bin, "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and cert_path.is_file() and key_path.is_file():
                return
            raise RuntimeError(f"PowerShell failed to generate TLS certificate: {res.stderr.strip()}")

    raise RuntimeError(
        "Cannot auto-generate TLS certificate: 'openssl' not found. "
        "Install openssl or provide --tls-cert and --tls-key."
    )


def ensure_local_tls_cert(
    data_dir: Path,
    cert_path: Optional[Path] = None,
    key_path: Optional[Path] = None,
) -> Tuple[Path, Path]:
    """Return a valid (cert_path, key_path) pair, auto-generating a local self-signed cert if needed."""
    if cert_path is not None or key_path is not None:
        if cert_path is None or key_path is None:
            raise ValueError("Both --tls-cert and --tls-key must be specified together")
        cp = Path(cert_path).expanduser().resolve()
        kp = Path(key_path).expanduser().resolve()
        if not cp.is_file():
            raise FileNotFoundError(f"TLS certificate not found: {cp}")
        if not kp.is_file():
            raise FileNotFoundError(f"TLS private key not found: {kp}")
        return cp, kp

    tls_dir = data_dir / "tls"
    cp = tls_dir / "cert.pem"
    kp = tls_dir / "key.pem"
    if not _tls_cert_is_valid(cp, kp):
        _generate_self_signed_tls_cert(cp, kp)
    if os.name != "nt" and kp.is_file():
        try:
            os.chmod(kp, 0o600)
        except OSError:
            pass
    return cp, kp


def create_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    """Create a hardened stdlib TLS 1.2+ server SSLContext."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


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
            # Standard VGA (bochs-drm) avoids Ubuntu Live ISO virtio-gpu/Wayland boot stalls on Windows QEMU.
            "vga_model": "std" if os.name == "nt" else "virtio",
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


_HMP_CSI_RE = re.compile(r"\x1b\[([0-9;?]*)([ -/]*[@-~])|\x1b[@-Z\\-_]")


def _clean_hmp_output(raw_text: str, cmd_clean: str) -> str:
    """Interpret QEMU HMP readline VT100 cursor/erase sequences and strip echoed command + prompt."""
    normalized = raw_text.replace("\r\n", "\n")
    rendered_lines: List[str] = []
    buf: List[str] = []
    col = 0
    i = 0
    n = len(normalized)
    while i < n:
        ch = normalized[i]
        if ch == "\x1b":
            m = _HMP_CSI_RE.match(normalized, i)
            if m:
                params = m.group(1) or ""
                final = m.group(2) or ""
                first_param = params.split(";")[0] if params else ""
                if final == "D":  # CUB: cursor left
                    count = int(first_param) if first_param.isdigit() else 1
                    col = max(0, col - max(1, count))
                elif final == "C":  # CUF: cursor right
                    count = int(first_param) if first_param.isdigit() else 1
                    col = min(len(buf), col + max(1, count))
                elif final == "K":  # EL: erase in line
                    mode = int(first_param) if first_param.isdigit() else 0
                    if mode == 0:
                        del buf[col:]
                    elif mode == 1:
                        for j in range(min(col, len(buf))):
                            buf[j] = " "
                    elif mode == 2:
                        buf.clear()
                        col = 0
                i = m.end()
                continue
            i += 1
            continue
        if ch == "\n":
            rendered_lines.append("".join(buf))
            buf.clear()
            col = 0
        elif ch == "\r":
            col = 0
        elif ch == "\b":
            col = max(0, col - 1)
        else:
            if col > len(buf):
                buf.extend([" "] * (col - len(buf)))
            if col < len(buf):
                buf[col] = ch
            else:
                buf.append(ch)
            col += 1
        i += 1
    rendered_lines.append("".join(buf))

    text = "\n".join(rendered_lines)
    idx = text.rfind("(qemu)")
    if idx >= 0:
        text = text[:idx]
    lines = text.split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and cmd_clean:
        first = lines[0].strip()
        if first == cmd_clean or first == f"(qemu) {cmd_clean}":
            lines.pop(0)
    return "\n".join(lines).strip()


def _is_hmp_state_blocked_error(msg: str) -> bool:
    low = (msg or "").lower()
    return (
        "state blocked" in low
        or "dirty memory tracking" in low
        or "migration blocker" in low
        or "non-migratable" in low
    )


def _is_hmp_error(msg: str) -> bool:
    low = (msg or "").lower()
    return (
        "error:" in low
        or low.startswith("error")
        or "does not support snapshots" in low
        or "could not find" in low
        or "does not exist" in low
        or "doesn't exist" in low
        or "disk-only snapshot" in low
        or "no vm state" in low
    )


def _hmp_snapshot_exists(info_out: str, snap_name: str) -> bool:
    for raw_line in (info_out or "").splitlines():
        parts = raw_line.split()
        if len(parts) >= 2 and parts[1] == snap_name and parts[0] != "ID":
            return True
    return False


class QemuX86Manager:
    """Manages an x86_64 QEMU guest (Ubuntu, Windows 10/11, ReactOS) with VNC + HMP + Serial + Internet."""

    def __init__(
        self,
        data_dir: Path,
        *,
        ephemeral: bool = False,
        encrypt: bool = False,
        passphrase: Optional[str] = None,
    ) -> None:
        self.data_dir = data_dir
        self.ephemeral = bool(ephemeral)
        self.encrypt = bool(encrypt)
        self._passphrase: Optional[str] = passphrase
        self._temp_ephemeral_files: List[Path] = []
        self._temp_secret_files: List[Path] = []
        self.lock = threading.RLock()
        self._hmp_lock = threading.Lock()
        self.proc: Optional[subprocess.Popen] = None
        self.swtpm_proc: Optional[subprocess.Popen] = None
        self.tpm_sock_path: Optional[Path] = None
        self._tpm_temp_dir: Optional[Path] = None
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
        self.disk_fmt_used: str = "qcow2"
        self._qemu_img_path: Optional[Path] = None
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

    def ensure_disk(
        self,
        disk_path: Path,
        disk_gb: int,
        qemu_img: Optional[Path],
        *,
        encrypt: bool = False,
        passphrase: Optional[str] = None,
    ) -> str:
        disk_path.parent.mkdir(parents=True, exist_ok=True)
        if disk_path.is_file() and disk_path.stat().st_size > 0:
            return detect_disk_format(disk_path)

        size_gb = max(1, int(disk_gb))
        use_luks = bool(encrypt or self.encrypt)
        eff_pass = passphrase if passphrase is not None else self._passphrase
        if use_luks:
            if qemu_img is None:
                raise RuntimeError("qemu-img vaaditaan salatun QCOW2 (LUKS) -levyn luontiin.")
            if not eff_pass:
                raise RuntimeError(
                    "Salasana vaaditaan salatun QCOW2 (LUKS) -levyn luontiin "
                    "(--encrypt / --passphrase-env / --passphrase-file)."
                )
            sec_file = write_temp_secret_file(eff_pass, directory=disk_path.parent)
            try:
                res = subprocess.run(
                    [
                        str(qemu_img),
                        "create",
                        "-f",
                        "qcow2",
                        "--object",
                        f"secret,id=sec0,file={_escape_qemu_opt(sec_file)}",
                        "-o",
                        "encrypt.format=luks,encrypt.key-secret=sec0",
                        str(disk_path),
                        f"{size_gb}G",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                secure_delete_file(sec_file)
            if res.returncode != 0:
                raise RuntimeError(
                    f"Salatun QCOW2 (LUKS) -levyn luonti epäonnistui: {(res.stderr or res.stdout or '').strip()}"
                )
            self.append_log_line(f"[IsoVM x86_64] Luotiin LUKS-salattu QCOW2-levy ({size_gb} GiB): {disk_path}")
            return "qcow2"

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
        # Place UNIX control socket in a short, comma-free temp dir (avoids AF_UNIX 108-byte & swtpm comma bugs)
        sock_dir = Path(tempfile.mkdtemp(prefix="isovm-tpm-"))
        sock_path = sock_dir / "swtpm-sock"
        state_dir_arg = tpm_dir
        if "," in str(tpm_dir):
            link_path = sock_dir / "state"
            try:
                os.symlink(str(tpm_dir), str(link_path))
                state_dir_arg = link_path
            except OSError:
                state_dir_arg = tpm_dir

        log_path = tpm_dir / "swtpm.log"
        log_fh = None
        try:
            log_fh = log_path.open("wb")
            proc = subprocess.Popen(
                [
                    str(swtpm_bin),
                    "socket",
                    "--tpmstate",
                    f"dir={state_dir_arg}",
                    "--ctrl",
                    f"type=unixio,path={sock_path},terminate",
                    "--tpm2",
                    "--terminate",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=log_fh,
            )
        except OSError as exc:
            if log_fh is not None:
                try:
                    log_fh.close()
                except OSError:
                    pass
            shutil.rmtree(sock_dir, ignore_errors=True)
            self.append_log_line(f"[IsoVM x86_64] swtpm käynnistys epäonnistui: {exc}")
            return None
        finally:
            if log_fh is not None:
                try:
                    log_fh.close()
                except OSError:
                    pass

        deadline = time.monotonic() + 2.5
        while not sock_path.exists():
            if proc.poll() is not None:
                err = ""
                try:
                    err = log_path.read_text(encoding="utf-8", errors="replace").strip()
                except OSError:
                    pass
                shutil.rmtree(sock_dir, ignore_errors=True)
                self.append_log_line(f"[IsoVM x86_64] swtpm käynnistys epäonnistui: {err}")
                return None
            if time.monotonic() >= deadline:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
                except Exception:
                    pass
                shutil.rmtree(sock_dir, ignore_errors=True)
                self.append_log_line("[IsoVM x86_64] swtpm aikakatkaisu — jatketaan ilman TPM 2.0:aa.")
                return None
            time.sleep(0.03)
        self.swtpm_proc = proc
        self.tpm_sock_path = sock_path
        self._tpm_temp_dir = sock_dir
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
                    self.swtpm_proc.wait(timeout=2.0)
                except Exception:
                    pass
            self.swtpm_proc = None
        if self.tpm_sock_path is not None:
            try:
                self.tpm_sock_path.unlink()
            except OSError:
                pass
            self.tpm_sock_path = None
        if self._tpm_temp_dir is not None:
            shutil.rmtree(self._tpm_temp_dir, ignore_errors=True)
            self._tpm_temp_dir = None
        for sec_p in self._temp_secret_files:
            secure_delete_file(sec_p)
        self._temp_secret_files.clear()
        for eph_p in self._temp_ephemeral_files:
            try:
                if eph_p.is_file():
                    eph_p.unlink()
            except OSError:
                pass
        self._temp_ephemeral_files.clear()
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
        with self._hmp_lock:
            with self.lock:
                if not self.is_running() or self.monitor_port is None:
                    return False, "x86_64 VM ei ole käynnissä."
                port = self.monitor_port
            cmd_clean = cmd.strip()
            deadline = time.monotonic() + max(0.2, float(timeout))
            try:
                conn_timeout = max(0.2, min(2.0, deadline - time.monotonic()))
                with socket.create_connection(("127.0.0.1", port), timeout=conn_timeout) as s:
                    s.settimeout(0.25)
                    # Drain initial QEMU monitor greeting until "(qemu) " prompt arrives
                    banner_buf = bytearray()
                    banner_deadline = min(deadline, time.monotonic() + min(1.5, max(0.4, timeout * 0.4)))
                    while time.monotonic() < banner_deadline:
                        if b"(qemu) " in banner_buf:
                            break
                        try:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            banner_buf.extend(chunk)
                        except socket.timeout:
                            continue

                    s.sendall((cmd_clean + "\n").encode("utf-8"))

                    resp_buf = bytearray()
                    got_prompt = False
                    while time.monotonic() < deadline:
                        try:
                            data = s.recv(4096)
                            if not data:
                                break
                            resp_buf.extend(data)
                            if b"(qemu) " in resp_buf:
                                got_prompt = True
                                break
                        except socket.timeout:
                            continue

                    if not got_prompt and time.monotonic() >= deadline:
                        return False, "QEMU monitor timeout"

                    text = resp_buf.decode("utf-8", errors="replace")
                    return True, _clean_hmp_output(text, cmd_clean)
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
            is_ephemeral = bool(self.ephemeral or profile.get("ephemeral", False))
            want_encrypt = bool(self.encrypt or profile.get("encrypt", False))
            eff_passphrase = (
                str(profile["passphrase"])
                if profile.get("passphrase")
                else self._passphrase
            )
            disk_fmt = self.ensure_disk(
                disk_path,
                disk_gb,
                qemu_img,
                encrypt=want_encrypt,
                passphrase=eff_passphrase,
            )
            disk_is_luks = (disk_fmt == "qcow2" and is_qcow2_encrypted(disk_path))
            if disk_is_luks and not eff_passphrase:
                msg = (
                    f"Virtuaalilevy {disk_path} on LUKS-salattu QCOW2. "
                    "Anna salasana (--encrypt, --passphrase-env tai --passphrase-file)."
                )
                self.last_error = msg
                raise RuntimeError(msg)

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
            # For Windows 11 (guest_os == "windows" + TPM + UEFI), prefer Secure Boot OVMF
            fw_pflash_args: List[str] = []
            use_secboot = False
            if firmware == "uefi":
                if is_windows and tpm_req:
                    sb_code, sb_vars = find_ovmf_secboot_pair(qemu_bin, self.data_dir)
                    if sb_code is not None and sb_vars is not None:
                        ovmf_code = sb_code
                        ovmf_vars_tpl = sb_vars
                        use_secboot = True

                if ovmf_code is not None:
                    if ovmf_vars_tpl is not None:
                        vars_stem = "OVMF_VARS_SECBOOT" if use_secboot else "OVMF_VARS"
                        vars_qcow2 = profile_dir / f"{vars_stem}.qcow2"
                        vars_raw = profile_dir / f"{vars_stem}.fd"
                        vars_fmt = "raw"
                        vars_path = vars_raw
                        if is_ephemeral:
                            # Copy OVMF_VARS to a temp file deleted on exit so host NVRAM is never modified
                            src_vars = vars_raw if vars_raw.is_file() else ovmf_vars_tpl
                            tmp_fd, tmp_vars_name = tempfile.mkstemp(prefix="isovm-ovmf-vars-", suffix=".fd")
                            os.close(tmp_fd)
                            tmp_vars_path = Path(tmp_vars_name)
                            shutil.copyfile(src_vars, tmp_vars_path)
                            self._temp_ephemeral_files.append(tmp_vars_path)
                            vars_fmt = "raw"
                            vars_path = tmp_vars_path
                        else:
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
                else:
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

            def _build_args(
                attempt_ram_mb: int,
                vnc_disp: int,
                mon_port: int,
                ser_port: int,
                tpm_sock: Optional[Path],
                luks_secret_file: Optional[Path] = None,
            ) -> List[str]:
                return self._compose_qemu_args(
                    qemu_bin=qemu_bin,
                    effective_accel=effective_accel,
                    attempt_ram_mb=attempt_ram_mb,
                    cpus=cpus,
                    is_windows=is_windows,
                    firmware=firmware,
                    use_secboot=use_secboot,
                    fw_pflash_args=fw_pflash_args,
                    disk_path=disk_path,
                    disk_fmt=disk_fmt,
                    disk_bus=disk_bus,
                    disk_boot_idx=disk_boot_idx,
                    iso_path=iso_path,
                    cd_boot_idx=cd_boot_idx,
                    drv_path=drv_path,
                    nic_model=nic_model,
                    net_enabled=net_enabled,
                    vga_model=vga_model,
                    audio_mode=audio_mode,
                    vnc_disp=vnc_disp,
                    mon_port=mon_port,
                    ser_port=ser_port,
                    tpm_sock=tpm_sock,
                    ephemeral=is_ephemeral,
                    luks_secret_file=luks_secret_file,
                )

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

                luks_secret_file: Optional[Path] = None
                if disk_is_luks and eff_passphrase:
                    luks_secret_file = write_temp_secret_file(eff_passphrase, directory=profile_dir)
                    self._temp_secret_files.append(luks_secret_file)

                args = _build_args(attempt_ram_mb, vnc_disp, mon_port, ser_port, tpm_sock, luks_secret_file)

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
                # QEMU has finished opening the LUKS secret file once VNC is ready; wipe it immediately
                if luks_secret_file is not None:
                    secure_delete_file(luks_secret_file)
                    if luks_secret_file in self._temp_secret_files:
                        self._temp_secret_files.remove(luks_secret_file)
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
            self.disk_fmt_used = disk_fmt
            self._qemu_img_path = qemu_img
            self.ram_mb_used = final_ram_mb
            self.ram_adjusted_from_mb = ram_adjusted_from_mb
            self._stop_threads.clear()

            # Background stderr reader (also detects silent WHPX/KVM -> TCG fallback)
            def _stderr_pump(p: subprocess.Popen) -> None:
                if p.stderr is None:
                    return
                fallback_noted = False
                try:
                    for raw_line in iter(p.stderr.readline, b""):
                        if not raw_line:
                            break
                        self._append_log(b"[QEMU] " + raw_line.replace(b"\n", b"\r\n"))
                        if not fallback_noted:
                            low = raw_line.decode("utf-8", errors="replace").lower()
                            if (
                                "falling back to tcg" in low
                                or "whpx: no accelerator found" in low
                                or "failed to initialize whpx" in low
                                or "failed to initialize kvm" in low
                            ):
                                fallback_noted = True
                                with self.lock:
                                    self.accel_used = "tcg"
                                self.append_log_line(
                                    "[IsoVM x86_64] Huom: Laitteistokiihdytys ei ollut käytettävissä — "
                                    "QEMU vaihtoi ohjelmistotilaan (TCG). Ubuntu Live -käynnistys kestää TCG:llä "
                                    "useita minuutteja; paina Esc näytössä nähdäksesi käynnistyslokin."
                                )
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

            # If profile asked for air-gap initially, QEMU was launched paused (-S):
            # verify NIC link is disabled BEFORE resuming CPU so there is zero boot-time leak window.
            if not net_enabled:
                ok_link, out_link = self.send_hmp("set_link nic0 off", timeout=3.0)
                if not ok_link:
                    self.stop()
                    self.last_error = f"Air-gap link disable failed: {out_link}"
                    raise RuntimeError(self.last_error)
                ok_cont, out_cont = self.send_hmp("cont", timeout=3.0)
                if not ok_cont:
                    self.stop()
                    self.last_error = f"Failed to resume guest after air-gap setup: {out_cont}"
                    raise RuntimeError(self.last_error)

            if vnc_ready:
                self.append_log_line(f"[IsoVM x86_64] VNC-näyttö valmis (127.0.0.1:{vnc_port}).")
            return self.status_dict()

    @staticmethod
    def _compose_qemu_args(
        *,
        qemu_bin: Path,
        effective_accel: str,
        attempt_ram_mb: int,
        cpus: int,
        is_windows: bool,
        firmware: str,
        use_secboot: bool,
        fw_pflash_args: List[str],
        disk_path: Path,
        disk_fmt: str,
        disk_bus: str,
        disk_boot_idx: int,
        iso_path: Optional[Path],
        cd_boot_idx: int,
        drv_path: Optional[Path],
        nic_model: str,
        net_enabled: bool,
        vga_model: str,
        audio_mode: str,
        vnc_disp: int,
        mon_port: int,
        ser_port: int,
        tpm_sock: Optional[Path],
        ephemeral: bool = False,
        luks_secret_file: Optional[Path] = None,
    ) -> List[str]:
        cmd: List[str] = [str(qemu_bin)]

        # 1. Accelerator with safe multi-threaded TCG fallback
        tcg_accel = "tcg,thread=multi" if cpus > 1 else "tcg"
        if effective_accel == "kvm":
            cmd += ["-accel", "kvm", "-accel", tcg_accel]
        elif effective_accel == "whpx":
            cmd += ["-accel", "whpx,kernel-irqchip=off", "-accel", tcg_accel]
        elif effective_accel == "hvf":
            cmd += ["-accel", "hvf", "-accel", tcg_accel]
        else:
            cmd += ["-accel", tcg_accel]

        # 2. Machine, RAM, CPU, RTC
        if use_secboot:
            machine_spec = "q35,smm=on"
        elif disk_bus == "ide" and firmware != "uefi":
            machine_spec = "pc"
        else:
            machine_spec = "q35"
        if effective_accel == "whpx":
            # Disable HPET under WHPX: avoids Linux 6.x / Ubuntu timer deadlocks after GRUB.
            machine_spec += ",hpet=off"
        cmd += ["-machine", machine_spec, "-m", f"{attempt_ram_mb}M"]
        if use_secboot:
            cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
        if cpus > 1:
            cmd += ["-smp", f"{cpus},sockets=1,cores={cpus},threads=1"]

        # Prevent OVMF UEFI #PF crash on hosts with wide physical address spaces (>39 bits) under KVM
        kvm_phys_bits = ",host-phys-bits=on,host-phys-bits-limit=39" if (effective_accel == "kvm" and attempt_ram_mb <= 32768) else ""
        if is_windows:
            if effective_accel == "kvm":
                cmd += [
                    "-cpu",
                    f"host{kvm_phys_bits},hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer",
                ]
            elif effective_accel == "whpx":
                cmd += ["-cpu", "max,vmx=off,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"]
            else:
                cmd += ["-cpu", "max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"]
            cmd += ["-rtc", "base=localtime,clock=host"]
        else:
            if effective_accel == "kvm":
                cmd += ["-cpu", f"host{kvm_phys_bits}"]
            elif effective_accel == "whpx":
                # Avoid `-cpu max` under WHPX for Linux guests: modern Ubuntu kernels hang/spin
                # on unsupported WHPX CPUID/MSR/VMX features; x86-64-v2 baseline works on WHPX & TCG.
                cmd += ["-cpu", "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16"]
            else:
                cmd += ["-cpu", "max"]
            cmd += ["-rtc", "base=utc,clock=host"]

        cmd += ["-boot", "menu=on"]
        if not net_enabled:
            # Start guest CPU stopped so we can verify `set_link nic0 off` before guest executes any instruction
            cmd += ["-S"]

        # 3. Firmware (UEFI OVMF via pflash or default SeaBIOS)
        if fw_pflash_args:
            cmd += fw_pflash_args

        # 4. Ephemeral (-snapshot) and LUKS secret object (if encrypted QCOW2)
        if ephemeral:
            cmd += ["-snapshot"]
        if luks_secret_file is not None:
            cmd += ["-object", f"secret,id=sec0,file={_escape_qemu_opt(luks_secret_file)}"]

        # 5. Primary virtual disk
        disk_drive_spec = f"id=disk0,if=none,format={disk_fmt},file={_escape_qemu_opt(disk_path)}"
        if luks_secret_file is not None:
            disk_drive_spec += ",encrypt.key-secret=sec0"
        cmd += ["-drive", disk_drive_spec]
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

    def save_snapshot(self, name: str = "snap_latest") -> Dict[str, object]:
        with self.lock:
            if not self.is_running():
                return {"ok": False, "error": "x86_64 VM ei ole käynnissä."}
            accel = (self.accel_used or "tcg").lower()
            disk_fmt = (self.disk_fmt_used or "qcow2").lower()

        ok, out = self.send_hmp(f"savevm {name}", timeout=45.0)
        if not ok:
            return {"ok": False, "error": out or "QEMU monitor -virhe snapshotia tallennettaessa."}

        if not _is_hmp_error(out):
            self.append_log_line(f"[IsoVM x86_64] Live-snapshot '{name}' tallennettu (RAM + QCOW2).")
            return {"ok": True, "mode": "live", "accel": accel, "output": out}

        if _is_hmp_state_blocked_error(out):
            if disk_fmt != "qcow2":
                return {
                    "ok": False,
                    "error": (
                        f"Live-snapshot (savevm) ei ole tuettu {accel.upper()}-kiihdytyksellä "
                        "(QEMU:n rajoitus: dirty memory tracking puuttuu), eikä nykyinen levy ole QCOW2-muodossa. "
                        "Vaihda CPU-kiihdytys TCG-tilaan täyttä live-snapshotia varten."
                    ),
                }
            # Fallback for WHPX / non-migratable accelerators: internal QCOW2 disk-only snapshot on disk0
            self.send_hmp(f"snapshot_delete_blkdev_internal disk0 {name}", timeout=10.0)
            ok_d, out_d = self.send_hmp(f"snapshot_blkdev_internal disk0 {name}", timeout=30.0)
            if ok_d and not _is_hmp_error(out_d):
                notice = (
                    f"Levy-snapshot tallennettu (QCOW2, vain levy — {accel.upper()}-kiihdytys ei tue "
                    "RAM-tilan live-snapshotia). Täysi RAM+levy live-snapshot (esim. Ubuntu Live) "
                    "toimii KVM- tai TCG-kiihdytyksellä."
                )
                self.append_log_line(f"[IsoVM x86_64] {notice}")
                return {
                    "ok": True,
                    "mode": "disk",
                    "accel": accel,
                    "output": out_d,
                    "notice": notice,
                }
            detail = out_d or out
            return {
                "ok": False,
                "error": (
                    f"Live-snapshot ei ole tuettu {accel.upper()}-kiihdytyksellä ja QCOW2 levy-snapshot "
                    f"epäonnistui: {detail}"
                ),
            }

        return {"ok": False, "error": out}

    def _restore_disk_snapshot_offline(self, name: str, accel: str) -> Dict[str, object]:
        ok_info, info_out = self.send_hmp("info snapshots", timeout=5.0)
        if not ok_info or not _hmp_snapshot_exists(info_out, name):
            return {
                "ok": False,
                "error": f"Tallennettua snapshotia ('{name}') ei löytynyt. Tallenna ensin snapshot (F5).",
            }

        with self.lock:
            if not self.active_profile:
                return {"ok": False, "error": "Aktiivista x86_64-profiilia ei löytynyt."}
            disk_fmt = (self.disk_fmt_used or "qcow2").lower()
            if disk_fmt != "qcow2":
                return {"ok": False, "error": "Levy-snapshotin palautus vaatii QCOW2-levyn."}
            profile = dict(self.active_profile)
            profile["net_enabled"] = self.net_enabled
            disk_path = Path(str(profile.get("disk_path") or ""))
            qemu_img = self._qemu_img_path or find_x86_tool("qemu-img", self.data_dir)
            if qemu_img is None:
                return {
                    "ok": False,
                    "error": "qemu-img puuttuu — levy-snapshotin palautus ei onnistu ilman qemu-img-työkalua.",
                }
            if not disk_path.is_file():
                return {"ok": False, "error": f"Virtuaalilevyä ei löytynyt: {disk_path}"}

            self.stop()
            revert_res = None
            for attempt in range(2):
                revert_res = subprocess.run(
                    [str(qemu_img), "snapshot", "-a", name, str(disk_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if revert_res.returncode == 0:
                    break
                if attempt == 0:
                    time.sleep(0.3)

            if revert_res is None or revert_res.returncode != 0:
                err_msg = (
                    (revert_res.stderr or revert_res.stdout or "").strip()
                    if revert_res is not None
                    else "tuntematon virhe"
                )
                try:
                    self.start(profile)
                except Exception:
                    pass
                return {
                    "ok": False,
                    "error": f"QCOW2 levy-snapshotin palautus (qemu-img) epäonnistui: {err_msg}",
                }

            try:
                st = self.start(profile)
            except Exception as exc:
                return {
                    "ok": False,
                    "error": f"Levy-snapshot palautettiin, mutta VM:n uudelleenkäynnistys epäonnistui: {exc}",
                }

            notice = (
                f"Levy-snapshot palautettu (QCOW2) ja VM käynnistetty uudelleen "
                f"({accel.upper()}-kiihdytys ei tue live-RAM-tilan palautusta)."
                if accel == "whpx"
                else "Levy-snapshot palautettu (QCOW2) ja VM käynnistetty uudelleen."
            )
            self.append_log_line(f"[IsoVM x86_64] {notice}")
            return {
                "ok": True,
                "mode": "disk",
                "restarted": True,
                "active_x86": st,
                "notice": notice,
            }

    def load_snapshot(self, name: str = "snap_latest") -> Dict[str, object]:
        with self.lock:
            if not self.is_running():
                return {"ok": False, "error": "x86_64 VM ei ole käynnissä."}
            accel = (self.accel_used or "tcg").lower()

        if accel == "whpx":
            return self._restore_disk_snapshot_offline(name, accel)

        ok, out = self.send_hmp(f"loadvm {name}", timeout=45.0)
        if not ok:
            return {"ok": False, "error": out or "QEMU monitor -virhe snapshotia palautettaessa."}

        if not _is_hmp_error(out):
            self.append_log_line(f"[IsoVM x86_64] Live-snapshot '{name}' palautettu (RAM + QCOW2).")
            return {"ok": True, "mode": "live", "accel": accel, "output": out}

        low = out.lower()
        if (
            "disk-only snapshot" in low
            or "does not exist in one or more devices" in low
            or "no vm state" in low
            or _is_hmp_state_blocked_error(out)
        ):
            return self._restore_disk_snapshot_offline(name, accel)

        return {"ok": False, "error": out}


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


MAX_WS_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB safety cap per WS frame/message


class _WsFrameParser:
    """Incremental RFC 6455 client-to-server WebSocket frame parser."""

    def __init__(self, max_frame_bytes: int = MAX_WS_FRAME_BYTES) -> None:
        self.buf = bytearray()
        self.max_frame_bytes = max_frame_bytes
        self.frag_opcode: Optional[int] = None
        self.frag_chunks: List[bytes] = []
        self.frag_size: int = 0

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
            if length > self.max_frame_bytes:
                raise ValueError(f"WebSocket frame payload too large ({length} > {self.max_frame_bytes})")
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
                    self.frag_size = len(payload)
            else:
                if self.frag_opcode is not None:
                    self.frag_size += len(payload)
                    if self.frag_size > self.max_frame_bytes:
                        raise ValueError(
                            f"WebSocket fragmented message too large ({self.frag_size} > {self.max_frame_bytes})"
                        )
                    self.frag_chunks.append(payload)
                    if fin:
                        frames.append((self.frag_opcode, b"".join(self.frag_chunks)))
                        self.frag_opcode = None
                        self.frag_chunks = []
                        self.frag_size = 0
        return frames


def proxy_websocket_to_vnc(
    client_sock: socket.socket,
    vnc_port: int,
    initial_data: bytes = b"",
) -> None:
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

        def _handle_client_bytes(raw_bytes: bytes) -> bool:
            try:
                frames = parser.feed(raw_bytes)
            except ValueError:
                try:
                    client_sock.setblocking(True)
                    _ws_send_frame(client_sock, 0x8, struct.pack("!H", 1009) + b"Message too big")
                except OSError:
                    pass
                return False
            for opcode, payload in frames:
                if opcode == 0x8:  # Close
                    try:
                        client_sock.setblocking(True)
                        _ws_send_frame(client_sock, 0x8, b"")
                    except OSError:
                        pass
                    return False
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
            return True

        if initial_data and not _handle_client_bytes(initial_data):
            return

        while True:
            client_pending = isinstance(client_sock, ssl.SSLSocket) and client_sock.pending() > 0
            if client_pending:
                readable = [client_sock]
                errored = []
            else:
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
                except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    continue
                except OSError:
                    break
                if not ws_raw:
                    break
                if not _handle_client_bytes(ws_raw):
                    return
    except OSError:
        pass
    finally:
        try:
            vnc_sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Multi-Console Emulator Backend, Portable Launcher & Offscreen Streamer
# (0 required pip deps — pure Python stdlib + ctypes X11/Win32 capture)
# ---------------------------------------------------------------------------
EMULATOR_CONSOLES: Dict[str, Dict[str, object]] = {
    "nes": {
        "id": "nes",
        "name": "NES",
        "mode": "wasm",
        "core": "fceumm",
        "exts": [".nes", ".fds", ".unif", ".unf", ".zip"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "snes": {
        "id": "snes",
        "name": "SNES",
        "mode": "wasm",
        "core": "snes9x",
        "exts": [".sfc", ".smc", ".swc", ".fig", ".zip"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "gb": {
        "id": "gb",
        "name": "Game Boy",
        "mode": "wasm",
        "core": "gambatte",
        "exts": [".gb", ".gbc", ".sgb", ".zip"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "gba": {
        "id": "gba",
        "name": "GBA",
        "mode": "wasm",
        "core": "mgba",
        "exts": [".gba", ".agb", ".zip"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "n64": {
        "id": "n64",
        "name": "N64",
        "mode": "wasm",
        "core": "mupen64plus_next",
        "exts": [".z64", ".n64", ".v64", ".zip"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "ps1": {
        "id": "ps1",
        "name": "PS1",
        "mode": "wasm",
        "core": "pcsx_rearmed",
        "exts": [".bin", ".cue", ".chd", ".iso", ".pbp", ".img", ".zip"],
        "bios_required": False,
        "bios_recommended": True,
    },
    "gamecube": {
        "id": "gamecube",
        "name": "GameCube",
        "mode": "native-stream",
        "core": "dolphin",
        "exts": [".iso", ".gcm", ".rvz", ".gcz", ".ciso", ".wbfs", ".dol", ".elf"],
        "bios_required": False,
        "bios_recommended": False,
    },
    "ps2": {
        "id": "ps2",
        "name": "PS2",
        "mode": "native-stream",
        "core": "pcsx2",
        "exts": [".iso", ".chd", ".cso", ".gz", ".bin", ".mdf"],
        "bios_required": True,
        "bios_recommended": True,
    },
    "ps3": {
        "id": "ps3",
        "name": "PS3",
        "mode": "native-stream",
        "core": "rpcs3",
        "exts": [".iso", ".pkg", ".bin", ".sfb"],
        "bios_required": True,
        "bios_recommended": True,
    },
}

# Generic archive/disc extensions excluded when scanning/serving from ~/Downloads
SHARED_DIR_EXCLUDED_EXTS = {".zip", ".gz", ".iso", ".bin", ".img", ".elf", ".tar"}

WEB_CORES_MIME_TYPES: Dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".wasm": "application/wasm",
    ".data": "application/octet-stream",
    ".bin": "application/octet-stream",
    ".json": "application/json; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
    ".zip": "application/octet-stream",
    ".7z": "application/octet-stream",
}

DOM_CODE_TO_X11_KEYSYM: Dict[str, int] = {
    **{f"Key{chr(c)}": 0x0061 + (c - ord("A")) for c in range(ord("A"), ord("Z") + 1)},
    **{f"Digit{d}": 0x0030 + d for d in range(10)},
    **{f"F{i}": 0xFFBE + (i - 1) for i in range(1, 13)},
    "ArrowUp": 0xFF52,
    "ArrowDown": 0xFF54,
    "ArrowLeft": 0xFF51,
    "ArrowRight": 0xFF53,
    "Enter": 0xFF0D,
    "NumpadEnter": 0xFF8D,
    "Space": 0x0020,
    "Escape": 0xFF1B,
    "Tab": 0xFF09,
    "Backspace": 0xFF08,
    "Delete": 0xFFFF,
    "Insert": 0xFF63,
    "Home": 0xFF50,
    "End": 0xFF57,
    "PageUp": 0xFF55,
    "PageDown": 0xFF56,
    "ShiftLeft": 0xFFE1,
    "ShiftRight": 0xFFE2,
    "ControlLeft": 0xFFE3,
    "ControlRight": 0xFFE4,
    "AltLeft": 0xFFE9,
    "AltRight": 0xFFEA,
    "Minus": 0x002D,
    "Equal": 0x003D,
    "BracketLeft": 0x005B,
    "BracketRight": 0x005D,
    "Backslash": 0x005C,
    "Semicolon": 0x003B,
    "Quote": 0x0027,
    "Backquote": 0x0060,
    "Comma": 0x002C,
    "Period": 0x002E,
    "Slash": 0x002F,
}

DOM_CODE_TO_WIN_VK: Dict[str, int] = {
    **{f"Key{chr(c)}": c for c in range(ord("A"), ord("Z") + 1)},
    **{f"Digit{d}": 0x30 + d for d in range(10)},
    **{f"F{i}": 0x70 + (i - 1) for i in range(1, 13)},
    "ArrowLeft": 0x25,
    "ArrowUp": 0x26,
    "ArrowRight": 0x27,
    "ArrowDown": 0x28,
    "Enter": 0x0D,
    "NumpadEnter": 0x0D,
    "Space": 0x20,
    "Escape": 0x1B,
    "Tab": 0x09,
    "Backspace": 0x08,
    "Delete": 0x2E,
    "Insert": 0x2D,
    "Home": 0x24,
    "End": 0x23,
    "PageUp": 0x21,
    "PageDown": 0x22,
    "ShiftLeft": 0xA0,
    "ShiftRight": 0xA1,
    "ControlLeft": 0xA2,
    "ControlRight": 0xA3,
    "AltLeft": 0xA4,
    "AltRight": 0xA5,
    "Minus": 0xBD,
    "Equal": 0xBB,
    "BracketLeft": 0xDB,
    "BracketRight": 0xDD,
    "Backslash": 0xDC,
    "Semicolon": 0xBA,
    "Quote": 0xDE,
    "Backquote": 0xC0,
    "Comma": 0xBC,
    "Period": 0xBE,
    "Slash": 0xBF,
}

# Standard W3C Gamepad button index -> DOM KeyboardEvent.code for native 3D emulators
GAMEPAD_BUTTON_TO_DOM_CODE: Dict[int, str] = {
    0: "KeyX",         # A / Cross
    1: "KeyZ",         # B / Circle
    2: "KeyA",         # X / Square
    3: "KeyS",         # Y / Triangle
    4: "KeyQ",         # L1
    5: "KeyE",         # R1
    6: "KeyC",         # L2
    7: "KeyV",         # R2
    8: "Space",        # Select / Back
    9: "Enter",        # Start
    12: "ArrowUp",     # D-pad Up
    13: "ArrowDown",   # D-pad Down
    14: "ArrowLeft",   # D-pad Left
    15: "ArrowRight",  # D-pad Right
}


def resolve_emulators_dir(data_dir: Path) -> Path:
    """Return primary writable emulators directory and ensure console subfolders exist."""
    emu_dir = Path(data_dir).expanduser().resolve() / "emulators"
    emu_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("roms", "bios", "saves"):
        for cid in EMULATOR_CONSOLES:
            (emu_dir / sub / cid).mkdir(parents=True, exist_ok=True)
    return emu_dir


def _emulator_search_dirs(data_dir: Path) -> List[Path]:
    """Ordered, deduplicated candidate directories containing portable emulator bundles."""
    sd = _script_dir()
    raw = [
        Path(data_dir).expanduser().resolve() / "emulators",
        sd / "emulators",
        sd.parent / "emulators",
        Path.cwd() / "emulators",
    ]
    out: List[Path] = []
    seen: set = set()
    for p in raw:
        try:
            rp = p.resolve()
        except OSError:
            rp = p
        key = str(rp)
        if key not in seen:
            seen.add(key)
            out.append(rp)
    return out


def _collect_descendant_pids(root_pid: int) -> set:
    """Collect root_pid and all descendant PIDs (important for AppImage wrappers on Linux)."""
    pids = {root_pid}
    if not sys.platform.startswith("linux"):
        return pids
    children_map: Dict[int, List[int]] = {}
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            try:
                with open(f"/proc/{pid}/stat", "r", encoding="ascii", errors="ignore") as fh:
                    stat_txt = fh.read()
                rparen = stat_txt.rfind(")")
                if rparen > 0:
                    rest = stat_txt[rparen + 2 :].split()
                    if len(rest) >= 2:
                        ppid = int(rest[1])
                        children_map.setdefault(ppid, []).append(pid)
            except OSError:
                continue
    except OSError:
        return pids

    queue = [root_pid]
    while queue:
        cur = queue.pop()
        for ch in children_map.get(cur, ()):
            if ch not in pids:
                pids.add(ch)
                queue.append(ch)
    return pids


def _bgra_to_rgba(raw: bytes, width: int, height: int, stride: int, alpha_plane: bytes) -> bytes:
    """Convert 32-bit BGRA/BGRX buffer to packed RGBA8888 using C-speed bytearray slicing."""
    row_bytes = width * 4
    expected = row_bytes * height
    if stride == row_bytes and len(raw) >= expected:
        src = raw[:expected]
    else:
        buf = bytearray(expected)
        for y in range(height):
            s = y * stride
            d = y * row_bytes
            chunk = raw[s : s + row_bytes]
            buf[d : d + len(chunk)] = chunk
        src = bytes(buf)
    rgba = bytearray(expected)
    rgba[0::4] = src[2::4]
    rgba[1::4] = src[1::4]
    rgba[2::4] = src[0::4]
    rgba[3::4] = alpha_plane
    return bytes(rgba)


# ---------------------------------------------------------------------------
# Pure-ctypes X11 Offscreen Capture + Input Backend (Tier 1 Xvfb / Tier 2 XComposite)
# ---------------------------------------------------------------------------
_X11_ERROR_HANDLER_CB = None
_X11_THREADS_INIT_DONE = False


class _XWindowAttributes(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("border_width", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("visual", ctypes.c_void_p),
        ("root", ctypes.c_ulong),
        ("c_class", ctypes.c_int),
        ("bit_gravity", ctypes.c_int),
        ("win_gravity", ctypes.c_int),
        ("backing_store", ctypes.c_int),
        ("backing_planes", ctypes.c_ulong),
        ("backing_pixel", ctypes.c_ulong),
        ("save_under", ctypes.c_int),
        ("colormap", ctypes.c_ulong),
        ("map_installed", ctypes.c_int),
        ("map_state", ctypes.c_int),
        ("all_event_masks", ctypes.c_long),
        ("your_event_mask", ctypes.c_long),
        ("do_not_propagate_mask", ctypes.c_long),
        ("override_redirect", ctypes.c_int),
        ("screen", ctypes.c_void_p),
    ]


class _XImageFuncs(ctypes.Structure):
    _fields_ = [
        ("create_image", ctypes.c_void_p),
        ("destroy_image", ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p)),
        ("get_pixel", ctypes.c_void_p),
        ("put_pixel", ctypes.c_void_p),
        ("sub_image", ctypes.c_void_p),
        ("add_pixel", ctypes.c_void_p),
    ]


class _XImage(ctypes.Structure):
    _fields_ = [
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("xoffset", ctypes.c_int),
        ("format", ctypes.c_int),
        ("data", ctypes.c_void_p),
        ("byte_order", ctypes.c_int),
        ("bitmap_unit", ctypes.c_int),
        ("bitmap_bit_order", ctypes.c_int),
        ("bitmap_pad", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("bytes_per_line", ctypes.c_int),
        ("bits_per_pixel", ctypes.c_int),
        ("red_mask", ctypes.c_ulong),
        ("green_mask", ctypes.c_ulong),
        ("blue_mask", ctypes.c_ulong),
        ("obdata", ctypes.c_void_p),
        ("f", _XImageFuncs),
    ]


class _XKeyEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("root", ctypes.c_ulong),
        ("subwindow", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("x_root", ctypes.c_int),
        ("y_root", ctypes.c_int),
        ("state", ctypes.c_uint),
        ("keycode", ctypes.c_uint),
        ("same_screen", ctypes.c_int),
    ]


class _XButtonEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("root", ctypes.c_ulong),
        ("subwindow", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("x_root", ctypes.c_int),
        ("y_root", ctypes.c_int),
        ("state", ctypes.c_uint),
        ("button", ctypes.c_uint),
        ("same_screen", ctypes.c_int),
    ]


class _XMotionEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("root", ctypes.c_ulong),
        ("subwindow", ctypes.c_ulong),
        ("time", ctypes.c_ulong),
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("x_root", ctypes.c_int),
        ("y_root", ctypes.c_int),
        ("state", ctypes.c_uint),
        ("is_hint", ctypes.c_char),
        ("same_screen", ctypes.c_int),
    ]


class _XClientMessageData(ctypes.Union):
    _fields_ = [
        ("b", ctypes.c_char * 20),
        ("s", ctypes.c_short * 10),
        ("l", ctypes.c_long * 5),
    ]


class _XClientMessageEvent(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_int),
        ("serial", ctypes.c_ulong),
        ("send_event", ctypes.c_int),
        ("display", ctypes.c_void_p),
        ("window", ctypes.c_ulong),
        ("message_type", ctypes.c_ulong),
        ("format", ctypes.c_int),
        ("data", _XClientMessageData),
    ]


class _XEvent(ctypes.Union):
    _fields_ = [
        ("type", ctypes.c_int),
        ("xkey", _XKeyEvent),
        ("xbutton", _XButtonEvent),
        ("xmotion", _XMotionEvent),
        ("xclient", _XClientMessageEvent),
        ("pad", ctypes.c_long * 24),
    ]


def _load_x11_libs() -> Tuple[Optional[ctypes.CDLL], Optional[ctypes.CDLL], Optional[ctypes.CDLL]]:
    global _X11_ERROR_HANDLER_CB, _X11_THREADS_INIT_DONE
    try:
        x11 = ctypes.CDLL("libX11.so.6")
    except OSError:
        return None, None, None

    if not _X11_THREADS_INIT_DONE:
        try:
            x11.XInitThreads()
        except Exception:
            pass
        _X11_THREADS_INIT_DONE = True

    if _X11_ERROR_HANDLER_CB is None:
        cb_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        _X11_ERROR_HANDLER_CB = cb_type(lambda _dpy, _ev: 0)
        try:
            x11.XSetErrorHandler.argtypes = [ctypes.c_void_p]
            x11.XSetErrorHandler.restype = ctypes.c_void_p
            x11.XSetErrorHandler(_X11_ERROR_HANDLER_CB)
        except Exception:
            pass

    # Configure function signatures on libX11
    x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
    x11.XOpenDisplay.restype = ctypes.c_void_p
    x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
    x11.XCloseDisplay.restype = ctypes.c_int
    x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    x11.XDefaultRootWindow.restype = ctypes.c_ulong
    x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    x11.XInternAtom.restype = ctypes.c_ulong
    x11.XQueryTree.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ulong)), ctypes.POINTER(ctypes.c_uint),
    ]
    x11.XQueryTree.restype = ctypes.c_int
    x11.XFree.argtypes = [ctypes.c_void_p]
    x11.XFree.restype = ctypes.c_int
    x11.XGetWindowProperty.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_long, ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    x11.XGetWindowProperty.restype = ctypes.c_int
    x11.XGetWindowAttributes.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_XWindowAttributes)]
    x11.XGetWindowAttributes.restype = ctypes.c_int
    x11.XGetImage.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong,
        ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
        ctypes.c_ulong, ctypes.c_int,
    ]
    x11.XGetImage.restype = ctypes.POINTER(_XImage)
    x11.XMoveResizeWindow.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint
    ]
    x11.XMoveResizeWindow.restype = ctypes.c_int
    x11.XChangeProperty.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
    ]
    x11.XChangeProperty.restype = ctypes.c_int
    x11.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.POINTER(_XEvent)]
    x11.XSendEvent.restype = ctypes.c_int
    x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x11.XKeysymToKeycode.restype = ctypes.c_ubyte
    x11.XFlush.argtypes = [ctypes.c_void_p]
    x11.XFlush.restype = ctypes.c_int
    x11.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
    x11.XSync.restype = ctypes.c_int
    x11.XFreePixmap.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    x11.XFreePixmap.restype = ctypes.c_int

    xcomp: Optional[ctypes.CDLL] = None
    try:
        xcomp = ctypes.CDLL("libXcomposite.so.1")
        xcomp.XCompositeRedirectWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int]
        xcomp.XCompositeRedirectWindow.restype = None
        xcomp.XCompositeNameWindowPixmap.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        xcomp.XCompositeNameWindowPixmap.restype = ctypes.c_ulong
    except OSError:
        xcomp = None

    xtst: Optional[ctypes.CDLL] = None
    try:
        xtst = ctypes.CDLL("libXtst.so.6")
        xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
        xtst.XTestFakeKeyEvent.restype = ctypes.c_int
        xtst.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
        xtst.XTestFakeButtonEvent.restype = ctypes.c_int
        xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        xtst.XTestFakeMotionEvent.restype = ctypes.c_int
    except OSError:
        xtst = None

    return x11, xcomp, xtst


def _alloc_free_x_display(start: int = 99, end: int = 199) -> int:
    for d in range(start, end + 1):
        if not os.path.exists(f"/tmp/.X{d}-lock") and not os.path.exists(f"/tmp/.X11-unix/X{d}"):
            return d
    return start


class _X11CaptureBackend:
    """Linux pure-ctypes X11 capture & input injection for both Tier 1 (Xvfb) and Tier 2 (XComposite)."""

    def __init__(self, display_name: str, mode: str, target_pid: int, width: int, height: int) -> None:
        self.display_name = display_name
        self.mode = mode  # "xvfb" or "xcomposite"
        self.target_pid = target_pid
        self.width = max(160, width)
        self.height = max(120, height)
        self.x11, self.xcomp, self.xtst = _load_x11_libs()
        self.dpy: Optional[int] = None
        self.root: int = 0
        self.target_win: int = 0
        self._hidden_wins: set = set()
        self._lock = threading.Lock()
        self._alpha_cache: Tuple[int, int, bytes] = (0, 0, b"")
        self._atom_pid = 0
        self._atom_wm_state = 0
        self._atom_skip_taskbar = 0
        self._atom_skip_pager = 0
        self._atom_opacity = 0
        self._atom_cardinal = 6  # XA_CARDINAL
        self._atom_atom = 4      # XA_ATOM

    def open(self) -> bool:
        if self.x11 is None:
            return False
        dpy = self.x11.XOpenDisplay(self.display_name.encode("utf-8"))
        if not dpy:
            return False
        self.dpy = dpy
        self.root = int(self.x11.XDefaultRootWindow(dpy))
        self._atom_pid = int(self.x11.XInternAtom(dpy, b"_NET_WM_PID", 0))
        self._atom_wm_state = int(self.x11.XInternAtom(dpy, b"_NET_WM_STATE", 0))
        self._atom_skip_taskbar = int(self.x11.XInternAtom(dpy, b"_NET_WM_STATE_SKIP_TASKBAR", 0))
        self._atom_skip_pager = int(self.x11.XInternAtom(dpy, b"_NET_WM_STATE_SKIP_PAGER", 0))
        self._atom_opacity = int(self.x11.XInternAtom(dpy, b"_NET_WM_WINDOW_OPACITY", 0))
        return True

    def close(self) -> None:
        with self._lock:
            if self.dpy and self.x11:
                try:
                    self.x11.XCloseDisplay(self.dpy)
                except Exception:
                    pass
            self.dpy = None
            self.target_win = 0

    def _window_pid(self, wid: int) -> Optional[int]:
        if not self.dpy or not self.x11 or not self._atom_pid:
            return None
        actual_type = ctypes.c_ulong(0)
        actual_fmt = ctypes.c_int(0)
        nitems = ctypes.c_ulong(0)
        bytes_after = ctypes.c_ulong(0)
        prop_ptr = ctypes.c_void_p(0)
        rc = self.x11.XGetWindowProperty(
            self.dpy, wid, self._atom_pid, 0, 1, 0, self._atom_cardinal,
            ctypes.byref(actual_type), ctypes.byref(actual_fmt),
            ctypes.byref(nitems), ctypes.byref(bytes_after), ctypes.byref(prop_ptr),
        )
        if rc == 0 and prop_ptr.value and nitems.value >= 1:
            try:
                pid_val = ctypes.cast(prop_ptr, ctypes.POINTER(ctypes.c_ulong)).contents.value
                return int(pid_val)
            finally:
                self.x11.XFree(prop_ptr)
        if prop_ptr.value:
            self.x11.XFree(prop_ptr)
        return None

    def _walk_windows(self, wid: int, depth: int, out: List[int]) -> None:
        if depth > 4 or not self.dpy or not self.x11:
            return
        root_ret = ctypes.c_ulong(0)
        parent_ret = ctypes.c_ulong(0)
        children_ptr = ctypes.POINTER(ctypes.c_ulong)()
        nchildren = ctypes.c_uint(0)
        if not self.x11.XQueryTree(
            self.dpy, wid, ctypes.byref(root_ret), ctypes.byref(parent_ret),
            ctypes.byref(children_ptr), ctypes.byref(nchildren),
        ):
            return
        try:
            for i in range(nchildren.value):
                cid = int(children_ptr[i])
                out.append(cid)
                if depth < 3:
                    self._walk_windows(cid, depth + 1, out)
        finally:
            if children_ptr:
                self.x11.XFree(children_ptr)

    def _hide_offscreen_window(self, wid: int) -> None:
        """Make window invisible on host desktop (Tier 2 XComposite offscreen redirection)."""
        if not self.dpy or not self.x11 or wid in self._hidden_wins:
            return
        self._hidden_wins.add(wid)
        # 1. Skip taskbar & pager via _NET_WM_STATE
        states = (ctypes.c_ulong * 2)(self._atom_skip_taskbar, self._atom_skip_pager)
        self.x11.XChangeProperty(
            self.dpy, wid, self._atom_wm_state, self._atom_atom, 32, 0,
            ctypes.byref(states), 2,
        )
        # Also send _NET_WM_STATE ClientMessage to root for running EWMH window managers
        ev = _XEvent()
        ev.xclient.type = 33  # ClientMessage
        ev.xclient.window = wid
        ev.xclient.message_type = self._atom_wm_state
        ev.xclient.format = 32
        ev.xclient.data.l[0] = 1  # _NET_WM_STATE_ADD
        ev.xclient.data.l[1] = self._atom_skip_taskbar
        ev.xclient.data.l[2] = self._atom_skip_pager
        ev.xclient.data.l[3] = 1
        self.x11.XSendEvent(self.dpy, self.root, 0, (1 << 19) | (1 << 20), ctypes.byref(ev))

        # 2. Zero window opacity (_NET_WM_WINDOW_OPACITY = 0)
        opacity = ctypes.c_ulong(0)
        self.x11.XChangeProperty(
            self.dpy, wid, self._atom_opacity, self._atom_cardinal, 32, 0,
            ctypes.byref(opacity), 1,
        )

        # 3. Redirect window offscreen via XComposite (CompositeRedirectManual = 1)
        if self.xcomp is not None:
            try:
                self.xcomp.XCompositeRedirectWindow(self.dpy, wid, 1)
            except Exception:
                pass
        self.x11.XFlush(self.dpy)

    def discover_window(self) -> int:
        """Locate the emulator's primary rendered window (handling AppImage child PIDs)."""
        if not self.dpy or not self.x11:
            return 0
        pids = _collect_descendant_pids(self.target_pid)
        all_wins: List[int] = []
        self._walk_windows(self.root, 0, all_wins)

        best_win = 0
        best_area = 0
        for wid in all_wins:
            attrs = _XWindowAttributes()
            if not self.x11.XGetWindowAttributes(self.dpy, wid, ctypes.byref(attrs)):
                continue
            if attrs.map_state != 2:  # IsViewable
                continue
            if attrs.width < 64 or attrs.height < 64:
                continue
            wpid = self._window_pid(wid)
            matched = (wpid in pids) if wpid is not None else False
            if self.mode == "xcomposite" and not matched:
                continue
            area = attrs.width * attrs.height
            # Under Xvfb, everything on the private display belongs to our emulator
            if matched or self.mode == "xvfb":
                if self.mode == "xcomposite":
                    self._hide_offscreen_window(wid)
                if area > best_area:
                    best_area = area
                    best_win = wid

        if best_win:
            if best_win != self.target_win:
                self.target_win = best_win
                if self.mode == "xvfb":
                    self.x11.XMoveResizeWindow(self.dpy, best_win, 0, 0, self.width, self.height)
                    self.x11.XFlush(self.dpy)
        return self.target_win

    def resize(self, width: int, height: int) -> None:
        w = max(160, min(1920, int(width)))
        h = max(120, min(1080, int(height)))
        with self._lock:
            self.width = w
            self.height = h
            if self.dpy and self.x11 and self.target_win:
                self.x11.XMoveResizeWindow(self.dpy, self.target_win, 0, 0, w, h)
                self.x11.XFlush(self.dpy)

    def grab_frame(self) -> Optional[Tuple[int, int, bytes]]:
        """Capture current RGBA frame as (width, height, rgba_bytes)."""
        with self._lock:
            if not self.dpy or not self.x11:
                return None
            wid = self.target_win
            if not wid:
                wid = self.discover_window()
            if not wid:
                if self.mode == "xvfb":
                    wid = self.root
                else:
                    return None

            attrs = _XWindowAttributes()
            if not self.x11.XGetWindowAttributes(self.dpy, wid, ctypes.byref(attrs)):
                self.target_win = 0
                return None
            w = int(attrs.width)
            h = int(attrs.height)
            # Clamp capture dimensions to actual root screen size to prevent XGetImage BadMatch on resize/fullscreen
            root_attrs = _XWindowAttributes()
            if self.root and self.x11.XGetWindowAttributes(self.dpy, self.root, ctypes.byref(root_attrs)):
                rw = int(root_attrs.width)
                rh = int(root_attrs.height)
                if rw > 0 and rh > 0:
                    w = min(w, rw)
                    h = min(h, rh)
            if w < 16 or h < 16 or w > 4096 or h > 4096:
                return None

            drawable = wid
            pixmap = 0
            if self.mode == "xcomposite" and self.xcomp is not None:
                try:
                    pixmap = int(self.xcomp.XCompositeNameWindowPixmap(self.dpy, wid))
                    if pixmap:
                        drawable = pixmap
                except Exception:
                    pixmap = 0

            img_ptr = self.x11.XGetImage(self.dpy, drawable, 0, 0, w, h, 0xFFFFFFFF, 2)  # ZPixmap=2
            if not img_ptr and drawable != wid:
                img_ptr = self.x11.XGetImage(self.dpy, wid, 0, 0, w, h, 0xFFFFFFFF, 2)
            if pixmap:
                try:
                    self.x11.XFreePixmap(self.dpy, pixmap)
                except Exception:
                    pass
            if not img_ptr:
                return None

            try:
                img = img_ptr.contents
                if not img.data or img.bits_per_pixel != 32:
                    return None
                stride = int(img.bytes_per_line)
                raw = ctypes.string_at(img.data, stride * h)
            finally:
                try:
                    if img_ptr.contents.f.destroy_image:
                        img_ptr.contents.f.destroy_image(ctypes.cast(img_ptr, ctypes.c_void_p))
                except Exception:
                    pass

        if self._alpha_cache[0] != w or self._alpha_cache[1] != h:
            self._alpha_cache = (w, h, b"\xff" * (w * h))
        rgba = _bgra_to_rgba(raw, w, h, stride, self._alpha_cache[2])
        return w, h, rgba

    def send_key(self, dom_code: str, pressed: bool) -> None:
        keysym = DOM_CODE_TO_X11_KEYSYM.get(dom_code)
        if keysym is None:
            return
        with self._lock:
            if not self.dpy or not self.x11:
                return
            keycode = int(self.x11.XKeysymToKeycode(self.dpy, keysym))
            if keycode == 0:
                return
            # On private Xvfb, XTestFakeKeyEvent works reliably across Qt/SDL/OpenGL.
            # On Tier 2 XComposite (host DISPLAY), always use XSendEvent to target_win so host desktop is untouched!
            if self.mode == "xvfb" and self.xtst is not None:
                self.xtst.XTestFakeKeyEvent(self.dpy, keycode, 1 if pressed else 0, 0)
                self.x11.XFlush(self.dpy)
                return
            wid = self.target_win or (self.root if self.mode == "xvfb" else 0)
            if not wid:
                return
            ev = _XEvent()
            ev.xkey.type = 2 if pressed else 3  # KeyPress / KeyRelease
            ev.xkey.display = self.dpy
            ev.xkey.window = wid
            ev.xkey.root = self.root
            ev.xkey.keycode = keycode
            ev.xkey.same_screen = 1
            mask = (1 << 0) if pressed else (1 << 1)
            self.x11.XSendEvent(self.dpy, wid, 1, mask, ctypes.byref(ev))
            self.x11.XFlush(self.dpy)

    def send_mouse(self, x: int, y: int, button: Optional[int] = None, pressed: Optional[bool] = None) -> None:
        with self._lock:
            if not self.dpy or not self.x11:
                return
            if self.mode == "xvfb" and self.xtst is not None:
                self.xtst.XTestFakeMotionEvent(self.dpy, -1, int(x), int(y), 0)
                if button is not None and pressed is not None:
                    x_btn = {0: 1, 1: 2, 2: 3}.get(int(button), 1)
                    self.xtst.XTestFakeButtonEvent(self.dpy, x_btn, 1 if pressed else 0, 0)
                self.x11.XFlush(self.dpy)
                return
            wid = self.target_win
            if not wid:
                return
            if button is not None and pressed is not None:
                x_btn = {0: 1, 1: 2, 2: 3}.get(int(button), 1)
                ev = _XEvent()
                ev.xbutton.type = 4 if pressed else 5  # ButtonPress / ButtonRelease
                ev.xbutton.display = self.dpy
                ev.xbutton.window = wid
                ev.xbutton.root = self.root
                ev.xbutton.x = int(x)
                ev.xbutton.y = int(y)
                ev.xbutton.button = x_btn
                ev.xbutton.same_screen = 1
                self.x11.XSendEvent(self.dpy, wid, 1, (1 << 2) if pressed else (1 << 3), ctypes.byref(ev))
            else:
                ev = _XEvent()
                ev.xmotion.type = 6  # MotionNotify
                ev.xmotion.display = self.dpy
                ev.xmotion.window = wid
                ev.xmotion.root = self.root
                ev.xmotion.x = int(x)
                ev.xmotion.y = int(y)
                ev.xmotion.same_screen = 1
                self.x11.XSendEvent(self.dpy, wid, 1, 1 << 6, ctypes.byref(ev))
            self.x11.XFlush(self.dpy)


# ---------------------------------------------------------------------------
# Pure-ctypes Windows Win32 Offscreen Capture + Input Backend (Tier 3)
# ---------------------------------------------------------------------------
def _configure_win32_prototypes(user32, gdi32) -> None:
    """Declare explicit 64-bit-safe ctypes argtypes/restype for all Win32 user32/gdi32 APIs."""
    HWND = ctypes.c_void_p
    HDC = ctypes.c_void_p
    HBITMAP = ctypes.c_void_p
    HGDIOBJ = ctypes.c_void_p
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    DWORD = ctypes.c_uint32
    UINT = ctypes.c_uint
    BOOL = ctypes.c_int

    if user32 is not None:
        user32.GetWindowLongW.argtypes = [HWND, ctypes.c_int]
        user32.GetWindowLongW.restype = ctypes.c_long
        user32.SetWindowLongW.argtypes = [HWND, ctypes.c_int, ctypes.c_long]
        user32.SetWindowLongW.restype = ctypes.c_long
        user32.SetLayeredWindowAttributes.argtypes = [HWND, DWORD, ctypes.c_ubyte, DWORD]
        user32.SetLayeredWindowAttributes.restype = BOOL
        user32.SetWindowPos.argtypes = [HWND, HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, UINT]
        user32.SetWindowPos.restype = BOOL
        user32.GetWindowThreadProcessId.argtypes = [HWND, ctypes.POINTER(DWORD)]
        user32.GetWindowThreadProcessId.restype = DWORD
        user32.IsWindowVisible.argtypes = [HWND]
        user32.IsWindowVisible.restype = BOOL
        user32.GetWindowRect.argtypes = [HWND, ctypes.c_void_p]
        user32.GetWindowRect.restype = BOOL
        user32.GetClientRect.argtypes = [HWND, ctypes.c_void_p]
        user32.GetClientRect.restype = BOOL
        user32.EnumWindows.argtypes = [ctypes.c_void_p, LPARAM]
        user32.EnumWindows.restype = BOOL
        user32.GetWindowDC.argtypes = [HWND]
        user32.GetWindowDC.restype = HDC
        user32.ReleaseDC.argtypes = [HWND, HDC]
        user32.ReleaseDC.restype = ctypes.c_int
        user32.PrintWindow.argtypes = [HWND, HDC, UINT]
        user32.PrintWindow.restype = BOOL
        user32.MapVirtualKeyW.argtypes = [UINT, UINT]
        user32.MapVirtualKeyW.restype = UINT
        user32.PostMessageW.argtypes = [HWND, UINT, WPARAM, LPARAM]
        user32.PostMessageW.restype = BOOL

    if gdi32 is not None:
        gdi32.CreateCompatibleDC.argtypes = [HDC]
        gdi32.CreateCompatibleDC.restype = HDC
        gdi32.CreateCompatibleBitmap.argtypes = [HDC, ctypes.c_int, ctypes.c_int]
        gdi32.CreateCompatibleBitmap.restype = HBITMAP
        gdi32.SelectObject.argtypes = [HDC, HGDIOBJ]
        gdi32.SelectObject.restype = HGDIOBJ
        gdi32.GetDIBits.argtypes = [HDC, HBITMAP, UINT, UINT, ctypes.c_void_p, ctypes.c_void_p, UINT]
        gdi32.GetDIBits.restype = ctypes.c_int
        gdi32.DeleteObject.argtypes = [HGDIOBJ]
        gdi32.DeleteObject.restype = BOOL
        gdi32.DeleteDC.argtypes = [HDC]
        gdi32.DeleteDC.restype = BOOL


class _Win32CaptureBackend:
    """Windows pure-ctypes PrintWindow + layered-opacity offscreen capture & PostMessageW input."""

    def __init__(self, target_pid: int, width: int, height: int) -> None:
        self.target_pid = target_pid
        self.width = max(160, width)
        self.height = max(120, height)
        self.hwnd: int = 0
        self._hidden_hwnds: set = set()
        self._lock = threading.Lock()
        self._alpha_cache: Tuple[int, int, bytes] = (0, 0, b"")
        self._user32 = getattr(ctypes, "windll", None).user32 if os.name == "nt" else None
        self._gdi32 = getattr(ctypes, "windll", None).gdi32 if os.name == "nt" else None
        if self._user32 is not None or self._gdi32 is not None:
            _configure_win32_prototypes(self._user32, self._gdi32)

    def open(self) -> bool:
        return self._user32 is not None and self._gdi32 is not None

    def close(self) -> None:
        with self._lock:
            self.hwnd = 0

    def _hide_window(self, hwnd: int) -> None:
        if not self._user32 or hwnd in self._hidden_hwnds:
            return
        self._hidden_hwnds.add(hwnd)
        GWL_EXSTYLE = -20
        WS_EX_APPWINDOW = 0x00040000
        WS_EX_TOOLWINDOW = 0x00000080
        WS_EX_LAYERED = 0x00080000
        WS_EX_TRANSPARENT = 0x00000020
        LWA_ALPHA = 0x00000002
        try:
            ex = self._user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            new_ex = (ex & ~WS_EX_APPWINDOW) | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_TRANSPARENT
            self._user32.SetWindowLongW(hwnd, GWL_EXSTYLE, new_ex)
            self._user32.SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA)
            # Push behind other windows without activating (HWND_BOTTOM = 1)
            self._user32.SetWindowPos(hwnd, 1, 0, 0, self.width, self.height, 0x0010 | 0x0002 | 0x0020)
        except Exception:
            pass

    def discover_window(self) -> int:
        if not self._user32:
            return 0
        found: List[Tuple[int, int]] = []

        class _Rect(ctypes.Structure):
            _fields_ = [
                ("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long),
            ]

        enum_proc = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_ssize_t)

        def _cb(hwnd, _lparam) -> int:
            pid = ctypes.c_uint32(0)
            self._user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if int(pid.value) == self.target_pid and self._user32.IsWindowVisible(hwnd):
                rc = _Rect()
                self._user32.GetWindowRect(hwnd, ctypes.byref(rc))
                w = max(0, rc.right - rc.left)
                h = max(0, rc.bottom - rc.top)
                if w >= 64 and h >= 64:
                    self._hide_window(int(hwnd))
                    found.append((w * h, int(hwnd)))
            return 1

        self._user32.EnumWindows(enum_proc(_cb), 0)
        if found:
            found.sort(reverse=True)
            self.hwnd = found[0][1]
        return self.hwnd

    def resize(self, width: int, height: int) -> None:
        w = max(160, min(1920, int(width)))
        h = max(120, min(1080, int(height)))
        with self._lock:
            self.width = w
            self.height = h
            if self._user32 and self.hwnd:
                self._user32.SetWindowPos(self.hwnd, 1, 0, 0, w, h, 0x0010 | 0x0002)

    def grab_frame(self) -> Optional[Tuple[int, int, bytes]]:
        if not self._user32 or not self._gdi32:
            return None
        with self._lock:
            hwnd = self.hwnd or self.discover_window()
            if not hwnd:
                return None

            class _Rect(ctypes.Structure):
                _fields_ = [
                    ("left", ctypes.c_long), ("top", ctypes.c_long),
                    ("right", ctypes.c_long), ("bottom", ctypes.c_long),
                ]

            class _BitmapInfoHeader(ctypes.Structure):
                _fields_ = [
                    ("biSize", ctypes.c_uint32), ("biWidth", ctypes.c_int32),
                    ("biHeight", ctypes.c_int32), ("biPlanes", ctypes.c_uint16),
                    ("biBitCount", ctypes.c_uint16), ("biCompression", ctypes.c_uint32),
                    ("biSizeImage", ctypes.c_uint32), ("biXPelsPerMeter", ctypes.c_int32),
                    ("biYPelsPerMeter", ctypes.c_int32), ("biClrUsed", ctypes.c_uint32),
                    ("biClrImportant", ctypes.c_uint32),
                ]

            rc = _Rect()
            if not self._user32.GetClientRect(hwnd, ctypes.byref(rc)):
                self.hwnd = 0
                return None
            w = max(0, int(rc.right - rc.left))
            h = max(0, int(rc.bottom - rc.top))
            if w < 16 or h < 16 or w > 4096 or h > 4096:
                return None

            wnd_dc = self._user32.GetWindowDC(hwnd)
            if not wnd_dc:
                return None
            mem_dc = self._gdi32.CreateCompatibleDC(wnd_dc)
            bmp = self._gdi32.CreateCompatibleBitmap(wnd_dc, w, h)
            old_obj = self._gdi32.SelectObject(mem_dc, bmp)
            try:
                ok = self._user32.PrintWindow(hwnd, mem_dc, 2)  # PW_RENDERFULLCONTENT
                if not ok:
                    ok = self._user32.PrintWindow(hwnd, mem_dc, 0)
                if not ok:
                    return None
                bmi = _BitmapInfoHeader()
                bmi.biSize = ctypes.sizeof(_BitmapInfoHeader)
                bmi.biWidth = w
                bmi.biHeight = -h  # top-down DIB
                bmi.biPlanes = 1
                bmi.biBitCount = 32
                bmi.biCompression = 0  # BI_RGB
                buf = ctypes.create_string_buffer(w * h * 4)
                lines = self._gdi32.GetDIBits(mem_dc, bmp, 0, h, buf, ctypes.byref(bmi), 0)
                if lines == 0:
                    return None
                raw = buf.raw
            finally:
                self._gdi32.SelectObject(mem_dc, old_obj)
                self._gdi32.DeleteObject(bmp)
                self._gdi32.DeleteDC(mem_dc)
                self._user32.ReleaseDC(hwnd, wnd_dc)

        if self._alpha_cache[0] != w or self._alpha_cache[1] != h:
            self._alpha_cache = (w, h, b"\xff" * (w * h))
        rgba = _bgra_to_rgba(raw, w, h, w * 4, self._alpha_cache[2])
        return w, h, rgba

    def send_key(self, dom_code: str, pressed: bool) -> None:
        vk = DOM_CODE_TO_WIN_VK.get(dom_code)
        if vk is None or not self._user32:
            return
        with self._lock:
            hwnd = self.hwnd
            if not hwnd:
                return
            WM_KEYDOWN = 0x0100
            WM_KEYUP = 0x0101
            scancode = int(self._user32.MapVirtualKeyW(vk, 0)) & 0xFF
            lparam_u32 = (1 | (scancode << 16) | (0 if pressed else ((1 << 30) | (1 << 31)))) & 0xFFFFFFFF
            lparam = ctypes.c_ssize_t(lparam_u32).value
            self._user32.PostMessageW(hwnd, WM_KEYDOWN if pressed else WM_KEYUP, vk, lparam)

    def send_mouse(self, x: int, y: int, button: Optional[int] = None, pressed: Optional[bool] = None) -> None:
        if not self._user32:
            return
        with self._lock:
            hwnd = self.hwnd
            if not hwnd:
                return
            lparam_u32 = (((int(y) & 0xFFFF) << 16) | (int(x) & 0xFFFF)) & 0xFFFFFFFF
            lparam = ctypes.c_ssize_t(lparam_u32).value
            if button is None or pressed is None:
                self._user32.PostMessageW(hwnd, 0x0200, 0, lparam)  # WM_MOUSEMOVE
            else:
                msg_map = {
                    (0, True): (0x0201, 0x0001),
                    (0, False): (0x0202, 0),
                    (2, True): (0x0204, 0x0002),
                    (2, False): (0x0205, 0),
                    (1, True): (0x0207, 0x0010),
                    (1, False): (0x0208, 0),
                }
                msg, wparam = msg_map.get((int(button), bool(pressed)), (0x0200, 0))
                self._user32.PostMessageW(hwnd, msg, wparam, lparam)


class _EmuStreamClient:
    """Per-WebSocket client frame buffer (latest-video slot + bounded audio/status queues)."""

    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.latest_video: Optional[bytes] = None
        self.audio_queue: collections.deque = collections.deque(maxlen=16)
        self.status_queue: collections.deque = collections.deque(maxlen=8)
        self.closed = False

    def push_video(self, frame: bytes) -> None:
        with self.cond:
            if not self.closed:
                self.latest_video = frame
                self.cond.notify()

    def push_audio(self, frame: bytes) -> None:
        with self.cond:
            if not self.closed:
                self.audio_queue.append(frame)
                self.cond.notify()

    def push_status(self, frame: bytes) -> None:
        with self.cond:
            if not self.closed:
                self.status_queue.append(frame)
                self.cond.notify()

    def close(self) -> None:
        with self.cond:
            self.closed = True
            self.cond.notify_all()


class EmulatorManager:
    """Manages 9-console portable emulator discovery, ROM/BIOS/save libraries, installer & native 3D streaming."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.emulators_dir = resolve_emulators_dir(self.data_dir)
        self.lock = threading.RLock()

        # Active native streaming session state
        self.proc: Optional[subprocess.Popen] = None
        self.xvfb_proc: Optional[subprocess.Popen] = None
        self.audio_proc: Optional[subprocess.Popen] = None
        self._capture_backend: Optional[object] = None
        self._stop_event = threading.Event()
        self._capture_thread: Optional[threading.Thread] = None
        self._audio_thread: Optional[threading.Thread] = None
        self._stderr_thread: Optional[threading.Thread] = None

        self.active_console: Optional[str] = None
        self.active_rom_path: str = ""
        self.active_rom_name: str = ""
        self.active_paused: bool = False
        self.active_mode: str = "idle"
        self.active_width: int = 960
        self.active_height: int = 540
        self.active_capture_backend: str = ""
        self.active_error: str = ""
        self.active_fps: float = 0.0

        # Gamepad edge-tracking state
        self._gp_pressed_codes: set = set()

        # Stream clients
        self._clients_lock = threading.Lock()
        self._clients: List[_EmuStreamClient] = []

        # Background installer state
        self._install_lock = threading.Lock()
        self.install: Dict[str, object] = {
            "running": False,
            "target": "",
            "progress": 0,
            "total": 0,
            "current_item": "",
            "log": [],
            "error": "",
            "done": False,
        }

    # --- Probing & discovery ---

    def _search_dirs(self) -> List[Path]:
        return _emulator_search_dirs(self.data_dir)

    def find_web_cores_dir(self) -> Optional[Path]:
        for base in self._search_dirs():
            wc = base / "web-cores"
            if (wc / "loader.js").is_file() or (wc / "data" / "loader.js").is_file():
                return wc
        for base in self._search_dirs():
            wc = base / "web-cores"
            if wc.is_dir():
                return wc
        return None

    def resolve_web_cores_file(self, relpath: str) -> Optional[Path]:
        """Safely resolve a relative EmulatorJS asset path inside emulators/web-cores/."""
        cleaned = urllib.parse.unquote(relpath).replace("\\", "/").lstrip("/")
        if not cleaned or "\x00" in cleaned:
            return None
        parts = [p for p in cleaned.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            return None
        safe_rel = "/".join(parts)
        for base in self._search_dirs():
            for root in (base / "web-cores", base / "web-cores" / "data"):
                if not root.is_dir():
                    continue
                cand = resolve_inside(root, safe_rel)
                if cand is not None and cand.is_file():
                    return cand
        return None

    def _find_native_binary(self, console_id: str) -> Optional[Path]:
        if console_id == "gamecube":
            sub = "dolphin"
            win_names = ["Dolphin.exe", "DolphinQt.exe", "DolphinNoGUI.exe"]
            unix_names = ["Dolphin.AppImage", "dolphin-emu", "dolphin-emu-nogui", "dolphin"]
            path_names = ["dolphin-emu", "dolphin-emu-nogui", "Dolphin.exe"] if os.name == "nt" else ["dolphin-emu", "dolphin-emu-nogui"]
        elif console_id == "ps2":
            sub = "pcsx2"
            win_names = ["pcsx2-qt.exe", "pcsx2.exe", "pcsx2-qtx64.exe", "pcsx2-qtx64-avx2.exe"]
            unix_names = ["pcsx2.AppImage", "pcsx2-qt.AppImage", "PCSX2.AppImage", "pcsx2-qt", "pcsx2"]
            path_names = ["pcsx2-qt.exe", "pcsx2.exe"] if os.name == "nt" else ["pcsx2-qt", "pcsx2"]
        elif console_id == "ps3":
            sub = "rpcs3"
            win_names = ["rpcs3.exe"]
            unix_names = ["rpcs3.AppImage", "RPCS3.AppImage", "rpcs3"]
            path_names = ["rpcs3.exe"] if os.name == "nt" else ["rpcs3"]
        else:
            return None

        names = win_names if os.name == "nt" else unix_names
        for base in self._search_dirs():
            edir = base / sub
            if not edir.is_dir():
                continue
            for rel_dir in (edir, edir / "bin", edir / "usr" / "bin"):
                if not rel_dir.is_dir():
                    continue
                for n in names:
                    cand = rel_dir / n
                    if cand.is_file():
                        return cand
            # Shallow wildcard scan (depth <= 2) for versioned AppImages / extracted subfolders
            try:
                for entry in sorted(edir.iterdir()):
                    if entry.is_file():
                        low = entry.name.lower()
                        if os.name == "nt" and low.endswith(".exe") and sub in low:
                            return entry
                        if os.name != "nt" and low.endswith(".appimage"):
                            return entry
                    elif entry.is_dir() and entry.name.lower() not in ("user", "config", "bios", "saves"):
                        for sub_entry in sorted(entry.iterdir()):
                            if not sub_entry.is_file():
                                continue
                            low = sub_entry.name.lower()
                            if os.name == "nt" and sub_entry.name in win_names:
                                return sub_entry
                            if os.name != "nt" and (sub_entry.name in unix_names or low.endswith(".appimage")):
                                return sub_entry
            except OSError:
                pass

        for pn in path_names:
            found = shutil.which(pn)
            if found:
                return Path(found)
        return None

    def probe_console(self, console_id: str) -> Tuple[bool, Optional[str], str]:
        meta = EMULATOR_CONSOLES[console_id]
        mode = str(meta["mode"])
        core = str(meta["core"])
        if mode == "wasm":
            wc = self.find_web_cores_dir()
            if wc is not None:
                loader = wc / "loader.js" if (wc / "loader.js").is_file() else (wc / "data" / "loader.js")
                if loader.is_file():
                    # Require BOTH loader.js AND the console's specific cores/<core>-wasm.data file
                    core_filename = f"{core}-wasm.data"
                    for cores_dir in (wc / "cores", wc / "data" / "cores"):
                        core_file = cores_dir / core_filename
                        if core_file.is_file() and core_file.stat().st_size > 0:
                            return True, str(core_file), f"EmulatorJS ({core}) [local]"
            # Also check libretro-cores/ presence
            ext = ".dll" if os.name == "nt" else ".so"
            for base in self._search_dirs():
                lc = base / "libretro-cores" / f"{core}_libretro{ext}"
                if lc.is_file() and lc.stat().st_size > 0:
                    return True, str(lc), f"libretro ({core})"
            return False, None, f"EmulatorJS ({core}) — not installed"

        bin_p = self._find_native_binary(console_id)
        if bin_p is not None:
            return True, str(bin_p), f"{core.upper()} ({bin_p.name})"
        return False, None, f"{core.upper()} — not installed"

    # --- ROM / BIOS / Save-state library management ---

    def _allowed_rom_roots(self) -> List[Path]:
        roots: List[Path] = []
        for base in self._search_dirs():
            roots.append(base / "roms")
        home = Path.home()
        roots.extend([home / "ROMs", home / "Games", home / "Downloads"])
        return roots

    def scan_roms(self, console_id: str) -> List[Dict[str, object]]:
        if console_id not in EMULATOR_CONSOLES:
            return []
        exts = {str(e).lower() for e in EMULATOR_CONSOLES[console_id]["exts"]}  # type: ignore[arg-type]
        downloads_exts = exts - SHARED_DIR_EXCLUDED_EXTS
        results: List[Dict[str, object]] = []
        seen: set = set()

        def _scan_dir(directory: Path, depth: int, source: str, allowed_exts: set) -> None:
            if depth > 2 or not directory.is_dir() or len(results) >= 200 or not allowed_exts:
                return
            try:
                entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
            except OSError:
                return
            for entry in entries:
                if len(results) >= 200:
                    return
                try:
                    if entry.is_symlink():
                        continue
                    if entry.is_dir():
                        if depth < 2 and not entry.name.startswith("."):
                            _scan_dir(entry, depth + 1, source, allowed_exts)
                    elif entry.is_file() and not entry.name.startswith("."):
                        if entry.suffix.lower() not in allowed_exts:
                            continue
                        resolved = entry.resolve()
                        rstr = str(resolved)
                        if rstr in seen:
                            continue
                        seen.add(rstr)
                        st = resolved.stat()
                        url = (
                            f"/api/emu/rom-file?console={urllib.parse.quote(console_id)}"
                            f"&name={urllib.parse.quote(entry.name)}"
                            if source == "library" and resolved.parent == (self.emulators_dir / "roms" / console_id).resolve()
                            else f"/api/emu/rom-file?console={urllib.parse.quote(console_id)}"
                                 f"&path={urllib.parse.quote(rstr)}"
                        )
                        results.append({
                            "name": entry.name,
                            "stem": entry.stem,
                            "path": rstr,
                            "size": st.st_size,
                            "mtime": int(st.st_mtime),
                            "source": source,
                            "url": url,
                        })
                except OSError:
                    continue

        # 1. Library directories first
        for base in self._search_dirs():
            _scan_dir(base / "roms" / console_id, 0, "library", exts)
        # 2. Common local user directories (depth <= 2); exclude generic extensions in ~/Downloads
        home = Path.home()
        for user_root in (home / "ROMs", home / "Games"):
            _scan_dir(user_root, 0, "local", exts)
        _scan_dir(home / "Downloads", 0, "local", downloads_exts)
        return results

    def resolve_rom_file(
        self,
        console_id: Optional[str] = None,
        name: Optional[str] = None,
        path: Optional[str] = None,
    ) -> Optional[Path]:
        """Validate and resolve a ROM path strictly within allowed ROM roots & extensions."""
        if console_id is not None and console_id not in EMULATOR_CONSOLES:
            return None
        if console_id is not None:
            allowed_exts = {str(e).lower() for e in EMULATOR_CONSOLES[console_id]["exts"]}  # type: ignore[arg-type]
        else:
            allowed_exts = set()
            for meta in EMULATOR_CONSOLES.values():
                allowed_exts.update(str(e).lower() for e in meta["exts"])  # type: ignore[arg-type]

        if path:
            raw_p = urllib.parse.unquote(path).strip()
            if not raw_p or "\x00" in raw_p:
                return None
            try:
                target = Path(raw_p).expanduser().resolve()
            except OSError:
                return None
            if not target.is_file():
                return None
            ext = target.suffix.lower()
            if ext not in allowed_exts:
                return None
            downloads_dir = (Path.home() / "Downloads").resolve()
            for root in self._allowed_rom_roots():
                if not root.exists():
                    continue
                try:
                    root_res = root.resolve()
                    if os.path.commonpath([str(root_res), str(target)]) == str(root_res) and target != root_res:
                        # Restrict ~/Downloads: exclude generic archive/ISO/bin extensions and cap depth <= 2
                        if root_res == downloads_dir:
                            if ext in SHARED_DIR_EXCLUDED_EXTS:
                                return None
                            rel_depth = len(target.relative_to(root_res).parts) - 1
                            if rel_depth > 2:
                                return None
                        return target
                except (OSError, ValueError):
                    continue
            return None

        if name and console_id:
            safe = sanitize_shared_filename(name, allow_path_basename=False)
            if not safe:
                return None
            if Path(safe).suffix.lower() not in allowed_exts:
                return None
            for base in self._search_dirs():
                rom_dir = base / "roms" / console_id
                if not rom_dir.is_dir():
                    continue
                raw_cand = rom_dir / safe
                if raw_cand.is_symlink():
                    continue
                cand = resolve_inside(rom_dir, safe)
                if cand is not None and cand.is_file() and cand.suffix.lower() in allowed_exts:
                    return cand
        return None

    def list_bios(self, console_id: str) -> List[Dict[str, object]]:
        if console_id not in EMULATOR_CONSOLES:
            return []
        items: List[Dict[str, object]] = []
        seen: set = set()
        dirs = [base / "bios" / console_id for base in self._search_dirs()]
        if console_id == "ps2":
            for base in self._search_dirs():
                dirs.append(base / "pcsx2" / "user" / "bios")
        for d in dirs:
            if not d.is_dir():
                continue
            try:
                for entry in sorted(d.iterdir(), key=lambda p: p.name.lower()):
                    if not entry.is_file() or entry.name.startswith("."):
                        continue
                    key = entry.name.lower()
                    if key in seen:
                        continue
                    seen.add(key)
                    st = entry.stat()
                    items.append({
                        "name": entry.name,
                        "path": str(entry.resolve()),
                        "size": st.st_size,
                        "mtime": int(st.st_mtime),
                        "url": f"/api/emu/bios-file?console={urllib.parse.quote(console_id)}&name={urllib.parse.quote(entry.name)}",
                    })
            except OSError:
                continue
        return items

    def resolve_bios_file(self, console_id: str, name: str) -> Optional[Path]:
        if console_id not in EMULATOR_CONSOLES:
            return None
        safe = sanitize_shared_filename(name)
        if not safe:
            return None
        dirs = [base / "bios" / console_id for base in self._search_dirs()]
        if console_id == "ps2":
            for base in self._search_dirs():
                dirs.append(base / "pcsx2" / "user" / "bios")
        for d in dirs:
            if not d.is_dir():
                continue
            cand = resolve_inside(d, safe)
            if cand is not None and cand.is_file():
                return cand
        return None

    def mirror_ps2_bios(self, src_path: Path, safe_name: str) -> None:
        """Mirror PS2 BIOS into portable PCSX2 user/bios/ directory."""
        targets = [self.emulators_dir / "pcsx2" / "user" / "bios"]
        for base in self._search_dirs():
            pdir = base / "pcsx2"
            if pdir.is_dir() and (pdir / "user" / "bios") not in targets:
                targets.append(pdir / "user" / "bios")
        for tdir in targets:
            try:
                tdir.mkdir(parents=True, exist_ok=True)
                dest = resolve_inside(tdir, safe_name)
                if dest is not None and dest.resolve() != src_path.resolve():
                    shutil.copy2(src_path, dest)
            except OSError:
                continue

    def save_state_path(self, console_id: str, rom_stem: str, slot: int) -> Optional[Path]:
        if console_id not in EMULATOR_CONSOLES:
            return None
        if not isinstance(slot, int) or slot < 0 or slot > 9:
            return None
        safe_stem = sanitize_shared_filename(rom_stem)
        if not safe_stem:
            return None
        saves_dir = self.emulators_dir / "saves" / console_id
        saves_dir.mkdir(parents=True, exist_ok=True)
        return resolve_inside(saves_dir, f"{safe_stem}.slot{slot}.state")

    # --- Status dictionaries ---

    def active_session_dict(self) -> Dict[str, object]:
        with self.lock:
            running = self.proc is not None and self.proc.poll() is None
            if not running and self.proc is not None:
                self.proc = None
            return {
                "running": running,
                "console": self.active_console if running else None,
                "rom_path": self.active_rom_path if running else "",
                "rom_name": self.active_rom_name if running else "",
                "paused": self.active_paused if running else False,
                "mode": self.active_mode if running else "idle",
                "width": self.active_width,
                "height": self.active_height,
                "capture_backend": self.active_capture_backend if running else "",
                "error": self.active_error,
                "fps": round(self.active_fps, 1) if running else 0.0,
            }

    def install_status_dict(self) -> Dict[str, object]:
        with self._install_lock:
            return {
                "running": bool(self.install["running"]),
                "target": str(self.install["target"]),
                "progress": int(self.install["progress"]),
                "total": int(self.install["total"]),
                "current_item": str(self.install["current_item"]),
                "log": list(self.install["log"])[-80:],  # type: ignore[arg-type]
                "error": str(self.install["error"]),
                "done": bool(self.install["done"]),
            }

    def status_dict(self) -> Dict[str, object]:
        consoles: Dict[str, Dict[str, object]] = {}
        for cid, meta in EMULATOR_CONSOLES.items():
            installed, engine_path, engine_label = self.probe_console(cid)
            bios_files = self.list_bios(cid)
            roms = self.scan_roms(cid)
            consoles[cid] = {
                "id": cid,
                "name": meta["name"],
                "mode": meta["mode"],
                "core": meta["core"],
                "installed": installed,
                "engine_path": engine_path,
                "engine_label": engine_label,
                "extensions": list(meta["exts"]),  # type: ignore[arg-type]
                "bios_required": bool(meta["bios_required"]),
                "bios_recommended": bool(meta.get("bios_recommended", False)),
                "bios_files": bios_files,
                "roms": roms,
            }
        return {
            "emulators_dir": str(self.emulators_dir),
            "consoles": consoles,
            "active_session": self.active_session_dict(),
            "install": self.install_status_dict(),
        }

    def summary_dict(self) -> Dict[str, object]:
        """Lightweight emulator summary embedded in GET /api/status."""
        consoles: Dict[str, Dict[str, object]] = {}
        installed_count = 0
        for cid, meta in EMULATOR_CONSOLES.items():
            installed, engine_path, engine_label = self.probe_console(cid)
            if installed:
                installed_count += 1
            consoles[cid] = {
                "id": cid,
                "name": meta["name"],
                "mode": meta["mode"],
                "core": meta["core"],
                "installed": installed,
                "engine_path": engine_path,
                "engine_label": engine_label,
                "extensions": list(meta["exts"]),  # type: ignore[arg-type]
                "bios_required": bool(meta["bios_required"]),
                "bios_recommended": bool(meta.get("bios_recommended", False)),
            }
        inst = self.install_status_dict()
        return {
            "emulators_dir": str(self.emulators_dir),
            "installed_count": installed_count,
            "total_consoles": len(EMULATOR_CONSOLES),
            "web_cores_installed": bool(self.find_web_cores_dir() is not None and (
                (self.find_web_cores_dir() / "loader.js").is_file()  # type: ignore[operator]
                or (self.find_web_cores_dir() / "data" / "loader.js").is_file()  # type: ignore[operator]
            )),
            "consoles": consoles,
            "active_session": self.active_session_dict(),
            "install": {
                "running": inst["running"],
                "target": inst["target"],
                "progress": inst["progress"],
                "total": inst["total"],
                "current_item": inst["current_item"],
                "error": inst["error"],
                "done": inst["done"],
            },
        }

    # --- Background Portable Installer (subprocess setup-emulators.py + pure-stdlib fallback) ---

    def _install_log(self, line: str) -> None:
        txt = line.rstrip("\r\n")
        if not txt:
            return
        with self._install_lock:
            log_list = self.install["log"]
            assert isinstance(log_list, list)
            log_list.append(txt)
            if len(log_list) > 80:
                del log_list[:-80]

    def _find_setup_script(self) -> Optional[Path]:
        for root in _repo_root_candidates():
            cand = root / "scripts" / "setup-emulators.py"
            if cand.is_file():
                return cand
        return None

    def start_install(self, targets: Optional[List[str]] = None) -> Tuple[bool, str]:
        raw_targets = [str(t).strip().lower() for t in (targets or ["all"]) if str(t).strip()]
        if not raw_targets:
            raw_targets = ["all"]
        valid = {
            "all", "web-cores", "web", "libretro-cores", "native",
            "dolphin", "pcsx2", "rpcs3",
            *EMULATOR_CONSOLES.keys(),
        }
        cleaned = [t for t in raw_targets if t in valid]
        if not cleaned:
            return False, f"Invalid install targets: {raw_targets}"

        with self._install_lock:
            if self.install["running"]:
                return False, "Emulator installer is already running."
            self.install = {
                "running": True,
                "target": ",".join(cleaned),
                "progress": 0,
                "total": 100,
                "current_item": "starting",
                "log": [f"[Installer] Starting portable emulator install: {', '.join(cleaned)}"],
                "error": "",
                "done": False,
            }

        t = threading.Thread(target=self._run_install_worker, args=(cleaned,), daemon=True)
        t.start()
        return True, "started"

    def _run_install_worker(self, targets: List[str]) -> None:
        setup_script = self._find_setup_script()
        try:
            if setup_script is not None:
                self._run_external_setup_script(setup_script, targets)
            else:
                self._run_builtin_installer(targets)
        except Exception as exc:
            self._install_log(f"[Installer ERROR] {exc}")
            with self._install_lock:
                self.install["error"] = str(exc)
                self.install["running"] = False
                self.install["done"] = True
        else:
            with self._install_lock:
                self.install["running"] = False
                self.install["done"] = True
                if not self.install["error"] and int(self.install["total"]) > 0:
                    self.install["progress"] = int(self.install["total"])

    def _run_external_setup_script(self, script_path: Path, targets: List[str]) -> None:
        self._install_log(f"[Installer] Using {script_path}")
        cmd = [
            sys.executable,
            str(script_path),
            "--data-dir", str(self.data_dir),
            "--json-progress",
        ]
        for tgt in targets:
            mapped = "web-cores" if tgt == "web" else tgt
            if mapped == "native":
                cmd.extend(["--target", "dolphin", "--target", "pcsx2", "--target", "rpcs3"])
            else:
                cmd.extend(["--target", mapped])
        self._install_log(f"[Installer] Running targets: {', '.join(targets)}...")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("{") and line.endswith("}"):
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        with self._install_lock:
                            if "progress" in obj and isinstance(obj["progress"], (int, float)):
                                self.install["progress"] = int(obj["progress"])
                            if "total" in obj and isinstance(obj["total"], (int, float)):
                                self.install["total"] = max(1, int(obj["total"]))
                            if "percent" in obj and isinstance(obj["percent"], (int, float)):
                                self.install["total"] = 100
                                self.install["progress"] = max(0, min(100, int(obj["percent"])))
                            item = (
                                obj.get("current_item")
                                or obj.get("item")
                                or obj.get("component")
                                or obj.get("target")
                                or obj.get("stage")
                            )
                            if item:
                                self.install["current_item"] = str(item)
                            if obj.get("error"):
                                self.install["error"] = str(obj["error"])
                            elif obj.get("event") == "error" and obj.get("message"):
                                self.install["error"] = str(obj["message"])
                        msg = obj.get("message") or obj.get("msg") or obj.get("log")
                        if msg:
                            self._install_log(str(msg))
                        continue
                except Exception:
                    pass
            self._install_log(line)
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"setup-emulators.py exited with code {rc}")

    def _download_url(self, url: str, dest: Path, label: str) -> None:
        self._install_log(f"[Download] {label}: {url}")
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "IsoVM-Hypermachine/1.0 (+portable-emulator-installer)"},
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".emu-dl-", dir=str(dest.parent))
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                with os.fdopen(fd, "wb") as fh:
                    while True:
                        chunk = resp.read(256 * 1024)
                        if not chunk:
                            break
                        fh.write(chunk)
            os.replace(tmp_name, str(dest))
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _github_release_asset(self, repo: str, match_fn) -> Optional[Tuple[str, str]]:
        api_url = f"https://api.github.com/repos/{repo}/releases/latest"
        req = urllib.request.Request(
            api_url,
            headers={
                "User-Agent": "IsoVM-Hypermachine/1.0",
                "Accept": "application/vnd.github+json",
            },
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        for asset in data.get("assets", []):
            name = str(asset.get("name") or "")
            url = str(asset.get("browser_download_url") or "")
            if name and url and match_fn(name.lower()):
                return name, url
        return None

    def _extract_archive(self, archive: Path, dest_dir: Path) -> None:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_resolved = dest_dir.resolve()
        low = archive.name.lower()

        def _validate_rel_member(raw_member: str) -> Path:
            norm = raw_member.replace("\\", "/")
            if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
                raise RuntimeError(f"Refusing absolute path in archive: {raw_member}")
            parts = [p for p in norm.split("/") if p and p != "."]
            if not parts:
                return dest_resolved
            if any(p == ".." for p in parts):
                raise RuntimeError(f"Refusing path traversal in archive: {raw_member}")
            target = (dest_resolved / Path(*parts)).resolve()
            if os.path.commonpath([str(dest_resolved), str(target)]) != str(dest_resolved):
                raise RuntimeError(f"Archive member escapes destination directory: {raw_member}")
            return target

        if low.endswith(".zip"):
            with zipfile.ZipFile(archive, "r") as zf:
                infos = zf.infolist()
                for info in infos:
                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000:
                        raise RuntimeError(f"Refusing symlink in zip archive: {info.filename}")
                    _validate_rel_member(info.filename)
                for info in infos:
                    target = _validate_rel_member(info.filename)
                    if info.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info, "r") as src_f, target.open("wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
        elif low.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")):
            with tarfile.open(archive, "r:*") as tf:
                members = tf.getmembers()
                for member in members:
                    if member.isdev() or member.isfifo():
                        raise RuntimeError(f"Refusing special file in tar archive: {member.name}")
                    target = _validate_rel_member(member.name)
                    if member.issym() or member.islnk():
                        link_raw = member.linkname.replace("\\", "/")
                        if link_raw.startswith("/") or re.match(r"^[A-Za-z]:", link_raw):
                            raise RuntimeError(f"Refusing absolute link in tar archive: {member.name} -> {member.linkname}")
                        link_base = target.parent if member.issym() else dest_resolved
                        link_resolved = (link_base / link_raw).resolve()
                        try:
                            inside = os.path.commonpath([str(dest_resolved), str(link_resolved)]) == str(dest_resolved)
                        except ValueError:
                            inside = False
                        if not inside:
                            raise RuntimeError(f"Refusing escaping link in tar archive: {member.name} -> {member.linkname}")
                if hasattr(tarfile, "data_filter"):
                    tf.extractall(dest_resolved, filter="data")
                else:
                    tf.extractall(dest_resolved)
        elif low.endswith(".7z"):
            tool = shutil.which("7z") or shutil.which("7za") or shutil.which("7zz")
            with tempfile.TemporaryDirectory(prefix=".isovm-7z-", dir=str(dest_resolved.parent)) as tmp:
                tmp_path = Path(tmp).resolve()
                if tool:
                    subprocess.run([tool, "x", "-y", f"-o{tmp_path}", str(archive)], check=True, capture_output=True)
                elif shutil.which("tar"):
                    subprocess.run(["tar", "-xf", str(archive), "-C", str(tmp_path)], check=True, capture_output=True)
                else:
                    raise RuntimeError(f"Cannot extract {archive.name}: 7z/tar not installed")
                for root, dirs, files in os.walk(tmp_path, followlinks=False):
                    root_p = Path(root)
                    if root_p.is_symlink():
                        raise RuntimeError(f"Refusing symlink directory in 7z archive: {root_p}")
                    rel = root_p.relative_to(tmp_path)
                    target_dir = _validate_rel_member(str(rel)) if str(rel) != "." else dest_resolved
                    target_dir.mkdir(parents=True, exist_ok=True)
                    for d in dirs:
                        if (root_p / d).is_symlink():
                            raise RuntimeError(f"Refusing symlink directory in 7z archive: {d}")
                    for f in files:
                        src_f = root_p / f
                        if src_f.is_symlink():
                            raise RuntimeError(f"Refusing symlink file in 7z archive: {f}")
                        dst_f = _validate_rel_member(str(rel / f))
                        dst_f.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src_f, dst_f)

    def _run_builtin_installer(self, targets: List[str]) -> None:
        """Pure-stdlib fallback portable installer (works in standalone dist/isovm-standalone.py)."""
        expanded: List[str] = []
        for t in targets:
            if t == "all":
                expanded.extend(["web-cores", "dolphin", "pcsx2", "rpcs3"])
            elif t in ("web", "web-cores", "nes", "snes", "gb", "gba", "n64", "ps1"):
                expanded.append("web-cores")
            elif t == "native":
                expanded.extend(["dolphin", "pcsx2", "rpcs3"])
            elif t in ("gamecube", "dolphin"):
                expanded.append("dolphin")
            elif t in ("ps2", "pcsx2"):
                expanded.append("pcsx2")
            elif t in ("ps3", "rpcs3"):
                expanded.append("rpcs3")
            else:
                expanded.append(t)
        # Deduplicate preserving order
        plan = list(dict.fromkeys(expanded))
        with self._install_lock:
            self.install["total"] = len(plan)
            self.install["progress"] = 0

        for idx, item in enumerate(plan):
            with self._install_lock:
                self.install["current_item"] = item
                self.install["progress"] = idx
            if item == "web-cores":
                self._install_builtin_web_cores()
            elif item == "dolphin":
                self._install_builtin_native("dolphin")
            elif item == "pcsx2":
                self._install_builtin_native("pcsx2")
            elif item == "rpcs3":
                self._install_builtin_native("rpcs3")
            with self._install_lock:
                self.install["progress"] = idx + 1

        self._install_log("[Installer] Portable installation finished.")

    def _install_builtin_web_cores(self) -> None:
        wc_dir = self.emulators_dir / "web-cores"
        wc_dir.mkdir(parents=True, exist_ok=True)
        base_cdn = "https://cdn.emulatorjs.org/stable/data/"
        core_files = [
            "loader.js",
            "emulator.min.js",
            "emulator.min.css",
            "compression/extract7z.js",
            "compression/extractzip.js",
            "compression/libunrar.js",
            "compression/libunrar.wasm",
            "cores/fceumm-wasm.data",
            "cores/snes9x-wasm.data",
            "cores/gambatte-wasm.data",
            "cores/mgba-wasm.data",
            "cores/mupen64plus_next-wasm.data",
            "cores/pcsx_rearmed-wasm.data",
        ]
        for rel in core_files:
            try:
                self._download_url(base_cdn + rel, wc_dir / rel, f"web-cores/{rel}")
            except Exception as exc:
                self._install_log(f"[Warn] Skipped optional {rel}: {exc}")

    def _install_builtin_native(self, engine: str) -> None:
        target_dir = self.emulators_dir / engine
        target_dir.mkdir(parents=True, exist_ok=True)
        is_win = os.name == "nt"

        asset: Optional[Tuple[str, str]] = None
        if engine == "dolphin":
            marker = target_dir / "portable.txt"
            if is_win:
                # Match setup-emulators.py: query Scoop games manifest, fallback to dl.dolphin-emu.org
                dl_url = "https://dl.dolphin-emu.org/releases/2612/dolphin-2612-x64.7z"
                try:
                    req = urllib.request.Request(
                        "https://raw.githubusercontent.com/Calinou/scoop-games/master/bucket/dolphin.json",
                        headers={"User-Agent": "IsoVM-Hypermachine/1.0"},
                    )
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        scoop = json.loads(resp.read().decode("utf-8", errors="replace"))
                    arch64 = scoop.get("architecture", {}).get("64bit", {})
                    if arch64.get("url"):
                        dl_url = str(arch64["url"])
                except Exception as exc:
                    self._install_log(f"[Warn] Scoop Dolphin manifest fetch failed ({exc}); using fallback {dl_url}")
                asset = (Path(urllib.parse.urlsplit(dl_url).path).name or "dolphin-x64.7z", dl_url)
            else:
                repo = "pkgforge-dev/Dolphin-emu-AppImage"
                matcher = lambda n: n.endswith(".appimage") and ("x86_64" in n or "amd64" in n) and not n.endswith(".zsync")
                asset = self._github_release_asset(repo, matcher)
        elif engine == "pcsx2":
            repo = "PCSX2/pcsx2"
            matcher = (
                (lambda n: n.endswith(".appimage") and "qt" in n)
                if not is_win
                else (lambda n: "windows" in n and "qt" in n and "symbols" not in n and n.endswith((".zip", ".7z")))
            )
            marker = target_dir / "portable.ini"
            asset = self._github_release_asset(repo, matcher)
        elif engine == "rpcs3":
            repo = "RPCS3/rpcs3-binaries-linux" if not is_win else "RPCS3/rpcs3-binaries-win"
            matcher = (
                (lambda n: n.endswith(".appimage") and not n.endswith(".sha256"))
                if not is_win
                else (lambda n: n.endswith((".zip", ".7z")) and not n.endswith(".sha256"))
            )
            marker = target_dir / "user" / ".portable"
            asset = self._github_release_asset(repo, matcher)
        else:
            return

        if asset is None:
            raise RuntimeError(f"Could not locate portable {engine} release asset")
        name, url = asset
        dl_path = target_dir / name
        self._download_url(url, dl_path, f"{engine}/{name}")
        if name.lower().endswith(".appimage"):
            try:
                os.chmod(dl_path, 0o755)
            except OSError:
                pass
        else:
            self._extract_archive(dl_path, target_dir)
            try:
                dl_path.unlink()
            except OSError:
                pass
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("", encoding="utf-8")
        self._install_log(f"[Installer] {engine} installed in portable mode -> {target_dir}")

    # --- Stream Client Management ---

    def register_stream_client(self) -> _EmuStreamClient:
        cli = _EmuStreamClient()
        with self._clients_lock:
            self._clients.append(cli)
        # Immediately push current status frame
        cli.push_status(self._encode_status_frame())
        return cli

    def unregister_stream_client(self, cli: _EmuStreamClient) -> None:
        cli.close()
        with self._clients_lock:
            try:
                self._clients.remove(cli)
            except ValueError:
                pass

    def _encode_status_frame(self) -> bytes:
        st = self.active_session_dict()
        payload = json.dumps({
            "fps": st["fps"],
            "width": st["width"],
            "height": st["height"],
            "state": "paused" if st["paused"] else ("running" if st["running"] else "idle"),
            "console": st["console"],
            "rom_name": st["rom_name"],
            "capture_backend": st["capture_backend"],
            "error": st["error"],
        }).encode("utf-8")
        return b"\x03" + payload

    def _broadcast_video(self, width: int, height: int, rgba: bytes) -> None:
        with self._clients_lock:
            if not self._clients:
                return
            clients = list(self._clients)
        comp = zlib.compress(rgba, level=1)
        if len(comp) < len(rgba):
            frame = b"\x01" + struct.pack("!HHB", width, height, 1) + comp
        else:
            frame = b"\x01" + struct.pack("!HHB", width, height, 0) + rgba
        for cli in clients:
            cli.push_video(frame)

    def _broadcast_audio(self, pcm_bytes: bytes) -> None:
        if not pcm_bytes:
            return
        with self._clients_lock:
            if not self._clients:
                return
            clients = list(self._clients)
        frame = b"\x02" + pcm_bytes
        for cli in clients:
            cli.push_audio(frame)

    def _broadcast_status(self) -> None:
        frame = self._encode_status_frame()
        with self._clients_lock:
            clients = list(self._clients)
        for cli in clients:
            cli.push_status(frame)

    # --- Portable Config Writers for Native 3D Emulators ---

    def _prepare_dolphin_portable(self, engine_bin: Path, width: int, height: int) -> Tuple[Path, Dict[str, str]]:
        dolphin_root = self.emulators_dir / "dolphin"
        user_dir = dolphin_root / "User"
        cfg_dir = user_dir / "Config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        for pdir in (dolphin_root, engine_bin.parent):
            try:
                if os.path.commonpath([str(self.emulators_dir), str(pdir.resolve())]) == str(self.emulators_dir):
                    (pdir / "portable.txt").write_text("", encoding="utf-8")
            except Exception:
                pass

        gfx_ini = cfg_dir / "GFX.ini"
        if not gfx_ini.is_file():
            gfx_ini.write_text(
                "[Hardware]\nVSync = False\n[Settings]\nShowFPS = False\nAspectRatio = 0\n",
                encoding="utf-8",
            )

        dolphin_ini = cfg_dir / "Dolphin.ini"
        dolphin_ini.write_text(
            "[Display]\n"
            "Fullscreen = False\n"
            "RenderToMain = True\n"
            f"RenderWindowWidth = {width}\n"
            f"RenderWindowHeight = {height}\n"
            "RenderWindowXPos = 0\n"
            "RenderWindowYPos = 0\n"
            "KeepWindowOnTop = False\n"
            "[Interface]\n"
            "ConfirmStop = False\n"
            "HideCursor = False\n"
            "UsePanicHandlers = False\n"
            "OnScreenDisplayMessages = False\n"
            "[Core]\n"
            "GFXBackend = OGL\n",
            encoding="utf-8",
        )

        gcpad_ini = cfg_dir / "GCPadNew.ini"
        if not gcpad_ini.is_file():
            gcpad_ini.write_text(
                "[GCPad1]\n"
                "Device = XInput2/0/Virtual core keyboard\n"
                "Buttons/A = `X`\n"
                "Buttons/B = `Z`\n"
                "Buttons/X = `A`\n"
                "Buttons/Y = `S`\n"
                "Buttons/Z = `C`\n"
                "Buttons/Start = `Return`\n"
                "Main Stick/Up = `Up`\n"
                "Main Stick/Down = `Down`\n"
                "Main Stick/Left = `Left`\n"
                "Main Stick/Right = `Right`\n"
                "Triggers/L = `Q`\n"
                "Triggers/R = `E`\n",
                encoding="utf-8",
            )
        return user_dir, {"DOLPHIN_EMU_USERPATH": str(user_dir)}

    def _prepare_pcsx2_portable(self, engine_bin: Path) -> Tuple[Path, Dict[str, str]]:
        pcsx2_root = self.emulators_dir / "pcsx2"
        user_dir = pcsx2_root / "user"
        bios_dir = user_dir / "bios"
        inis_dir = user_dir / "inis"
        bios_dir.mkdir(parents=True, exist_ok=True)
        inis_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "sstates").mkdir(parents=True, exist_ok=True)
        (user_dir / "memcards").mkdir(parents=True, exist_ok=True)

        # Mirror any BIOS files from emulators/bios/ps2/ into pcsx2/user/bios/
        src_bios_dir = self.emulators_dir / "bios" / "ps2"
        if src_bios_dir.is_dir():
            for f in src_bios_dir.iterdir():
                if f.is_file() and not (bios_dir / f.name).exists():
                    try:
                        shutil.copy2(f, bios_dir / f.name)
                    except OSError:
                        pass

        for pdir in (pcsx2_root, engine_bin.parent):
            try:
                if os.path.commonpath([str(self.emulators_dir), str(pdir.resolve())]) == str(self.emulators_dir):
                    (pdir / "portable.ini").write_text("", encoding="utf-8")
            except Exception:
                pass

        pcsx2_ini = inis_dir / "PCSX2.ini"
        if not pcsx2_ini.is_file():
            pcsx2_ini.write_text(
                "[UI]\n"
                "StartFullscreen = false\n"
                "ConfirmShutdown = false\n"
                "[Folders]\n"
                f"Bios = {bios_dir}\n",
                encoding="utf-8",
            )
        return user_dir, {
            "XDG_CONFIG_HOME": str(user_dir),
            "XDG_DATA_HOME": str(user_dir),
            "PCSX2_USER_DIR": str(user_dir),
        }

    def _prepare_rpcs3_portable(self) -> Tuple[Path, Dict[str, str]]:
        user_dir = self.emulators_dir / "rpcs3" / "user"
        user_dir.mkdir(parents=True, exist_ok=True)
        return user_dir, {"RPCS3_CONFIG_DIR": str(user_dir)}

    # --- Native 3D Offscreen Launcher & Streamer ---

    def _start_audio_capture(self) -> None:
        """Optionally capture Linux desktop/sink PCM S16LE 44100Hz stereo via parec or pw-record."""
        if not sys.platform.startswith("linux"):
            return
        parec = shutil.which("parec")
        pw_rec = shutil.which("pw-record")
        cmd: Optional[List[str]] = None
        if parec:
            cmd = [parec, "--raw", "--format=s16le", "--rate=44100", "--channels=2", "--device=@DEFAULT_MONITOR@"]
        elif pw_rec:
            cmd = [pw_rec, "-P", "stream.capture.sink=true", "--format=s16", "--rate=44100", "--channels=2", "-"]
        if not cmd:
            return
        try:
            aproc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            return
        self.audio_proc = aproc

        def _audio_loop(p: subprocess.Popen, strip_wav: bool) -> None:
            if p.stdout is None:
                return
            try:
                if strip_wav:
                    hdr = p.stdout.read(44)
                    if not hdr:
                        return
                chunk_size = 3528  # ~20ms at 44100Hz * 2ch * 2bytes
                while not self._stop_event.is_set() and p.poll() is None:
                    data = p.stdout.read(chunk_size)
                    if not data:
                        break
                    self._broadcast_audio(data)
            except Exception:
                pass

        t = threading.Thread(target=_audio_loop, args=(aproc, bool(not parec and pw_rec)), daemon=True)
        t.start()
        self._audio_thread = t

    def start_native(
        self,
        console_id: str,
        rom_path: Path,
        width: int = 960,
        height: int = 540,
    ) -> Dict[str, object]:
        if console_id not in EMULATOR_CONSOLES:
            raise ValueError(f"Unknown console: {console_id}")
        meta = EMULATOR_CONSOLES[console_id]
        if meta["mode"] != "native-stream":
            raise ValueError(f"Console '{console_id}' runs in browser Wasm mode, not native-stream.")
        rom_p = Path(rom_path).expanduser().resolve()
        if not rom_p.is_file():
            raise FileNotFoundError(f"ROM file not found: {rom_p}")

        engine_bin = self._find_native_binary(console_id)
        if engine_bin is None:
            raise RuntimeError(
                f"Portable {meta['core']} engine for {meta['name']} is not installed. "
                f"Run the portable emulator installer first (POST /api/emu/install)."
            )

        w = max(320, min(1920, int(width or 960)))
        h = max(240, min(1080, int(height or 540)))

        with self.lock:
            self.stop()
            self._stop_event.clear()
            self.active_error = ""
            self.active_width = w
            self.active_height = h
            self.active_fps = 0.0
            self._gp_pressed_codes.clear()

            # Ensure executable permission on portable Linux binaries/AppImages
            if os.name != "nt":
                try:
                    if os.path.commonpath([str(self.emulators_dir), str(engine_bin.resolve())]) == str(self.emulators_dir):
                        os.chmod(engine_bin, os.stat(engine_bin).st_mode | 0o111)
                except Exception:
                    pass

            env = dict(os.environ)
            if console_id == "gamecube":
                _, extra_env = self._prepare_dolphin_portable(engine_bin, w, h)
                env.update(extra_env)
                cmd = [str(engine_bin), "-b", "-e", str(rom_p)]
            elif console_id == "ps2":
                _, extra_env = self._prepare_pcsx2_portable(engine_bin)
                env.update(extra_env)
                cmd = [str(engine_bin), "-batch", "-nogui", str(rom_p)]
            elif console_id == "ps3":
                _, extra_env = self._prepare_rpcs3_portable()
                env.update(extra_env)
                cmd = [str(engine_bin), "--no-gui", str(rom_p)]
            else:
                raise ValueError(f"Unsupported native console: {console_id}")

            # AppImage FUSE fallback if /dev/fuse is missing or inaccessible
            is_appimage = os.name != "nt" and engine_bin.name.lower().endswith(".appimage")
            if is_appimage and (not os.path.exists("/dev/fuse") or not os.access("/dev/fuse", os.R_OK | os.W_OK)):
                env["APPIMAGE_EXTRACT_AND_RUN"] = "1"

            # Select zero-visible-window capture tier
            capture_backend_name = ""
            xvfb_disp_str = ""
            if sys.platform.startswith("linux"):
                env["QT_QPA_PLATFORM"] = "xcb"
                env["SDL_VIDEODRIVER"] = "x11"
                xvfb_bin = shutil.which("Xvfb")
                if xvfb_bin:
                    disp_num = _alloc_free_x_display()
                    xvfb_disp_str = f":{disp_num}"
                    xvfb_proc = subprocess.Popen(
                        [xvfb_bin, xvfb_disp_str, "-screen", "0", "1920x1080x24", "-ac", "-nolisten", "tcp"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    sock_path = f"/tmp/.X11-unix/X{disp_num}"
                    deadline = time.monotonic() + 2.5
                    while time.monotonic() < deadline and xvfb_proc.poll() is None:
                        if os.path.exists(sock_path):
                            break
                        time.sleep(0.05)
                    if xvfb_proc.poll() is None and os.path.exists(sock_path):
                        self.xvfb_proc = xvfb_proc
                        env["DISPLAY"] = xvfb_disp_str
                        env.pop("WAYLAND_DISPLAY", None)
                        capture_backend_name = f"xvfb({xvfb_disp_str})"
                    else:
                        try:
                            xvfb_proc.terminate()
                        except Exception:
                            pass
                        xvfb_disp_str = ""

                if not capture_backend_name:
                    host_disp = env.get("DISPLAY")
                    if not host_disp:
                        raise RuntimeError(
                            "No X11 DISPLAY available and Xvfb is not installed. "
                            "Install xvfb (e.g. `apt install xvfb`) or run inside a graphical X11 session."
                        )
                    xvfb_disp_str = host_disp
                    capture_backend_name = f"xcomposite({host_disp})"
            elif os.name == "nt":
                capture_backend_name = "win32-offscreen"
            else:
                raise RuntimeError(f"Native offscreen streaming is not supported on platform: {sys.platform}")

            def _spawn(spawn_env: Dict[str, str]) -> subprocess.Popen:
                kwargs: Dict[str, object] = {
                    "stdin": subprocess.DEVNULL,
                    "stdout": subprocess.DEVNULL,
                    "stderr": subprocess.PIPE,
                    "env": spawn_env,
                }
                if os.name != "nt":
                    kwargs["start_new_session"] = True
                return subprocess.Popen(cmd, **kwargs)  # type: ignore[arg-type]

            proc = _spawn(env)
            # Brief early-exit check for AppImage FUSE failure -> auto-retry with APPIMAGE_EXTRACT_AND_RUN=1
            if is_appimage and env.get("APPIMAGE_EXTRACT_AND_RUN") != "1":
                time.sleep(0.35)
                if proc.poll() is not None:
                    err_txt = ""
                    if proc.stderr is not None:
                        try:
                            err_txt = proc.stderr.read().decode("utf-8", errors="replace")
                        except Exception:
                            pass
                    if "fuse" in err_txt.lower() or "dlopen" in err_txt.lower() or proc.returncode != 0:
                        env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
                        proc = _spawn(env)

            # Instantiate capture backend
            backend: Optional[object] = None
            if sys.platform.startswith("linux"):
                mode_tag = "xvfb" if self.xvfb_proc is not None else "xcomposite"
                backend = _X11CaptureBackend(xvfb_disp_str, mode_tag, proc.pid, w, h)
            elif os.name == "nt":
                backend = _Win32CaptureBackend(proc.pid, w, h)

            if backend is None or not backend.open():  # type: ignore[attr-defined]
                self.proc = proc
                self.stop()
                self.active_error = f"Failed to initialize offscreen capture backend ({capture_backend_name})"
                raise RuntimeError(self.active_error)

            self.proc = proc
            self._capture_backend = backend
            self.active_console = console_id
            self.active_rom_path = str(rom_p)
            self.active_rom_name = rom_p.name
            self.active_paused = False
            self.active_mode = "native-stream"
            self.active_capture_backend = capture_backend_name

            # Start stderr monitor thread
            def _stderr_reader(p: subprocess.Popen) -> None:
                if p.stderr is None:
                    return
                last_lines: List[str] = []
                try:
                    for raw_l in iter(p.stderr.readline, b""):
                        if not raw_l:
                            break
                        txt = raw_l.decode("utf-8", errors="replace").strip()
                        if txt:
                            last_lines.append(txt)
                            if len(last_lines) > 8:
                                del last_lines[:-8]
                except Exception:
                    pass
                rc = p.poll()
                if rc not in (None, 0) and not self._stop_event.is_set() and last_lines:
                    with self.lock:
                        self.active_error = f"Emulator exited ({rc}): {last_lines[-1]}"
                    self._broadcast_status()

            t_err = threading.Thread(target=_stderr_reader, args=(proc,), daemon=True)
            t_err.start()
            self._stderr_thread = t_err

            # Start capture thread (~30 FPS)
            def _capture_loop(p: subprocess.Popen, cap) -> None:
                frame_interval = 1.0 / 30.0
                fps_count = 0
                fps_t0 = time.monotonic()
                status_t0 = fps_t0
                try:
                    while not self._stop_event.is_set():
                        if p.poll() is not None:
                            break
                        t_start = time.monotonic()
                        if not self.active_paused:
                            frame = cap.grab_frame()
                            if frame is not None:
                                fw, fh, rgba = frame
                                self.active_width = fw
                                self.active_height = fh
                                self._broadcast_video(fw, fh, rgba)
                                fps_count += 1
                        now = time.monotonic()
                        if now - fps_t0 >= 1.0:
                            self.active_fps = fps_count / max(1e-6, now - fps_t0)
                            fps_count = 0
                            fps_t0 = now
                        if now - status_t0 >= 1.0:
                            self._broadcast_status()
                            status_t0 = now
                        sleep_dt = frame_interval - (time.monotonic() - t_start)
                        if sleep_dt > 0.002:
                            self._stop_event.wait(sleep_dt)
                finally:
                    cap.close()
                    # If the emulator exited on its own (not via stop()), cleanly reset session state and helpers
                    with self.lock:
                        if self.proc is p and p.poll() is not None:
                            self.proc = None
                            self._capture_backend = None
                            self.active_console = None
                            self.active_rom_path = ""
                            self.active_rom_name = ""
                            self.active_paused = False
                            self.active_mode = "idle"
                            self.active_capture_backend = ""
                            self.active_fps = 0.0
                            self._gp_pressed_codes.clear()
                            helpers = [self.audio_proc, self.xvfb_proc]
                            self.audio_proc = None
                            self.xvfb_proc = None
                        else:
                            helpers = []
                    for helper in helpers:
                        if helper is not None and helper.poll() is None:
                            try:
                                helper.terminate()
                                helper.wait(timeout=1.5)
                            except Exception:
                                try:
                                    helper.kill()
                                except Exception:
                                    pass
                    self._broadcast_status()

            t_cap = threading.Thread(target=_capture_loop, args=(proc, backend), daemon=True)
            t_cap.start()
            self._capture_thread = t_cap

            # Optional audio capture
            self._start_audio_capture()
            self._broadcast_status()
            return self.active_session_dict()

    def stop(self) -> None:
        with self.lock:
            self._stop_event.set()
            proc = self.proc
            self.proc = None
            xvfb = self.xvfb_proc
            self.xvfb_proc = None
            aproc = self.audio_proc
            self.audio_proc = None
            backend = self._capture_backend
            self._capture_backend = None

            if proc is not None:
                try:
                    if proc.poll() is None:
                        if os.name != "nt":
                            try:
                                pgid = os.getpgid(proc.pid)
                                os.killpg(pgid, signal.SIGCONT)
                                os.killpg(pgid, signal.SIGTERM)
                            except OSError:
                                proc.terminate()
                        else:
                            proc.terminate()
                        try:
                            proc.wait(timeout=3.0)
                        except subprocess.TimeoutExpired:
                            if os.name != "nt":
                                try:
                                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                                except OSError:
                                    proc.kill()
                            else:
                                proc.kill()
                            proc.wait(timeout=2.0)
                except Exception:
                    pass

            for helper in (aproc, xvfb):
                if helper is not None:
                    try:
                        if helper.poll() is None:
                            helper.terminate()
                            try:
                                helper.wait(timeout=1.5)
                            except subprocess.TimeoutExpired:
                                helper.kill()
                    except Exception:
                        pass

            if backend is not None:
                try:
                    backend.close()  # type: ignore[attr-defined]
                except Exception:
                    pass

            self.active_console = None
            self.active_rom_path = ""
            self.active_rom_name = ""
            self.active_paused = False
            self.active_mode = "idle"
            self.active_capture_backend = ""
            self.active_fps = 0.0
            self._gp_pressed_codes.clear()
        self._broadcast_status()

    # --- Input & Actions ---

    def _send_key_tap(self, dom_code: str, shift: bool = False, ctrl: bool = False) -> None:
        backend = self._capture_backend
        if backend is None:
            return
        if ctrl:
            backend.send_key("ControlLeft", True)  # type: ignore[attr-defined]
        if shift:
            backend.send_key("ShiftLeft", True)  # type: ignore[attr-defined]
        backend.send_key(dom_code, True)  # type: ignore[attr-defined]
        time.sleep(0.03)
        backend.send_key(dom_code, False)  # type: ignore[attr-defined]
        if shift:
            backend.send_key("ShiftLeft", False)  # type: ignore[attr-defined]
        if ctrl:
            backend.send_key("ControlLeft", False)  # type: ignore[attr-defined]

    def handle_input(self, msg: Dict[str, object]) -> None:
        kind = str(msg.get("type") or "").lower()
        backend = self._capture_backend
        if kind == "key" and backend is not None:
            code = str(msg.get("code") or "")
            pressed = bool(msg.get("pressed", msg.get("down", False)))
            if code:
                backend.send_key(code, pressed)  # type: ignore[attr-defined]
        elif kind == "mouse" and backend is not None:
            x = int(float(msg.get("x") or 0))
            y = int(float(msg.get("y") or 0))
            if str(msg.get("event") or "").lower() == "move":
                btn = None
                pressed = None
            else:
                btn = msg.get("button")
                pressed = msg.get("pressed") if "pressed" in msg else msg.get("down")
            backend.send_mouse(  # type: ignore[attr-defined]
                x, y,
                int(btn) if btn is not None else None,
                bool(pressed) if pressed is not None else None,
            )
        elif kind == "gamepad" and backend is not None:
            buttons = msg.get("buttons") or []
            axes = msg.get("axes") or []
            wanted: set = set()
            if isinstance(buttons, list):
                for idx, val in enumerate(buttons):
                    pressed = bool(val.get("pressed")) if isinstance(val, dict) else bool(val)
                    if pressed and idx in GAMEPAD_BUTTON_TO_DOM_CODE:
                        wanted.add(GAMEPAD_BUTTON_TO_DOM_CODE[idx])
            if isinstance(axes, list) and len(axes) >= 2:
                try:
                    ax_x = float(axes[0])
                    ax_y = float(axes[1])
                    if ax_x < -0.45:
                        wanted.add("ArrowLeft")
                    elif ax_x > 0.45:
                        wanted.add("ArrowRight")
                    if ax_y < -0.45:
                        wanted.add("ArrowUp")
                    elif ax_y > 0.45:
                        wanted.add("ArrowDown")
                except (TypeError, ValueError):
                    pass
            # Edge-triggered transitions
            for code in wanted - self._gp_pressed_codes:
                backend.send_key(code, True)  # type: ignore[attr-defined]
            for code in self._gp_pressed_codes - wanted:
                backend.send_key(code, False)  # type: ignore[attr-defined]
            self._gp_pressed_codes = wanted
        elif kind == "resize" and backend is not None:
            w = int(msg.get("width") or self.active_width)
            h = int(msg.get("height") or self.active_height)
            backend.resize(w, h)  # type: ignore[attr-defined]
        elif kind == "action":
            act = str(msg.get("action") or "")
            if act:
                try:
                    self.handle_action(act, msg)
                except Exception:
                    pass

    def handle_action(self, action: str, params: Optional[Dict[str, object]] = None) -> Dict[str, object]:
        act = action.strip().lower()
        p = params or {}

        if act == "install_firmware":
            return self._install_ps3_firmware(p.get("path"))

        if act == "stop":
            self.stop()
            return {"ok": True, "active_session": self.active_session_dict()}

        with self.lock:
            running = self.proc is not None and self.proc.poll() is None
            console = self.active_console
            rom_path = self.active_rom_path
            w, h = self.active_width, self.active_height

        if not running or not console:
            return {"ok": False, "error": "No active native emulator session."}

        if act in ("pause", "resume"):
            new_paused = (not self.active_paused) if (act == "pause" and "paused" not in p) else (
                bool(p.get("paused", act == "pause"))
            )
            if os.name != "nt" and self.proc is not None:
                try:
                    pgid = os.getpgid(self.proc.pid)
                    os.killpg(pgid, signal.SIGSTOP if new_paused else signal.SIGCONT)
                except OSError:
                    pass
            else:
                if console == "gamecube":
                    self._send_key_tap("F10")
                elif console == "ps2":
                    self._send_key_tap("Space")
                elif console == "ps3":
                    self._send_key_tap("KeyP", ctrl=True)
            self.active_paused = new_paused
            self._broadcast_status()
            return {"ok": True, "paused": new_paused, "active_session": self.active_session_dict()}

        if act == "reset":
            st = self.start_native(console, Path(rom_path), w, h)
            return {"ok": True, "active_session": st}

        if act == "save_state":
            raw_slot = p.get("slot", 1)
            if isinstance(raw_slot, bool):
                raise ValueError("invalid slot")
            try:
                slot = int(raw_slot if raw_slot is not None else 1)
            except (TypeError, ValueError) as exc:
                raise ValueError("invalid slot") from exc
            slot = max(1, min(8, slot))
            if console == "gamecube":
                self._send_key_tap(f"F{slot}", shift=True)
            elif console == "ps2":
                self._send_key_tap("F1")
            elif console == "ps3":
                self._send_key_tap("KeyS", ctrl=True)
            return {"ok": True, "action": "save_state", "slot": slot}

        if act == "load_state":
            raw_slot = p.get("slot", 1)
            if isinstance(raw_slot, bool):
                raise ValueError("invalid slot")
            try:
                slot = int(raw_slot if raw_slot is not None else 1)
            except (TypeError, ValueError) as exc:
                raise ValueError("invalid slot") from exc
            slot = max(1, min(8, slot))
            if console == "gamecube":
                self._send_key_tap(f"F{slot}")
            elif console == "ps2":
                self._send_key_tap("F3")
            elif console == "ps3":
                self._send_key_tap("KeyL", ctrl=True)
            return {"ok": True, "action": "load_state", "slot": slot}

        return {"ok": False, "error": f"Unknown emulator action: {act}"}

    def _install_ps3_firmware(self, explicit_path: object = None) -> Dict[str, object]:
        rpcs3_bin = self._find_native_binary("ps3")
        if rpcs3_bin is None:
            return {"ok": False, "error": "RPCS3 is not installed. Run the portable emulator installer first."}
        pup_path: Optional[Path] = None
        if isinstance(explicit_path, str) and explicit_path.strip():
            cand = self.resolve_bios_file("ps3", Path(explicit_path).name)
            if cand is not None:
                pup_path = cand
        if pup_path is None:
            for item in self.list_bios("ps3"):
                name = str(item["name"])
                if name.lower() == "ps3updat.pup" or name.lower().endswith(".pup"):
                    pup_path = Path(str(item["path"]))
                    break
        if pup_path is None or not pup_path.is_file():
            return {"ok": False, "error": "PS3UPDAT.PUP not found in emulators/bios/ps3/. Upload it first."}

        _, extra_env = self._prepare_rpcs3_portable()
        env = dict(os.environ)
        env.update(extra_env)
        if os.name != "nt" and rpcs3_bin.name.lower().endswith(".appimage"):
            if not os.path.exists("/dev/fuse") or not os.access("/dev/fuse", os.R_OK | os.W_OK):
                env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        res = subprocess.run(
            [str(rpcs3_bin), "--installfw", str(pup_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        ok = res.returncode == 0
        out = (res.stdout or "") + ("\n" + res.stderr if res.stderr else "")
        return {
            "ok": ok,
            "returncode": res.returncode,
            "pup_path": str(pup_path),
            "output": out.strip()[-2000:],
            "error": "" if ok else (out.strip()[-500:] or f"RPCS3 --installfw exited with {res.returncode}"),
        }


def stream_emulator_websocket(
    client_sock: socket.socket,
    emu: EmulatorManager,
    initial_data: bytes = b"",
) -> None:
    """RFC 6455 WebSocket session streaming video (0x01), audio (0x02), status (0x03) and reading JSON input."""
    cli = emu.register_stream_client()
    send_lock = threading.Lock()
    stop_flag = threading.Event()

    def _safe_ws_send(opcode: int, payload: bytes) -> bool:
        with send_lock:
            try:
                client_sock.setblocking(True)
                _ws_send_frame(client_sock, opcode, payload)
                return True
            except OSError:
                return False

    def _sender_loop() -> None:
        try:
            while not stop_flag.is_set():
                video_pkt: Optional[bytes] = None
                audio_pkts: List[bytes] = []
                status_pkts: List[bytes] = []
                with cli.cond:
                    while (
                        not cli.closed
                        and cli.latest_video is None
                        and not cli.audio_queue
                        and not cli.status_queue
                    ):
                        cli.cond.wait(timeout=0.5)
                        if stop_flag.is_set():
                            return
                    if cli.closed:
                        return
                    video_pkt = cli.latest_video
                    cli.latest_video = None
                    while cli.audio_queue:
                        audio_pkts.append(cli.audio_queue.popleft())
                    while cli.status_queue:
                        status_pkts.append(cli.status_queue.popleft())

                for sp in status_pkts:
                    if not _safe_ws_send(0x2, sp):
                        return
                if video_pkt is not None:
                    if not _safe_ws_send(0x2, video_pkt):
                        return
                for ap in audio_pkts:
                    if not _safe_ws_send(0x2, ap):
                        return
        finally:
            stop_flag.set()

    sender = threading.Thread(target=_sender_loop, daemon=True)
    sender.start()

    try:
        try:
            client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        parser = _WsFrameParser()

        def _process_ws_bytes(raw_bytes: bytes) -> bool:
            try:
                frames = parser.feed(raw_bytes)
            except ValueError:
                _safe_ws_send(0x8, struct.pack("!H", 1009) + b"Message too big")
                return False
            for opcode, payload in frames:
                if opcode == 0x8:  # Close
                    _safe_ws_send(0x8, b"")
                    return False
                elif opcode == 0x9:  # Ping -> Pong
                    _safe_ws_send(0xA, payload)
                elif opcode == 0x1 and payload:  # JSON input/control
                    try:
                        obj = json.loads(payload.decode("utf-8", errors="replace"))
                        if isinstance(obj, dict):
                            emu.handle_input(obj)
                    except Exception:
                        pass
            return True

        if initial_data and not _process_ws_bytes(initial_data):
            return

        while not stop_flag.is_set():
            client_pending = isinstance(client_sock, ssl.SSLSocket) and client_sock.pending() > 0
            if not client_pending:
                readable, _, errored = select.select([client_sock], [], [client_sock], 0.25)
                if errored:
                    break
                if not readable:
                    continue
            try:
                raw = client_sock.recv(65536)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                continue
            except OSError:
                break
            if not raw:
                break
            if not _process_ws_bytes(raw):
                return
    except OSError:
        pass
    finally:
        stop_flag.set()
        emu.unregister_stream_client(cli)


# ---------------------------------------------------------------------------
# Mode 1: Local Web Server (`--mode web`, 100% Python stdlib, 0 pip deps)
# ---------------------------------------------------------------------------
class _HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class LocalWebState:
    def __init__(
        self,
        html_bytes: bytes,
        data_dir: Path,
        disk_path: Path,
        config_dict: Dict[str, object],
        *,
        explicit_disk: bool = False,
        ephemeral: bool = False,
        tls_enabled: bool = False,
        encrypt: bool = False,
        passphrase: Optional[str] = None,
    ) -> None:
        self.html_bytes = html_bytes
        self.api_token: str = secrets.token_urlsafe(32)
        self.data_dir = data_dir.expanduser().resolve()
        self.disk_path = disk_path.expanduser().resolve()
        self.explicit_disk = explicit_disk
        self.ephemeral = bool(ephemeral)
        self.tls_enabled = bool(tls_enabled)
        self.encrypt = bool(encrypt)
        self.snapshots_dir = self.data_dir / "snapshots"
        self.isos_dir = self.data_dir / "isos"
        self.shared_dir = self.data_dir / "shared"
        self.profiles_file = self.data_dir / "profiles.json"
        self.config_dict = config_dict
        self.server_port: int = 0
        self.lock = threading.Lock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)
        self.isos_dir.mkdir(parents=True, exist_ok=True)
        self.shared_dir.mkdir(parents=True, exist_ok=True)
        self.profiles: Dict[str, Dict[str, object]] = self._load_profiles()
        self.x86 = QemuX86Manager(
            self.data_dir,
            ephemeral=self.ephemeral,
            encrypt=self.encrypt,
            passphrase=passphrase,
        )
        self.emu = EmulatorManager(self.data_dir)

    def rendered_html_bytes(self) -> bytes:
        """Inject per-session API token (and ephemeral flag) into served HTML without mutating self.html_bytes."""
        ephemeral_stmt = "window.__ISOVM_EPHEMERAL__ = true;" if self.ephemeral else ""
        token_script = f"<script>window.__ISOVM_API_TOKEN__ = {json.dumps(self.api_token)};{ephemeral_stmt}</script>"
        html_text = self.html_bytes.decode("utf-8", errors="replace")
        if "</head>" in html_text:
            html_text = html_text.replace("</head>", token_script + "\n</head>", 1)
        elif "<script" in html_text:
            html_text = html_text.replace("<script", token_script + "\n<script", 1)
        else:
            html_text = token_script + "\n" + html_text
        return html_text.encode("utf-8")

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
        if self.explicit_disk:
            defaults["alpine"]["disk_path"] = str(self.disk_path)
        return defaults

    def save_profiles(self) -> None:
        if self.ephemeral:
            return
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
        if not isinstance(updates, dict):
            raise ValueError("Expected JSON object for profile updates")
        allowed = {
            "name", "preset", "ram_mb", "cpus", "disk_gb", "disk_path",
            "iso_path", "drivers_iso_path", "firmware", "disk_bus",
            "nic_model", "tpm_enabled", "net_enabled", "accel", "boot_order",
            "cpu_mode", "audio_mode", "vga_model",
        }
        enum_validators: Dict[str, set] = {
            "firmware": {"opensbi", "uefi", "bios"},
            "disk_bus": {"virtio", "sata", "ide"},
            "nic_model": {"virtio", "e1000e", "e1000", "rtl8139"},
            "accel": {"auto", "kvm", "whpx", "hvf", "tcg", "wasm"},
            "boot_order": {"auto", "cd", "disk"},
            "cpu_mode": {"block-cache", "interpreter"},
            "audio_mode": {"browser", "host", "off"},
            "vga_model": {"std", "virtio", "qxl"},
        }
        int_ranges: Dict[str, Tuple[int, int]] = {
            "ram_mb": (16, 262144),
            "cpus": (1, 64),
            "disk_gb": (1, 4096),
        }
        bool_fields = {"tpm_enabled", "net_enabled"}
        str_fields = {"name", "preset", "iso_path", "drivers_iso_path"}

        validated: Dict[str, object] = {}
        for k, v in updates.items():
            if k not in allowed:
                continue
            if k in int_ranges:
                if isinstance(v, bool) or not isinstance(v, int):
                    raise ValueError(f"Field '{k}' must be an integer")
                lo, hi = int_ranges[k]
                if v < lo or v > hi:
                    raise ValueError(f"Field '{k}' out of range [{lo}, {hi}]")
                validated[k] = v
            elif k in enum_validators:
                if not isinstance(v, str) or v.strip().lower() not in enum_validators[k]:
                    raise ValueError(f"Invalid value for '{k}': {v!r}")
                validated[k] = v.strip().lower()
            elif k in bool_fields:
                if not isinstance(v, bool):
                    raise ValueError(f"Field '{k}' must be a boolean")
                validated[k] = v
            elif k == "disk_path":
                if not isinstance(v, str) or not v.strip() or "\x00" in v:
                    raise ValueError("Invalid disk_path")
                contained = resolve_path_inside_dir(self.data_dir, Path(v.strip()))
                if contained is None:
                    raise ValueError("disk_path must stay strictly inside data_dir")
                validated[k] = str(contained)
            elif k in str_fields:
                if not isinstance(v, str) or "\x00" in v:
                    raise ValueError(f"Field '{k}' must be a valid string")
                validated[k] = v.strip()

        prof = self.profiles[pid]
        prof.update(validated)
        self.save_profiles()
        return self.profiles_with_runtime()[pid]

    def list_snapshots(self) -> List[str]:
        if not self.snapshots_dir.is_dir():
            return []
        names = []
        for entry in sorted(self.snapshots_dir.iterdir()):
            if not entry.is_symlink() and entry.is_file() and entry.name.endswith(".isosnap"):
                names.append(entry.name)
        return names

    def list_shared_files(self) -> List[Dict[str, object]]:
        if not self.shared_dir.is_dir():
            return []
        items: List[Dict[str, object]] = []
        for entry in sorted(self.shared_dir.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_symlink():
                continue
            if not entry.is_file() or entry.name.startswith("."):
                continue
            if resolve_inside(self.shared_dir, entry.name) is None:
                continue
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
        scheme = "https" if self.tls_enabled else "http"
        return {
            "guest_url": f"{scheme}://10.0.2.2:{port}/shared/" if port else "/shared/",
            "host_url": f"{scheme}://127.0.0.1:{port}/shared/" if port else "/shared/",
        }


def make_web_handler(state: LocalWebState):
    class IsoVMRequestHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        rbufsize = 0  # Prevent HTTP header parsing from consuming pipelined WebSocket bytes

        def log_message(self, fmt: str, *args) -> None:
            # Keep console clean; only log API writes or errors
            if args and len(args) >= 2 and str(args[1]).startswith(("4", "5")):
                sys.stderr.write(f"[IsoVM HTTP] {self.address_string()} - {fmt % args}\n")

        def _is_loopback(self) -> bool:
            host = self.client_address[0]
            return host in ("127.0.0.1", "::1")

        def _effective_port(self) -> int:
            if state.server_port:
                return int(state.server_port)
            try:
                return int(self.server.server_address[1])
            except Exception:
                return 0

        def _is_shared_path(self, path: str) -> bool:
            return path == "/shared" or path.startswith("/shared/")

        def _validate_host_header(self, path: str) -> bool:
            raw_host = (self.headers.get("Host") or "").strip().lower()
            if not raw_host:
                return False
            port = self._effective_port()
            default_port = 443 if state.tls_enabled else 80
            allowed = {
                f"127.0.0.1:{port}",
                f"localhost:{port}",
                f"[::1]:{port}",
            }
            if port == default_port:
                allowed.update({"127.0.0.1", "localhost", "[::1]"})
            if self._is_shared_path(path):
                allowed.add(f"10.0.2.2:{port}")
                if port == default_port:
                    allowed.add("10.0.2.2")
            return raw_host in allowed

        def _validate_origin_header(self) -> bool:
            raw_origin = self.headers.get("Origin")
            if raw_origin is None:
                return True
            origin = raw_origin.strip().lower()
            port = self._effective_port()
            scheme = "https" if state.tls_enabled else "http"
            default_port = 443 if state.tls_enabled else 80
            allowed = {
                f"{scheme}://127.0.0.1:{port}",
                f"{scheme}://localhost:{port}",
                f"{scheme}://[::1]:{port}",
            }
            if port == default_port:
                allowed.update({f"{scheme}://127.0.0.1", f"{scheme}://localhost", f"{scheme}://[::1]"})
            return origin in allowed

        def _extract_cookie_token(self) -> str:
            raw_cookie = self.headers.get("Cookie") or ""
            for part in raw_cookie.split(";"):
                kv = part.strip()
                if kv.startswith("isovm_token="):
                    return kv[len("isovm_token=") :].strip()
            return ""

        def _check_api_auth(self, qs: Dict[str, List[str]], *, require_header: bool = False) -> bool:
            if not self._validate_origin_header():
                return False
            expected = state.api_token
            hdr_tok = (self.headers.get("X-IsoVM-Token") or "").strip()
            if hdr_tok and secrets.compare_digest(hdr_tok, expected):
                return True
            if require_header:
                return False
            cookie_tok = self._extract_cookie_token()
            if cookie_tok and secrets.compare_digest(cookie_tok, expected):
                return True
            qs_tok = (qs.get("token", [""])[0] or "").strip()
            if qs_tok and secrets.compare_digest(qs_tok, expected):
                return True
            return False

        def _drain_rfile_buffer(self) -> bytes:
            """Return any bytes already buffered in self.rfile without blocking on the socket."""
            if not hasattr(self.rfile, "peek"):
                return b""
            try:
                self.connection.setblocking(False)
                try:
                    peeked = self.rfile.peek(1)
                    if peeked:
                        return self.rfile.read1(len(peeked))  # type: ignore[attr-defined]
                except BlockingIOError:
                    return b""
                finally:
                    self.connection.setblocking(True)
            except Exception:
                return b""
            return b""

        def _send_json(self, status: int, payload: object) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if status >= 400:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(
            self,
            status: int,
            content_type: str,
            body: bytes,
            *,
            extra_headers: Optional[List[Tuple[str, str]]] = None,
            head_only: bool = False,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for hk, hv in extra_headers:
                    self.send_header(hk, hv)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_file(self, path: Path, download_name: Optional[str] = None, *, head_only: bool = False) -> None:
            try:
                if path.is_symlink() or not path.is_file():
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                size = path.stat().st_size
            except OSError:
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            if download_name:
                safe_disp = download_name.replace('"', "_")
                self.send_header("Content-Disposition", f'attachment; filename="{safe_disp}"')
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if head_only:
                return
            with path.open("rb") as fh:
                shutil.copyfileobj(fh, self.wfile, length=1024 * 1024)

        def _send_file_range(
            self,
            path: Path,
            content_type: str = "application/octet-stream",
            download_name: Optional[str] = None,
            cache_control: str = "no-store",
            head_only: bool = False,
        ) -> None:
            if not path.is_file():
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            size = path.stat().st_size
            range_hdr = self.headers.get("Range")
            start = 0
            end = size - 1
            is_partial = False

            if range_hdr and range_hdr.lower().startswith("bytes=") and size > 0:
                spec = range_hdr[6:].split(",")[0].strip()
                if "-" in spec:
                    s_part, e_part = spec.split("-", 1)
                    try:
                        if s_part == "" and e_part != "":
                            suffix = int(e_part)
                            if suffix <= 0:
                                raise ValueError("invalid suffix")
                            start = max(0, size - suffix)
                            end = size - 1
                        else:
                            start = int(s_part)
                            end = int(e_part) if e_part != "" else (size - 1)
                        if start < 0 or start >= size or end < start:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{size}")
                            self.send_header("Content-Length", "0")
                            self.end_headers()
                            return
                        end = min(end, size - 1)
                        is_partial = True
                    except ValueError:
                        is_partial = False

            length = (end - start + 1) if size > 0 else 0
            self.send_response(206 if is_partial else 200)
            self.send_header("Content-Type", content_type)
            self.send_header("Accept-Ranges", "bytes")
            if is_partial:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            if download_name:
                safe_disp = download_name.replace('"', "_")
                self.send_header("Content-Disposition", f'attachment; filename="{safe_disp}"')
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", cache_control)
            self.end_headers()

            if head_only or length == 0:
                return
            with path.open("rb") as fh:
                if start > 0:
                    fh.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = fh.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)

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
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise _HttpError(400, "Invalid Content-Length") from exc
            if length < 0 or length > max_bytes:
                raise _HttpError(400, "JSON body too large")
            if length == 0:
                return {}
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                raise _HttpError(415, "Content-Type must be application/json")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise _HttpError(400, f"Malformed JSON: {exc}") from exc
            if not isinstance(data, dict):
                raise _HttpError(400, "Expected JSON object")
            return data

        def _negotiated_ws_protocol_header(self) -> str:
            raw = self.headers.get("Sec-WebSocket-Protocol") or ""
            for proto in raw.split(","):
                if proto.strip().lower() == "binary":
                    return "Sec-WebSocket-Protocol: binary\r\n"
            return ""

        def _handle_vnc_websocket(self, qs: Dict[str, List[str]]) -> None:
            if not self._check_api_auth(qs, require_header=False):
                self._send_json(403, {"ok": False, "error": "unauthorized WebSocket connection"})
                return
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
            proto_hdr = self._negotiated_ws_protocol_header()
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                f"{proto_hdr}"
                "\r\n"
            ).encode("ascii")
            buffered = self._drain_rfile_buffer()
            self.connection.sendall(resp)
            self.close_connection = True
            proxy_websocket_to_vnc(self.connection, vnc_port, initial_data=buffered)

        def _handle_emu_websocket(self, qs: Dict[str, List[str]]) -> None:
            if not self._check_api_auth(qs, require_header=False):
                self._send_json(403, {"ok": False, "error": "unauthorized WebSocket connection"})
                return
            ws_key = self.headers.get("Sec-WebSocket-Key")
            if not ws_key:
                self._send_json(400, {"ok": False, "error": "missing Sec-WebSocket-Key"})
                return
            accept = base64.b64encode(
                hashlib.sha1((ws_key.strip() + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            proto_hdr = self._negotiated_ws_protocol_header()
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                f"{proto_hdr}"
                "\r\n"
            ).encode("ascii")
            buffered = self._drain_rfile_buffer()
            self.connection.sendall(resp)
            self.close_connection = True
            stream_emulator_websocket(self.connection, state.emu, initial_data=buffered)

        def do_HEAD(self) -> None:
            if not self._is_loopback():
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if not self._validate_host_header(path):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path.startswith("/api/") and not self._check_api_auth(qs, require_header=False):
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if path in ("/", "/index.html", "/isovm.html"):
                body = state.rendered_html_bytes()
                self._send_bytes(200, "text/html; charset=utf-8", body, head_only=True)
                return

            if path in ("/shared", "/shared/"):
                body = self._render_shared_html()
                self._send_bytes(200, "text/html; charset=utf-8", body, head_only=True)
                return

            if path.startswith("/shared/"):
                raw_name = path[len("/shared/") :]
                safe_name = sanitize_shared_filename(raw_name, allow_path_basename=False)
                if not safe_name:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw_cand = state.shared_dir / safe_name
                if raw_cand.is_symlink():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None or not target.is_file():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_file(target, download_name=safe_name, head_only=True)
                return

            if path == "/api/status":
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            if path == "/api/disk":
                with state.lock:
                    disk_p = state.disk_path
                if not disk_p.is_file():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_file(disk_p, head_only=True)
                return

            if path.startswith("/api/snapshots/"):
                raw_name = path[len("/api/snapshots/") :]
                safe_name = sanitize_snapshot_name(raw_name)
                if not safe_name:
                    self.send_response(400)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                target = resolve_inside(state.snapshots_dir, safe_name)
                if target is None or not target.is_file():
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_file(target, head_only=True)
                return

            if path == "/api/emu/rom-file":
                cid = (qs.get("console", [""])[0] or "").strip().lower() or None
                name = qs.get("name", [None])[0]
                raw_p = qs.get("path", [None])[0]
                target = state.emu.resolve_rom_file(cid, name=name, path=raw_p)
                if target is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_file_range(target, head_only=True)
                return

            if path == "/api/emu/bios-file":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                name = qs.get("name", [""])[0]
                target = state.emu.resolve_bios_file(cid, name)
                if target is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_file_range(target, head_only=True)
                return

            if path.startswith("/api/emu/web-cores/"):
                rel = path[len("/api/emu/web-cores/") :]
                target = state.emu.resolve_web_cores_file(rel)
                if target is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                mime = WEB_CORES_MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
                self._send_file_range(target, content_type=mime, cache_control="public, max-age=3600", head_only=True)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            if not self._is_loopback():
                self._send_json(403, {"ok": False, "error": "loopback only"})
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if not self._validate_host_header(path):
                self._send_json(403, {"ok": False, "error": "forbidden Host header"})
                return

            if path == "/api/x86/vnc" and self.headers.get("Upgrade", "").lower() == "websocket":
                self._handle_vnc_websocket(qs)
                return

            if path == "/api/emu/stream" and self.headers.get("Upgrade", "").lower() == "websocket":
                self._handle_emu_websocket(qs)
                return

            if path.startswith("/api/") and not self._check_api_auth(qs, require_header=False):
                self._send_json(403, {"ok": False, "error": "unauthorized API request"})
                return

            if path in ("/", "/index.html", "/isovm.html"):
                cookie_val = (
                    f"isovm_token={state.api_token}; HttpOnly; SameSite=Strict; Path=/api"
                    + ("; Secure" if state.tls_enabled else "")
                )
                self._send_bytes(
                    200,
                    "text/html; charset=utf-8",
                    state.rendered_html_bytes(),
                    extra_headers=[("Set-Cookie", cookie_val)],
                )
                return

            if path in ("/shared", "/shared/"):
                self._send_bytes(200, "text/html; charset=utf-8", self._render_shared_html())
                return

            if path.startswith("/shared/"):
                raw_name = path[len("/shared/") :]
                safe_name = sanitize_shared_filename(raw_name, allow_path_basename=False)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid shared filename"})
                    return
                raw_cand = state.shared_dir / safe_name
                if raw_cand.is_symlink():
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid shared path"})
                    return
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
                        "ephemeral": state.ephemeral,
                        "tls": state.tls_enabled,
                        "encrypt": state.encrypt,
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
                        "emulators": state.emu.summary_dict(),
                        "shared": {
                            "files": shared_files,
                            "guest_url": shared_urls["guest_url"],
                            "host_url": shared_urls["host_url"],
                            "shared_dir": str(state.shared_dir),
                        },
                    },
                )
                return

            if path == "/api/emu/status":
                self._send_json(200, {"ok": True, **state.emu.status_dict()})
                return

            if path == "/api/emu/install/status":
                inst = state.emu.install_status_dict()
                self._send_json(200, {"ok": True, "install": inst, **inst})
                return

            if path == "/api/emu/roms":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                if cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                roms = state.emu.scan_roms(cid)
                bios = state.emu.list_bios(cid)
                self._send_json(
                    200,
                    {"ok": True, "console": cid, "roms": roms, "bios": bios, "bios_files": bios},
                )
                return

            if path == "/api/emu/rom-file":
                cid = (qs.get("console", [""])[0] or "").strip().lower() or None
                name = qs.get("name", [None])[0]
                raw_p = qs.get("path", [None])[0]
                if cid is not None and cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                target = state.emu.resolve_rom_file(cid, name=name, path=raw_p)
                if target is None:
                    self._send_json(403, {"ok": False, "error": "ROM file not found or outside allowed ROM roots"})
                    return
                self._send_file_range(target)
                return

            if path == "/api/emu/bios-file":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                name = qs.get("name", [""])[0]
                if cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                target = state.emu.resolve_bios_file(cid, name)
                if target is None:
                    self._send_json(404, {"ok": False, "error": "BIOS file not found"})
                    return
                self._send_file_range(target)
                return

            if path == "/api/emu/save-state":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                rom_stem = qs.get("rom", [""])[0]
                try:
                    slot = int(qs.get("slot", ["0"])[0])
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid slot"})
                    return
                target = state.emu.save_state_path(cid, rom_stem, slot)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid save-state parameters"})
                    return
                if not target.is_file():
                    self._send_json(404, {"ok": False, "error": "save state not found"})
                    return
                self._send_file(target)
                return

            if path.startswith("/api/emu/web-cores/"):
                rel = path[len("/api/emu/web-cores/") :]
                target = state.emu.resolve_web_cores_file(rel)
                if target is None:
                    self._send_json(404, {"ok": False, "error": "web-cores asset not found"})
                    return
                mime = WEB_CORES_MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
                self._send_file_range(target, content_type=mime, cache_control="public, max-age=3600")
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
                    disk_p = state.disk_path
                    exists = disk_p.is_file()
                if not exists:
                    self._send_json(404, {"ok": False, "error": "disk not created yet"})
                    return
                self._send_file(disk_p)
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

            if not self._validate_host_header(path):
                self._send_json(403, {"ok": False, "error": "forbidden Host header"})
                return

            # Guest browser multipart upload to /shared/upload (bidirectional transfer, no API token needed)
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
                if content_length <= 0:
                    self._send_json(400, {"ok": False, "error": "empty upload"})
                    return
                if content_length > 512 * 1024 * 1024:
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
                    fd, tmp_name = tempfile.mkstemp(prefix=".isovm-tmp-", dir=str(state.shared_dir))
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write(file_data)
                            fh.flush()
                            os.fsync(fh.fileno())
                        with state.lock:
                            os.replace(tmp_name, str(target))
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self.send_response(303)
                self.send_header("Location", "/shared/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # All /api/* POST endpoints require valid Origin (if present) AND X-IsoVM-Token header
            if path.startswith("/api/"):
                if not self._check_api_auth(qs, require_header=True):
                    self._send_json(403, {"ok": False, "error": "unauthorized API request"})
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
                if content_length < 0:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length > MAX_UPLOAD_BYTES:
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
                    tmp_name, written = _stream_to_temp_file(state.shared_dir, self.rfile, content_length)
                    try:
                        with state.lock:
                            os.replace(tmp_name, str(target))
                            files = state.list_shared_files()
                            urls = state.shared_urls()
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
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
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                raw_name = body.get("name")
                if not isinstance(raw_name, str):
                    self._send_json(400, {"ok": False, "error": "invalid filename"})
                    return
                safe_name = sanitize_shared_filename(raw_name, allow_path_basename=False)
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid filename"})
                    return
                raw_cand = state.shared_dir / safe_name
                if raw_cand.is_symlink():
                    self._send_json(400, {"ok": False, "error": "refusing symlink"})
                    return
                target = resolve_inside(state.shared_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid path"})
                    return
                with state.lock:
                    if target.is_file() and not target.is_symlink():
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
                if content_length <= 0:
                    self._send_json(400, {"ok": False, "error": "empty media upload"})
                    return
                if content_length > MAX_MEDIA_UPLOAD_BYTES:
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
                if kind == "disk" and state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: disk writes to host are disabled"})
                    return

                if kind == "disk" and pid in state.profiles:
                    with state.lock:
                        raw_disk = Path(str(state.profiles[pid]["disk_path"]))
                    target_opt = resolve_path_inside_dir(state.data_dir, raw_disk)
                    if target_opt is None:
                        self._send_json(400, {"ok": False, "error": "disk_path outside data_dir"})
                        return
                    target = target_opt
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
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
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
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                try:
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
                except (ValueError, FileNotFoundError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if path == "/api/x86/stop":
                try:
                    body = self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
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
                try:
                    self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception:
                    pass
                ok, out = state.x86.reset()
                self._send_json(200 if ok else 500, {"ok": ok, "output": out, "active_x86": state.x86.status_dict()})
                return

            if path == "/api/x86/pause":
                try:
                    body = self._read_json_body()
                    paused = bool(body.get("paused", True))
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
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
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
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
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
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
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: snapshot writes to host are disabled"})
                    return
                try:
                    self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception:
                    pass
                res = state.x86.save_snapshot("snap_latest")
                self._send_json(200 if res.get("ok") else 500, res)
                return

            if path == "/api/x86/snapshot/load":
                try:
                    self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception:
                    pass
                res = state.x86.load_snapshot("snap_latest")
                self._send_json(200 if res.get("ok") else 500, res)
                return

            if path == "/api/x86/disk/reset":
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: disk modifications on host are disabled"})
                    return
                try:
                    body = self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                try:
                    pid = str(body.get("profile") or "").strip()
                    with state.lock:
                        if pid not in state.profiles:
                            self._send_json(404, {"ok": False, "error": f"Unknown profile: {pid}"})
                            return
                        prof = dict(state.profiles[pid])
                    dp = resolve_path_inside_dir(state.data_dir, Path(str(prof["disk_path"])))
                    if dp is None:
                        self._send_json(400, {"ok": False, "error": "disk_path outside data_dir"})
                        return
                    if state.x86.active_profile_id == pid:
                        state.x86.stop()
                    if dp.is_file() and not dp.is_symlink():
                        dp.unlink()
                    # Also remove per-profile OVMF_VARS so UEFI NVRAM resets cleanly
                    for vname in ("OVMF_VARS.fd", "OVMF_VARS.qcow2", "OVMF_VARS_SECBOOT.fd", "OVMF_VARS_SECBOOT.qcow2"):
                        vars_p = state.data_dir / "profiles" / pid / vname
                        if vars_p.is_file():
                            vars_p.unlink()
                    with state.lock:
                        profiles = state.profiles_with_runtime()
                    self._send_json(200, {"ok": True, "profiles": profiles})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if path == "/api/disk/reset":
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: disk modifications on host are disabled"})
                    return
                try:
                    self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                try:
                    with state.lock:
                        dp = state.disk_path
                        if dp.is_file() and not dp.is_symlink():
                            dp.unlink()
                        profiles = state.profiles_with_runtime()
                    self._send_json(200, {"ok": True, "disk_exists": False, "profiles": profiles})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if path == "/api/x86/console":
                try:
                    body = self._read_json_body()
                    txt = str(body.get("text") or "")
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                ok = state.x86.write_console(txt.encode("utf-8"))
                self._send_json(200, {"ok": ok})
                return

            # Emulator HTTP API endpoints
            if path == "/api/emu/install":
                try:
                    body = self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                raw_targets = body.get("targets")
                if raw_targets is None and body.get("target"):
                    raw_targets = [str(body.get("target"))]
                if not isinstance(raw_targets, list):
                    raw_targets = ["all"]
                ok, msg = state.emu.start_install([str(t) for t in raw_targets])
                status_code = 200 if ok else 409
                self._send_json(
                    status_code,
                    {"ok": ok, "message": msg, "install": state.emu.install_status_dict()},
                )
                return

            if path == "/api/emu/upload-rom":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                if cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length <= 0:
                    self._send_json(400, {"ok": False, "error": "empty ROM upload"})
                    return
                if content_length > MAX_MEDIA_UPLOAD_BYTES:
                    self._send_json(413, {"ok": False, "error": "invalid ROM size"})
                    return
                safe_name = sanitize_shared_filename(qs.get("name", ["game.rom"])[0])
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid ROM filename"})
                    return
                allowed_exts = {str(e).lower() for e in EMULATOR_CONSOLES[cid]["exts"]}  # type: ignore[arg-type]
                if Path(safe_name).suffix.lower() not in allowed_exts:
                    self._send_json(
                        400,
                        {"ok": False, "error": f"unsupported ROM extension for {cid}: {Path(safe_name).suffix}"},
                    )
                    return
                rom_dir = state.emu.emulators_dir / "roms" / cid
                rom_dir.mkdir(parents=True, exist_ok=True)
                target = resolve_inside(rom_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid ROM path"})
                    return
                try:
                    written = atomic_write_stream(target, self.rfile, content_length)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                print(f"[IsoVM Emu] Uploaded ROM ({cid}) -> {target} ({format_bytes(written)})", flush=True)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "console": cid,
                        "name": safe_name,
                        "path": str(target),
                        "bytes": written,
                        "roms": state.emu.scan_roms(cid),
                    },
                )
                return

            if path == "/api/emu/upload-bios":
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                if cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length <= 0:
                    self._send_json(400, {"ok": False, "error": "empty BIOS upload"})
                    return
                if content_length > MAX_UPLOAD_BYTES:
                    self._send_json(413, {"ok": False, "error": "invalid BIOS size"})
                    return
                safe_name = sanitize_shared_filename(qs.get("name", ["bios.bin"])[0])
                if not safe_name:
                    self._send_json(400, {"ok": False, "error": "invalid BIOS filename"})
                    return
                bios_dir = state.emu.emulators_dir / "bios" / cid
                bios_dir.mkdir(parents=True, exist_ok=True)
                target = resolve_inside(bios_dir, safe_name)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid BIOS path"})
                    return
                try:
                    written = atomic_write_stream(target, self.rfile, content_length)
                    if cid == "ps2":
                        state.emu.mirror_ps2_bios(target, safe_name)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                print(f"[IsoVM Emu] Uploaded BIOS ({cid}) -> {target} ({format_bytes(written)})", flush=True)
                bios_list = state.emu.list_bios(cid)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "console": cid,
                        "name": safe_name,
                        "path": str(target),
                        "bytes": written,
                        "bios": bios_list,
                        "bios_files": bios_list,
                    },
                )
                return

            if path == "/api/emu/save-state":
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: save-state writes to host are disabled"})
                    return
                cid = (qs.get("console", [""])[0] or "").strip().lower()
                rom_stem = qs.get("rom", [""])[0]
                try:
                    slot = int(qs.get("slot", ["0"])[0])
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid slot"})
                    return
                target = state.emu.save_state_path(cid, rom_stem, slot)
                if target is None:
                    self._send_json(400, {"ok": False, "error": "invalid save-state parameters"})
                    return
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    self._send_json(411, {"ok": False, "error": "Content-Length required"})
                    return
                try:
                    content_length = int(raw_len)
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length < 0:
                    self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                    return
                if content_length > 256 * 1024 * 1024:
                    self._send_json(413, {"ok": False, "error": "save state too large"})
                    return
                try:
                    written = atomic_write_stream(target, self.rfile, content_length)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "console": cid,
                        "rom": rom_stem,
                        "slot": slot,
                        "bytes": written,
                        "path": str(target),
                    },
                )
                return

            if path == "/api/emu/start":
                try:
                    body = self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                cid = str(body.get("console") or "").strip().lower()
                if cid not in EMULATOR_CONSOLES:
                    self._send_json(400, {"ok": False, "error": f"invalid console: {cid}"})
                    return
                rom_path_raw = str(body.get("rom_path") or body.get("path") or "").strip()
                rom_name_raw = str(body.get("name") or body.get("rom") or "").strip()
                resolved_rom = state.emu.resolve_rom_file(
                    cid,
                    name=rom_name_raw if (rom_name_raw and not rom_path_raw) else None,
                    path=rom_path_raw if rom_path_raw else None,
                )
                if resolved_rom is None:
                    self._send_json(400, {"ok": False, "error": "ROM file not found or outside allowed ROM roots"})
                    return
                raw_w = body.get("width", 960)
                raw_h = body.get("height", 540)
                if isinstance(raw_w, bool) or isinstance(raw_h, bool):
                    self._send_json(400, {"ok": False, "error": "invalid width/height"})
                    return
                try:
                    width = int(raw_w if raw_w is not None else 960)
                    height = int(raw_h if raw_h is not None else 540)
                except (TypeError, ValueError):
                    self._send_json(400, {"ok": False, "error": "invalid width/height"})
                    return
                if width <= 0 or height <= 0:
                    self._send_json(400, {"ok": False, "error": "width and height must be positive"})
                    return
                try:
                    session = state.emu.start_native(cid, resolved_rom, width=width, height=height)
                except (ValueError, FileNotFoundError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "active_session": session})
                return

            if path == "/api/emu/stop":
                try:
                    self._read_json_body()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception:
                    pass
                state.emu.stop()
                self._send_json(200, {"ok": True, "active_session": state.emu.active_session_dict()})
                return

            if path == "/api/emu/action":
                try:
                    body = self._read_json_body()
                    action = str(body.get("action") or "").strip()
                except _HttpError as exc:
                    self._send_json(exc.status, {"ok": False, "error": exc.message})
                    return
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                if not action:
                    self._send_json(400, {"ok": False, "error": "missing action"})
                    return
                try:
                    res = state.emu.handle_action(action, body)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200 if res.get("ok") else 400, res)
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
            if content_length < 0:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return
            if content_length > MAX_UPLOAD_BYTES:
                self._send_json(413, {"ok": False, "error": "payload too large"})
                return

            if path == "/api/disk":
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: disk writes to host are disabled"})
                    return
                try:
                    with state.lock:
                        disk_target = state.disk_path
                    tmp_name, written = _stream_to_temp_file(disk_target.parent, self.rfile, content_length)
                    try:
                        with state.lock:
                            os.replace(tmp_name, str(disk_target))
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                print(
                    f"[IsoVM] Saved disk -> {disk_target} ({format_bytes(written)})",
                    flush=True,
                )
                self._send_json(
                    200,
                    {"ok": True, "bytes": written, "disk_path": str(disk_target)},
                )
                return

            if path.startswith("/api/snapshots/"):
                if state.ephemeral:
                    self._send_json(403, {"ok": False, "error": "ephemeral mode: snapshot writes to host are disabled"})
                    return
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
                    tmp_name, written = _stream_to_temp_file(state.snapshots_dir, self.rfile, content_length)
                    try:
                        with state.lock:
                            os.replace(tmp_name, str(target))
                    except Exception:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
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
    ephemeral = bool(getattr(args, "ephemeral", False))
    encrypt = bool(getattr(args, "encrypt", False))
    tls_cert_arg = getattr(args, "tls_cert", None)
    tls_key_arg = getattr(args, "tls_key", None)
    tls_enabled = bool(getattr(args, "tls", False) or tls_cert_arg or tls_key_arg)

    passphrase: Optional[str] = None
    if encrypt or getattr(args, "passphrase_env", None) or getattr(args, "passphrase_file", None):
        try:
            passphrase = resolve_passphrase(
                args,
                prompt="IsoVM encryption passphrase: ",
                confirm=encrypt and not (getattr(args, "passphrase_env", None) or getattr(args, "passphrase_file", None)),
                required=encrypt,
            )
        except Exception as exc:
            sys.stderr.write(f"Error: {exc}\n")
            return 1

    tls_ctx: Optional[ssl.SSLContext] = None
    tls_cert_used: Optional[Path] = None
    if tls_enabled:
        try:
            cp, kp = ensure_local_tls_cert(
                data_dir,
                cert_path=Path(tls_cert_arg) if tls_cert_arg else None,
                key_path=Path(tls_key_arg) if tls_key_arg else None,
            )
            tls_ctx = create_tls_context(cp, kp)
            tls_cert_used = cp
        except Exception as exc:
            sys.stderr.write(f"Error initializing TLS: {exc}\n")
            return 1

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
            "ephemeral": ephemeral,
            "encrypt": encrypt,
            "tls": tls_enabled,
        },
        explicit_disk=bool(args.disk),
        ephemeral=ephemeral,
        tls_enabled=tls_enabled,
        encrypt=encrypt,
        passphrase=passphrase,
    )

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), make_web_handler(state))
    if tls_ctx is not None:
        server.socket = tls_ctx.wrap_socket(server.socket, server_side=True)
    actual_port = server.server_address[1]
    state.server_port = actual_port
    scheme = "https" if tls_enabled else "http"
    url = f"{scheme}://127.0.0.1:{actual_port}/"

    # Register SIGTERM handler so systemd/kill/container stop shuts down cleanly and reaps QEMU/emulators
    prev_sigterm = None
    if hasattr(signal, "SIGTERM"):
        def _handle_sigterm(_signum, _frame) -> None:
            threading.Thread(target=server.shutdown, daemon=True).start()
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
        except Exception:
            prev_sigterm = None

    x86_caps = probe_x86_capabilities(data_dir)
    print("============================================================")
    print("  IsoVM (Hypermachine) — Multi-OS Web Runner (0 .exe)")
    print("============================================================")
    print(f"  URL (Selain / Browser) : {url}")
    if tls_enabled:
        print(f"  Transport Security     : HTTPS + WSS (TLS 1.2+, cert: {tls_cert_used})")
    if ephemeral:
        print("  Ephemeral mode         : ON (RAM-only, host disk/snapshot writes disabled, QEMU -snapshot)")
    if encrypt:
        print("  Encryption             : ON (AES-256-GCM / QEMU LUKS QCOW2)")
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
    emu_sum = state.emu.summary_dict()
    print(
        f"  Emulators (9 consoles) : {emu_sum['installed_count']}/{emu_sum['total_consoles']} ready "
        f"({state.emu.emulators_dir})"
    )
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
        if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except Exception:
                pass
        state.emu.stop()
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

        # Optional Phase 4 security/encryption exports (gracefully degrade on older wasm builds)
        self._fn_feed_entropy = exports.get("isovm_feed_entropy")
        self._fn_is_encrypted = exports.get("isovm_is_encrypted")
        self._fn_set_ephemeral = exports.get("isovm_set_ephemeral")
        self._fn_stage_disk_encrypted = exports.get("isovm_stage_disk_encrypted")
        self._fn_stage_disk_ephemeral = exports.get("isovm_stage_disk_ephemeral")
        self._fn_export_disk_encrypted = exports.get("isovm_export_disk_encrypted")
        self._fn_save_snapshot_encrypted = exports.get("isovm_save_snapshot_encrypted")
        self._fn_load_snapshot_encrypted = exports.get("isovm_load_snapshot_encrypted")
        self._fn_lock_ram = exports.get("isovm_lock_ram")
        self._fn_unlock_ram = exports.get("isovm_unlock_ram")
        self._fn_is_ram_locked = exports.get("isovm_is_ram_locked")
        self._fn_zeroize = exports.get("isovm_zeroize")

        self.feed_entropy(64)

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

    def _with_guest_buf(self, data: bytes, fn, *, zeroize: bool = False) -> int:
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
            if zeroize:
                try:
                    self._write_mem(ptr, b"\x00" * len(data))
                except Exception:
                    pass
            self._fn_dealloc(self._store, _to_i32(ptr), _to_i32(len(data)))

    def _with_two_guest_bufs(self, a: bytes, b: bytes, fn, *, zeroize_b: bool = True) -> int:
        ptr_a = 0
        ptr_b = 0
        try:
            if a:
                ptr_a = _to_u32(self._fn_alloc(self._store, _to_i32(len(a))))
                if ptr_a == 0:
                    raise MemoryError(f"isovm_alloc({len(a)}) failed")
            if b:
                ptr_b = _to_u32(self._fn_alloc(self._store, _to_i32(len(b))))
                if ptr_b == 0:
                    raise MemoryError(f"isovm_alloc({len(b)}) failed")
            if a:
                self._write_mem(ptr_a, a)
            if b:
                self._write_mem(ptr_b, b)
            res = fn(_to_i32(ptr_a), _to_i32(len(a)), _to_i32(ptr_b), _to_i32(len(b)))
            return 0 if res is None else int(res)
        finally:
            if ptr_b:
                if zeroize_b and b:
                    try:
                        self._write_mem(ptr_b, b"\x00" * len(b))
                    except Exception:
                        pass
                self._fn_dealloc(self._store, _to_i32(ptr_b), _to_i32(len(b)))
            if ptr_a:
                self._fn_dealloc(self._store, _to_i32(ptr_a), _to_i32(len(a)))

    def feed_entropy(self, nbytes: int = 64) -> None:
        if self._fn_feed_entropy is None:
            return
        raw = secrets.token_bytes(max(32, int(nbytes)))
        self._with_guest_buf(raw, lambda p, n: self._fn_feed_entropy(self._store, p, n), zeroize=True)

    def is_encrypted(self, data: bytes) -> int:
        if not data:
            return 0
        if self._fn_is_encrypted is not None:
            return int(self._with_guest_buf(data, lambda p, n: self._fn_is_encrypted(self._store, p, n)))
        if is_isodisk_encrypted_bytes(data):
            return 1
        if is_isosnap_encrypted_bytes(data):
            return 2
        return 0

    def set_ephemeral(self, enabled: bool) -> None:
        if self._fn_set_ephemeral is not None:
            self._fn_set_ephemeral(self._store, 1 if enabled else 0)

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
        *,
        ephemeral: bool = False,
        disk_passphrase: Optional[str] = None,
    ) -> None:
        self.feed_entropy(64)
        self._fn_clear_staged(self._store)
        self.set_ephemeral(ephemeral)
        self._with_guest_buf(firmware, lambda p, n: self._fn_stage_firmware(self._store, p, n))
        self._with_guest_buf(kernel, lambda p, n: self._fn_stage_kernel(self._store, p, n))
        self._with_guest_buf(initrd, lambda p, n: self._fn_stage_initrd(self._store, p, n))
        if disk_bytes:
            disk_enc = self.is_encrypted(disk_bytes) == 1
            pass_bytes = disk_passphrase.encode("utf-8") if disk_passphrase else b""
            if ephemeral and self._fn_stage_disk_ephemeral is not None:
                rc = self._with_two_guest_bufs(
                    disk_bytes,
                    pass_bytes if disk_enc else b"",
                    lambda dp, dl, pp, pl: self._fn_stage_disk_ephemeral(self._store, dp, dl, pp, pl),
                )
            elif disk_enc:
                if self._fn_stage_disk_encrypted is None:
                    raise RuntimeError("This Wasm build does not support encrypted .isodisk images")
                if not pass_bytes:
                    raise RuntimeError("Passphrase required to open encrypted .isodisk")
                rc = self._with_two_guest_bufs(
                    disk_bytes,
                    pass_bytes,
                    lambda dp, dl, pp, pl: self._fn_stage_disk_encrypted(self._store, dp, dl, pp, pl),
                )
            else:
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

    def zeroize(self) -> None:
        if self._fn_zeroize is not None:
            self._fn_zeroize(self._store)
        else:
            self._fn_destroy(self._store)

    def lock_ram(self, passphrase: str) -> None:
        if self._fn_lock_ram is None:
            raise RuntimeError("This Wasm build does not support RAM locking")
        self.feed_entropy(64)
        rc = self._with_guest_buf(
            passphrase.encode("utf-8"),
            lambda p, n: self._fn_lock_ram(self._store, p, n),
            zeroize=True,
        )
        if rc != 0:
            raise RuntimeError(f"RAM lock failed: {self.last_error()}")

    def unlock_ram(self, passphrase: str) -> None:
        if self._fn_unlock_ram is None:
            raise RuntimeError("This Wasm build does not support RAM locking")
        rc = self._with_guest_buf(
            passphrase.encode("utf-8"),
            lambda p, n: self._fn_unlock_ram(self._store, p, n),
            zeroize=True,
        )
        if rc != 0:
            raise RuntimeError(f"RAM unlock failed: {self.last_error()}")

    def is_ram_locked(self) -> bool:
        if self._fn_is_ram_locked is None:
            return False
        return _to_u32(self._fn_is_ram_locked(self._store)) != 0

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

    def save_snapshot(self, passphrase: Optional[str] = None) -> bytes:
        now = int(time.time())
        ts_lo = _to_i32(now & 0xFFFFFFFF)
        ts_hi = _to_i32((now >> 32) & 0xFFFFFFFF)
        if passphrase:
            if self._fn_save_snapshot_encrypted is None:
                raise RuntimeError("This Wasm build does not support encrypted snapshots")
            self.feed_entropy(64)
            rc = self._with_guest_buf(
                passphrase.encode("utf-8"),
                lambda p, n: self._fn_save_snapshot_encrypted(self._store, ts_lo, ts_hi, p, n),
                zeroize=True,
            )
        else:
            rc = int(self._fn_save_snapshot(self._store, ts_lo, ts_hi))
        if rc != 0:
            raise RuntimeError(f"Snapshot save failed: {self.last_error()}")
        n = _to_u32(self._fn_snapshot_buf_len(self._store))
        ptr = _to_u32(self._fn_snapshot_buf_ptr(self._store))
        return self._read_mem(ptr, n)

    def load_snapshot(self, data: bytes, passphrase: Optional[str] = None) -> None:
        if self.is_encrypted(data) == 2 or passphrase:
            if self._fn_load_snapshot_encrypted is None:
                raise RuntimeError("This Wasm build does not support encrypted snapshots")
            if not passphrase:
                raise RuntimeError("Passphrase required to restore encrypted .isosnap")
            rc = self._with_two_guest_bufs(
                data,
                passphrase.encode("utf-8"),
                lambda dp, dl, pp, pl: self._fn_load_snapshot_encrypted(self._store, dp, dl, pp, pl),
            )
        else:
            rc = self._with_guest_buf(data, lambda p, n: self._fn_load_snapshot(self._store, p, n))
        if rc != 0:
            raise RuntimeError(f"Snapshot restore failed: {self.last_error()}")

    def export_disk(self, passphrase: Optional[str] = None) -> bytes:
        if passphrase:
            if self._fn_export_disk_encrypted is None:
                raise RuntimeError("This Wasm build does not support encrypted disk export")
            self.feed_entropy(64)
            rc = self._with_guest_buf(
                passphrase.encode("utf-8"),
                lambda p, n: self._fn_export_disk_encrypted(self._store, p, n),
                zeroize=True,
            )
        else:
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
) -> Tuple[WasmIsoVM, Optional[Path], Path, Optional[str]]:
    bins = bundle.load_binaries()
    ephemeral = bool(getattr(args, "ephemeral", False))
    encrypt = bool(getattr(args, "encrypt", False))
    data_dir = Path(args.data_dir).expanduser().resolve()
    if not ephemeral:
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

    snap_bytes: Optional[bytes] = None
    if args.snapshot and snap_path.is_file():
        snap_bytes = snap_path.read_bytes()

    need_pass = bool(
        encrypt
        or (disk_bytes and is_isodisk_encrypted_bytes(disk_bytes))
        or (snap_bytes and is_isosnap_encrypted_bytes(snap_bytes))
    )
    has_pass_src = bool(getattr(args, "passphrase_env", None) or getattr(args, "passphrase_file", None))
    passphrase: Optional[str] = None
    if need_pass or has_pass_src:
        passphrase = resolve_passphrase(
            args,
            prompt="IsoVM passphrase: ",
            confirm=encrypt and not (disk_bytes and is_isodisk_encrypted_bytes(disk_bytes)) and not has_pass_src,
            required=need_pass,
        )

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
        ephemeral=ephemeral,
        disk_passphrase=passphrase,
    )

    if snap_bytes is not None:
        vm.load_snapshot(snap_bytes, passphrase=passphrase if (passphrase and is_isosnap_encrypted_bytes(snap_bytes)) else None)

    return vm, disk_path, snap_path, passphrase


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
    ephemeral = bool(getattr(args, "ephemeral", False))
    encrypt = bool(getattr(args, "encrypt", False))
    print(f"[IsoVM] Loading Wasm VM ({bundle.source_desc})...", flush=True)
    try:
        vm, disk_path, snap_path, session_pass = _boot_wasm_vm(args, bundle)
    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    if ephemeral:
        print("[IsoVM] Ephemeral mode active: RAM-only overlay, zero writes to host disk.", flush=True)
    if encrypt:
        print("[IsoVM] Encryption active: AES-256-GCM + Argon2id.", flush=True)
    print(
        "[IsoVM] Headless UART ready. Controls: Ctrl+A then "
        "x=quit, s=save snapshot, r=restore snapshot, d=save disk, l=lock RAM, n=toggle net, a=Ctrl+A",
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
        if ephemeral:
            if not silent_if_unset:
                _write_console("\n[IsoVM] Ephemeral mode: writing disk to host is disabled.\n")
            return
        target = disk_path or (Path(args.data_dir).expanduser().resolve() / "disk.isodisk")
        if disk_path is None and silent_if_unset:
            return
        try:
            data = vm.export_disk(passphrase=session_pass if encrypt else None)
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
                                if ephemeral:
                                    _write_console("\n[IsoVM] Ephemeral mode: snapshot writes to host are disabled.\n")
                                    continue
                                try:
                                    snap_bytes = vm.save_snapshot(passphrase=session_pass if encrypt else None)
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
                                        raw_snap = snap_path.read_bytes()
                                        use_pass = session_pass if vm.is_encrypted(raw_snap) == 2 else None
                                        vm.load_snapshot(raw_snap, passphrase=use_pass)
                                        _write_console(f"\n[IsoVM] Snapshot restored <- {snap_path}\n")
                                except Exception as exc:
                                    _write_console(f"\n[IsoVM] Snapshot restore error: {exc}\n")
                            elif ch == "d":
                                _save_disk_now(silent_if_unset=False)
                            elif ch == "l":
                                try:
                                    lock_pass = session_pass
                                    kbd.__exit__(None, None, None)
                                    try:
                                        if not lock_pass:
                                            lock_pass = getpass.getpass("\n[IsoVM] Enter passphrase to lock RAM: ")
                                        if lock_pass:
                                            vm.lock_ram(lock_pass)
                                            session_pass = None
                                            lock_pass = None
                                            print("\n[IsoVM] RAM locked & zeroized (AES-256-GCM).")
                                            while vm.is_ram_locked():
                                                attempt = getpass.getpass("[IsoVM] Unlock passphrase (empty to quit): ")
                                                if not attempt:
                                                    running = False
                                                    break
                                                try:
                                                    vm.unlock_ram(attempt)
                                                    print("[IsoVM] RAM unlocked.")
                                                except Exception as uexc:
                                                    print(f"[IsoVM] Unlock failed: {uexc}")
                                    finally:
                                        kbd.__enter__()
                                except Exception as exc:
                                    _write_console(f"\n[IsoVM] Lock RAM error: {exc}\n")
                            elif ch == "n":
                                new_state = not vm.is_network_enabled()
                                vm.set_network_enabled(new_state)
                                _write_console(
                                    f"\n[IsoVM] Virtual network: {'ON' if new_state else 'OFF (air-gap)'}\n"
                                )
                            elif ch in ("h", "?"):
                                _write_console(
                                    "\n[IsoVM] Ctrl+A: x=quit s=save-snap r=restore-snap "
                                    "d=save-disk l=lock-RAM n=net a=send-Ctrl+A\n"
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
        if disk_path is not None and not ephemeral:
            _save_disk_now(silent_if_unset=True)
        session_pass = None
        vm.zeroize()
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

    ephemeral = bool(getattr(args, "ephemeral", False))
    encrypt = bool(getattr(args, "encrypt", False))
    try:
        vm, disk_path, snap_path, session_pass = _boot_wasm_vm(args, bundle)
    except Exception as exc:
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
        if ephemeral:
            log_console("\n[IsoVM] Ephemeral mode: snapshot writes to host are disabled.\n")
            return
        try:
            data = vm.save_snapshot(passphrase=session_pass if encrypt else None)
            atomic_write_bytes(snap_path, data)
            log_console(f"\n[IsoVM] Snapshot saved -> {snap_path} ({format_bytes(len(data))})\n")
        except Exception as exc:
            log_console(f"\n[IsoVM] Snapshot save failed: {exc}\n")

    def do_restore_snapshot(_event=None) -> None:
        try:
            if not snap_path.is_file():
                log_console(f"\n[IsoVM] Snapshot not found: {snap_path}\n")
                return
            raw_snap = snap_path.read_bytes()
            use_pass = session_pass if vm.is_encrypted(raw_snap) == 2 else None
            vm.load_snapshot(raw_snap, passphrase=use_pass)
            log_console(f"\n[IsoVM] Snapshot restored <- {snap_path}\n")
            refresh_fb(force=True)
        except Exception as exc:
            log_console(f"\n[IsoVM] Snapshot restore failed: {exc}\n")

    def do_save_disk(_event=None) -> None:
        if ephemeral:
            log_console("\n[IsoVM] Ephemeral mode: writing disk to host is disabled.\n")
            return
        target = disk_path or (Path(args.data_dir).expanduser().resolve() / "disk.isodisk")
        try:
            data = vm.export_disk(passphrase=session_pass if encrypt else None)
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
        if disk_path is not None and not ephemeral:
            try:
                atomic_write_bytes(disk_path, vm.export_disk(passphrase=session_pass if encrypt else None))
            except Exception as exc:
                sys.stderr.write(f"[IsoVM] Auto-save disk failed: {exc}\n")
        vm.zeroize()
        vm.destroy()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    if getattr(args, "fullscreen", False):
        set_fullscreen(True)
    refresh_fb(force=True)
    root.after(10, tick)
    try:
        root.mainloop()
    finally:
        vm.zeroize()
        vm.destroy()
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


def cmd_disk_info(args: argparse.Namespace) -> int:
    disk_path = Path(args.path).expanduser()
    try:
        info = inspect_isodisk(disk_path)
    except (FileNotFoundError, ValueError, OSError) as exc:
        sys.stderr.write(f"Error inspecting disk {disk_path}: {exc}\n")
        return 1

    print(f"Disk Image:       {info['path']}")
    if info["format"] == "isodisk":
        vsize = int(info["virtual_size"])
        psize = int(info["physical_size"])
        alloc = int(info["allocated_blocks"])
        bsize = int(info.get("block_size") or ISODISK_BLOCK_SIZE)
        print("  Format:         isodisk (sparse CoW)")
        print(f"  Virtual Size:   {vsize // (1024 * 1024)} MiB ({vsize} bytes)")
        print(f"  Physical Size:  {psize} bytes")
        print(f"  Allocated:      {alloc} blocks ({(alloc * bsize) // 1024} KiB)")
        print(f"  Backing Image:  {info['backing_path'] or '(none)'}")
    else:
        psize = int(info["physical_size"])
        print("  Format:         raw")
        print(f"  Size:           {psize // (1024 * 1024)} MiB ({psize} bytes)")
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
    p_run.add_argument(
        "--ephemeral",
        action="store_true",
        help="Ephemeral RAM-only mode: no writes to host disk/snapshots/IndexedDB (QEMU -snapshot, Wasm zeroize)",
    )
    p_run.add_argument(
        "--encrypt",
        action="store_true",
        help="Opt-in encryption (AES-256-GCM for .isodisk/.isosnap, LUKS for QEMU QCOW2)",
    )
    p_run.add_argument(
        "--passphrase-env",
        default=None,
        help="Read encryption passphrase from environment variable",
    )
    p_run.add_argument(
        "--passphrase-file",
        default=None,
        help="Read encryption passphrase from file",
    )
    p_run.add_argument(
        "--tls",
        action="store_true",
        help="Enable HTTPS + WSS on the local web server (auto-generates self-signed cert if --tls-cert/--tls-key omitted)",
    )
    p_run.add_argument("--tls-cert", default=None, help="Path to PEM TLS certificate file (implies --tls)")
    p_run.add_argument("--tls-key", default=None, help="Path to PEM TLS private key file (implies --tls)")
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
    p_disk_info = disk_sub.add_parser("info", help="Inspect an .isodisk or raw disk image")
    p_disk_info.add_argument("path", help="Disk image path")
    p_disk_info.set_defaults(func=cmd_disk_info)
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
