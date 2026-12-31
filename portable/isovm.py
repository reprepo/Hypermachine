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
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import gzip
import http.server
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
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
MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety limit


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


def parse_ram_mb(raw: str) -> int:
    text = str(raw).strip().upper()
    if text.endswith("GB"):
        mb = int(float(text[:-2]) * 1024)
    elif text.endswith("G"):
        mb = int(float(text[:-1]) * 1024)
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
        self.config_dict = config_dict
        self.lock = threading.Lock()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.snapshots_dir.mkdir(parents=True, exist_ok=True)

    def list_snapshots(self) -> List[str]:
        if not self.snapshots_dir.is_dir():
            return []
        names = []
        for entry in sorted(self.snapshots_dir.iterdir()):
            if entry.is_file() and entry.name.endswith(".isosnap"):
                names.append(entry.name)
        return names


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

        def _send_file(self, path: Path) -> None:
            if not path.is_file():
                self._send_json(404, {"ok": False, "error": "not found"})
                return
            size = path.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with path.open("rb") as fh:
                shutil.copyfileobj(fh, self.wfile, length=1024 * 1024)

        def do_GET(self) -> None:
            if not self._is_loopback():
                self._send_json(403, {"ok": False, "error": "loopback only"})
                return

            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path in ("/", "/index.html", "/isovm.html"):
                self._send_bytes(200, "text/html; charset=utf-8", state.html_bytes)
                return

            if path == "/api/status":
                with state.lock:
                    disk_exists = state.disk_path.is_file()
                    disk_size = state.disk_path.stat().st_size if disk_exists else 0
                    snaps = state.list_snapshots()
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
                    },
                )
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
    ram_mb = parse_ram_mb(args.ram)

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
        },
    )

    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), make_web_handler(state))
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"

    print("============================================================")
    print("  IsoVM (Hypermachine) — WebAssembly Local Runner (0 .exe)")
    print("============================================================")
    print(f"  URL (Selain / Browser) : {url}")
    print(f"  Payload source         : {bundle.source_desc}")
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
        print("\n[IsoVM] Suljetaan paikallinen palvelin / Shutting down server...")
    finally:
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
        ram_mb=parse_ram_mb(args.ram),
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
        if root.focus_get() is serial_entry:
            return
        code = TK_KEYSYM_TO_EVDEV.get(event.keysym)
        if code is not None:
            vm.push_key(code, True)

    def on_key_release(event) -> None:
        if root.focus_get() is serial_entry:
            return
        code = TK_KEYSYM_TO_EVDEV.get(event.keysym)
        if code is not None:
            vm.push_key(code, False)

    def on_mouse_motion(event) -> None:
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
    print("Engines:")
    print("  [OK]   web      : Always available (Python stdlib HTTP server + browser Wasm, 0 pip deps)")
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
    p_run.add_argument("--ram", default="256", help="Guest RAM in MiB (or e.g. 512M, 1G; default: 256)")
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

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Allow invoking `python isovm.py` with no arguments OR `python isovm.py --mode headless`
    # without having to type the `run` subcommand explicitly.
    subcommands = {"run", "info", "extract"}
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
