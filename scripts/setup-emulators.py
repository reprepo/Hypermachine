#!/usr/bin/env python3
"""IsoVM (Hypermachine) portable console emulator downloader & setup utility.

Zero third-party dependencies — uses ONLY Python 3.8+ standard library.
Runnable directly as a CLI script AND cleanly importable by `portable/isovm.py`.

Supported 9 consoles:
  Web UI (EmulatorJS WASM) + Native GUI (Libretro):
    - nes       (FCEUmm)
    - snes      (Snes9x)
    - gb        (Gambatte — Game Boy / Game Boy Color)
    - gba       (mGBA)
    - n64       (Mupen64Plus-Next)
    - ps1       (PCSX ReARMed)
  Standalone Portable Emulators:
    - gamecube  (Dolphin)
    - ps2       (PCSX2)
    - ps3       (RPCS3)

Usage:
  python3 scripts/setup-emulators.py --check
  python3 scripts/setup-emulators.py --target all
  python3 scripts/setup-emulators.py --target web-cores,libretro-cores
  python3 scripts/setup-emulators.py --target nes --target gamecube --data-dir /path/to/data
  python3 scripts/setup-emulators.py --target dolphin --force --json-progress
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

# ---------------------------------------------------------------------------
# Constants & Console / Component Definitions
# ---------------------------------------------------------------------------

USER_AGENT = "IsoVM-EmulatorSetup/1.0 (+https://github.com/reprepo/Hypermachine)"
HTTP_TIMEOUT = 30
DOWNLOAD_TIMEOUT = 120
DOWNLOAD_CHUNK_SIZE = 256 * 1024  # 256 KiB
MANIFEST_SCHEMA_VERSION = 1

ALL_COMPONENTS: Tuple[str, ...] = (
    "web-cores",
    "libretro-cores",
    "dolphin",
    "pcsx2",
    "rpcs3",
)

LIBRETRO_CORES: Tuple[str, ...] = (
    "fceumm",
    "snes9x",
    "gambatte",
    "mgba",
    "mupen64plus_next",
    "pcsx_rearmed",
)

CORE_TO_CONSOLE: Dict[str, str] = {
    "fceumm": "nes",
    "snes9x": "snes",
    "gambatte": "gb",
    "mgba": "gba",
    "mupen64plus_next": "n64",
    "pcsx_rearmed": "ps1",
}

CONSOLE_IDS: Tuple[str, ...] = (
    "nes",
    "snes",
    "gb",
    "gba",
    "n64",
    "ps1",
    "gamecube",
    "ps2",
    "ps3",
)

BIOS_SUBDIRS: Tuple[str, ...] = ("gb", "gba", "ps1", "ps2", "ps3")

CONSOLE_DEFS: Dict[str, Dict[str, Any]] = {
    "nes": {
        "id": "nes",
        "name": "Nintendo Entertainment System (NES)",
        "short_name": "NES",
        "backend": "libretro",
        "ejs_core": "nes",
        "core_name": "fceumm",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".nes", ".unf", ".unif", ".fds", ".zip"],
        "bios_required": False,
        "bios_dir": None,
        "rom_dir": "roms/nes",
        "save_dir": "saves/nes",
    },
    "snes": {
        "id": "snes",
        "name": "Super Nintendo (SNES)",
        "short_name": "SNES",
        "backend": "libretro",
        "ejs_core": "snes",
        "core_name": "snes9x",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".sfc", ".smc", ".swc", ".fig", ".zip"],
        "bios_required": False,
        "bios_dir": None,
        "rom_dir": "roms/snes",
        "save_dir": "saves/snes",
    },
    "gb": {
        "id": "gb",
        "name": "Game Boy / Game Boy Color",
        "short_name": "GB/GBC",
        "backend": "libretro",
        "ejs_core": "gb",
        "core_name": "gambatte",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".gb", ".gbc", ".sgb", ".zip"],
        "bios_required": False,
        "bios_dir": "bios/gb",
        "rom_dir": "roms/gb",
        "save_dir": "saves/gb",
    },
    "gba": {
        "id": "gba",
        "name": "Game Boy Advance (GBA)",
        "short_name": "GBA",
        "backend": "libretro",
        "ejs_core": "gba",
        "core_name": "mgba",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".gba", ".zip"],
        "bios_required": False,
        "bios_dir": "bios/gba",
        "rom_dir": "roms/gba",
        "save_dir": "saves/gba",
    },
    "n64": {
        "id": "n64",
        "name": "Nintendo 64 (N64)",
        "short_name": "N64",
        "backend": "libretro",
        "ejs_core": "n64",
        "core_name": "mupen64plus_next",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".z64", ".n64", ".v64", ".zip"],
        "bios_required": False,
        "bios_dir": None,
        "rom_dir": "roms/n64",
        "save_dir": "saves/n64",
    },
    "ps1": {
        "id": "ps1",
        "name": "PlayStation (PS1)",
        "short_name": "PS1",
        "backend": "libretro",
        "ejs_core": "psx",
        "core_name": "pcsx_rearmed",
        "components": ["web-cores", "libretro-cores"],
        "extensions": [".cue", ".bin", ".chd", ".iso", ".pbp", ".m3u", ".img"],
        "bios_required": False,
        "bios_dir": "bios/ps1",
        "rom_dir": "roms/ps1",
        "save_dir": "saves/ps1",
    },
    "gamecube": {
        "id": "gamecube",
        "name": "Nintendo GameCube",
        "short_name": "GameCube",
        "backend": "dolphin",
        "ejs_core": None,
        "core_name": None,
        "components": ["dolphin"],
        "extensions": [".iso", ".gcm", ".gcz", ".rvz", ".ciso", ".wia", ".dol", ".elf"],
        "bios_required": False,
        "bios_dir": None,
        "rom_dir": "roms/gamecube",
        "save_dir": "saves/gamecube",
    },
    "ps2": {
        "id": "ps2",
        "name": "PlayStation 2 (PS2)",
        "short_name": "PS2",
        "backend": "pcsx2",
        "ejs_core": None,
        "core_name": None,
        "components": ["pcsx2"],
        "extensions": [".iso", ".chd", ".cso", ".gz", ".bin", ".mdf", ".nrg"],
        "bios_required": True,
        "bios_dir": "bios/ps2",
        "rom_dir": "roms/ps2",
        "save_dir": "saves/ps2",
    },
    "ps3": {
        "id": "ps3",
        "name": "PlayStation 3 (PS3)",
        "short_name": "PS3",
        "backend": "rpcs3",
        "ejs_core": None,
        "core_name": None,
        "components": ["rpcs3"],
        "extensions": [".iso", ".pkg", ".bin", ".sfb", ".self"],
        "bios_required": True,
        "bios_dir": "bios/ps3",
        "rom_dir": "roms/ps3",
        "save_dir": "saves/ps3",
    },
}

TARGET_ALIASES: Dict[str, str] = {
    "gbc": "gb",
    "psx": "ps1",
    "gc": "gamecube",
    "ngc": "gamecube",
    "web": "web-cores",
    "emulatorjs": "web-cores",
    "libretro": "libretro-cores",
    "retroarch": "libretro-cores",
}

# EmulatorJS CDN endpoints and runtime file manifest (v4.2.3+ layout)
EMULATORJS_CDN_DATA_URL = "https://cdn.emulatorjs.org/stable/data"
EMULATORJS_GITHUB_LATEST_API = (
    "https://api.github.com/repos/EmulatorJS/EmulatorJS/releases/latest"
)

EMULATORJS_REQUIRED_RUNTIME_FILES: Tuple[str, ...] = (
    "loader.js",
    "emulator.min.js",
    "emulator.min.css",
)

EMULATORJS_RUNTIME_FILES: Tuple[str, ...] = (
    "version.json",
    "loader.js",
    "emulator.min.js",
    "emulator.min.css",
    "emulator.css",
    "compression/extract7z.js",
    "compression/extractzip.js",
    "compression/libunrar.js",
    "compression/libunrar.wasm",
    "localization/en-US.json",
    "src/emulator.js",
    "src/nipplejs.js",
    "src/shaders.js",
    "src/storage.js",
    "src/gamepad.js",
    "src/GameManager.js",
    "src/socket.io.min.js",
    "src/compression.js",
)

LIBRETRO_LINUX_URL = (
    "https://buildbot.libretro.com/nightly/linux/x86_64/latest/{core}_libretro.so.zip"
)
LIBRETRO_WINDOWS_URL = (
    "https://buildbot.libretro.com/nightly/windows/x86_64/latest/{core}_libretro.dll.zip"
)

DOLPHIN_LINUX_GITHUB_API = (
    "https://api.github.com/repos/pkgforge-dev/Dolphin-emu-AppImage/releases/latest"
)
DOLPHIN_WINDOWS_SCOOP_URL = (
    "https://raw.githubusercontent.com/Calinou/scoop-games/master/bucket/dolphin.json"
)
DOLPHIN_WINDOWS_FALLBACK_URL = (
    "https://dl.dolphin-emu.org/releases/2612/dolphin-2612-x64.7z"
)
DOLPHIN_WINDOWS_FALLBACK_VERSION = "2612"

PCSX2_GITHUB_API = "https://api.github.com/repos/PCSX2/pcsx2/releases/latest"
RPCS3_LINUX_GITHUB_API = (
    "https://api.github.com/repos/RPCS3/rpcs3-binaries-linux/releases/latest"
)
RPCS3_WINDOWS_GITHUB_API = (
    "https://api.github.com/repos/RPCS3/rpcs3-binaries-win/releases/latest"
)
SEVENZIP_WIN_STANDALONE_URL = "https://www.7-zip.org/a/7zr.exe"


# ---------------------------------------------------------------------------
# Path, Platform, and Utility Helpers
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def default_data_dir() -> Path:
    """Return IsoVM's platform-standard data directory (matches portable/isovm.py)."""
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "IsoVM"
        return Path.home() / "IsoVM"
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "isovm"
    return Path.home() / ".local" / "share" / "isovm"


def default_emulators_dir(data_dir: Optional[Union[str, Path]] = None) -> Path:
    """Return the default portable emulators directory."""
    if data_dir is not None:
        p = Path(data_dir).expanduser()
        return p if p.name == "emulators" else p / "emulators"
    env_emu = os.environ.get("ISOVM_EMULATORS_DIR")
    if env_emu:
        return Path(env_emu).expanduser()
    env_data = os.environ.get("ISOVM_DATA_DIR")
    if env_data:
        p = Path(env_data).expanduser()
        return p if p.name == "emulators" else p / "emulators"
    return default_data_dir() / "emulators"


def resolve_emulators_dir(
    data_dir: Optional[Union[str, Path]] = None,
    emulators_dir: Optional[Union[str, Path]] = None,
) -> Path:
    if emulators_dir is not None:
        return Path(emulators_dir).expanduser().resolve()
    return default_emulators_dir(data_dir).resolve()


def detect_platform() -> Tuple[str, str]:
    """Return normalized (os_name, arch_name), e.g. ('linux', 'x86_64') or ('windows', 'x86_64')."""
    sys_name = platform.system().lower()
    if sys_name.startswith("win"):
        os_name = "windows"
    elif sys_name == "darwin":
        os_name = "macos"
    else:
        os_name = sys_name or "linux"

    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64", "x64"):
        arch = "x86_64"
    elif mach in ("aarch64", "arm64"):
        arch = "aarch64"
    else:
        arch = mach or "unknown"
    return os_name, arch


def check_fuse_available() -> Optional[bool]:
    """On Linux, check if FUSE is available for direct AppImage execution.

    Returns True/False on Linux, or None on non-Linux OSes.
    When False on Linux, callers should launch AppImages with
    `APPIMAGE_EXTRACT_AND_RUN=1` (or `--appimage-extract-and-run`).
    """
    if os.name == "nt" or platform.system().lower() != "linux":
        return None
    if not os.path.exists("/dev/fuse"):
        return False
    if not os.access("/dev/fuse", os.R_OK | os.W_OK):
        return False
    if not (shutil.which("fusermount") or shutil.which("fusermount3")):
        return False
    return True


def ensure_directories(emulators_dir: Path) -> Dict[str, str]:
    """Create the standard portable emulator, ROM, BIOS, and save directories."""
    emulators_dir = Path(emulators_dir)
    dirs = [
        emulators_dir,
        emulators_dir / "web-cores",
        emulators_dir / "web-cores" / "cores",
        emulators_dir / "web-cores" / "cores" / "reports",
        emulators_dir / "web-cores" / "compression",
        emulators_dir / "web-cores" / "localization",
        emulators_dir / "web-cores" / "src",
        emulators_dir / "libretro-cores",
        emulators_dir / "dolphin",
        emulators_dir / "pcsx2",
        emulators_dir / "rpcs3",
        emulators_dir / "roms",
        emulators_dir / "bios",
        emulators_dir / "saves",
    ]
    for cid in CONSOLE_IDS:
        dirs.append(emulators_dir / "roms" / cid)
        dirs.append(emulators_dir / "saves" / cid)
    for bdir in BIOS_SUBDIRS:
        dirs.append(emulators_dir / "bios" / bdir)

    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    return {
        "root": str(emulators_dir),
        "web_cores": str(emulators_dir / "web-cores"),
        "libretro_cores": str(emulators_dir / "libretro-cores"),
        "dolphin": str(emulators_dir / "dolphin"),
        "pcsx2": str(emulators_dir / "pcsx2"),
        "rpcs3": str(emulators_dir / "rpcs3"),
        "roms": str(emulators_dir / "roms"),
        "bios": str(emulators_dir / "bios"),
        "saves": str(emulators_dir / "saves"),
    }


def make_executable(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: Path, obj: Any) -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload)


def read_json_file(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def emit_event(
    progress_cb: Optional[Callable[[Dict[str, Any]], None]],
    event: str,
    message: str = "",
    *,
    component: Optional[str] = None,
    item: Optional[str] = None,
    percent: Optional[float] = None,
    downloaded_bytes: Optional[int] = None,
    total_bytes: Optional[int] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    if progress_cb is None:
        return
    payload: Dict[str, Any] = {
        "event": event,
        "component": component,
        "item": item,
        "message": message,
        "timestamp": utc_now_iso(),
    }
    if percent is not None:
        payload["percent"] = round(float(percent), 2)
    if downloaded_bytes is not None:
        payload["downloaded_bytes"] = int(downloaded_bytes)
    if total_bytes is not None:
        payload["total_bytes"] = int(total_bytes)
    if extra:
        payload.update(extra)
    progress_cb(payload)


def format_bytes(num_bytes: Optional[int]) -> str:
    if num_bytes is None:
        return "?"
    size = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024.0 or unit == "GiB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024.0
    return f"{num_bytes} B"


# ---------------------------------------------------------------------------
# HTTP Download & Archive Extraction Helpers
# ---------------------------------------------------------------------------

def _build_request(url: str, *, accept: Optional[str] = None, method: str = "GET") -> urllib.request.Request:
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if gh_token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {gh_token}"
    return urllib.request.Request(url, headers=headers, method=method)


def fetch_json(url: str, *, retries: int = 3, timeout: int = HTTP_TIMEOUT) -> Any:
    last_err: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            req = _build_request(url, accept="application/vnd.github+json, application/json")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw)
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))
    raise RuntimeError(f"Failed to fetch JSON from {url}: {last_err}") from last_err


def download_file(
    url: str,
    dest: Path,
    *,
    component: Optional[str] = None,
    item: Optional[str] = None,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    expected_sha256: Optional[str] = None,
    allow_404: bool = False,
    retries: int = 3,
    timeout: int = DOWNLOAD_TIMEOUT,
) -> Optional[Path]:
    """Stream-download `url` atomically into `dest`. Returns `dest` or None if `allow_404` and 404."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    label = item or dest.name
    last_err: Optional[Exception] = None

    for attempt in range(1, retries + 1):
        fd, tmp_name = tempfile.mkstemp(prefix=".dl-", dir=str(dest.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            req = _build_request(url)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                cl = resp.headers.get("Content-Length")
                total_bytes = int(cl) if (cl and cl.isdigit()) else None
                emit_event(
                    progress_cb,
                    "download_start",
                    f"Downloading {label}" + (f" ({format_bytes(total_bytes)})" if total_bytes else ""),
                    component=component,
                    item=label,
                    percent=0.0 if total_bytes else None,
                    downloaded_bytes=0,
                    total_bytes=total_bytes,
                    extra={"url": url},
                )
                hasher = hashlib.sha256() if expected_sha256 else None
                downloaded = 0
                last_report_time = time.monotonic()
                last_report_pct = -5.0

                with tmp_path.open("wb") as out:
                    while True:
                        chunk = resp.read(DOWNLOAD_CHUNK_SIZE)
                        if not chunk:
                            break
                        out.write(chunk)
                        if hasher is not None:
                            hasher.update(chunk)
                        downloaded += len(chunk)

                        now = time.monotonic()
                        pct = (downloaded * 100.0 / total_bytes) if total_bytes else None
                        should_emit = (now - last_report_time >= 0.4) or (
                            pct is not None and pct - last_report_pct >= 5.0
                        )
                        if should_emit:
                            last_report_time = now
                            if pct is not None:
                                last_report_pct = pct
                            emit_event(
                                progress_cb,
                                "download_progress",
                                f"{label}: {format_bytes(downloaded)}"
                                + (f" / {format_bytes(total_bytes)}" if total_bytes else ""),
                                component=component,
                                item=label,
                                percent=pct,
                                downloaded_bytes=downloaded,
                                total_bytes=total_bytes,
                            )

                if expected_sha256 and hasher is not None:
                    actual = hasher.hexdigest().lower()
                    if actual != expected_sha256.lower():
                        raise RuntimeError(
                            f"SHA-256 mismatch for {label}: expected {expected_sha256}, got {actual}"
                        )

                os.replace(tmp_path, dest)
                emit_event(
                    progress_cb,
                    "download_done",
                    f"Downloaded {label} ({format_bytes(downloaded)})",
                    component=component,
                    item=label,
                    percent=100.0,
                    downloaded_bytes=downloaded,
                    total_bytes=total_bytes or downloaded,
                )
                return dest

        except urllib.error.HTTPError as exc:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            if allow_404 and exc.code == 404:
                return None
            last_err = exc
            if 400 <= exc.code < 500 and exc.code != 429:
                break
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))
        except Exception as exc:
            try:
                tmp_path.unlink()
            except OSError:
                pass
            last_err = exc
            if attempt < retries:
                time.sleep(min(2.0 * attempt, 5.0))

    raise RuntimeError(f"Failed to download {url}: {last_err}") from last_err


def find_7z_binary(emulators_dir: Optional[Path] = None) -> Optional[str]:
    """Locate a 7-Zip CLI executable on Linux or Windows."""
    for cmd in ("7z", "7za", "7zz", "7zr"):
        found = shutil.which(cmd)
        if found:
            return found

    candidates: List[Path] = []
    if emulators_dir is not None:
        candidates.append(emulators_dir / "_tools" / ("7zr.exe" if os.name == "nt" else "7zz"))
    if os.name == "nt":
        for root in (
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ):
            if root:
                candidates.append(Path(root) / "7-Zip" / "7z.exe")
                candidates.append(Path(root) / "7-Zip" / "7za.exe")
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            candidates.append(Path(user_profile) / "scoop" / "apps" / "7zip" / "current" / "7z.exe")

    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def ensure_7z_binary(
    emulators_dir: Path,
    *,
    component: Optional[str] = None,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Optional[str]:
    """Find 7-Zip, or on Windows automatically fetch standalone 7zr.exe into `_tools/`."""
    found = find_7z_binary(emulators_dir)
    if found:
        return found
    if os.name == "nt":
        tool_dest = emulators_dir / "_tools" / "7zr.exe"
        try:
            emit_event(
                progress_cb,
                "info",
                "7-Zip not found on PATH; downloading portable 7zr.exe helper",
                component=component,
                item="7zr.exe",
            )
            download_file(
                SEVENZIP_WIN_STANDALONE_URL,
                tool_dest,
                component=component,
                item="7zr.exe",
                progress_cb=progress_cb,
            )
            return str(tool_dest)
        except Exception as exc:
            emit_event(
                progress_cb,
                "warn",
                f"Could not download portable 7zr.exe: {exc}",
                component=component,
                item="7zr.exe",
            )
    return None


def extract_7z(
    archive: Path,
    dest_dir: Path,
    sevenzip: str,
    *,
    flatten_single_subdir: bool = True,
    expected_subdir: Optional[str] = None,
) -> None:
    """Extract a `.7z` archive into `dest_dir`, flattening nested wrapper dirs if needed."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="isovm-7z-", dir=str(dest_dir.parent)) as tmp:
        tmp_path = Path(tmp)
        proc = subprocess.run(
            [sevenzip, "x", "-y", f"-o{tmp_path}", str(archive)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip()[-400:]
            raise RuntimeError(f"7z extraction failed ({proc.returncode}): {err_tail}")

        source_root = tmp_path
        if expected_subdir and (tmp_path / expected_subdir).is_dir():
            source_root = tmp_path / expected_subdir
        elif flatten_single_subdir:
            entries = [p for p in tmp_path.iterdir() if p.name != "__MACOSX"]
            if len(entries) == 1 and entries[0].is_dir():
                source_root = entries[0]

        _merge_tree(source_root, dest_dir)


def _merge_tree(src: Path, dst: Path) -> None:
    """Copy directory tree `src` into `dst`, rejecting symlinks and path escapes."""
    dst.mkdir(parents=True, exist_ok=True)
    dst_resolved = dst.resolve()
    src_resolved = src.resolve()

    def _assert_inside_dst(target: Path) -> Path:
        resolved = target.resolve()
        try:
            if os.path.commonpath([str(dst_resolved), str(resolved)]) != str(dst_resolved):
                raise RuntimeError(f"Archive path escapes destination directory: {target}")
        except ValueError as exc:
            raise RuntimeError(f"Archive path escapes destination directory: {target}") from exc
        return resolved

    for root, dirs, files in os.walk(src_resolved, followlinks=False):
        root_path = Path(root)
        if root_path.is_symlink():
            raise RuntimeError(f"Refusing symlink directory in extracted archive: {root_path}")
        rel = root_path.relative_to(src_resolved)
        if any(part in ("..", "") for part in rel.parts):
            raise RuntimeError(f"Invalid relative path in extracted archive: {rel}")
        target_root = dst_resolved / rel
        _assert_inside_dst(target_root)
        target_root.mkdir(parents=True, exist_ok=True)

        for d in dirs:
            src_dir = root_path / d
            if src_dir.is_symlink():
                raise RuntimeError(f"Refusing symlink directory in extracted archive: {src_dir}")
            dst_dir = target_root / d
            _assert_inside_dst(dst_dir)
            dst_dir.mkdir(parents=True, exist_ok=True)

        for f in files:
            src_file = root_path / f
            if src_file.is_symlink():
                raise RuntimeError(f"Refusing symlink file in extracted archive: {src_file}")
            dst_file = target_root / f
            _assert_inside_dst(dst_file)
            if dst_file.exists() or dst_file.is_symlink():
                dst_file.unlink()
            shutil.copy2(src_file, dst_file)


def extract_zip_single_file(
    archive: Path,
    dest_file: Path,
    suffix: str,
) -> Path:
    """Safely extract the first member ending with `suffix` from a `.zip` into `dest_file`."""
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive, "r") as zf:
        match_name: Optional[str] = None
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.filename.lower().endswith(suffix.lower()):
                match_name = info.filename
                break
        if match_name is None:
            raise RuntimeError(f"Archive {archive.name} did not contain a {suffix} file")
        data = zf.read(match_name)
    atomic_write_bytes(dest_file, data)
    make_executable(dest_file)
    return dest_file


def select_github_asset(
    release: Dict[str, Any],
    pattern: str,
    *,
    exclude: Optional[str] = None,
) -> Tuple[str, str, str]:
    """Return (tag_name, asset_name, browser_download_url) matching regex `pattern`."""
    tag = str(release.get("tag_name") or release.get("name") or "latest")
    rx = re.compile(pattern, re.IGNORECASE)
    ex_rx = re.compile(exclude, re.IGNORECASE) if exclude else None
    for asset in release.get("assets", []):
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if not name or not url:
            continue
        if ex_rx and ex_rx.search(name):
            continue
        if rx.search(name):
            return tag, name, url
    available = [str(a.get("name")) for a in release.get("assets", [])]
    raise RuntimeError(
        f"No release asset matched /{pattern}/ in release {tag}. Available: {available}"
    )


def fetch_github_asset_sha256(
    release: Dict[str, Any],
    asset_name: str,
    *,
    timeout: int = HTTP_TIMEOUT,
) -> Optional[str]:
    """If the GitHub release publishes a matching `<asset_name>.sha256` sidecar, fetch and parse its digest."""
    target_lower = f"{asset_name}.sha256".lower()
    sha_url: Optional[str] = None
    for asset in release.get("assets", []):
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        if name.lower() == target_lower and url:
            sha_url = url
            break
    if not sha_url:
        return None
    req = _build_request(sha_url)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    m = re.search(r"\b([0-9a-fA-F]{64})\b", text)
    if not m:
        raise RuntimeError(f"Could not parse SHA-256 digest from {sha_url}")
    return m.group(1).lower()


# ---------------------------------------------------------------------------
# Target Resolution
# ---------------------------------------------------------------------------

def resolve_targets(
    targets: Optional[Sequence[str]],
) -> Tuple[List[str], Optional[List[str]]]:
    """Expand CLI/API targets into (ordered_components, core_filter_or_None).

    - If `targets` is None/empty or includes `"all"`, returns all 5 components and `None` (all 6 cores).
    - If a component like `"web-cores"` or `"libretro-cores"` is named explicitly, all 6 cores are selected.
    - If only specific console IDs (e.g. `["nes", "ps1"]`) are passed, only those cores are downloaded
      for `web-cores` and `libretro-cores` (plus the EmulatorJS runtime).
    """
    if not targets:
        return list(ALL_COMPONENTS), None

    tokens: List[str] = []
    for raw in targets:
        if raw is None:
            continue
        for part in str(raw).split(","):
            tok = part.strip().lower()
            if tok:
                tokens.append(TARGET_ALIASES.get(tok, tok))

    if not tokens or "all" in tokens:
        return list(ALL_COMPONENTS), None

    components: List[str] = []
    selected_cores: List[str] = []
    explicit_all_cores = False

    for tok in tokens:
        if tok in ALL_COMPONENTS:
            if tok not in components:
                components.append(tok)
            if tok in ("web-cores", "libretro-cores"):
                explicit_all_cores = True
        elif tok in CONSOLE_DEFS:
            cdef = CONSOLE_DEFS[tok]
            for comp in cdef["components"]:
                if comp not in components:
                    components.append(comp)
            core_name = cdef.get("core_name")
            if core_name and core_name not in selected_cores:
                selected_cores.append(core_name)
        else:
            valid = ", ".join(["all", *ALL_COMPONENTS, *CONSOLE_IDS])
            raise ValueError(f"Unknown emulator target '{tok}'. Valid targets: {valid}")

    # Preserve canonical installation order
    ordered_components = [c for c in ALL_COMPONENTS if c in components]
    core_filter: Optional[List[str]] = None
    if not explicit_all_cores and selected_cores:
        core_filter = [c for c in LIBRETRO_CORES if c in selected_cores]
    return ordered_components, core_filter


# ---------------------------------------------------------------------------
# Manifest Management
# ---------------------------------------------------------------------------

def manifest_path_for(emulators_dir: Path) -> Path:
    return emulators_dir / "manifest.json"


def load_manifest(emulators_dir: Path) -> Dict[str, Any]:
    data = read_json_file(manifest_path_for(emulators_dir))
    if not data:
        os_name, arch = detect_platform()
        return {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "platform": f"{os_name}-{arch}",
            "emulators_dir": str(emulators_dir),
            "fuse_available": check_fuse_available(),
            "components": {},
        }
    data.setdefault("schema_version", MANIFEST_SCHEMA_VERSION)
    data.setdefault("components", {})
    return data


def update_manifest_component(
    emulators_dir: Path,
    component: str,
    entry: Dict[str, Any],
) -> Dict[str, Any]:
    manifest = load_manifest(emulators_dir)
    os_name, arch = detect_platform()
    manifest["schema_version"] = MANIFEST_SCHEMA_VERSION
    manifest["updated_at"] = utc_now_iso()
    manifest["platform"] = f"{os_name}-{arch}"
    manifest["emulators_dir"] = str(emulators_dir)
    manifest["fuse_available"] = check_fuse_available()
    manifest["components"][component] = entry
    atomic_write_json(manifest_path_for(emulators_dir), manifest)
    return manifest


# ---------------------------------------------------------------------------
# Component Probing
# ---------------------------------------------------------------------------

def _find_standalone_executable(comp_dir: Path, candidates: Sequence[str]) -> Optional[Path]:
    for rel in candidates:
        p = comp_dir / rel
        if p.is_file():
            return p
    if comp_dir.is_dir():
        # Fallback case-insensitive match directly under comp_dir
        lower_set = {c.lower() for c in candidates}
        appimage_fallback: Optional[Path] = None
        wants_appimage = any(c.lower().endswith(".appimage") for c in candidates)
        for child in sorted(comp_dir.iterdir()):
            if not child.is_file():
                continue
            low = child.name.lower()
            if low in lower_set:
                return child
            if wants_appimage and low.endswith(".appimage") and appimage_fallback is None:
                appimage_fallback = child
        if appimage_fallback is not None:
            return appimage_fallback
    return None


def _count_files_with_exts(directory: Path, extensions: Sequence[str]) -> int:
    if not directory.is_dir():
        return 0
    ext_set = {e.lower() for e in extensions}
    count = 0
    try:
        for entry in directory.iterdir():
            if entry.is_file() and entry.suffix.lower() in ext_set:
                count += 1
    except OSError:
        pass
    return count


def _list_bios_files(directory: Optional[Path]) -> List[str]:
    if directory is None or not directory.is_dir():
        return []
    files: List[str] = []
    try:
        for entry in sorted(directory.iterdir()):
            if entry.is_file() and not entry.name.startswith("."):
                files.append(entry.name)
    except OSError:
        pass
    return files


def probe_emulators(
    data_dir: Optional[Union[str, Path]] = None,
    *,
    emulators_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Inspect installed portable emulators, cores, BIOS, and ROM directories.

    Does not perform any network I/O and does not mutate disk state.
    """
    emu_dir = resolve_emulators_dir(data_dir=data_dir, emulators_dir=emulators_dir)
    os_name, arch = detect_platform()
    fuse_ok = check_fuse_available()
    mpath = manifest_path_for(emu_dir)
    manifest = read_json_file(mpath)
    manifest_comps = manifest.get("components", {}) if isinstance(manifest.get("components"), dict) else {}

    # 1. Probe web-cores (EmulatorJS runtime + WASM core bundles)
    web_dir = emu_dir / "web-cores"
    web_cores_dir = web_dir / "cores"
    runtime_missing = [
        f for f in EMULATORJS_REQUIRED_RUNTIME_FILES if not (web_dir / f).is_file()
    ]
    web_runtime_ready = len(runtime_missing) == 0

    web_version = manifest_comps.get("web-cores", {}).get("version")
    vjson = read_json_file(web_dir / "version.json")
    if vjson.get("version"):
        web_version = str(vjson["version"])

    web_core_status: Dict[str, Dict[str, Any]] = {}
    web_missing = list(runtime_missing)
    for core in LIBRETRO_CORES:
        wasm_path = web_cores_dir / f"{core}-wasm.data"
        legacy_path = web_cores_dir / f"{core}-legacy-wasm.data"
        report_path = web_cores_dir / "reports" / f"{core}.json"
        present = wasm_path.is_file() and wasm_path.stat().st_size > 0
        if not present:
            web_missing.append(f"cores/{core}-wasm.data")
        web_core_status[core] = {
            "console": CORE_TO_CONSOLE[core],
            "installed": present,
            "path": str(wasm_path) if present else None,
            "legacy_path": str(legacy_path) if legacy_path.is_file() else None,
            "report_path": str(report_path) if report_path.is_file() else None,
            "size_bytes": wasm_path.stat().st_size if present else 0,
        }

    web_installed_count = sum(1 for v in web_core_status.values() if v["installed"])
    web_all_installed = web_runtime_ready and web_installed_count == len(LIBRETRO_CORES)

    # 2. Probe libretro-cores (.so on Linux, .dll on Windows)
    lr_dir = emu_dir / "libretro-cores"
    lr_ext = ".dll" if os_name == "windows" else ".so"
    lr_core_status: Dict[str, Dict[str, Any]] = {}
    lr_missing: List[str] = []
    for core in LIBRETRO_CORES:
        core_file = lr_dir / f"{core}_libretro{lr_ext}"
        present = core_file.is_file() and core_file.stat().st_size > 0
        if not present:
            lr_missing.append(core_file.name)
        lr_core_status[core] = {
            "console": CORE_TO_CONSOLE[core],
            "installed": present,
            "path": str(core_file) if present else None,
            "size_bytes": core_file.stat().st_size if present else 0,
        }
    lr_installed_count = sum(1 for v in lr_core_status.values() if v["installed"])
    lr_all_installed = lr_installed_count == len(LIBRETRO_CORES)

    # 3. Probe Dolphin (GameCube)
    dolphin_dir = emu_dir / "dolphin"
    dolphin_candidates = (
        ("Dolphin.exe",)
        if os_name == "windows"
        else ("dolphin.AppImage",)
    )
    dolphin_exe = _find_standalone_executable(dolphin_dir, dolphin_candidates)
    dolphin_portable = (dolphin_dir / "portable.txt").is_file()
    dolphin_installed = dolphin_exe is not None

    # 4. Probe PCSX2 (PS2)
    pcsx2_dir = emu_dir / "pcsx2"
    pcsx2_candidates = (
        ("pcsx2-qt.exe", "pcsx2-qtx64.exe", "pcsx2-qtx64-avx2.exe", "pcsx2.exe")
        if os_name == "windows"
        else ("pcsx2.AppImage",)
    )
    pcsx2_exe = _find_standalone_executable(pcsx2_dir, pcsx2_candidates)
    pcsx2_portable = (pcsx2_dir / "portable.ini").is_file()
    pcsx2_installed = pcsx2_exe is not None

    # 5. Probe RPCS3 (PS3)
    rpcs3_dir = emu_dir / "rpcs3"
    rpcs3_candidates = ("rpcs3.exe",) if os_name == "windows" else ("rpcs3.AppImage",)
    rpcs3_exe = _find_standalone_executable(rpcs3_dir, rpcs3_candidates)
    rpcs3_installed = rpcs3_exe is not None

    components: Dict[str, Dict[str, Any]] = {
        "web-cores": {
            "installed": web_all_installed,
            "partial": (web_runtime_ready or web_installed_count > 0) and not web_all_installed,
            "runtime_ready": web_runtime_ready,
            "installed_cores": web_installed_count,
            "total_cores": len(LIBRETRO_CORES),
            "version": web_version,
            "path": str(web_dir),
            "executable": str(web_dir / "loader.js") if web_runtime_ready else None,
            "cores": web_core_status,
            "missing": web_missing,
            "portable_mode": True,
        },
        "libretro-cores": {
            "installed": lr_all_installed,
            "partial": 0 < lr_installed_count < len(LIBRETRO_CORES),
            "installed_cores": lr_installed_count,
            "total_cores": len(LIBRETRO_CORES),
            "version": manifest_comps.get("libretro-cores", {}).get("version"),
            "path": str(lr_dir),
            "executable": None,
            "cores": lr_core_status,
            "missing": lr_missing,
            "portable_mode": True,
        },
        "dolphin": {
            "installed": dolphin_installed,
            "partial": False,
            "version": manifest_comps.get("dolphin", {}).get("version"),
            "path": str(dolphin_dir),
            "executable": str(dolphin_exe) if dolphin_exe else None,
            "portable_mode": dolphin_portable,
            "needs_extract_and_run": (os_name == "linux" and fuse_ok is False),
            "missing": [] if dolphin_installed else [dolphin_candidates[0]],
        },
        "pcsx2": {
            "installed": pcsx2_installed,
            "partial": False,
            "version": manifest_comps.get("pcsx2", {}).get("version"),
            "path": str(pcsx2_dir),
            "executable": str(pcsx2_exe) if pcsx2_exe else None,
            "portable_mode": pcsx2_portable,
            "needs_extract_and_run": (os_name == "linux" and fuse_ok is False),
            "missing": [] if pcsx2_installed else [pcsx2_candidates[0]],
        },
        "rpcs3": {
            "installed": rpcs3_installed,
            "partial": False,
            "version": manifest_comps.get("rpcs3", {}).get("version"),
            "path": str(rpcs3_dir),
            "executable": str(rpcs3_exe) if rpcs3_exe else None,
            "portable_mode": True,
            "needs_extract_and_run": (os_name == "linux" and fuse_ok is False),
            "missing": [] if rpcs3_installed else [rpcs3_candidates[0]],
        },
    }

    consoles: Dict[str, Dict[str, Any]] = {}
    for cid in CONSOLE_IDS:
        cdef = CONSOLE_DEFS[cid]
        rom_dir = emu_dir / cdef["rom_dir"]
        save_dir = emu_dir / cdef["save_dir"]
        bios_dir = (emu_dir / cdef["bios_dir"]) if cdef["bios_dir"] else None
        bios_files = _list_bios_files(bios_dir)
        rom_count = _count_files_with_exts(rom_dir, cdef["extensions"])

        if cdef["backend"] == "libretro":
            cname = cdef["core_name"]
            w_info = web_core_status[cname]
            l_info = lr_core_status[cname]
            web_ready = bool(web_runtime_ready and w_info["installed"])
            native_ready = bool(l_info["installed"])
            consoles[cid] = {
                "id": cid,
                "name": cdef["name"],
                "short_name": cdef["short_name"],
                "backend": "libretro",
                "ejs_core": cdef["ejs_core"],
                "core_name": cname,
                "web_ready": web_ready,
                "native_ready": native_ready,
                "ready": web_ready or native_ready,
                "web_core_path": w_info["path"],
                "core_path": l_info["path"],
                "executable": l_info["path"],
                "rom_dir": str(rom_dir),
                "save_dir": str(save_dir),
                "bios_dir": str(bios_dir) if bios_dir else None,
                "bios_required": cdef["bios_required"],
                "bios_files": bios_files,
                "rom_count": rom_count,
                "extensions": list(cdef["extensions"]),
            }
        else:
            comp_key = cdef["backend"]
            comp_info = components[comp_key]
            ready = bool(comp_info["installed"])
            consoles[cid] = {
                "id": cid,
                "name": cdef["name"],
                "short_name": cdef["short_name"],
                "backend": comp_key,
                "ejs_core": None,
                "core_name": None,
                "web_ready": False,
                "native_ready": ready,
                "ready": ready,
                "web_core_path": None,
                "core_path": None,
                "executable": comp_info["executable"],
                "rom_dir": str(rom_dir),
                "save_dir": str(save_dir),
                "bios_dir": str(bios_dir) if bios_dir else None,
                "bios_required": cdef["bios_required"],
                "bios_files": bios_files,
                "rom_count": rom_count,
                "extensions": list(cdef["extensions"]),
            }

    return {
        "emulators_dir": str(emu_dir),
        "platform": f"{os_name}-{arch}",
        "os": os_name,
        "arch": arch,
        "fuse_available": fuse_ok,
        "needs_appimage_extract_and_run": (os_name == "linux" and fuse_ok is False),
        "sevenzip": find_7z_binary(emu_dir),
        "manifest_path": str(mpath),
        "manifest_present": mpath.is_file(),
        "directories": {
            "root": str(emu_dir),
            "web_cores": str(web_dir),
            "libretro_cores": str(lr_dir),
            "dolphin": str(dolphin_dir),
            "pcsx2": str(pcsx2_dir),
            "rpcs3": str(rpcs3_dir),
            "roms": str(emu_dir / "roms"),
            "bios": str(emu_dir / "bios"),
            "saves": str(emu_dir / "saves"),
        },
        "components": components,
        "consoles": consoles,
    }


# ---------------------------------------------------------------------------
# Component Installers
# ---------------------------------------------------------------------------

def _install_emulatorjs_runtime_from_cdn(
    web_dir: Path,
    *,
    force: bool,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]],
) -> str:
    """Download EmulatorJS runtime files directly from cdn.emulatorjs.org (~1.7 MiB)."""
    for rel in EMULATORJS_RUNTIME_FILES:
        dest = web_dir / rel
        if dest.is_file() and dest.stat().st_size > 0 and not force:
            continue
        url = f"{EMULATORJS_CDN_DATA_URL}/{rel}"
        is_optional = rel not in EMULATORJS_REQUIRED_RUNTIME_FILES
        download_file(
            url,
            dest,
            component="web-cores",
            item=rel,
            progress_cb=progress_cb,
            allow_404=is_optional,
        )

    vjson = read_json_file(web_dir / "version.json")
    return str(vjson.get("version") or "stable")


def _install_emulatorjs_runtime_from_github_7z(
    emulators_dir: Path,
    web_dir: Path,
    *,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]],
) -> str:
    """Fallback: download latest EmulatorJS `.7z` release from GitHub and extract runtime."""
    sevenzip = ensure_7z_binary(emulators_dir, component="web-cores", progress_cb=progress_cb)
    if not sevenzip:
        raise RuntimeError(
            "7z executable is required for GitHub EmulatorJS .7z fallback but was not found"
        )

    rel = fetch_json(EMULATORJS_GITHUB_LATEST_API)
    tag, asset_name, url = select_github_asset(rel, r"\.7z$")
    with tempfile.TemporaryDirectory(prefix="isovm-ejs-", dir=str(emulators_dir)) as tmp:
        tmp_path = Path(tmp)
        archive = tmp_path / asset_name
        download_file(
            url,
            archive,
            component="web-cores",
            item=asset_name,
            progress_cb=progress_cb,
        )
        emit_event(
            progress_cb,
            "extract_start",
            f"Extracting {asset_name}",
            component="web-cores",
            item=asset_name,
        )
        extract_root = tmp_path / "extracted"
        extract_7z(archive, extract_root, sevenzip, flatten_single_subdir=False)

        # Locate the directory directly containing loader.js (avoid double-nesting)
        loader_matches = sorted(extract_root.rglob("loader.js"))
        if not loader_matches:
            raise RuntimeError(f"Could not find loader.js inside {asset_name}")
        data_root = loader_matches[0].parent

        # Copy runtime files/directories directly into web_dir (skip unrelated cores)
        for name in (
            "loader.js",
            "emulator.min.js",
            "emulator.min.css",
            "emulator.css",
            "version.json",
        ):
            src_f = data_root / name
            if src_f.is_file():
                shutil.copy2(src_f, web_dir / name)

        for subdir in ("compression", "localization", "src"):
            src_d = data_root / subdir
            if src_d.is_dir():
                _merge_tree(src_d, web_dir / subdir)

        # Also copy any of our 6 target cores if present inside the archive
        src_cores = data_root / "cores"
        if src_cores.is_dir():
            dst_cores = web_dir / "cores"
            dst_reports = dst_cores / "reports"
            dst_cores.mkdir(parents=True, exist_ok=True)
            dst_reports.mkdir(parents=True, exist_ok=True)
            for core in LIBRETRO_CORES:
                for suffix in ("-wasm.data", "-legacy-wasm.data"):
                    cand = src_cores / f"{core}{suffix}"
                    if cand.is_file():
                        shutil.copy2(cand, dst_cores / cand.name)
                rep = src_cores / "reports" / f"{core}.json"
                if rep.is_file():
                    shutil.copy2(rep, dst_reports / rep.name)

        emit_event(
            progress_cb,
            "extract_done",
            f"Extracted EmulatorJS runtime ({tag})",
            component="web-cores",
            item=asset_name,
        )
    return tag.lstrip("v")


def install_web_cores(
    emulators_dir: Path,
    *,
    cores: Optional[Sequence[str]] = None,
    force: bool = False,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Install EmulatorJS runtime + requested WASM cores into `emulators/web-cores/`."""
    web_dir = emulators_dir / "web-cores"
    cores_dir = web_dir / "cores"
    reports_dir = cores_dir / "reports"
    cores_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    target_cores = list(cores) if cores else list(LIBRETRO_CORES)
    emit_event(
        progress_cb,
        "component_start",
        f"Installing EmulatorJS web-cores ({', '.join(target_cores)})",
        component="web-cores",
    )

    # 1. Runtime files: prefer fast direct CDN (~1.7 MiB, zero 7z needed); fall back to GitHub .7z
    runtime_needed = force or any(
        not (web_dir / rel).is_file() for rel in EMULATORJS_RUNTIME_FILES
    )
    version = str(read_json_file(web_dir / "version.json").get("version") or "4.2.3")
    source_used = "cached"
    if runtime_needed:
        try:
            version = _install_emulatorjs_runtime_from_cdn(
                web_dir, force=force, progress_cb=progress_cb
            )
            source_used = "cdn"
        except Exception as cdn_exc:
            emit_event(
                progress_cb,
                "warn",
                f"EmulatorJS CDN runtime download failed ({cdn_exc}); trying GitHub release .7z fallback",
                component="web-cores",
            )
            version = _install_emulatorjs_runtime_from_github_7z(
                emulators_dir, web_dir, progress_cb=progress_cb
            )
            source_used = "github-7z"

    # Verify required runtime files landed directly under emulators/web-cores/
    for req_file in EMULATORJS_REQUIRED_RUNTIME_FILES:
        if not (web_dir / req_file).is_file():
            raise RuntimeError(
                f"EmulatorJS runtime incomplete: missing {web_dir / req_file}"
            )

    # 2. WASM core bundles (standard WebGL2 + legacy WebGL1 fallback + build report JSON)
    downloaded_cores: List[str] = []
    for core in target_cores:
        wasm_dest = cores_dir / f"{core}-wasm.data"
        if force or not (wasm_dest.is_file() and wasm_dest.stat().st_size > 0):
            download_file(
                f"{EMULATORJS_CDN_DATA_URL}/cores/{core}-wasm.data",
                wasm_dest,
                component="web-cores",
                item=f"{core}-wasm.data",
                progress_cb=progress_cb,
            )

        legacy_dest = cores_dir / f"{core}-legacy-wasm.data"
        if force or not (legacy_dest.is_file() and legacy_dest.stat().st_size > 0):
            download_file(
                f"{EMULATORJS_CDN_DATA_URL}/cores/{core}-legacy-wasm.data",
                legacy_dest,
                component="web-cores",
                item=f"{core}-legacy-wasm.data",
                progress_cb=progress_cb,
                allow_404=True,
            )

        report_dest = reports_dir / f"{core}.json"
        if force or not report_dest.is_file():
            download_file(
                f"{EMULATORJS_CDN_DATA_URL}/cores/reports/{core}.json",
                report_dest,
                component="web-cores",
                item=f"reports/{core}.json",
                progress_cb=progress_cb,
                allow_404=True,
            )
        downloaded_cores.append(core)

    installed_cores = [
        c for c in LIBRETRO_CORES if (cores_dir / f"{c}-wasm.data").is_file()
    ]
    entry = {
        "installed": len(installed_cores) == len(LIBRETRO_CORES),
        "version": version,
        "source": source_used,
        "path": str(web_dir),
        "cores": installed_cores,
        "installed_at": utc_now_iso(),
    }
    update_manifest_component(emulators_dir, "web-cores", entry)
    emit_event(
        progress_cb,
        "component_done",
        f"EmulatorJS web-cores ready (v{version}, {len(installed_cores)}/{len(LIBRETRO_CORES)} cores)",
        component="web-cores",
        extra={"version": version, "cores": installed_cores},
    )
    return entry


def install_libretro_cores(
    emulators_dir: Path,
    *,
    cores: Optional[Sequence[str]] = None,
    force: bool = False,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Download & unzip Libretro native cores into `emulators/libretro-cores/`."""
    os_name, arch = detect_platform()
    if arch != "x86_64" or os_name not in ("linux", "windows"):
        raise RuntimeError(
            f"Libretro nightly auto-download currently supports linux/windows x86_64 (detected {os_name}-{arch})"
        )

    lr_dir = emulators_dir / "libretro-cores"
    lr_dir.mkdir(parents=True, exist_ok=True)
    ext = ".dll" if os_name == "windows" else ".so"
    url_tpl = LIBRETRO_WINDOWS_URL if os_name == "windows" else LIBRETRO_LINUX_URL
    target_cores = list(cores) if cores else list(LIBRETRO_CORES)

    emit_event(
        progress_cb,
        "component_start",
        f"Installing Libretro cores for {os_name}-{arch} ({', '.join(target_cores)})",
        component="libretro-cores",
    )

    with tempfile.TemporaryDirectory(prefix="isovm-lr-", dir=str(emulators_dir)) as tmp:
        tmp_path = Path(tmp)
        for core in target_cores:
            out_file = lr_dir / f"{core}_libretro{ext}"
            if out_file.is_file() and out_file.stat().st_size > 0 and not force:
                emit_event(
                    progress_cb,
                    "component_skip",
                    f"Already present: {out_file.name}",
                    component="libretro-cores",
                    item=out_file.name,
                )
                continue

            zip_path = tmp_path / f"{core}_libretro{ext}.zip"
            url = url_tpl.format(core=core)
            download_file(
                url,
                zip_path,
                component="libretro-cores",
                item=zip_path.name,
                progress_cb=progress_cb,
            )
            emit_event(
                progress_cb,
                "extract_start",
                f"Extracting {out_file.name}",
                component="libretro-cores",
                item=out_file.name,
            )
            extract_zip_single_file(zip_path, out_file, ext)
            emit_event(
                progress_cb,
                "extract_done",
                f"Extracted {out_file.name}",
                component="libretro-cores",
                item=out_file.name,
            )

    installed_cores = [
        c for c in LIBRETRO_CORES if (lr_dir / f"{c}_libretro{ext}").is_file()
    ]
    entry = {
        "installed": len(installed_cores) == len(LIBRETRO_CORES),
        "version": f"nightly-{datetime.date.today().isoformat()}",
        "platform": f"{os_name}-{arch}",
        "path": str(lr_dir),
        "cores": installed_cores,
        "installed_at": utc_now_iso(),
    }
    update_manifest_component(emulators_dir, "libretro-cores", entry)
    emit_event(
        progress_cb,
        "component_done",
        f"Libretro cores ready ({len(installed_cores)}/{len(LIBRETRO_CORES)} cores)",
        component="libretro-cores",
        extra={"cores": installed_cores},
    )
    return entry


def install_dolphin(
    emulators_dir: Path,
    *,
    force: bool = False,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Install portable Dolphin (GameCube) into `emulators/dolphin/`."""
    os_name, arch = detect_platform()
    if arch != "x86_64" or os_name not in ("linux", "windows"):
        raise RuntimeError(
            f"Portable Dolphin auto-download supports linux/windows x86_64 (detected {os_name}-{arch})"
        )

    dolphin_dir = emulators_dir / "dolphin"
    dolphin_dir.mkdir(parents=True, exist_ok=True)
    user_dir = dolphin_dir / "User"
    user_dir.mkdir(parents=True, exist_ok=True)
    portable_marker = dolphin_dir / "portable.txt"

    emit_event(
        progress_cb,
        "component_start",
        f"Installing portable Dolphin for {os_name}-{arch}",
        component="dolphin",
    )

    if os_name == "linux":
        exe_path = dolphin_dir / "dolphin.AppImage"
        version = load_manifest(emulators_dir).get("components", {}).get("dolphin", {}).get("version")
        if exe_path.is_file() and exe_path.stat().st_size > 0 and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="dolphin",
                item=exe_path.name,
            )
        else:
            rel = fetch_json(DOLPHIN_LINUX_GITHUB_API)
            tag, asset_name, url = select_github_asset(
                rel,
                r"Dolphin_Emulator-.*x86_64\.AppImage$",
                exclude=r"\.zsync$",
            )
            download_file(
                url,
                exe_path,
                component="dolphin",
                item=asset_name,
                progress_cb=progress_cb,
            )
            make_executable(exe_path)
            version = tag

        if not portable_marker.exists():
            portable_marker.write_text("", encoding="utf-8")

        fuse_ok = check_fuse_available()
        if fuse_ok is False:
            emit_event(
                progress_cb,
                "info",
                "FUSE unavailable; launcher will run Dolphin AppImage with APPIMAGE_EXTRACT_AND_RUN=1",
                component="dolphin",
            )
        entry = {
            "installed": exe_path.is_file(),
            "version": version or "latest",
            "platform": f"{os_name}-{arch}",
            "path": str(dolphin_dir),
            "executable": str(exe_path),
            "portable_mode": True,
            "fuse_available": fuse_ok,
            "needs_extract_and_run": (fuse_ok is False),
            "installed_at": utc_now_iso(),
        }
    else:
        exe_path = _find_standalone_executable(dolphin_dir, ("Dolphin.exe",))
        version = load_manifest(emulators_dir).get("components", {}).get("dolphin", {}).get("version")
        if exe_path is not None and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="dolphin",
                item=exe_path.name,
            )
        else:
            sevenzip = ensure_7z_binary(emulators_dir, component="dolphin", progress_cb=progress_cb)
            if not sevenzip:
                raise RuntimeError("7z executable is required to extract Dolphin on Windows")

            dl_url = DOLPHIN_WINDOWS_FALLBACK_URL
            dl_hash: Optional[str] = None
            extract_subdir: Optional[str] = "Dolphin-x64"
            version = DOLPHIN_WINDOWS_FALLBACK_VERSION
            try:
                scoop = fetch_json(DOLPHIN_WINDOWS_SCOOP_URL)
                arch64 = scoop.get("architecture", {}).get("64bit", {})
                if arch64.get("url"):
                    dl_url = str(arch64["url"])
                    dl_hash = str(arch64["hash"]) if arch64.get("hash") else None
                    extract_subdir = str(arch64.get("extract_dir") or "Dolphin-x64")
                    version = str(scoop.get("version") or version)
            except Exception as exc:
                emit_event(
                    progress_cb,
                    "warn",
                    f"Scoop Dolphin manifest fetch failed ({exc}); using fallback {dl_url}",
                    component="dolphin",
                )

            with tempfile.TemporaryDirectory(prefix="isovm-dolphin-", dir=str(emulators_dir)) as tmp:
                archive = Path(tmp) / Path(dl_url).name
                download_file(
                    dl_url,
                    archive,
                    component="dolphin",
                    item=archive.name,
                    expected_sha256=dl_hash,
                    progress_cb=progress_cb,
                )
                emit_event(
                    progress_cb,
                    "extract_start",
                    f"Extracting {archive.name}",
                    component="dolphin",
                    item=archive.name,
                )
                extract_7z(
                    archive,
                    dolphin_dir,
                    sevenzip,
                    flatten_single_subdir=True,
                    expected_subdir=extract_subdir,
                )
                emit_event(
                    progress_cb,
                    "extract_done",
                    f"Extracted Dolphin {version}",
                    component="dolphin",
                    item=archive.name,
                )
            exe_path = _find_standalone_executable(dolphin_dir, ("Dolphin.exe",))

        if not portable_marker.exists():
            portable_marker.write_text("", encoding="utf-8")

        entry = {
            "installed": exe_path is not None,
            "version": version or DOLPHIN_WINDOWS_FALLBACK_VERSION,
            "platform": f"{os_name}-{arch}",
            "path": str(dolphin_dir),
            "executable": str(exe_path) if exe_path else None,
            "portable_mode": True,
            "installed_at": utc_now_iso(),
        }

    update_manifest_component(emulators_dir, "dolphin", entry)
    emit_event(
        progress_cb,
        "component_done",
        f"Dolphin ready ({entry['version']})",
        component="dolphin",
        extra={"executable": entry["executable"], "version": entry["version"]},
    )
    return entry


def install_pcsx2(
    emulators_dir: Path,
    *,
    force: bool = False,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Install portable PCSX2 (PS2) into `emulators/pcsx2/`."""
    os_name, arch = detect_platform()
    if arch != "x86_64" or os_name not in ("linux", "windows"):
        raise RuntimeError(
            f"Portable PCSX2 auto-download supports linux/windows x86_64 (detected {os_name}-{arch})"
        )

    pcsx2_dir = emulators_dir / "pcsx2"
    pcsx2_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("bios", "sstates", "memcards"):
        (pcsx2_dir / "user" / sub).mkdir(parents=True, exist_ok=True)
    portable_ini = pcsx2_dir / "portable.ini"

    emit_event(
        progress_cb,
        "component_start",
        f"Installing portable PCSX2 for {os_name}-{arch}",
        component="pcsx2",
    )

    if os_name == "linux":
        exe_path = pcsx2_dir / "pcsx2.AppImage"
        version = load_manifest(emulators_dir).get("components", {}).get("pcsx2", {}).get("version")
        if exe_path.is_file() and exe_path.stat().st_size > 0 and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="pcsx2",
                item=exe_path.name,
            )
        else:
            rel = fetch_json(PCSX2_GITHUB_API)
            tag, asset_name, url = select_github_asset(
                rel,
                r"pcsx2-.*linux-appimage-x64-Qt\.AppImage$",
            )
            download_file(
                url,
                exe_path,
                component="pcsx2",
                item=asset_name,
                progress_cb=progress_cb,
            )
            make_executable(exe_path)
            version = tag

        if not portable_ini.exists():
            portable_ini.write_text("", encoding="utf-8")

        fuse_ok = check_fuse_available()
        entry = {
            "installed": exe_path.is_file(),
            "version": version or "latest",
            "platform": f"{os_name}-{arch}",
            "path": str(pcsx2_dir),
            "executable": str(exe_path),
            "portable_mode": True,
            "fuse_available": fuse_ok,
            "needs_extract_and_run": (fuse_ok is False),
            "installed_at": utc_now_iso(),
        }
    else:
        win_candidates = ("pcsx2-qt.exe", "pcsx2-qtx64.exe", "pcsx2-qtx64-avx2.exe", "pcsx2.exe")
        exe_path = _find_standalone_executable(pcsx2_dir, win_candidates)
        version = load_manifest(emulators_dir).get("components", {}).get("pcsx2", {}).get("version")
        if exe_path is not None and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="pcsx2",
                item=exe_path.name,
            )
        else:
            sevenzip = ensure_7z_binary(emulators_dir, component="pcsx2", progress_cb=progress_cb)
            if not sevenzip:
                raise RuntimeError("7z executable is required to extract PCSX2 on Windows")

            rel = fetch_json(PCSX2_GITHUB_API)
            tag, asset_name, url = select_github_asset(
                rel,
                r"pcsx2-.*windows-x64-Qt\.7z$",
                exclude=r"symbols",
            )
            version = tag
            with tempfile.TemporaryDirectory(prefix="isovm-pcsx2-", dir=str(emulators_dir)) as tmp:
                archive = Path(tmp) / asset_name
                download_file(
                    url,
                    archive,
                    component="pcsx2",
                    item=asset_name,
                    progress_cb=progress_cb,
                )
                emit_event(
                    progress_cb,
                    "extract_start",
                    f"Extracting {asset_name}",
                    component="pcsx2",
                    item=asset_name,
                )
                extract_7z(archive, pcsx2_dir, sevenzip, flatten_single_subdir=True)
                emit_event(
                    progress_cb,
                    "extract_done",
                    f"Extracted PCSX2 {version}",
                    component="pcsx2",
                    item=asset_name,
                )
            exe_path = _find_standalone_executable(pcsx2_dir, win_candidates)

        if not portable_ini.exists():
            portable_ini.write_text("", encoding="utf-8")

        entry = {
            "installed": exe_path is not None,
            "version": version or "latest",
            "platform": f"{os_name}-{arch}",
            "path": str(pcsx2_dir),
            "executable": str(exe_path) if exe_path else None,
            "portable_mode": True,
            "installed_at": utc_now_iso(),
        }

    update_manifest_component(emulators_dir, "pcsx2", entry)
    emit_event(
        progress_cb,
        "component_done",
        f"PCSX2 ready ({entry['version']})",
        component="pcsx2",
        extra={"executable": entry["executable"], "version": entry["version"]},
    )
    return entry


def install_rpcs3(
    emulators_dir: Path,
    *,
    force: bool = False,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Install portable RPCS3 (PS3) into `emulators/rpcs3/`."""
    os_name, arch = detect_platform()
    if arch != "x86_64" or os_name not in ("linux", "windows"):
        raise RuntimeError(
            f"Portable RPCS3 auto-download supports linux/windows x86_64 (detected {os_name}-{arch})"
        )

    rpcs3_dir = emulators_dir / "rpcs3"
    rpcs3_dir.mkdir(parents=True, exist_ok=True)
    (rpcs3_dir / "user").mkdir(parents=True, exist_ok=True)

    emit_event(
        progress_cb,
        "component_start",
        f"Installing portable RPCS3 for {os_name}-{arch}",
        component="rpcs3",
    )

    if os_name == "linux":
        exe_path = rpcs3_dir / "rpcs3.AppImage"
        version = load_manifest(emulators_dir).get("components", {}).get("rpcs3", {}).get("version")
        if exe_path.is_file() and exe_path.stat().st_size > 0 and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="rpcs3",
                item=exe_path.name,
            )
        else:
            rel = fetch_json(RPCS3_LINUX_GITHUB_API)
            tag, asset_name, url = select_github_asset(
                rel,
                r"rpcs3-.*_linux64\.AppImage$",
                exclude=r"\.sha256$",
            )
            expected_sha = fetch_github_asset_sha256(rel, asset_name)
            download_file(
                url,
                exe_path,
                component="rpcs3",
                item=asset_name,
                expected_sha256=expected_sha,
                progress_cb=progress_cb,
            )
            make_executable(exe_path)
            version = asset_name.replace("_linux64.AppImage", "") or tag

        fuse_ok = check_fuse_available()
        entry = {
            "installed": exe_path.is_file(),
            "version": version or "latest",
            "platform": f"{os_name}-{arch}",
            "path": str(rpcs3_dir),
            "executable": str(exe_path),
            "portable_mode": True,
            "fuse_available": fuse_ok,
            "needs_extract_and_run": (fuse_ok is False),
            "installed_at": utc_now_iso(),
        }
    else:
        exe_path = _find_standalone_executable(rpcs3_dir, ("rpcs3.exe",))
        version = load_manifest(emulators_dir).get("components", {}).get("rpcs3", {}).get("version")
        if exe_path is not None and not force:
            emit_event(
                progress_cb,
                "component_skip",
                f"Already present: {exe_path.name}",
                component="rpcs3",
                item=exe_path.name,
            )
        else:
            sevenzip = ensure_7z_binary(emulators_dir, component="rpcs3", progress_cb=progress_cb)
            if not sevenzip:
                raise RuntimeError("7z executable is required to extract RPCS3 on Windows")

            rel = fetch_json(RPCS3_WINDOWS_GITHUB_API)
            tag, asset_name, url = select_github_asset(
                rel,
                r"rpcs3-.*_win64_msvc\.7z$",
                exclude=r"\.sha256$",
            )
            expected_sha = fetch_github_asset_sha256(rel, asset_name)
            version = asset_name.replace("_win64_msvc.7z", "") or tag
            with tempfile.TemporaryDirectory(prefix="isovm-rpcs3-", dir=str(emulators_dir)) as tmp:
                archive = Path(tmp) / asset_name
                download_file(
                    url,
                    archive,
                    component="rpcs3",
                    item=asset_name,
                    expected_sha256=expected_sha,
                    progress_cb=progress_cb,
                )
                emit_event(
                    progress_cb,
                    "extract_start",
                    f"Extracting {asset_name}",
                    component="rpcs3",
                    item=asset_name,
                )
                extract_7z(archive, rpcs3_dir, sevenzip, flatten_single_subdir=True)
                emit_event(
                    progress_cb,
                    "extract_done",
                    f"Extracted RPCS3 {version}",
                    component="rpcs3",
                    item=asset_name,
                )
            exe_path = _find_standalone_executable(rpcs3_dir, ("rpcs3.exe",))

        entry = {
            "installed": exe_path is not None,
            "version": version or "latest",
            "platform": f"{os_name}-{arch}",
            "path": str(rpcs3_dir),
            "executable": str(exe_path) if exe_path else None,
            "portable_mode": True,
            "installed_at": utc_now_iso(),
        }

    update_manifest_component(emulators_dir, "rpcs3", entry)
    emit_event(
        progress_cb,
        "component_done",
        f"RPCS3 ready ({entry['version']})",
        component="rpcs3",
        extra={"executable": entry["executable"], "version": entry["version"]},
    )
    return entry


# ---------------------------------------------------------------------------
# Public Orchestration API (importable by portable/isovm.py)
# ---------------------------------------------------------------------------

def install_emulators(
    data_dir: Optional[Union[str, Path]] = None,
    targets: Optional[Sequence[str]] = None,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
    *,
    force: bool = False,
    emulators_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Install requested portable emulator components and return a structured result."""
    emu_dir = resolve_emulators_dir(data_dir=data_dir, emulators_dir=emulators_dir)
    ensure_directories(emu_dir)
    components, core_filter = resolve_targets(targets)

    emit_event(
        progress_cb,
        "start",
        f"Installing emulator components into {emu_dir}: {', '.join(components)}",
        extra={"emulators_dir": str(emu_dir), "components": components, "cores": core_filter},
    )

    results: Dict[str, Any] = {}
    errors: Dict[str, str] = {}

    for comp in components:
        try:
            if comp == "web-cores":
                results[comp] = install_web_cores(
                    emu_dir, cores=core_filter, force=force, progress_cb=progress_cb
                )
            elif comp == "libretro-cores":
                results[comp] = install_libretro_cores(
                    emu_dir, cores=core_filter, force=force, progress_cb=progress_cb
                )
            elif comp == "dolphin":
                results[comp] = install_dolphin(
                    emu_dir, force=force, progress_cb=progress_cb
                )
            elif comp == "pcsx2":
                results[comp] = install_pcsx2(
                    emu_dir, force=force, progress_cb=progress_cb
                )
            elif comp == "rpcs3":
                results[comp] = install_rpcs3(
                    emu_dir, force=force, progress_cb=progress_cb
                )
        except Exception as exc:
            err_msg = str(exc)
            errors[comp] = err_msg
            emit_event(
                progress_cb,
                "component_error",
                f"Failed to install {comp}: {err_msg}",
                component=comp,
                extra={"error": err_msg},
            )

    probe = probe_emulators(emulators_dir=emu_dir)
    ok = len(errors) == 0
    emit_event(
        progress_cb,
        "done",
        "All requested emulator components installed."
        if ok
        else f"Finished with {len(errors)} error(s): {', '.join(errors.keys())}",
        extra={"ok": ok, "errors": errors, "emulators_dir": str(emu_dir)},
    )
    return {
        "ok": ok,
        "emulators_dir": str(emu_dir),
        "requested_components": components,
        "requested_cores": core_filter,
        "results": results,
        "errors": errors,
        "status": probe,
    }


# ---------------------------------------------------------------------------
# CLI Presentation & Entrypoint
# ---------------------------------------------------------------------------

def _print_probe_table(probe: Dict[str, Any]) -> None:
    print(f"IsoVM Portable Emulators Status")
    print(f"  Directory : {probe['emulators_dir']}")
    print(f"  Platform  : {probe['platform']}")
    if probe["os"] == "linux":
        fuse_str = "yes" if probe["fuse_available"] else "no (APPIMAGE_EXTRACT_AND_RUN=1 fallback)"
        print(f"  Linux FUSE: {fuse_str}")
    print(f"  7-Zip     : {probe['sevenzip'] or 'not found'}")
    print(f"  Manifest  : {'present' if probe['manifest_present'] else 'not created yet'}")
    print("")
    print("Components:")
    print(f"  {'COMPONENT':<16} {'STATUS':<12} {'VERSION':<24} {'DETAIL'}")
    print("  " + "-" * 78)
    for comp_name in ALL_COMPONENTS:
        c = probe["components"][comp_name]
        if c["installed"]:
            st = "INSTALLED"
        elif c.get("partial"):
            st = "PARTIAL"
        else:
            st = "MISSING"
        ver = str(c.get("version") or "-")[:23]
        if comp_name in ("web-cores", "libretro-cores"):
            detail = f"{c['installed_cores']}/{c['total_cores']} cores"
            if comp_name == "web-cores":
                detail += ", runtime " + ("ok" if c["runtime_ready"] else "missing")
        else:
            detail = c["executable"] or f"missing {c['missing'][0]}"
        print(f"  {comp_name:<16} {st:<12} {ver:<24} {detail}")

    print("")
    print("Consoles (9 supported):")
    print(f"  {'ID':<10} {'CONSOLE':<34} {'WEB':<6} {'NATIVE':<8} {'ROMS':<6} {'BIOS'}")
    print("  " + "-" * 78)
    for cid in CONSOLE_IDS:
        con = probe["consoles"][cid]
        web_s = "ready" if con["web_ready"] else ("n/a" if con["backend"] != "libretro" else "-")
        nat_s = "ready" if con["native_ready"] else "-"
        if con["bios_dir"] is None:
            bios_s = "not needed"
        elif con["bios_files"]:
            bios_s = f"{len(con['bios_files'])} file(s)"
        elif con["bios_required"]:
            bios_s = "REQUIRED (empty)"
        else:
            bios_s = "optional (empty)"
        print(
            f"  {cid:<10} {con['name']:<34} {web_s:<6} {nat_s:<8} {con['rom_count']:<6} {bios_s}"
        )


def _make_cli_progress_cb(json_progress: bool, quiet: bool) -> Callable[[Dict[str, Any]], None]:
    if json_progress:
        def _json_cb(evt: Dict[str, Any]) -> None:
            sys.stdout.write(json.dumps(evt, ensure_ascii=False) + "\n")
            sys.stdout.flush()
        return _json_cb

    if quiet:
        def _quiet_cb(evt: Dict[str, Any]) -> None:
            if evt.get("event") == "component_error":
                sys.stderr.write(f"[ERROR] {evt.get('message')}\n")
                sys.stderr.flush()
        return _quiet_cb

    def _human_cb(evt: Dict[str, Any]) -> None:
        et = evt.get("event")
        comp = evt.get("component")
        prefix = f"[{comp}] " if comp else ""
        msg = evt.get("message", "")
        if et == "download_progress":
            pct = evt.get("percent")
            if pct is not None:
                sys.stdout.write(f"\r  {prefix}{msg} ({pct:5.1f}%)   ")
            else:
                sys.stdout.write(f"\r  {prefix}{msg}   ")
            sys.stdout.flush()
        elif et == "download_done":
            sys.stdout.write(f"\r  {prefix}{msg}          \n")
            sys.stdout.flush()
        elif et in ("component_error", "warn"):
            tag = "ERROR" if et == "component_error" else "WARN"
            sys.stderr.write(f"\n[{tag}] {prefix}{msg}\n")
            sys.stderr.flush()
        elif et in ("start", "component_start", "component_done", "component_skip", "extract_done", "info", "done"):
            print(f"{prefix}{msg}")
            sys.stdout.flush()

    return _human_cb


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="setup-emulators.py",
        description="IsoVM (Hypermachine) portable console emulator downloader & setup tool.",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help=(
            "Component or console to install (repeatable or comma-separated): "
            "all, web-cores, libretro-cores, dolphin, pcsx2, rpcs3, or console IDs "
            "(nes, snes, gb, gba, n64, ps1, gamecube, ps2, ps3). Default: all."
        ),
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="Override IsoVM data directory (emulators stored under <data-dir>/emulators).",
    )
    parser.add_argument(
        "--dir",
        dest="emulators_dir",
        default=None,
        help="Override emulators directory directly (default: <data-dir>/emulators).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Inspect installed emulators/cores and exit without downloading.",
    )
    parser.add_argument(
        "--init-dirs",
        action="store_true",
        help="Create the portable emulators/roms/bios/saves directory layout and exit.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download and overwrite components even if already present.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON (for --check or install summary).",
    )
    parser.add_argument(
        "--json-progress",
        action="store_true",
        help="Emit newline-delimited JSON progress events on stdout for UI integration.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress non-error progress output.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    emu_dir = resolve_emulators_dir(data_dir=args.data_dir, emulators_dir=args.emulators_dir)

    if args.init_dirs:
        dirs = ensure_directories(emu_dir)
        if args.json or args.json_progress:
            print(json.dumps({"ok": True, "directories": dirs}, indent=2))
        else:
            print(f"Initialized portable emulator directories under {emu_dir}")
        return 0

    if args.check:
        probe = probe_emulators(emulators_dir=emu_dir)
        if args.json or args.json_progress:
            print(json.dumps(probe, indent=2))
        else:
            _print_probe_table(probe)
        return 0

    progress_cb = _make_cli_progress_cb(args.json_progress, args.quiet)
    try:
        targets = args.target if args.target else ["all"]
        res = install_emulators(
            emulators_dir=emu_dir,
            targets=targets,
            progress_cb=progress_cb,
            force=args.force,
        )
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted.\n")
        return 130

    if args.json and not args.json_progress:
        print(json.dumps(res, indent=2))

    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
