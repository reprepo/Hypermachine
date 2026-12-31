#!/usr/bin/env python3
"""Bundle IsoVM non-.exe single-file distributions (pure Python 3.8+ stdlib).

Produces:
  1. portable/isovm.html        — Single-file offline browser VM (double-click to run)
  2. dist/isovm-web.html        — Release copy of single-file browser VM
  3. dist/isovm-standalone.py   — Single-file standalone Python runner with embedded payloads
"""

from __future__ import annotations

import argparse
import base64
import gzip
import os
import shutil
import stat
import sys
from pathlib import Path

HTML_PLACEHOLDERS = {
    "wasm": "__ISOVM_WASM_GZ_B64__",
    "fw": "__ISOVM_FW_GZ_B64__",
    "kernel": "__ISOVM_KERNEL_GZ_B64__",
    "initrd": "__ISOVM_INITRD_B64__",
}

STANDALONE_MARKERS = {
    "template": 'EMBEDDED_HTML_TEMPLATE_GZ_B64 = ""  # __ISOVM_STANDALONE_TEMPLATE__',
    "wasm": 'EMBEDDED_WASM_GZ_B64 = ""  # __ISOVM_STANDALONE_WASM__',
    "fw": 'EMBEDDED_FW_GZ_B64 = ""  # __ISOVM_STANDALONE_FW__',
    "kernel": 'EMBEDDED_KERNEL_GZ_B64 = ""  # __ISOVM_STANDALONE_KERNEL__',
    "initrd": 'EMBEDDED_INITRD_B64 = ""  # __ISOVM_STANDALONE_INITRD__',
}

STANDALONE_VAR_NAMES = {
    "template": "EMBEDDED_HTML_TEMPLATE_GZ_B64",
    "wasm": "EMBEDDED_WASM_GZ_B64",
    "fw": "EMBEDDED_FW_GZ_B64",
    "kernel": "EMBEDDED_KERNEL_GZ_B64",
    "initrd": "EMBEDDED_INITRD_B64",
}


def format_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if val < 1024.0 or unit == "GiB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def gz_b64(raw: bytes, level: int = 9) -> tuple[bytes, str]:
    gz = gzip.compress(raw, compresslevel=level, mtime=0)
    return gz, base64.b64encode(gz).decode("ascii")


def raw_b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def wrap_b64(b64_str: str, width: int = 120) -> str:
    return "\n".join(b64_str[i : i + width] for i in range(0, len(b64_str), width))


def require_file(path: Path, hint: str) -> Path:
    if not path.is_file():
        sys.stderr.write(f"Error: required file missing: {path}\n  Hint: {hint}\n")
        sys.exit(1)
    return path


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent

    parser = argparse.ArgumentParser(
        description="Bundle IsoVM non-.exe single-file HTML and standalone Python distributions."
    )
    parser.add_argument(
        "--template",
        default=str(repo_root / "web" / "isovm-template.html"),
        help="Path to web/isovm-template.html",
    )
    parser.add_argument(
        "--wasm",
        default=str(
            repo_root / "target" / "wasm32-unknown-unknown" / "release" / "isovm_wasm.wasm"
        ),
        help="Path to compiled isovm_wasm.wasm",
    )
    parser.add_argument(
        "--images-dir",
        default=str(repo_root / "images"),
        help="Directory containing fw_jump.bin, linux-rv64-Image, initramfs.cpio.gz",
    )
    parser.add_argument(
        "--runner",
        default=str(repo_root / "portable" / "isovm.py"),
        help="Path to portable/isovm.py template runner",
    )
    parser.add_argument(
        "--out-html",
        default=str(repo_root / "portable" / "isovm.html"),
        help="Output path for portable/isovm.html",
    )
    parser.add_argument(
        "--out-dist-html",
        default=str(repo_root / "dist" / "isovm-web.html"),
        help="Output path for dist/isovm-web.html",
    )
    parser.add_argument(
        "--out-standalone-py",
        default=str(repo_root / "dist" / "isovm-standalone.py"),
        help="Output path for dist/isovm-standalone.py",
    )
    args = parser.parse_args()

    template_path = require_file(
        Path(args.template), "Create web/isovm-template.html first."
    )
    wasm_path = require_file(
        Path(args.wasm),
        "Build Wasm first: cargo build --target wasm32-unknown-unknown --release -p isovm-wasm",
    )
    images_dir = Path(args.images_dir)
    fw_path = require_file(
        images_dir / "fw_jump.bin", "Fetch guest images: bash scripts/fetch-images.sh images"
    )
    kernel_path = require_file(
        images_dir / "linux-rv64-Image", "Fetch guest images: bash scripts/fetch-images.sh images"
    )
    initrd_path = require_file(
        images_dir / "initramfs.cpio.gz", "Fetch guest images: bash scripts/fetch-images.sh images"
    )
    runner_path = require_file(Path(args.runner), "Ensure portable/isovm.py exists.")

    print("[IsoVM Bundle] Reading inputs...")
    template_text = template_path.read_text(encoding="utf-8")
    for key, placeholder in HTML_PLACEHOLDERS.items():
        if placeholder not in template_text:
            sys.stderr.write(
                f"Error: placeholder {placeholder} ({key}) not found in {template_path}\n"
            )
            return 1

    wasm_raw = wasm_path.read_bytes()
    fw_raw = fw_path.read_bytes()
    kernel_raw = kernel_path.read_bytes()
    initrd_raw = initrd_path.read_bytes()

    print("[IsoVM Bundle] Compressing & Base64-encoding payloads...")
    wasm_gz, wasm_b64 = gz_b64(wasm_raw)
    fw_gz, fw_b64 = gz_b64(fw_raw)
    kernel_gz, kernel_b64 = gz_b64(kernel_raw)
    initrd_b64 = raw_b64(initrd_raw)  # initramfs.cpio.gz is already gzipped
    tpl_gz, tpl_b64 = gz_b64(template_text.encode("utf-8"))

    # 1. Build portable/isovm.html and dist/isovm-web.html
    html_out = template_text
    html_out = html_out.replace(HTML_PLACEHOLDERS["wasm"], wasm_b64, 1)
    html_out = html_out.replace(HTML_PLACEHOLDERS["fw"], fw_b64, 1)
    html_out = html_out.replace(HTML_PLACEHOLDERS["kernel"], kernel_b64, 1)
    html_out = html_out.replace(HTML_PLACEHOLDERS["initrd"], initrd_b64, 1)

    out_html_path = Path(args.out_html)
    out_html_path.parent.mkdir(parents=True, exist_ok=True)
    out_html_path.write_text(html_out, encoding="utf-8")

    out_dist_html_path = Path(args.out_dist_html)
    out_dist_html_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(out_html_path, out_dist_html_path)

    # 2. Build dist/isovm-standalone.py with embedded payloads
    runner_src = runner_path.read_text(encoding="utf-8")
    embed_values = {
        "template": tpl_b64,
        "wasm": wasm_b64,
        "fw": fw_b64,
        "kernel": kernel_b64,
        "initrd": initrd_b64,
    }
    standalone_src = runner_src
    for key, marker in STANDALONE_MARKERS.items():
        if marker not in standalone_src:
            sys.stderr.write(
                f"Error: marker `{marker}` not found in {runner_path}\n"
            )
            return 1
        var_name = STANDALONE_VAR_NAMES[key]
        wrapped = wrap_b64(embed_values[key])
        replacement = f'{var_name} = """\\\n{wrapped}\n"""'
        standalone_src = standalone_src.replace(marker, replacement, 1)

    out_standalone_path = Path(args.out_standalone_py)
    out_standalone_path.parent.mkdir(parents=True, exist_ok=True)
    out_standalone_path.write_text(standalone_src, encoding="utf-8")

    # Preserve executable bit on POSIX
    if os.name != "nt":
        st = out_standalone_path.stat()
        out_standalone_path.chmod(st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    print("")
    print("[IsoVM Bundle] Payload Summary:")
    print(f"  isovm_wasm.wasm   : {format_bytes(len(wasm_raw)):>10} -> {format_bytes(len(wasm_gz)):>10} (gzip)")
    print(f"  fw_jump.bin       : {format_bytes(len(fw_raw)):>10} -> {format_bytes(len(fw_gz)):>10} (gzip)")
    print(f"  linux-rv64-Image  : {format_bytes(len(kernel_raw)):>10} -> {format_bytes(len(kernel_gz)):>10} (gzip)")
    print(f"  initramfs.cpio.gz : {format_bytes(len(initrd_raw)):>10} -> {format_bytes(len(initrd_raw)):>10} (already gz)")
    print(f"  HTML template     : {format_bytes(len(template_text.encode('utf-8'))):>10} -> {format_bytes(len(tpl_gz)):>10} (gzip)")
    print("")
    print("[IsoVM Bundle] Generated non-.exe artifacts:")
    for out_p in (out_html_path, out_dist_html_path, out_standalone_path):
        print(f"  {out_p} ({format_bytes(out_p.stat().st_size)})")

    return 0


if __name__ == "__main__":
    sys.exit(main())
