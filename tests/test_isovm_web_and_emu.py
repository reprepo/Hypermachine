#!/usr/bin/env python3
"""Comprehensive regression test suite for portable/isovm.py, web/isovm-template.html,
and scripts/setup-emulators.{py,sh,ps1}.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import http.server
import importlib.util
import io
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
ISOVM_PY_PATH = REPO_ROOT / "portable" / "isovm.py"
SETUP_EMU_PY_PATH = REPO_ROOT / "scripts" / "setup-emulators.py"
SETUP_EMU_PS1_PATH = REPO_ROOT / "scripts" / "setup-emulators.ps1"
TEMPLATE_HTML_PATH = REPO_ROOT / "web" / "isovm-template.html"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


isovm = _load_module("isovm_tested", ISOVM_PY_PATH)
setup_emu = _load_module("setup_emu_tested", SETUP_EMU_PY_PATH)


def _ws_make_client_frame(opcode: int, payload: bytes, mask_key: bytes = b"\x12\x34\x56\x78") -> bytes:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    header.extend(mask_key)
    masked = bytes(payload[i] ^ mask_key[i & 3] for i in range(n))
    return bytes(header) + masked


class _TestWebServer:
    """Context manager running IsoVM's ThreadingHTTPServer on an ephemeral loopback port."""

    def __init__(
        self,
        tmp_dir: Path,
        *,
        explicit_disk: bool = False,
        disk_path: Path | None = None,
        ephemeral: bool = False,
        tls_context: ssl.SSLContext | None = None,
    ) -> None:
        self.tmp_dir = tmp_dir
        self.data_dir = tmp_dir / "data"
        self.disk_path = disk_path or (self.data_dir / "disk.isodisk")
        self.tls_enabled = tls_context is not None
        self.state = isovm.LocalWebState(
            html_bytes=b"<!doctype html><html><head><title>IsoVM</title></head><body>ok</body></html>",
            data_dir=self.data_dir,
            disk_path=self.disk_path,
            config_dict={
                "ram_mb": 512,
                "disk_gb": 16,
                "cpu_mode": "block-cache",
                "width": 800,
                "height": 600,
                "fullscreen": False,
                "ephemeral": ephemeral,
                "tls": self.tls_enabled,
            },
            explicit_disk=explicit_disk,
            ephemeral=ephemeral,
            tls_enabled=self.tls_enabled,
        )
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), isovm.make_web_handler(self.state))
        if tls_context is not None:
            self.server.socket = tls_context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.state.server_port = self.port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_TestWebServer":
        self.thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self.server.shutdown()
        self.state.emu.stop()
        self.state.x86.stop()
        self.server.server_close()
        self.thread.join(timeout=2.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict | None = None,
        auth: bool = False,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        if self.tls_enabled:
            conn = http.client.HTTPSConnection(
                "127.0.0.1", self.port, timeout=5, context=ssl._create_unverified_context()
            )
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = dict(headers or {})
        if auth and "X-IsoVM-Token" not in hdrs:
            hdrs["X-IsoVM-Token"] = self.state.api_token
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.headers, data
        finally:
            conn.close()


class TestSecurityAndServer(unittest.TestCase):
    def test_auth_csrf_host_origin_and_shared_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            token = srv.state.api_token
            self.assertGreaterEqual(len(token), 32)

            # 1. GET / injects token and sets HttpOnly SameSite=Strict cookie scoped to /api
            status, hdrs, body = srv.request("GET", "/")
            self.assertEqual(status, 200)
            self.assertIn(f'window.__ISOVM_API_TOKEN__ = "{token}"'.encode("utf-8"), body)
            set_cookie = hdrs.get("Set-Cookie", "")
            self.assertIn(f"isovm_token={token}", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)
            self.assertIn("Path=/api", set_cookie)

            # 2. Unauthenticated GET /api/status is blocked with 403
            status, _, _ = srv.request("GET", "/api/status")
            self.assertEqual(status, 403)

            # 3. Authenticated GET /api/status works via header, cookie, or query token
            for h, p in [
                ({"X-IsoVM-Token": token}, "/api/status"),
                ({"Cookie": f"isovm_token={token}"}, "/api/status"),
                ({}, f"/api/status?token={token}"),
            ]:
                st, _, raw = srv.request("GET", p, headers=h)
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(raw)["ok"])

            # 4. Foreign Host (DNS rebinding) & guest Host 10.0.2.2 blocked on /api/*
            for bad_host in (f"evil.example:{srv.port}", f"10.0.2.2:{srv.port}"):
                st, _, _ = srv.request("GET", "/api/status", headers={"Host": bad_host, "X-IsoVM-Token": token})
                self.assertEqual(st, 403, f"Expected 403 for Host={bad_host}")

            # 5. Foreign Origin blocked on /api/*
            st, _, _ = srv.request(
                "GET",
                "/api/status",
                headers={"X-IsoVM-Token": token, "Origin": "http://evil.example"},
            )
            self.assertEqual(st, 403)

            # 6. Cookie-only POST /api/* is blocked (requires X-IsoVM-Token header to stop CSRF)
            st, _, _ = srv.request(
                "POST",
                "/api/profiles/ubuntu",
                body=b'{"cpus": 2}',
                headers={"Cookie": f"isovm_token={token}", "Content-Type": "application/json"},
            )
            self.assertEqual(st, 403)

            # 7. text/plain Content-Type rejected with 415 on JSON POST endpoints
            st, _, _ = srv.request(
                "POST",
                "/api/profiles/ubuntu",
                body=b'{"cpus": 2}',
                headers={"Content-Type": "text/plain"},
                auth=True,
            )
            self.assertEqual(st, 415)

            # 8. /shared/* works for guest at 10.0.2.2:<port> WITHOUT token and NEVER leaks token
            st, sh_hdrs, sh_body = srv.request("GET", "/shared/", headers={"Host": f"10.0.2.2:{srv.port}"})
            self.assertEqual(st, 200)
            self.assertNotIn(token.encode("utf-8"), sh_body)
            self.assertIsNone(sh_hdrs.get("Set-Cookie"))

            boundary = "----IsoVMTestBoundary"
            mp_body = (
                f"--{boundary}\r\n"
                'Content-Disposition: form-data; name="file"; filename="guest.txt"\r\n'
                "Content-Type: text/plain\r\n\r\n"
                "hello-from-guest\r\n"
                f"--{boundary}--\r\n"
            ).encode("utf-8")
            st, _, _ = srv.request(
                "POST",
                "/shared/upload",
                body=mp_body,
                headers={
                    "Host": f"10.0.2.2:{srv.port}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            self.assertEqual(st, 303)
            st, _, dl = srv.request("GET", "/shared/guest.txt", headers={"Host": f"10.0.2.2:{srv.port}"})
            self.assertEqual(st, 200)
            self.assertEqual(dl, b"hello-from-guest")

    def test_disk_path_containment(self) -> None:
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            outside = Path(td) / "outside-secret.qcow2"
            outside.write_bytes(b"DO_NOT_DELETE")

            # update_profile must reject disk_path outside data_dir
            st, _, _ = srv.request(
                "POST",
                "/api/profiles/ubuntu",
                body=json.dumps({"disk_path": str(outside)}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                auth=True,
            )
            self.assertEqual(st, 400)

            # Even if tampered directly in memory, /api/x86/disk/reset and upload-media?kind=disk must reject
            srv.state.profiles["ubuntu"]["disk_path"] = str(outside)
            st, _, _ = srv.request(
                "POST",
                "/api/x86/disk/reset",
                body=json.dumps({"profile": "ubuntu"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                auth=True,
            )
            self.assertEqual(st, 400)
            self.assertTrue(outside.is_file())

            st, _, _ = srv.request(
                "POST",
                "/api/x86/upload-media?profile=ubuntu&kind=disk&name=disk.qcow2",
                body=b"OVERWRITE",
                headers={"Content-Type": "application/octet-stream"},
                auth=True,
            )
            self.assertEqual(st, 400)
            self.assertEqual(outside.read_bytes(), b"DO_NOT_DELETE")

    def test_state_lock_not_held_during_streaming_upload(self) -> None:
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            # Start a slow POST /api/disk on a raw socket and send only partial body first
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            try:
                req = (
                    "POST /api/disk HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    f"X-IsoVM-Token: {srv.state.api_token}\r\n"
                    "Content-Length: 10\r\n"
                    "\r\n"
                    "12345"
                ).encode("ascii")
                s.sendall(req)
                time.sleep(0.1)

                # Concurrent GET /api/status must complete immediately (not blocked on state.lock!)
                t0 = time.monotonic()
                st, _, _ = srv.request("GET", "/api/status", auth=True)
                elapsed = time.monotonic() - t0
                self.assertEqual(st, 200)
                self.assertLess(elapsed, 0.8)

                # Finish slow upload
                s.sendall(b"67890")
                resp = s.recv(4096)
                self.assertIn(b"200 OK", resp)
                self.assertEqual(srv.disk_path.read_bytes(), b"1234567890")
            finally:
                s.close()

    def test_unicode_shared_filename_traversal_and_symlinks(self) -> None:
        self.assertEqual(isovm.sanitize_shared_filename("ää.txt"), "ää.txt")
        self.assertEqual(isovm.sanitize_shared_filename("öö.txt"), "öö.txt")
        self.assertNotEqual(isovm.sanitize_shared_filename("ää.txt"), isovm.sanitize_shared_filename("öö.txt"))
        self.assertIsNone(isovm.sanitize_shared_filename("../secret.txt", allow_path_basename=False))
        self.assertIsNone(isovm.sanitize_shared_filename("sub/file.txt", allow_path_basename=False))
        self.assertIsNone(isovm.sanitize_shared_filename(r"sub\file.txt", allow_path_basename=False))

        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            # Traversal in GET /shared/* and POST /api/shared/delete returns 400
            for bad in ("..%2Fsecret.txt", "a%2Fb.txt", "a%5Cb.txt", ".."):
                st, _, _ = srv.request("GET", f"/shared/{bad}")
                self.assertEqual(st, 400, f"GET /shared/{bad} should return 400")

            for bad_name in ("../secret.txt", "a/b.txt", r"a\b.txt"):
                st, _, _ = srv.request(
                    "POST",
                    "/api/shared/delete",
                    body=json.dumps({"name": bad_name}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    auth=True,
                )
                self.assertEqual(st, 400)

            # Symlink inside shared_dir must be hidden and unreadable
            outside = Path(td) / "host-secret.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            link = srv.state.shared_dir / "leak.txt"
            os.symlink(outside, link)
            normal = srv.state.shared_dir / "ää.txt"
            normal.write_text("ok", encoding="utf-8")

            listed_names = [f["name"] for f in srv.state.list_shared_files()]
            self.assertIn("ää.txt", listed_names)
            self.assertNotIn("leak.txt", listed_names)

            st, _, _ = srv.request("GET", "/shared/leak.txt")
            self.assertEqual(st, 404)

    def test_profile_validation_bad_inputs_and_disk_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            for bad_payload in (
                {"ram_mb": "not-an-int"},
                {"ram_mb": True},
                {"ram_mb": -100},
                {"cpus": 0},
                {"firmware": "malicious"},
                {"net_enabled": "yes"},
            ):
                st, _, _ = srv.request(
                    "POST",
                    "/api/profiles/ubuntu",
                    body=json.dumps(bad_payload).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    auth=True,
                )
                self.assertEqual(st, 400, f"Expected 400 for {bad_payload}")

            # Malformed JSON -> 400 (not 500)
            for ep in ("/api/x86/start", "/api/x86/disk/reset", "/api/emu/start", "/api/emu/action"):
                st, _, _ = srv.request(
                    "POST",
                    ep,
                    body=b"{not-json",
                    headers={"Content-Type": "application/json"},
                    auth=True,
                )
                self.assertEqual(st, 400, f"Expected 400 for malformed JSON on {ep}")

            # Invalid numeric width/height on /api/emu/start -> 400
            rom_dir = srv.state.emu.emulators_dir / "roms" / "gamecube"
            rom_file = rom_dir / "game.rvz"
            rom_file.write_bytes(b"RVZ")
            st, _, _ = srv.request(
                "POST",
                "/api/emu/start",
                body=json.dumps({"console": "gamecube", "path": str(rom_file), "width": "abc"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                auth=True,
            )
            self.assertEqual(st, 400)

            # 0-byte uploads -> 400 (not 413)
            for ep in (
                "/api/x86/upload-media?profile=ubuntu&kind=iso&name=empty.iso",
                "/api/emu/upload-rom?console=nes&name=empty.nes",
                "/api/emu/upload-bios?console=ps1&name=empty.bin",
            ):
                st, _, _ = srv.request(
                    "POST",
                    ep,
                    body=b"",
                    headers={"Content-Length": "0"},
                    auth=True,
                )
                self.assertEqual(st, 400, f"Expected 400 for 0-byte upload on {ep}")

            st, _, _ = srv.request("POST", "/shared/upload", body=b"", headers={"Content-Length": "0"})
            self.assertEqual(st, 400)

            # POST /api/disk/reset removes Alpine disk
            srv.disk_path.write_bytes(b"DATA")
            self.assertTrue(srv.disk_path.is_file())
            st, _, raw = srv.request("POST", "/api/disk/reset", body=b"{}", headers={"Content-Type": "application/json"}, auth=True)
            self.assertEqual(st, 200)
            self.assertFalse(srv.disk_path.is_file())
            self.assertFalse(json.loads(raw)["disk_exists"])

    def test_explicit_cli_disk_overrides_profiles_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "data"
            data_dir.mkdir(parents=True)
            stale_disk = data_dir / "old-disk.isodisk"
            explicit_disk = Path(td) / "custom-cli.isodisk"
            (data_dir / "profiles.json").write_text(
                json.dumps({"alpine": {"disk_path": str(stale_disk)}}),
                encoding="utf-8",
            )
            state = isovm.LocalWebState(
                html_bytes=b"<html></html>",
                data_dir=data_dir,
                disk_path=explicit_disk,
                config_dict={},
                explicit_disk=True,
            )
            self.assertEqual(state.profiles["alpine"]["disk_path"], str(explicit_disk.resolve()))


class TestQemuAndWebSockets(unittest.TestCase):
    def test_qemu_args_kvm_phys_bits_ide_secboot_airgap(self) -> None:
        base_kwargs = dict(
            qemu_bin=Path("/usr/bin/qemu-system-x86_64"),
            effective_accel="kvm",
            attempt_ram_mb=4096,
            cpus=4,
            is_windows=False,
            firmware="uefi",
            use_secboot=False,
            fw_pflash_args=[],
            disk_path=Path("/tmp/disk.qcow2"),
            disk_fmt="qcow2",
            disk_bus="virtio",
            disk_boot_idx=1,
            iso_path=None,
            cd_boot_idx=2,
            drv_path=None,
            nic_model="virtio",
            net_enabled=True,
            vga_model="virtio",
            audio_mode="browser",
            vnc_disp=10,
            mon_port=4444,
            ser_port=4445,
            tpm_sock=None,
        )

        # 1. KVM Linux: host-phys-bits=on,host-phys-bits-limit=39
        args = isovm.QemuX86Manager._compose_qemu_args(**base_kwargs)
        cpu_val = args[args.index("-cpu") + 1]
        self.assertIn("host-phys-bits=on,host-phys-bits-limit=39", cpu_val)
        self.assertNotIn("-S", args)

        # 2. KVM Windows + Secure Boot + Air-gap (-S)
        win_args = isovm.QemuX86Manager._compose_qemu_args(
            **{**base_kwargs, "is_windows": True, "use_secboot": True, "net_enabled": False}
        )
        win_cpu = win_args[win_args.index("-cpu") + 1]
        self.assertIn("host,host-phys-bits=on,host-phys-bits-limit=39,hv_relaxed", win_cpu)
        self.assertEqual(win_args[win_args.index("-machine") + 1], "q35,smm=on")
        self.assertIn("driver=cfi.pflash01,property=secure,value=on", win_args)
        self.assertIn("-S", win_args)

        # 3. Legacy IDE with BIOS -> -machine pc
        ide_args = isovm.QemuX86Manager._compose_qemu_args(
            **{**base_kwargs, "disk_bus": "ide", "firmware": "bios"}
        )
        self.assertEqual(ide_args[ide_args.index("-machine") + 1], "pc")

        # 4. WHPX Linux (Ubuntu on Windows): hpet=off + safe x86-64-v2 CPU + MTTCG fallback
        whpx_linux = isovm.QemuX86Manager._compose_qemu_args(
            **{**base_kwargs, "effective_accel": "whpx", "is_windows": False, "cpus": 2}
        )
        self.assertEqual(whpx_linux[whpx_linux.index("-machine") + 1], "q35,hpet=off")
        self.assertEqual(
            whpx_linux[whpx_linux.index("-cpu") + 1],
            "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16",
        )
        self.assertIn("whpx,kernel-irqchip=off", whpx_linux)
        self.assertIn("tcg,thread=multi", whpx_linux)

        # 5. WHPX Windows + Secure Boot: smm=on,hpet=off + vmx=off
        whpx_win = isovm.QemuX86Manager._compose_qemu_args(
            **{**base_kwargs, "effective_accel": "whpx", "is_windows": True, "use_secboot": True, "cpus": 4}
        )
        self.assertEqual(whpx_win[whpx_win.index("-machine") + 1], "q35,smm=on,hpet=off")
        self.assertIn("vmx=off", whpx_win[whpx_win.index("-cpu") + 1])

    def test_send_hmp_waits_past_0_4s_and_strips_ansi(self) -> None:
        # Mock QEMU HMP server: slow greeting + 0.65s processing delay + ANSI prompt
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        mon_port = srv_sock.getsockname()[1]

        def _mock_hmp():
            conn, _ = srv_sock.accept()
            try:
                conn.sendall(b"QEMU 9.0.0 monitor - type 'help' for more info\r\n")
                time.sleep(0.08)
                conn.sendall(b"(qemu) ")
                buf = b""
                while b"\n" not in buf:
                    buf += conn.recv(1024)
                # Delay longer than old 0.4s recv timeout!
                time.sleep(0.65)
                conn.sendall(b"\x1b[Kinfo status\r\nVM status: running\r\n(qemu) ")
            finally:
                conn.close()

        t = threading.Thread(target=_mock_hmp, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                mgr = isovm.QemuX86Manager(Path(td))
                mgr.monitor_port = mon_port
                with mock.patch.object(mgr, "is_running", return_value=True):
                    ok, out = mgr.send_hmp("info status", timeout=3.0)
                self.assertTrue(ok, f"send_hmp failed: {out}")
                self.assertEqual(out, "VM status: running")
        finally:
            t.join(timeout=2.0)
            srv_sock.close()

    def test_hmp_readline_redraw_cleaning_and_whpx_snapshot_fallback(self) -> None:
        # 1. Exact QEMU readline VT100 redraw echo (ESC[K + repeated ESC[D per typed char)
        cmd = "savevm snap_latest"
        redraw_chunks = []
        for idx in range(1, len(cmd) + 1):
            prefix = cmd[:idx]
            redraw_chunks.append(prefix + "\x1b[K" + ("\x1b[D" * idx if idx < len(cmd) else ""))
        raw_resp = (
            "".join(redraw_chunks)
            + "\r\nError: State blocked due to missing dirty memory tracking support,"
            + "And some system register/state save-restore\r\n(qemu) "
        )
        cleaned = isovm._clean_hmp_output(raw_resp, cmd)
        self.assertEqual(
            cleaned,
            "Error: State blocked due to missing dirty memory tracking support,"
            "And some system register/state save-restore",
        )
        self.assertNotIn("ssasav", cleaned)

        # 2. WHPX save_snapshot falls back to internal QCOW2 disk-only snapshot
        with tempfile.TemporaryDirectory() as td:
            mgr = isovm.QemuX86Manager(Path(td))
            mgr.accel_used = "whpx"
            mgr.disk_fmt_used = "qcow2"
            sent_cmds = []

            def _fake_hmp(c: str, timeout: float = 4.0):
                sent_cmds.append(c)
                if c == "savevm snap_latest":
                    return True, cleaned
                if c == "snapshot_delete_blkdev_internal disk0 snap_latest":
                    return True, "Error: Snapshot with name 'snap_latest' does not exist"
                if c == "snapshot_blkdev_internal disk0 snap_latest":
                    return True, ""
                return True, ""

            with mock.patch.object(mgr, "is_running", return_value=True), \
                 mock.patch.object(mgr, "send_hmp", side_effect=_fake_hmp):
                res = mgr.save_snapshot("snap_latest")

            self.assertTrue(res["ok"], f"Expected disk-only fallback to succeed: {res}")
            self.assertEqual(res["mode"], "disk")
            self.assertIn("WHPX", str(res.get("notice") or ""))
            self.assertEqual(
                sent_cmds,
                [
                    "savevm snap_latest",
                    "snapshot_delete_blkdev_internal disk0 snap_latest",
                    "snapshot_blkdev_internal disk0 snap_latest",
                ],
            )

            # 3. WHPX raw disk cannot take QCOW2 snapshot -> clean error without garbled echo
            mgr.disk_fmt_used = "raw"
            with mock.patch.object(mgr, "is_running", return_value=True), \
                 mock.patch.object(mgr, "send_hmp", return_value=(True, cleaned)):
                res_raw = mgr.save_snapshot("snap_latest")
            self.assertFalse(res_raw["ok"])
            self.assertIn("WHPX", str(res_raw.get("error") or ""))
            self.assertNotIn("ssasav", str(res_raw.get("error") or ""))

            # 4. WHPX load_snapshot verifies snapshot exists before stopping VM
            mgr.disk_fmt_used = "qcow2"
            disk_path = Path(td) / "disk.qcow2"
            disk_path.write_bytes(b"QFI\xfb" + b"\x00" * 64)
            mgr.active_profile = {"id": "ubuntu", "disk_path": str(disk_path), "net_enabled": True}
            mgr._qemu_img_path = Path("/usr/bin/qemu-img")

            with mock.patch.object(mgr, "is_running", return_value=True), \
                 mock.patch.object(mgr, "send_hmp", return_value=(True, "List of snapshots present on all disks:\nNone")), \
                 mock.patch.object(mgr, "stop") as mock_stop:
                res_missing = mgr.load_snapshot("snap_latest")
            self.assertFalse(res_missing["ok"])
            mock_stop.assert_not_called()

            # 5. WHPX load_snapshot with partial disk0 snapshot stops, reverts via qemu-img, and restarts
            info_partial = (
                "List of snapshots present on all disks:\nNone\n\n"
                "List of partial (non-loadable) snapshots on 'disk0':\n"
                "ID      TAG               VM_SIZE                DATE        VM_CLOCK     ICOUNT\n"
                "1       snap_latest           0 B 2027-01-01 20:37:52  0000:00:00.000         --"
            )
            fake_completed = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(mgr, "is_running", return_value=True), \
                 mock.patch.object(mgr, "send_hmp", return_value=(True, info_partial)), \
                 mock.patch.object(mgr, "stop") as mock_stop, \
                 mock.patch.object(mgr, "start", return_value={"running": True, "accel": "whpx"}) as mock_start, \
                 mock.patch("subprocess.run", return_value=fake_completed) as mock_run:
                res_load = mgr.load_snapshot("snap_latest")
            self.assertTrue(res_load["ok"], f"Expected disk-only restore to succeed: {res_load}")
            self.assertEqual(res_load["mode"], "disk")
            self.assertTrue(res_load["restarted"])
            mock_stop.assert_called_once()
            mock_run.assert_called_once()
            self.assertEqual(mock_run.call_args[0][0][1:4], ["snapshot", "-a", "snap_latest"])
            mock_start.assert_called_once()

            # 6. Non-WHPX loadvm encountering disk-only snapshot also restores offline
            mgr.accel_used = "tcg"
            def _fake_tcg_load(c: str, timeout: float = 4.0):
                if c == "loadvm snap_latest":
                    return True, "Error: This is a disk-only snapshot. Revert to it  offline using qemu-img"
                if c == "info snapshots":
                    return True, info_partial
                return True, ""

            with mock.patch.object(mgr, "is_running", return_value=True), \
                 mock.patch.object(mgr, "send_hmp", side_effect=_fake_tcg_load), \
                 mock.patch.object(mgr, "stop") as mock_stop2, \
                 mock.patch.object(mgr, "start", return_value={"running": True, "accel": "tcg"}) as mock_start2, \
                 mock.patch("subprocess.run", return_value=fake_completed):
                res_tcg_disk = mgr.load_snapshot("snap_latest")
            self.assertTrue(res_tcg_disk["ok"])
            self.assertEqual(res_tcg_disk["mode"], "disk")
            mock_stop2.assert_called_once()
            mock_start2.assert_called_once()

    def test_ws_frame_cap_and_pipelined_upgrade_and_head(self) -> None:
        # 1. WS frame cap rejects oversized 64-bit length frame
        parser = isovm._WsFrameParser(max_frame_bytes=1024)
        huge_hdr = bytes([0x82, 0x80 | 127]) + struct.pack("!Q", 64 * 1024 * 1024) + b"\x00\x00\x00\x00"
        with self.assertRaises(ValueError):
            parser.feed(huge_hdr)

        # 2. Pipelined WS Upgrade + Sec-WebSocket-Protocol: binary + immediate Ping frame
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td)) as srv:
            # Verify HEAD endpoints
            st, _, body = srv.request("HEAD", "/api/status", auth=True)
            self.assertEqual(st, 200)
            self.assertEqual(body, b"")
            st, _, body = srv.request("HEAD", "/")
            self.assertEqual(st, 200)
            self.assertEqual(body, b"")

            # Unauthorized WS upgrade -> 403
            ws_key = base64.b64encode(b"0123456789abcdef").decode("ascii")
            s_bad = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            try:
                s_bad.sendall(
                    f"GET /api/emu/stream HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n".encode("ascii")
                )
                self.assertIn(b"403", s_bad.recv(4096))
            finally:
                s_bad.close()

            # Authorized WS upgrade with pipelined masked Ping frame in the SAME TCP write!
            s = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
            try:
                ping_frame = _ws_make_client_frame(0x9, b"HELLO")
                close_frame = _ws_make_client_frame(0x8, b"")
                req = (
                    f"GET /api/emu/stream?token={srv.state.api_token} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{srv.port}\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n"
                    "Sec-WebSocket-Protocol: binary\r\n"
                    "Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii") + ping_frame + close_frame
                s.sendall(req)

                received = bytearray()
                s.settimeout(2.0)
                while True:
                    try:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        received.extend(chunk)
                        if b"HELLO" in received:
                            break
                    except socket.timeout:
                        break
                hdr_end = received.find(b"\r\n\r\n")
                self.assertGreater(hdr_end, 0)
                hdr_text = received[:hdr_end].decode("ascii", errors="replace")
                self.assertIn("101 Switching Protocols", hdr_text)
                self.assertIn("Sec-WebSocket-Protocol: binary", hdr_text)
                # Server must have parsed the pipelined Ping and echoed Pong with b"HELLO"!
                ws_bytes = bytes(received[hdr_end + 4 :])
                self.assertIn(b"\x8a\x05HELLO", ws_bytes)
            finally:
                s.close()


class TestEmulatorsAndSetup(unittest.TestCase):
    def test_emu_rom_ext_enforcement_and_downloads_restriction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td) / "home"
            dl_dir = fake_home / "Downloads"
            dl_dir.mkdir(parents=True)
            (dl_dir / "ubuntu-24.04.iso").write_bytes(b"ISO")
            (dl_dir / "passwords.zip").write_bytes(b"ZIP")
            (dl_dir / "mario.nes").write_bytes(b"NES")
            deep_dir = dl_dir / "a" / "b" / "c"
            deep_dir.mkdir(parents=True)
            (deep_dir / "too_deep.nes").write_bytes(b"NES")

            with mock.patch.object(Path, "home", return_value=fake_home):
                with _TestWebServer(Path(td)) as srv:
                    # 1. Uploading evil.sh as NES ROM is rejected with 400
                    st, _, _ = srv.request(
                        "POST",
                        "/api/emu/upload-rom?console=nes&name=evil.sh",
                        body=b"#!/bin/sh\nid\n",
                        headers={"Content-Type": "application/octet-stream"},
                        auth=True,
                    )
                    self.assertEqual(st, 400)

                    # 2. Manually planted evil.sh in roms/nes/ is rejected by name= branch
                    evil_f = srv.state.emu.emulators_dir / "roms" / "nes" / "evil.sh"
                    evil_f.write_text("#!/bin/sh\n", encoding="utf-8")
                    self.assertIsNone(srv.state.emu.resolve_rom_file("nes", name="evil.sh"))

                    # 3. ~/Downloads generic extensions (.iso, .zip) and depth > 2 excluded & blocked
                    nes_roms = [r["name"] for r in srv.state.emu.scan_roms("nes")]
                    self.assertIn("mario.nes", nes_roms)
                    self.assertNotIn("passwords.zip", nes_roms)
                    self.assertNotIn("too_deep.nes", nes_roms)

                    gc_roms = [r["name"] for r in srv.state.emu.scan_roms("gamecube")]
                    self.assertNotIn("ubuntu-24.04.iso", gc_roms)

                    self.assertIsNone(srv.state.emu.resolve_rom_file("nes", path=str(dl_dir / "passwords.zip")))
                    self.assertIsNone(srv.state.emu.resolve_rom_file("gamecube", path=str(dl_dir / "ubuntu-24.04.iso")))
                    self.assertIsNone(srv.state.emu.resolve_rom_file("nes", path=str(deep_dir / "too_deep.nes")))
                    self.assertEqual(
                        srv.state.emu.resolve_rom_file("nes", path=str(dl_dir / "mario.nes")),
                        (dl_dir / "mario.nes").resolve(),
                    )

    def test_extract_archive_blocks_traversal_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            emu = isovm.EmulatorManager(Path(td) / "data")
            dest = Path(td) / "dest"

            # Malicious zip with ../ traversal
            bad_zip = Path(td) / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../pwned.txt", "evil")
            with self.assertRaises(RuntimeError):
                emu._extract_archive(bad_zip, dest)
            self.assertFalse((Path(td) / "pwned.txt").exists())

            # Malicious zip with symlink
            sym_zip = Path(td) / "sym.zip"
            with zipfile.ZipFile(sym_zip, "w") as zf:
                zi = zipfile.ZipInfo("evil_link")
                zi.external_attr = (0o120777 << 16)
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(RuntimeError):
                emu._extract_archive(sym_zip, dest)

            # Malicious tar with escaping symlink
            bad_tar = Path(td) / "bad.tar"
            with tarfile.open(bad_tar, "w") as tf:
                ti = tarfile.TarInfo("escape")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "../../etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(RuntimeError):
                emu._extract_archive(bad_tar, dest)

    def test_probe_console_requires_core_wasm_data_and_ps3_exts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            emu = isovm.EmulatorManager(Path(td) / "data")
            wc = emu.emulators_dir / "web-cores"
            (wc / "cores").mkdir(parents=True)
            (wc / "loader.js").write_text("// loader", encoding="utf-8")

            # Only loader.js without fceumm-wasm.data -> NOT installed!
            installed, _, _ = emu.probe_console("nes")
            self.assertFalse(installed)

            # Adding fceumm-wasm.data -> NES installed, SNES still not installed!
            (wc / "cores" / "fceumm-wasm.data").write_bytes(b"WASM_DATA")
            self.assertTrue(emu.probe_console("nes")[0])
            self.assertFalse(emu.probe_console("snes")[0])

            # PS3 extensions exclude .rap and include .sfb
            self.assertNotIn(".rap", isovm.EMULATOR_CONSOLES["ps3"]["exts"])
            self.assertIn(".sfb", isovm.EMULATOR_CONSOLES["ps3"]["exts"])

    def test_mouse_move_and_pw_record_and_win32_prototypes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            emu = isovm.EmulatorManager(Path(td) / "data")
            cap = mock.MagicMock()
            emu._capture_backend = cap
            emu.handle_input({"type": "mouse", "x": 120, "y": 80, "button": 0, "pressed": False, "event": "move"})
            cap.send_mouse.assert_called_once_with(120, 80, None, None)

            # pw-record uses -P stream.capture.sink=true
            fake_proc = mock.MagicMock()
            fake_proc.stdout = None
            with mock.patch("shutil.which", side_effect=lambda c: "/usr/bin/pw-record" if c == "pw-record" else None):
                with mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock:
                    with mock.patch.object(sys, "platform", "linux"):
                        emu._start_audio_capture()
            popen_mock.assert_called_once()
            cmd = popen_mock.call_args[0][0]
            self.assertIn("-P", cmd)
            self.assertIn("stream.capture.sink=true", cmd)

            # Win32 ctypes argtypes/restype configuration
            fake_user32 = mock.MagicMock()
            fake_gdi32 = mock.MagicMock()
            isovm._configure_win32_prototypes(fake_user32, fake_gdi32)
            for fn in (
                "GetWindowLongW", "SetWindowLongW", "SetLayeredWindowAttributes",
                "SetWindowPos", "GetWindowThreadProcessId", "IsWindowVisible",
                "GetWindowRect", "GetClientRect", "EnumWindows", "GetWindowDC",
                "ReleaseDC", "PrintWindow", "MapVirtualKeyW", "PostMessageW",
            ):
                self.assertIsNotNone(getattr(fake_user32, fn).argtypes)
                self.assertIsNotNone(getattr(fake_user32, fn).restype)
            for fn in ("CreateCompatibleDC", "CreateCompatibleBitmap", "SelectObject", "GetDIBits", "DeleteObject", "DeleteDC"):
                self.assertIsNotNone(getattr(fake_gdi32, fn).argtypes)
                self.assertIsNotNone(getattr(fake_gdi32, fn).restype)

    def test_builtin_native_windows_dolphin_and_pcsx2_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            emu = isovm.EmulatorManager(Path(td) / "data")
            # Dolphin Windows should NOT hit dolphin-emu/dolphin GitHub API; should use Scoop / dl.dolphin-emu.org
            scoop_payload = json.dumps({
                "version": "2503",
                "architecture": {"64bit": {"url": "https://dl.dolphin-emu.org/releases/2503/dolphin-2503-x64.7z"}},
            }).encode("utf-8")
            fake_resp = mock.MagicMock()
            fake_resp.__enter__.return_value.read.return_value = scoop_payload
            with mock.patch.object(os, "name", "nt"):
                with mock.patch("urllib.request.urlopen", return_value=fake_resp):
                    with mock.patch.object(emu, "_download_url") as dl_mock, mock.patch.object(emu, "_extract_archive"):
                        emu._install_builtin_native("dolphin")
                        dl_url = dl_mock.call_args[0][0]
                        self.assertIn("dl.dolphin-emu.org", dl_url)

                # PCSX2 Windows must skip symbols archive
                pcsx2_assets = [
                    {"name": "pcsx2-v2.2.0-windows-x64-Qt-symbols.7z", "browser_download_url": "https://example/sym.7z"},
                    {"name": "pcsx2-v2.2.0-windows-x64-Qt.7z", "browser_download_url": "https://example/qt.7z"},
                ]
                fake_pcsx2_resp = mock.MagicMock()
                fake_pcsx2_resp.__enter__.return_value.read.return_value = json.dumps({"assets": pcsx2_assets}).encode()
                with mock.patch("urllib.request.urlopen", return_value=fake_pcsx2_resp):
                    with mock.patch.object(emu, "_download_url") as dl_mock, mock.patch.object(emu, "_extract_archive"):
                        emu._install_builtin_native("pcsx2")
                        self.assertEqual(dl_mock.call_args[0][0], "https://example/qt.7z")

    def test_disk_create_and_info_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            disk = Path(td) / "test.isodisk"
            rc = isovm.main(["disk", "create", str(disk), "--size-gb", "4"])
            self.assertEqual(rc, 0)
            self.assertTrue(disk.is_file())

            proc = subprocess.run(
                [sys.executable, str(ISOVM_PY_PATH), "disk", "info", str(disk)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("isodisk (sparse CoW)", proc.stdout)
            self.assertIn("4096 MiB", proc.stdout)

            # Corrupt CRC -> non-zero exit
            raw = bytearray(disk.read_bytes())
            raw[100] ^= 0xFF
            disk.write_bytes(bytes(raw))
            proc_bad = subprocess.run(
                [sys.executable, str(ISOVM_PY_PATH), "disk", "info", str(disk)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0)

    def test_setup_emulators_fixes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            emu_dir = Path(td) / "emulators"
            setup_emu.ensure_directories(emu_dir)

            # 1. DolphinTool.exe must NOT count as installed Dolphin on Windows
            (emu_dir / "dolphin" / "DolphinTool.exe").write_bytes(b"TOOL")
            with mock.patch.object(setup_emu, "detect_platform", return_value=("windows", "x86_64")):
                probe = setup_emu.probe_emulators(emulators_dir=emu_dir)
            self.assertFalse(probe["components"]["dolphin"]["installed"])

            # 2. Versioned *.AppImage recognized by --check on Linux
            (emu_dir / "dolphin" / "Dolphin_Emulator-2503-x86_64.AppImage").write_bytes(b"APP")
            with mock.patch.object(setup_emu, "detect_platform", return_value=("linux", "x86_64")):
                probe = setup_emu.probe_emulators(emulators_dir=emu_dir)
            self.assertTrue(probe["components"]["dolphin"]["installed"])

            # 3. _merge_tree rejects symlinks
            src = Path(td) / "src"
            dst = Path(td) / "dst"
            src.mkdir()
            os.symlink("/etc/passwd", src / "evil")
            with self.assertRaises(RuntimeError):
                setup_emu._merge_tree(src, dst)

            # 4. fetch_github_asset_sha256 parses sidecar digest
            digest = "a" * 64
            rel = {
                "assets": [
                    {"name": "rpcs3-test.AppImage", "browser_download_url": "https://example/rpcs3-test.AppImage"},
                    {"name": "rpcs3-test.AppImage.sha256", "browser_download_url": "https://example/rpcs3-test.AppImage.sha256"},
                ]
            }
            fake_resp = mock.MagicMock()
            fake_resp.__enter__.return_value.read.return_value = f"{digest}  rpcs3-test.AppImage\n".encode()
            with mock.patch("urllib.request.urlopen", return_value=fake_resp):
                self.assertEqual(setup_emu.fetch_github_asset_sha256(rel, "rpcs3-test.AppImage"), digest)

            # 5. setup-emulators.ps1 prefers py -3 and verifies --version
            ps1 = SETUP_EMU_PS1_PATH.read_text(encoding="utf-8")
            self.assertIn('Cmd = "py"; Prefix = @("-3")', ps1)
            self.assertIn("--version", ps1)
            self.assertIn("$LASTEXITCODE -eq 0", ps1)

    def test_web_template_contracts(self) -> None:
        html = TEMPLATE_HTML_PATH.read_text(encoding="utf-8")
        self.assertIn("window.__ISOVM_API_TOKEN__", html)
        self.assertIn("X-IsoVM-Token", html)
        self.assertIn("function isNativeEmuMode(m)", html)
        self.assertIn("obj.state === 'stopped' || obj.state === 'idle'", html)
        self.assertIn("const heldVncKeysyms = new Map();", html)
        self.assertIn("text.replace(/\\r\\n/g, '\\n')", html)
        self.assertIn("ev.source !== emuState.wasmIframe.contentWindow", html)
        self.assertIn("URL.revokeObjectURL(old.blobUrl)", html)
        self.assertIn("const MAX_TERM_COLS = 500;", html)
        self.assertIn("dom.fsBtnSnapSave.disabled = dom.btnSnapSave.disabled;", html)
        self.assertIn("/api/disk/reset", html)
        self.assertIn("sendMouse(pt.x, pt.y, null, null, 'move')", html)
        self.assertIn('id="x86-accel"', html)
        self.assertIn("this.needsFullUpdate = true;", html)
        self.assertNotIn("'.rap'", html)
        # Ensure zero unnormalized activeSession.mode === 'native' checks remain
        self.assertIsNone(re.search(r"activeSession\.mode\s*[!=]==\s*'native'", html))
        # Phase 5 security, encryption, ephemeral mode, RAM lock & WSS contracts
        for sym in (
            "window.__ISOVM_EPHEMERAL__",
            "crypto.getRandomValues",
            "isovm_feed_entropy",
            "isovm_is_encrypted",
            "isovm_set_ephemeral",
            "isovm_stage_disk_encrypted",
            "isovm_stage_disk_ephemeral",
            "isovm_export_disk_encrypted",
            "isovm_save_snapshot_encrypted",
            "isovm_load_snapshot_encrypted",
            "isovm_lock_ram",
            "isovm_unlock_ram",
            "isovm_zeroize",
            'id="btn-encrypt"',
            'id="btn-ephemeral"',
            'id="btn-lock-ram"',
            'id="modal-passphrase"',
            'id="lock-overlay"',
            "beforeunload",
            "location.protocol === 'https:' ? 'wss:' : 'ws:'",
        ):
            self.assertIn(sym, html, f"Expected Phase 5 symbol missing from web template: {sym}")


class TestPhase5EncryptionEphemeralAndTls(unittest.TestCase):
    def test_ephemeral_mode_server_rejects_writes_and_injects_flag_and_qemu_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td, _TestWebServer(Path(td), ephemeral=True) as srv:
            # 1. GET / injects window.__ISOVM_EPHEMERAL__ = true;
            st, _, body = srv.request("GET", "/")
            self.assertEqual(st, 200)
            self.assertIn(b"window.__ISOVM_EPHEMERAL__ = true;", body)
            self.assertIn(f'window.__ISOVM_API_TOKEN__ = "{srv.state.api_token}"'.encode("utf-8"), body)

            # 2. GET /api/status reports ephemeral: true
            st, _, raw = srv.request("GET", "/api/status", auth=True)
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["ephemeral"])

            # 3. All disk/snapshot write endpoints return 403 and do NOT touch host filesystem
            st, _, _ = srv.request(
                "POST",
                "/api/disk",
                body=b"SHOULD_NOT_WRITE",
                headers={"Content-Type": "application/octet-stream"},
                auth=True,
            )
            self.assertEqual(st, 403)
            self.assertFalse(srv.disk_path.exists())

            st, _, _ = srv.request(
                "POST",
                "/api/snapshots/latest.isosnap",
                body=b"SNAPDATA",
                headers={"Content-Type": "application/octet-stream"},
                auth=True,
            )
            self.assertEqual(st, 403)
            self.assertFalse((srv.state.snapshots_dir / "latest.isosnap").exists())

            for ep, payload in (
                ("/api/disk/reset", b"{}"),
                ("/api/x86/snapshot/save", b"{}"),
                ("/api/x86/disk/reset", json.dumps({"profile": "ubuntu"}).encode("utf-8")),
            ):
                st, _, _ = srv.request(
                    "POST",
                    ep,
                    body=payload,
                    headers={"Content-Type": "application/json"},
                    auth=True,
                )
                self.assertEqual(st, 403, f"Expected 403 in ephemeral mode for {ep}")

            st, _, _ = srv.request(
                "POST",
                "/api/x86/upload-media?profile=ubuntu&kind=disk&name=disk.qcow2",
                body=b"DISKDATA",
                headers={"Content-Type": "application/octet-stream"},
                auth=True,
            )
            self.assertEqual(st, 403)

            st, _, _ = srv.request(
                "POST",
                "/api/emu/save-state?console=nes&rom=mario&slot=0",
                body=b"STATE",
                headers={"Content-Type": "application/octet-stream"},
                auth=True,
            )
            self.assertEqual(st, 403)

            # save_profiles() must NOT write profiles.json in ephemeral mode
            srv.state.save_profiles()
            self.assertFalse(srv.state.profiles_file.exists())

        # 4. QEMU _compose_qemu_args adds -snapshot when ephemeral=True
        args = isovm.QemuX86Manager._compose_qemu_args(
            qemu_bin=Path("/usr/bin/qemu-system-x86_64"),
            effective_accel="kvm",
            attempt_ram_mb=2048,
            cpus=2,
            is_windows=False,
            firmware="uefi",
            use_secboot=False,
            fw_pflash_args=[],
            disk_path=Path("/tmp/disk.qcow2"),
            disk_fmt="qcow2",
            disk_bus="virtio",
            disk_boot_idx=1,
            iso_path=None,
            cd_boot_idx=2,
            drv_path=None,
            nic_model="virtio",
            net_enabled=True,
            vga_model="virtio",
            audio_mode="browser",
            vnc_disp=10,
            mon_port=4444,
            ser_port=4445,
            tpm_sock=None,
            ephemeral=True,
        )
        self.assertIn("-snapshot", args)

    def test_qcow2_luks_detection_secret_file_and_qemu_args(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # 1. QCOW2 header detection: unencrypted (crypt_method=0) vs LUKS (crypt_method=2)
            plain_q = td_path / "plain.qcow2"
            plain_hdr = bytearray(72)
            plain_hdr[0:4] = b"QFI\xfb"
            struct.pack_into(">I", plain_hdr, 4, 3)  # version 3
            struct.pack_into(">I", plain_hdr, 32, 0)  # crypt_method = 0
            plain_q.write_bytes(bytes(plain_hdr))
            self.assertFalse(isovm.is_qcow2_encrypted(plain_q))

            luks_q = td_path / "luks.qcow2"
            luks_hdr = bytearray(plain_hdr)
            struct.pack_into(">I", luks_hdr, 32, 2)  # crypt_method = 2 (LUKS)
            luks_q.write_bytes(bytes(luks_hdr))
            self.assertTrue(isovm.is_qcow2_encrypted(luks_q))

            raw_img = td_path / "raw.img"
            raw_img.write_bytes(b"\x00" * 64)
            self.assertFalse(isovm.is_qcow2_encrypted(raw_img))

            # 2. .isodisk / .isosnap encrypted header detection helpers
            plain_iso = bytearray(48)
            plain_iso[0:8] = b"ISODISK\x00"
            self.assertFalse(isovm.is_isodisk_encrypted_bytes(bytes(plain_iso)))
            struct.pack_into("<I", plain_iso, 36, 1)
            self.assertTrue(isovm.is_isodisk_encrypted_bytes(bytes(plain_iso)))
            self.assertTrue(isovm.is_isosnap_encrypted_bytes(b"ISOENC\x00\x00rest"))
            self.assertFalse(isovm.is_isosnap_encrypted_bytes(b"ISOSNAP\x00rest"))

            # 3. Temporary secret file permissions (0600) and secure deletion
            sec_file = isovm.write_temp_secret_file("super-secret-pass", directory=td_path)
            self.assertTrue(sec_file.is_file())
            self.assertEqual(sec_file.read_bytes(), b"super-secret-pass")
            if os.name != "nt":
                self.assertEqual(sec_file.stat().st_mode & 0o777, 0o600)
            isovm.secure_delete_file(sec_file)
            self.assertFalse(sec_file.exists())

            # 4. QEMU args include -object secret,id=sec0,file=... and encrypt.key-secret=sec0
            fake_sec = td_path / "sec0.key"
            args = isovm.QemuX86Manager._compose_qemu_args(
                qemu_bin=Path("/usr/bin/qemu-system-x86_64"),
                effective_accel="kvm",
                attempt_ram_mb=2048,
                cpus=2,
                is_windows=False,
                firmware="uefi",
                use_secboot=False,
                fw_pflash_args=[],
                disk_path=luks_q,
                disk_fmt="qcow2",
                disk_bus="virtio",
                disk_boot_idx=1,
                iso_path=None,
                cd_boot_idx=2,
                drv_path=None,
                nic_model="virtio",
                net_enabled=True,
                vga_model="virtio",
                audio_mode="browser",
                vnc_disp=10,
                mon_port=4444,
                ser_port=4445,
                tpm_sock=None,
                luks_secret_file=fake_sec,
            )
            obj_idx = args.index("-object")
            self.assertEqual(args[obj_idx + 1], f"secret,id=sec0,file={fake_sec}")
            drive_idx = args.index("-drive")
            self.assertIn("encrypt.key-secret=sec0", args[drive_idx + 1])

            # 5. ensure_disk(..., encrypt=True) invokes qemu-img LUKS create and wipes temp secret file
            mgr = isovm.QemuX86Manager(td_path, encrypt=True, passphrase="luks-test-password")
            new_disk = td_path / "new-luks.qcow2"
            captured_cmds = []

            def _fake_qemu_img(cmd, **_kw):
                captured_cmds.append(list(cmd))
                # Verify secret file exists during qemu-img invocation
                obj_arg = cmd[cmd.index("--object") + 1]
                sec_p = Path(obj_arg.split("file=", 1)[1])
                self.assertTrue(sec_p.is_file())
                self.assertEqual(sec_p.read_bytes(), b"luks-test-password")
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=_fake_qemu_img):
                fmt = mgr.ensure_disk(new_disk, 16, Path("/usr/bin/qemu-img"))
            self.assertEqual(fmt, "qcow2")
            self.assertEqual(len(captured_cmds), 1)
            cmd = captured_cmds[0]
            self.assertIn("encrypt.format=luks,encrypt.key-secret=sec0", cmd)
            # Temp secret file must be securely deleted after ensure_disk returns
            sec_p_after = Path(cmd[cmd.index("--object") + 1].split("file=", 1)[1])
            self.assertFalse(sec_p_after.exists())

            # 6. CLI flags parsing & resolve_passphrase (env + file)
            pass_file = td_path / "pass.txt"
            pass_file.write_text("file-secret-123\n", encoding="utf-8")
            parser = isovm.build_parser()
            parsed = parser.parse_args([
                "run", "--ephemeral", "--encrypt", "--tls",
                "--passphrase-file", str(pass_file),
            ])
            self.assertTrue(parsed.ephemeral)
            self.assertTrue(parsed.encrypt)
            self.assertTrue(parsed.tls)
            self.assertEqual(isovm.resolve_passphrase(parsed, required=True), "file-secret-123")

            with mock.patch.dict(os.environ, {"ISOVM_TEST_PASS": "env-secret-456"}):
                parsed_env = parser.parse_args(["run", "--passphrase-env", "ISOVM_TEST_PASS"])
                self.assertEqual(isovm.resolve_passphrase(parsed_env, required=True), "env-secret-456")

    def test_tls_https_and_wss_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            data_dir = td_path / "data"
            # 1. Auto-generate self-signed cert/key with openssl and verify reuse + 0600 permissions
            cert_path, key_path = isovm.ensure_local_tls_cert(data_dir)
            self.assertTrue(cert_path.is_file())
            self.assertTrue(key_path.is_file())
            if os.name != "nt":
                self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
            cert_bytes_1 = cert_path.read_bytes()
            cert_path_2, key_path_2 = isovm.ensure_local_tls_cert(data_dir)
            self.assertEqual((cert_path_2, key_path_2), (cert_path, key_path))
            self.assertEqual(cert_path_2.read_bytes(), cert_bytes_1)

            tls_ctx = isovm.create_tls_context(cert_path, key_path)
            self.assertEqual(tls_ctx.minimum_version, ssl.TLSVersion.TLSv1_2)

            with _TestWebServer(td_path, tls_context=tls_ctx) as srv:
                token = srv.state.api_token
                # 2. HTTPS GET / sets Secure cookie attribute
                st, hdrs, body = srv.request("GET", "/")
                self.assertEqual(st, 200)
                set_cookie = hdrs.get("Set-Cookie", "")
                self.assertIn(f"isovm_token={token}", set_cookie)
                self.assertIn("HttpOnly", set_cookie)
                self.assertIn("SameSite=Strict", set_cookie)
                self.assertIn("Secure", set_cookie)
                self.assertIn(f'window.__ISOVM_API_TOKEN__ = "{token}"'.encode("utf-8"), body)

                # 3. HTTPS Origin validation accepts https://127.0.0.1:<port> & https://localhost:<port>, rejects http:// and foreign
                for good_origin in (f"https://127.0.0.1:{srv.port}", f"https://localhost:{srv.port}"):
                    st, _, raw = srv.request(
                        "GET", "/api/status", headers={"Origin": good_origin}, auth=True
                    )
                    self.assertEqual(st, 200, f"Expected 200 for Origin={good_origin}")
                    status_json = json.loads(raw)
                    self.assertTrue(status_json["ok"])
                    self.assertTrue(status_json["tls"])

                for bad_origin in (f"http://127.0.0.1:{srv.port}", "https://evil.example"):
                    st, _, _ = srv.request(
                        "GET", "/api/status", headers={"Origin": bad_origin}, auth=True
                    )
                    self.assertEqual(st, 403, f"Expected 403 for Origin={bad_origin}")

                # 4. WSS WebSocket upgrade + pipelined Ping/Pong over TLS
                ws_key = base64.b64encode(b"wss-test-key-012").decode("ascii")
                client_ctx = ssl._create_unverified_context()
                raw_sock = socket.create_connection(("127.0.0.1", srv.port), timeout=5)
                tls_sock = client_ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1")
                try:
                    ping_frame = _ws_make_client_frame(0x9, b"HELLO-WSS")
                    close_frame = _ws_make_client_frame(0x8, b"")
                    req = (
                        f"GET /api/emu/stream?token={token} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{srv.port}\r\n"
                        f"Origin: https://127.0.0.1:{srv.port}\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        "Sec-WebSocket-Protocol: binary\r\n"
                        "Sec-WebSocket-Version: 13\r\n\r\n"
                    ).encode("ascii") + ping_frame + close_frame
                    tls_sock.sendall(req)

                    received = bytearray()
                    tls_sock.settimeout(2.5)
                    while True:
                        try:
                            chunk = tls_sock.recv(4096)
                            if not chunk:
                                break
                            received.extend(chunk)
                            if b"HELLO-WSS" in received:
                                break
                        except socket.timeout:
                            break
                    hdr_end = received.find(b"\r\n\r\n")
                    self.assertGreater(hdr_end, 0)
                    hdr_text = received[:hdr_end].decode("ascii", errors="replace")
                    self.assertIn("101 Switching Protocols", hdr_text)
                    self.assertIn("Sec-WebSocket-Protocol: binary", hdr_text)
                    ws_bytes = bytes(received[hdr_end + 4 :])
                    self.assertIn(b"\x8a\x09HELLO-WSS", ws_bytes)
                finally:
                    tls_sock.close()


if __name__ == "__main__":
    unittest.main()
