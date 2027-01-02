//! Pure-Rust RFB 3.8 (VNC) client for embedding a local loopback QEMU guest display inside
//! Hypermachine's native `vm-ui` (`winit` + `softbuffer`) window.
//!
//! Supports:
//! - Zero external crate dependencies (`std::net::TcpStream` only)
//! - 32-bit little-endian `0x00RRGGBB` pixel format matching `vm_ui::Framebuffer` directly
//! - `Raw` (0), `CopyRect` (1), `DesktopSize` (-223), and `QEMU Extended Key Event` (-258)
//! - Full Linux evdev (`KEY_*`) -> X11 KeySym + XT/QEMU scancode mapping (layout-independent)
//! - Absolute pointer positioning, mouse buttons, and scroll wheel events

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Maximum framebuffer dimension accepted from a local VNC server (guards against malformed frames).
const MAX_VNC_DIM: u32 = 8192;

/// Linux evdev button codes matching `vm-devices` / `isovm-cli`.
const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;

struct SharedFramebuffer {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    dirty: bool,
}

struct InputState {
    writer: Option<TcpStream>,
    extended_keys: bool,
    button_mask: u8,
    pointer_x: u16,
    pointer_y: u16,
    fb_width: u32,
    fb_height: u32,
}

/// Active loopback VNC client streaming framebuffer updates from a local QEMU instance
/// and forwarding host keyboard/pointer input back to QEMU.
pub struct VncClient {
    stop: Arc<AtomicBool>,
    fb: Arc<Mutex<SharedFramebuffer>>,
    input: Arc<Mutex<InputState>>,
    thread: Option<JoinHandle<()>>,
}

impl VncClient {
    /// Spawns a background thread that connects to a local loopback VNC server at `127.0.0.1:<port>`
    /// (retrying briefly while QEMU starts up) and streams framebuffer updates.
    pub fn connect_loopback(port: u16) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let fb = Arc::new(Mutex::new(SharedFramebuffer {
            width: 0,
            height: 0,
            pixels: Vec::new(),
            dirty: false,
        }));
        let input = Arc::new(Mutex::new(InputState {
            writer: None,
            extended_keys: false,
            button_mask: 0,
            pointer_x: 0,
            pointer_y: 0,
            fb_width: 1024,
            fb_height: 768,
        }));

        let stop_bg = Arc::clone(&stop);
        let fb_bg = Arc::clone(&fb);
        let input_bg = Arc::clone(&input);

        let handle = thread::Builder::new()
            .name(format!("isovm-vnc-{port}"))
            .spawn(move || {
                run_vnc_loop(port, stop_bg, fb_bg, input_bg);
            })
            .ok();

        Self {
            stop,
            fb,
            input,
            thread: handle,
        }
    }

    /// Returns `(width, height, pixels)` in `0x00RRGGBB` format when a new frame has arrived.
    pub fn take_latest_framebuffer(&self) -> Option<(u32, u32, Vec<u32>)> {
        let mut guard = self.fb.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.dirty || guard.width == 0 || guard.height == 0 {
            return None;
        }
        guard.dirty = false;
        Some((guard.width, guard.height, guard.pixels.clone()))
    }

    /// Sends a keyboard press or release using a Linux evdev `KEY_*` scancode.
    pub fn send_key(&self, linux_code: u16, pressed: bool) {
        let (keysym, xt_code) = linux_evdev_to_vnc(linux_code);
        if keysym == 0 && xt_code == 0 {
            return;
        }
        let mut guard = self.input.lock().unwrap_or_else(|e| e.into_inner());
        let use_ext = guard.extended_keys && xt_code != 0;
        if let Some(stream) = guard.writer.as_mut() {
            let res = if use_ext {
                // QEMU Extended Key Event (RFC 6143 / QEMU extension):
                // [u8: 255, u8: 0, u16 BE: down_flag, u32 BE: keysym, u32 BE: xt_keycode]
                let mut pkt = [0u8; 12];
                pkt[0] = 255;
                pkt[1] = 0;
                let down: u16 = if pressed { 1 } else { 0 };
                pkt[2..4].copy_from_slice(&down.to_be_bytes());
                pkt[4..8].copy_from_slice(&keysym.to_be_bytes());
                pkt[8..12].copy_from_slice(&xt_code.to_be_bytes());
                stream.write_all(&pkt)
            } else if keysym != 0 {
                // Standard RFB KeyEvent: [u8: 4, u8: down, u16: pad, u32 BE: keysym]
                let mut pkt = [0u8; 8];
                pkt[0] = 4;
                pkt[1] = if pressed { 1 } else { 0 };
                pkt[4..8].copy_from_slice(&keysym.to_be_bytes());
                stream.write_all(&pkt)
            } else {
                Ok(())
            };
            if res.is_err() {
                guard.writer = None;
            }
        }
    }

    /// Sends an absolute pointer move scaled from `[0, max_x] x [0, max_y]` to framebuffer space.
    pub fn send_mouse_abs(&self, x: u32, y: u32, max_x: u32, max_y: u32) {
        let mut guard = self.input.lock().unwrap_or_else(|e| e.into_inner());
        let fb_w = guard.fb_width.max(1);
        let fb_h = guard.fb_height.max(1);
        let px = if max_x > 0 {
            ((u64::from(x) * u64::from(fb_w.saturating_sub(1))) / u64::from(max_x))
                .min(u64::from(u16::MAX)) as u16
        } else {
            x.min(u32::from(u16::MAX)) as u16
        };
        let py = if max_y > 0 {
            ((u64::from(y) * u64::from(fb_h.saturating_sub(1))) / u64::from(max_y))
                .min(u64::from(u16::MAX)) as u16
        } else {
            y.min(u32::from(u16::MAX)) as u16
        };
        guard.pointer_x = px;
        guard.pointer_y = py;
        let mask = guard.button_mask;
        send_pointer_event(&mut guard, mask, px, py);
    }

    /// Sends a mouse button press or release (`BTN_LEFT`, `BTN_RIGHT`, or `BTN_MIDDLE`).
    pub fn send_mouse_button(&self, linux_btn_code: u16, pressed: bool) {
        let bit: u8 = match linux_btn_code {
            BTN_LEFT => 0x01,
            BTN_MIDDLE => 0x02,
            BTN_RIGHT => 0x04,
            _ => return,
        };
        let mut guard = self.input.lock().unwrap_or_else(|e| e.into_inner());
        if pressed {
            guard.button_mask |= bit;
        } else {
            guard.button_mask &= !bit;
        }
        let mask = guard.button_mask;
        let px = guard.pointer_x;
        let py = guard.pointer_y;
        send_pointer_event(&mut guard, mask, px, py);
    }

    /// Sends a vertical scroll wheel step (`delta > 0` scrolls up, `delta < 0` scrolls down).
    pub fn send_mouse_wheel(&self, delta: i32) {
        if delta == 0 {
            return;
        }
        let wheel_bit: u8 = if delta > 0 { 0x08 } else { 0x10 };
        let steps = delta.unsigned_abs().min(8);
        let mut guard = self.input.lock().unwrap_or_else(|e| e.into_inner());
        let base_mask = guard.button_mask;
        let px = guard.pointer_x;
        let py = guard.pointer_y;
        for _ in 0..steps {
            send_pointer_event(&mut guard, base_mask | wheel_bit, px, py);
            send_pointer_event(&mut guard, base_mask, px, py);
        }
    }

    /// Stops the background VNC thread and closes the TCP connection.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let mut guard = self.input.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(stream) = guard.writer.take() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for VncClient {
    fn drop(&mut self) {
        self.stop();
    }
}

fn send_pointer_event(guard: &mut InputState, button_mask: u8, x: u16, y: u16) {
    if let Some(stream) = guard.writer.as_mut() {
        // RFB PointerEvent: [u8: 5, u8: button_mask, u16 BE: x, u16 BE: y]
        let mut pkt = [0u8; 6];
        pkt[0] = 5;
        pkt[1] = button_mask;
        pkt[2..4].copy_from_slice(&x.to_be_bytes());
        pkt[4..6].copy_from_slice(&y.to_be_bytes());
        if stream.write_all(&pkt).is_err() {
            guard.writer = None;
        }
    }
}

fn run_vnc_loop(
    port: u16,
    stop: Arc<AtomicBool>,
    fb: Arc<Mutex<SharedFramebuffer>>,
    input: Arc<Mutex<InputState>>,
) {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();

    // Retry connecting while QEMU initializes its VNC listener.
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut stream = loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => break s,
            Err(_) => {
                if Instant::now() >= deadline {
                    return;
                }
                thread::sleep(Duration::from_millis(40));
            }
        }
    };

    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let (mut width, mut height) = match rfb_handshake(&mut stream, &stop) {
        Ok(dims) => dims,
        Err(_) => return,
    };

    if width == 0 || height == 0 || width > MAX_VNC_DIM || height > MAX_VNC_DIM {
        return;
    }

    if send_set_pixel_format_0rgb(&mut stream).is_err() {
        return;
    }
    if send_set_encodings(&mut stream).is_err() {
        return;
    }

    let mut local_pixels = vec![0u32; (width as usize).saturating_mul(height as usize)];
    {
        let mut guard = fb.lock().unwrap_or_else(|e| e.into_inner());
        guard.width = width;
        guard.height = height;
        guard.pixels = local_pixels.clone();
    }
    {
        let mut guard = input.lock().unwrap_or_else(|e| e.into_inner());
        guard.fb_width = width;
        guard.fb_height = height;
        guard.writer = stream.try_clone().ok();
    }

    if send_fb_update_request(&mut stream, false, 0, 0, width as u16, height as u16).is_err() {
        return;
    }

    let mut raw_scratch: Vec<u8> = Vec::new();
    let mut copy_scratch: Vec<u32> = Vec::new();
    let mut last_req = Instant::now();

    while !stop.load(Ordering::Acquire) {
        let mut msg_type = [0u8; 1];
        match stream.read_exact(&mut msg_type) {
            Ok(()) => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if last_req.elapsed() >= Duration::from_millis(500) {
                    if send_fb_update_request(&mut stream, true, 0, 0, width as u16, height as u16)
                        .is_err()
                    {
                        break;
                    }
                    last_req = Instant::now();
                }
                continue;
            }
            Err(_) => break,
        }

        match msg_type[0] {
            0 => {
                // FramebufferUpdate
                let mut hdr = [0u8; 3];
                if read_exact_retry(&mut stream, &mut hdr, &stop).is_err() {
                    break;
                }
                let num_rects = u16::from_be_bytes([hdr[1], hdr[2]]);
                let mut resized = false;
                let mut updated = false;

                for _ in 0..num_rects {
                    let mut rhdr = [0u8; 12];
                    if read_exact_retry(&mut stream, &mut rhdr, &stop).is_err() {
                        return;
                    }
                    let rx = u16::from_be_bytes([rhdr[0], rhdr[1]]) as u32;
                    let ry = u16::from_be_bytes([rhdr[2], rhdr[3]]) as u32;
                    let rw = u16::from_be_bytes([rhdr[4], rhdr[5]]) as u32;
                    let rh = u16::from_be_bytes([rhdr[6], rhdr[7]]) as u32;
                    let encoding = i32::from_be_bytes([rhdr[8], rhdr[9], rhdr[10], rhdr[11]]);

                    match encoding {
                        0 => {
                            // Raw 32-bit BGRA/BGRX (little-endian 0x00RRGGBB)
                            let byte_len = (rw as usize)
                                .saturating_mul(rh as usize)
                                .saturating_mul(4);
                            if raw_scratch.len() < byte_len {
                                raw_scratch.resize(byte_len, 0);
                            }
                            if read_exact_retry(&mut stream, &mut raw_scratch[..byte_len], &stop)
                                .is_err()
                            {
                                return;
                            }
                            blit_raw_rect(
                                &mut local_pixels,
                                width,
                                height,
                                rx,
                                ry,
                                rw,
                                rh,
                                &raw_scratch[..byte_len],
                            );
                            updated = true;
                        }
                        1 => {
                            // CopyRect
                            let mut src = [0u8; 4];
                            if read_exact_retry(&mut stream, &mut src, &stop).is_err() {
                                return;
                            }
                            let sx = u16::from_be_bytes([src[0], src[1]]) as u32;
                            let sy = u16::from_be_bytes([src[2], src[3]]) as u32;
                            copy_rect(
                                &mut local_pixels,
                                &mut copy_scratch,
                                width,
                                height,
                                sx,
                                sy,
                                rx,
                                ry,
                                rw,
                                rh,
                            );
                            updated = true;
                        }
                        -223 => {
                            // DesktopSize pseudo-encoding
                            if rw > 0 && rh > 0 && rw <= MAX_VNC_DIM && rh <= MAX_VNC_DIM {
                                width = rw;
                                height = rh;
                                local_pixels.clear();
                                local_pixels
                                    .resize((width as usize).saturating_mul(height as usize), 0);
                                {
                                    let mut guard =
                                        input.lock().unwrap_or_else(|e| e.into_inner());
                                    guard.fb_width = width;
                                    guard.fb_height = height;
                                }
                                resized = true;
                                updated = true;
                            }
                        }
                        -258 => {
                            // QEMU Extended Key Event pseudo-encoding acknowledgement
                            let mut guard = input.lock().unwrap_or_else(|e| e.into_inner());
                            guard.extended_keys = true;
                        }
                        _ => {
                            // Unsupported encoding — bail out cleanly instead of desynchronizing.
                            return;
                        }
                    }
                }

                if updated {
                    let mut guard = fb.lock().unwrap_or_else(|e| e.into_inner());
                    guard.width = width;
                    guard.height = height;
                    if guard.pixels.len() != local_pixels.len() {
                        guard.pixels.resize(local_pixels.len(), 0);
                    }
                    guard.pixels.copy_from_slice(&local_pixels);
                    guard.dirty = true;
                }

                if send_fb_update_request(
                    &mut stream,
                    !resized,
                    0,
                    0,
                    width as u16,
                    height as u16,
                )
                .is_err()
                {
                    break;
                }
                last_req = Instant::now();
            }
            1 => {
                // SetColourMapEntries: 1 pad + first(u16) + count(u16) + count*6 bytes
                let mut hdr = [0u8; 5];
                if read_exact_retry(&mut stream, &mut hdr, &stop).is_err() {
                    break;
                }
                let count = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut skip = vec![0u8; count * 6];
                if read_exact_retry(&mut stream, &mut skip, &stop).is_err() {
                    break;
                }
            }
            2 => {
                // Bell: no payload
            }
            3 => {
                // ServerCutText: 3 pad + len(u32) + text
                let mut hdr = [0u8; 7];
                if read_exact_retry(&mut stream, &mut hdr, &stop).is_err() {
                    break;
                }
                let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
                if len > 4 * 1024 * 1024 {
                    break;
                }
                let mut skip = vec![0u8; len];
                if read_exact_retry(&mut stream, &mut skip, &stop).is_err() {
                    break;
                }
            }
            _ => break,
        }
    }

    let mut guard = input.lock().unwrap_or_else(|e| e.into_inner());
    guard.writer = None;
}

fn read_exact_retry(stream: &mut TcpStream, mut buf: &mut [u8], stop: &AtomicBool) -> io::Result<()> {
    while !buf.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "stopped"));
        }
        match stream.read(buf) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof")),
            Ok(n) => {
                let tmp = buf;
                buf = &mut tmp[n..];
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn rfb_handshake(stream: &mut TcpStream, stop: &AtomicBool) -> io::Result<(u32, u32)> {
    let mut ver = [0u8; 12];
    read_exact_retry(stream, &mut ver, stop)?;
    if !ver.starts_with(b"RFB ") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid RFB server greeting",
        ));
    }

    // Negotiate RFB 3.8 (or 3.3 if server is older).
    let use_38 = &ver[4..11] >= b"003.008";
    if use_38 {
        stream.write_all(b"RFB 003.008\n")?;
    } else {
        stream.write_all(b"RFB 003.003\n")?;
    }

    if use_38 {
        let mut n_types = [0u8; 1];
        read_exact_retry(stream, &mut n_types, stop)?;
        if n_types[0] == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VNC server offered no security types",
            ));
        }
        let mut types = vec![0u8; n_types[0] as usize];
        read_exact_retry(stream, &mut types, stop)?;
        if !types.contains(&1) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VNC server requires unsupported authentication",
            ));
        }
        // Select security type 1 (None)
        stream.write_all(&[1u8])?;
        let mut sec_res = [0u8; 4];
        read_exact_retry(stream, &mut sec_res, stop)?;
        if u32::from_be_bytes(sec_res) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VNC security handshake rejected",
            ));
        }
    } else {
        let mut sec_type = [0u8; 4];
        read_exact_retry(stream, &mut sec_type, stop)?;
        if u32::from_be_bytes(sec_type) != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "RFB 3.3 server did not select SecurityType::None",
            ));
        }
    }

    // ClientInit: shared-flag = 1
    stream.write_all(&[1u8])?;

    // ServerInit: width(2) + height(2) + pixel_format(16) + name_len(4)
    let mut init_hdr = [0u8; 24];
    read_exact_retry(stream, &mut init_hdr, stop)?;
    let width = u16::from_be_bytes([init_hdr[0], init_hdr[1]]) as u32;
    let height = u16::from_be_bytes([init_hdr[2], init_hdr[3]]) as u32;
    let name_len = u32::from_be_bytes([init_hdr[20], init_hdr[21], init_hdr[22], init_hdr[23]])
        as usize;
    if name_len > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VNC desktop name too long",
        ));
    }
    let mut name_buf = vec![0u8; name_len];
    read_exact_retry(stream, &mut name_buf, stop)?;

    Ok((width, height))
}

fn send_set_pixel_format_0rgb(stream: &mut TcpStream) -> io::Result<()> {
    let mut pkt = [0u8; 20];
    pkt[0] = 0; // SetPixelFormat
    pkt[4] = 32; // bits-per-pixel
    pkt[5] = 24; // depth
    pkt[6] = 0; // big-endian-flag = false (little-endian: [B, G, R, X])
    pkt[7] = 1; // true-colour-flag = true
    pkt[8..10].copy_from_slice(&255u16.to_be_bytes()); // red-max
    pkt[10..12].copy_from_slice(&255u16.to_be_bytes()); // green-max
    pkt[12..14].copy_from_slice(&255u16.to_be_bytes()); // blue-max
    pkt[14] = 16; // red-shift
    pkt[15] = 8; // green-shift
    pkt[16] = 0; // blue-shift
    stream.write_all(&pkt)
}

fn send_set_encodings(stream: &mut TcpStream) -> io::Result<()> {
    let encodings: [i32; 4] = [
        0,    // Raw
        1,    // CopyRect
        -223, // DesktopSize pseudo-encoding
        -258, // QEMU Extended Key Event pseudo-encoding
    ];
    let mut pkt = Vec::with_capacity(4 + encodings.len() * 4);
    pkt.push(2); // SetEncodings
    pkt.push(0); // padding
    pkt.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
    for enc in encodings {
        pkt.extend_from_slice(&enc.to_be_bytes());
    }
    stream.write_all(&pkt)
}

fn send_fb_update_request(
    stream: &mut TcpStream,
    incremental: bool,
    x: u16,
    y: u16,
    w: u16,
    h: u16,
) -> io::Result<()> {
    let mut pkt = [0u8; 10];
    pkt[0] = 3; // FramebufferUpdateRequest
    pkt[1] = if incremental { 1 } else { 0 };
    pkt[2..4].copy_from_slice(&x.to_be_bytes());
    pkt[4..6].copy_from_slice(&y.to_be_bytes());
    pkt[6..8].copy_from_slice(&w.to_be_bytes());
    pkt[8..10].copy_from_slice(&h.to_be_bytes());
    stream.write_all(&pkt)
}

#[allow(clippy::too_many_arguments)]
fn blit_raw_rect(
    dst: &mut [u32],
    fb_w: u32,
    fb_h: u32,
    rx: u32,
    ry: u32,
    rw: u32,
    rh: u32,
    raw_bytes: &[u8],
) {
    let w = fb_w as usize;
    let h = fb_h as usize;
    let rect_w = rw as usize;
    let rect_h = rh as usize;
    let start_x = rx as usize;
    let start_y = ry as usize;
    if start_x >= w || start_y >= h {
        return;
    }

    for row in 0..rect_h {
        let dy = start_y + row;
        if dy >= h {
            break;
        }
        let src_row_off = row * rect_w * 4;
        let dst_row_off = dy * w + start_x;
        let copy_cols = rect_w.min(w.saturating_sub(start_x));
        for col in 0..copy_cols {
            let off = src_row_off + col * 4;
            let b = raw_bytes[off] as u32;
            let g = raw_bytes[off + 1] as u32;
            let r = raw_bytes[off + 2] as u32;
            dst[dst_row_off + col] = (r << 16) | (g << 8) | b;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_rect(
    buf: &mut [u32],
    scratch: &mut Vec<u32>,
    fb_w: u32,
    fb_h: u32,
    sx: u32,
    sy: u32,
    dx: u32,
    dy: u32,
    rw: u32,
    rh: u32,
) {
    let w = fb_w as usize;
    let h = fb_h as usize;
    let rect_w = rw as usize;
    let rect_h = rh as usize;
    if (sx as usize) >= w || (dx as usize) >= w || (sy as usize) >= h || (dy as usize) >= h {
        return;
    }
    let needed = rect_w.saturating_mul(rect_h);
    scratch.clear();
    scratch.resize(needed, 0);

    for row in 0..rect_h {
        let src_y = sy as usize + row;
        if src_y >= h {
            break;
        }
        let cols = rect_w.min(w.saturating_sub(sx as usize));
        let src_off = src_y * w + sx as usize;
        scratch[row * rect_w..row * rect_w + cols].copy_from_slice(&buf[src_off..src_off + cols]);
    }

    for row in 0..rect_h {
        let dst_y = dy as usize + row;
        if dst_y >= h {
            break;
        }
        let cols = rect_w.min(w.saturating_sub(dx as usize));
        let dst_off = dst_y * w + dx as usize;
        buf[dst_off..dst_off + cols].copy_from_slice(&scratch[row * rect_w..row * rect_w + cols]);
    }
}

/// Maps a Linux evdev `KEY_*` scancode to `(x11_keysym, qemu_xt_keycode)`.
///
/// The XT keycode follows QEMU's RFB Extended Key Event convention: single-byte Set 1 scancodes
/// (`0x01..=0x7F`), or `0x80 | low_byte` for `0xE0`-prefixed extended keys (e.g. arrows, Home,
/// Right Ctrl, Super).
pub fn linux_evdev_to_vnc(linux_code: u16) -> (u32, u32) {
    match linux_code {
        1 => (0xff1b, 0x01),   // KEY_ESC
        2 => (b'1' as u32, 0x02),
        3 => (b'2' as u32, 0x03),
        4 => (b'3' as u32, 0x04),
        5 => (b'4' as u32, 0x05),
        6 => (b'5' as u32, 0x06),
        7 => (b'6' as u32, 0x07),
        8 => (b'7' as u32, 0x08),
        9 => (b'8' as u32, 0x09),
        10 => (b'9' as u32, 0x0a),
        11 => (b'0' as u32, 0x0b),
        12 => (b'-' as u32, 0x0c),
        13 => (b'=' as u32, 0x0d),
        14 => (0xff08, 0x0e),  // KEY_BACKSPACE
        15 => (0xff09, 0x0f),  // KEY_TAB
        16 => (b'q' as u32, 0x10),
        17 => (b'w' as u32, 0x11),
        18 => (b'e' as u32, 0x12),
        19 => (b'r' as u32, 0x13),
        20 => (b't' as u32, 0x14),
        21 => (b'y' as u32, 0x15),
        22 => (b'u' as u32, 0x16),
        23 => (b'i' as u32, 0x17),
        24 => (b'o' as u32, 0x18),
        25 => (b'p' as u32, 0x19),
        26 => (b'[' as u32, 0x1a),
        27 => (b']' as u32, 0x1b),
        28 => (0xff0d, 0x1c),  // KEY_ENTER
        29 => (0xffe3, 0x1d),  // KEY_LEFTCTRL
        30 => (b'a' as u32, 0x1e),
        31 => (b's' as u32, 0x1f),
        32 => (b'd' as u32, 0x20),
        33 => (b'f' as u32, 0x21),
        34 => (b'g' as u32, 0x22),
        35 => (b'h' as u32, 0x23),
        36 => (b'j' as u32, 0x24),
        37 => (b'k' as u32, 0x25),
        38 => (b'l' as u32, 0x26),
        39 => (b';' as u32, 0x27),
        40 => (b'\'' as u32, 0x28),
        41 => (b'`' as u32, 0x29),
        42 => (0xffe1, 0x2a),  // KEY_LEFTSHIFT
        43 => (b'\\' as u32, 0x2b),
        44 => (b'z' as u32, 0x2c),
        45 => (b'x' as u32, 0x2d),
        46 => (b'c' as u32, 0x2e),
        47 => (b'v' as u32, 0x2f),
        48 => (b'b' as u32, 0x30),
        49 => (b'n' as u32, 0x31),
        50 => (b'm' as u32, 0x32),
        51 => (b',' as u32, 0x33),
        52 => (b'.' as u32, 0x34),
        53 => (b'/' as u32, 0x35),
        54 => (0xffe2, 0x36),  // KEY_RIGHTSHIFT
        55 => (0xffaa, 0x37),  // KEY_KPASTERISK
        56 => (0xffe9, 0x38),  // KEY_LEFTALT
        57 => (b' ' as u32, 0x39),
        58 => (0xffe5, 0x3a),  // KEY_CAPSLOCK
        59 => (0xffbe, 0x3b),  // KEY_F1
        60 => (0xffbf, 0x3c),  // KEY_F2
        61 => (0xffc0, 0x3d),  // KEY_F3
        62 => (0xffc1, 0x3e),  // KEY_F4
        63 => (0xffc2, 0x3f),  // KEY_F5
        64 => (0xffc3, 0x40),  // KEY_F6
        65 => (0xffc4, 0x41),  // KEY_F7
        66 => (0xffc5, 0x42),  // KEY_F8
        67 => (0xffc6, 0x43),  // KEY_F9
        68 => (0xffc7, 0x44),  // KEY_F10
        69 => (0xff7f, 0x45),  // KEY_NUMLOCK
        70 => (0xff14, 0x46),  // KEY_SCROLLLOCK
        71 => (0xffb7, 0x47),  // KEY_KP7
        72 => (0xffb8, 0x48),  // KEY_KP8
        73 => (0xffb9, 0x49),  // KEY_KP9
        74 => (0xffad, 0x4a),  // KEY_KPMINUS
        75 => (0xffb4, 0x4b),  // KEY_KP4
        76 => (0xffb5, 0x4c),  // KEY_KP5
        77 => (0xffb6, 0x4d),  // KEY_KP6
        78 => (0xffab, 0x4e),  // KEY_KPPLUS
        79 => (0xffb1, 0x4f),  // KEY_KP1
        80 => (0xffb2, 0x50),  // KEY_KP2
        81 => (0xffb3, 0x51),  // KEY_KP3
        82 => (0xffb0, 0x52),  // KEY_KP0
        83 => (0xffae, 0x53),  // KEY_KPDOT
        86 => (b'<' as u32, 0x56), // KEY_102ND (ISO < > | key on European/Finnish keyboards)
        87 => (0xffc8, 0x57),  // KEY_F11
        88 => (0xffc9, 0x58),  // KEY_F12
        96 => (0xff8d, 0x9c),  // KEY_KPENTER (0xE0 0x1C -> 0x9C)
        97 => (0xffe4, 0x9d),  // KEY_RIGHTCTRL (0xE0 0x1D -> 0x9D)
        98 => (0xffaf, 0xb5),  // KEY_KPSLASH (0xE0 0x35 -> 0xB5)
        99 => (0xff61, 0xb7),  // KEY_SYSRQ / PrintScreen
        100 => (0xffea, 0xb8), // KEY_RIGHTALT / AltGr (0xE0 0x38 -> 0xB8)
        102 => (0xff50, 0xc7), // KEY_HOME (0xE0 0x47 -> 0xC7)
        103 => (0xff52, 0xc8), // KEY_UP (0xE0 0x48 -> 0xC8)
        104 => (0xff55, 0xc9), // KEY_PAGEUP (0xE0 0x49 -> 0xC9)
        105 => (0xff51, 0xcb), // KEY_LEFT (0xE0 0x4B -> 0xCB)
        106 => (0xff53, 0xcd), // KEY_RIGHT (0xE0 0x4D -> 0xCD)
        107 => (0xff57, 0xcf), // KEY_END (0xE0 0x4F -> 0xCF)
        108 => (0xff54, 0xd0), // KEY_DOWN (0xE0 0x50 -> 0xD0)
        109 => (0xff56, 0xd1), // KEY_PAGEDOWN (0xE0 0x51 -> 0xD1)
        110 => (0xff63, 0xd2), // KEY_INSERT (0xE0 0x52 -> 0xD2)
        111 => (0xffff, 0xd3), // KEY_DELETE (0xE0 0x53 -> 0xD3)
        117 => (0xffbd, 0x59), // KEY_KPEQUAL
        119 => (0xff13, 0xc6), // KEY_PAUSE
        121 => (0xffac, 0x7e), // KEY_KPCOMMA
        125 => (0xffeb, 0xdb), // KEY_LEFTMETA (Super Left)
        126 => (0xffec, 0xdc), // KEY_RIGHTMETA (Super Right)
        127 => (0xff67, 0xdd), // KEY_COMPOSE / Menu
        _ => (0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn maps_ascii_iso_and_extended_keys() {
        assert_eq!(linux_evdev_to_vnc(1), (0xff1b, 0x01));
        assert_eq!(linux_evdev_to_vnc(30), (b'a' as u32, 0x1e));
        assert_eq!(linux_evdev_to_vnc(86), (b'<' as u32, 0x56));
        assert_eq!(linux_evdev_to_vnc(100), (0xffea, 0xb8));
        assert_eq!(linux_evdev_to_vnc(103), (0xff52, 0xc8));
        assert_eq!(linux_evdev_to_vnc(125), (0xffeb, 0xdb));
    }

    #[test]
    fn vnc_client_receives_raw_frame_and_sends_extended_key_and_pointer() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(b"RFB 003.008\n").unwrap();

            let mut client_ver = [0u8; 12];
            s.read_exact(&mut client_ver).unwrap();
            assert_eq!(&client_ver, b"RFB 003.008\n");

            // Offer security type 1 (None)
            s.write_all(&[1, 1]).unwrap();
            let mut chosen = [0u8; 1];
            s.read_exact(&mut chosen).unwrap();
            assert_eq!(chosen[0], 1);
            s.write_all(&0u32.to_be_bytes()).unwrap();

            // ClientInit
            let mut shared = [0u8; 1];
            s.read_exact(&mut shared).unwrap();
            assert_eq!(shared[0], 1);

            // ServerInit: 2x2 desktop named "VM"
            let mut init = vec![0u8; 26];
            init[0..2].copy_from_slice(&2u16.to_be_bytes());
            init[2..4].copy_from_slice(&2u16.to_be_bytes());
            init[20..24].copy_from_slice(&2u32.to_be_bytes());
            init[24..26].copy_from_slice(b"VM");
            s.write_all(&init).unwrap();

            // Read SetPixelFormat (20 bytes) + SetEncodings (20 bytes) + FBUpdateReq (10 bytes)
            let mut setup = [0u8; 50];
            s.read_exact(&mut setup).unwrap();
            assert_eq!(setup[0], 0);
            assert_eq!(setup[20], 2);
            assert_eq!(setup[40], 3);

            // Send FramebufferUpdate with 2 rects: QEMU Extended Key ack + 2x2 Raw pixels
            let mut fbu = Vec::new();
            fbu.extend_from_slice(&[0, 0, 0, 2]);
            // Rect 1: -258 ack
            fbu.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            fbu.extend_from_slice(&(-258i32).to_be_bytes());
            // Rect 2: 2x2 Raw (red, green, blue, white in little-endian BGRA)
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&0u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&2u16.to_be_bytes());
            fbu.extend_from_slice(&0i32.to_be_bytes());
            fbu.extend_from_slice(&[
                0x00, 0x00, 0xff, 0x00, // 0x00FF0000 (red)
                0x00, 0xff, 0x00, 0x00, // 0x0000FF00 (green)
                0xff, 0x00, 0x00, 0x00, // 0x000000FF (blue)
                0xff, 0xff, 0xff, 0x00, // 0x00FFFFFF (white)
            ]);
            s.write_all(&fbu).unwrap();

            // Read incremental update request (10 bytes)
            let mut req2 = [0u8; 10];
            s.read_exact(&mut req2).unwrap();
            assert_eq!(req2[0], 3);
            assert_eq!(req2[1], 1);

            // Read Extended KeyEvent (12 bytes) + PointerEvent (6 bytes)
            let mut key_pkt = [0u8; 12];
            s.read_exact(&mut key_pkt).unwrap();
            assert_eq!(key_pkt[0], 255);
            assert_eq!(key_pkt[1], 0);
            assert_eq!(u16::from_be_bytes([key_pkt[2], key_pkt[3]]), 1);
            assert_eq!(u32::from_be_bytes([key_pkt[4], key_pkt[5], key_pkt[6], key_pkt[7]]), b'a' as u32);
            assert_eq!(u32::from_be_bytes([key_pkt[8], key_pkt[9], key_pkt[10], key_pkt[11]]), 0x1e);

            let mut ptr_pkt = [0u8; 6];
            s.read_exact(&mut ptr_pkt).unwrap();
            assert_eq!(ptr_pkt[0], 5);
            assert_eq!(ptr_pkt[1], 0x01);
        });

        let mut client = VncClient::connect_loopback(port);
        let deadline = Instant::now() + Duration::from_secs(3);
        let frame = loop {
            if let Some(f) = client.take_latest_framebuffer() {
                break f;
            }
            assert!(Instant::now() < deadline, "timed out waiting for VNC frame");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(frame.0, 2);
        assert_eq!(frame.1, 2);
        assert_eq!(frame.2, vec![0x00ff_0000, 0x0000_ff00, 0x0000_00ff, 0x00ff_ffff]);

        client.send_key(30, true);
        client.send_mouse_button(BTN_LEFT, true);

        server.join().expect("mock VNC server assertions");
        client.stop();
    }
}
