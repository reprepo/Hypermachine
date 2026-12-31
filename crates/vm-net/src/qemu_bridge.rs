//! Cross-platform QEMU `-netdev socket` TCP bridge into [`UserNet`] + [`EgressFilter`].
//!
//! QEMU's TCP socket netdev (`-netdev socket,id=net0,connect=127.0.0.1:<port>`) frames
//! every L2 Ethernet packet on the wire as:
//! `[4-byte big-endian u32 length][raw Ethernet frame bytes]`.
//!
//! Binding strictly on `127.0.0.1:0` works on both Linux and Windows with zero elevated
//! privileges while routing all QEMU guest traffic through `UserNet` and its egress firewall.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::{NetConfig, NetStats, UserNet};

const MAX_QEMU_FRAME_LEN: usize = 65_536;
const MAX_FRAMES_PER_TICK: usize = 64;
const IDLE_SLEEP: Duration = Duration::from_millis(1);
const ACCEPT_SLEEP: Duration = Duration::from_millis(2);

/// Loopback TCP bridge connecting a QEMU `-netdev socket` peer to [`UserNet`].
pub struct QemuNetBridge {
    port: u16,
    net: Arc<Mutex<UserNet>>,
    stop_flag: Arc<AtomicBool>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl QemuNetBridge {
    /// Start a new bridge bound strictly to `127.0.0.1:0`.
    pub fn start(config: NetConfig) -> std::io::Result<Self> {
        let bind_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let listener = TcpListener::bind(bind_addr)?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();

        let net = Arc::new(Mutex::new(UserNet::new(config)));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let worker_net = Arc::clone(&net);
        let worker_stop = Arc::clone(&stop_flag);
        let handle = thread::Builder::new()
            .name(format!("qemu-net-bridge-{port}"))
            .spawn(move || run_bridge_loop(listener, worker_net, worker_stop))?;

        Ok(Self {
            port,
            net,
            stop_flag,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Loopback TCP port for QEMU `-netdev socket,id=net0,connect=127.0.0.1:<port>`.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Live runtime air-gap toggle for the bridged QEMU guest.
    pub fn set_enabled(&self, enabled: bool) {
        if let Ok(mut net) = self.net.lock() {
            net.set_enabled(enabled);
        }
    }

    /// Returns whether virtual networking is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.net
            .lock()
            .map(|net| net.is_enabled())
            .unwrap_or(false)
    }

    /// Live runtime localhost/LAN egress firewall toggle.
    pub fn set_block_lan(&self, block: bool) {
        if let Ok(mut net) = self.net.lock() {
            net.set_block_lan(block);
        }
    }

    /// Clear transient NAT flows and queued frames while keeping configuration intact.
    pub fn reset(&self) {
        if let Ok(mut net) = self.net.lock() {
            net.reset();
        }
    }

    /// Read live traffic and firewall statistics.
    pub fn stats(&self) -> NetStats {
        self.net
            .lock()
            .map(|net| net.stats())
            .unwrap_or_default()
    }

    /// Stop the bridge worker thread cleanly and wait for it to exit.
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Ok(mut slot) = self.worker.lock() {
            if let Some(handle) = slot.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for QemuNetBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

enum ReadOutcome {
    Frame(Vec<u8>),
    WouldBlock,
    ClosedOrInvalid,
}

struct FrameReader {
    header: [u8; 4],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    expected_len: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            header: [0u8; 4],
            header_read: 0,
            body: Vec::new(),
            body_read: 0,
            expected_len: 0,
        }
    }

    fn reset(&mut self) {
        self.header_read = 0;
        self.body.clear();
        self.body_read = 0;
        self.expected_len = 0;
    }

    fn try_read_frame(&mut self, stream: &mut TcpStream) -> ReadOutcome {
        loop {
            if self.header_read < 4 {
                match stream.read(&mut self.header[self.header_read..4]) {
                    Ok(0) => return ReadOutcome::ClosedOrInvalid,
                    Ok(n) => {
                        self.header_read += n;
                        if self.header_read == 4 {
                            let len = u32::from_be_bytes(self.header) as usize;
                            if len == 0 || len > MAX_QEMU_FRAME_LEN {
                                return ReadOutcome::ClosedOrInvalid;
                            }
                            self.expected_len = len;
                            self.body.resize(len, 0);
                            self.body_read = 0;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return ReadOutcome::WouldBlock,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return ReadOutcome::ClosedOrInvalid,
                }
            } else {
                match stream.read(&mut self.body[self.body_read..self.expected_len]) {
                    Ok(0) => return ReadOutcome::ClosedOrInvalid,
                    Ok(n) => {
                        self.body_read += n;
                        if self.body_read == self.expected_len {
                            let frame = std::mem::take(&mut self.body);
                            self.header_read = 0;
                            self.body_read = 0;
                            self.expected_len = 0;
                            return ReadOutcome::Frame(frame);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return ReadOutcome::WouldBlock,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return ReadOutcome::ClosedOrInvalid,
                }
            }
        }
    }
}

enum WriteOutcome {
    Flushed,
    WouldBlock,
    ClosedOrError,
}

struct FrameWriter {
    buf: Vec<u8>,
    offset: usize,
}

impl FrameWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            offset: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.offset >= self.buf.len()
    }

    fn enqueue(&mut self, frame: &[u8]) {
        debug_assert!(self.is_empty());
        self.buf.clear();
        self.buf.reserve(4 + frame.len());
        self.buf
            .extend_from_slice(&(frame.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(frame);
        self.offset = 0;
    }

    fn flush(&mut self, stream: &mut TcpStream) -> WriteOutcome {
        while self.offset < self.buf.len() {
            match stream.write(&self.buf[self.offset..]) {
                Ok(0) => return WriteOutcome::ClosedOrError,
                Ok(n) => self.offset += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return WriteOutcome::WouldBlock,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return WriteOutcome::ClosedOrError,
            }
        }
        self.buf.clear();
        self.offset = 0;
        WriteOutcome::Flushed
    }
}

fn run_bridge_loop(
    listener: TcpListener,
    net: Arc<Mutex<UserNet>>,
    stop_flag: Arc<AtomicBool>,
) {
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if stream.set_nonblocking(true).is_err() {
                    continue;
                }
                let _ = stream.set_nodelay(true);
                pump_connection(stream, &net, &stop_flag);
                if let Ok(mut guard) = net.lock() {
                    guard.reset();
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_SLEEP);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn pump_connection(
    mut stream: TcpStream,
    net: &Arc<Mutex<UserNet>>,
    stop_flag: &Arc<AtomicBool>,
) {
    let mut reader = FrameReader::new();
    let mut writer = FrameWriter::new();

    while !stop_flag.load(Ordering::Acquire) {
        let mut did_work = false;

        // 1. Read incoming length-prefixed Ethernet frames from QEMU -> UserNet
        for _ in 0..MAX_FRAMES_PER_TICK {
            match reader.try_read_frame(&mut stream) {
                ReadOutcome::Frame(frame) => {
                    did_work = true;
                    if let Ok(mut guard) = net.lock() {
                        guard.send_frame(&frame);
                    }
                }
                ReadOutcome::WouldBlock => break,
                ReadOutcome::ClosedOrInvalid => {
                    reader.reset();
                    return;
                }
            }
        }

        // 2. Poll UserNet host sockets
        if let Ok(mut guard) = net.lock() {
            guard.poll();
        }

        // 3. Flush any pending partial frame, then drain UserNet -> QEMU
        if !writer.is_empty() {
            match writer.flush(&mut stream) {
                WriteOutcome::Flushed => did_work = true,
                WriteOutcome::WouldBlock => {}
                WriteOutcome::ClosedOrError => return,
            }
        }

        if writer.is_empty() {
            for _ in 0..MAX_FRAMES_PER_TICK {
                let next_frame = match net.lock() {
                    Ok(mut guard) => guard.recv_frame(),
                    Err(_) => None,
                };
                let Some(frame) = next_frame else {
                    break;
                };
                if frame.is_empty() || frame.len() > MAX_QEMU_FRAME_LEN {
                    continue;
                }
                did_work = true;
                writer.enqueue(&frame);
                match writer.flush(&mut stream) {
                    WriteOutcome::Flushed => {}
                    WriteOutcome::WouldBlock => break,
                    WriteOutcome::ClosedOrError => return,
                }
            }
        }

        if !did_work {
            thread::sleep(IDLE_SLEEP);
        }
    }
}
