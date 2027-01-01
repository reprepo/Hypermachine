//! Host display and input UI (2D framebuffer window via winit + softbuffer, and headless serial console).

pub mod keymap;
pub mod screenshot;
pub mod serial;
pub mod window;

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub use keymap::winit_keycode_to_linux;
pub use screenshot::{encode_png_0rgb, save_png_0rgb};
pub use serial::{RawTerminalGuard, SerialEscapeDecoder, SerialEscapeOutput};
pub use window::{
    render_lock_screen, run_window, LockPromptMode, LockScreenState, ToolbarAction,
    ToolbarButtonRect, UiTheme, ViewportRect, STATUSBAR_HEIGHT, TOOLBAR_HEIGHT,
};

/// Errors returned by the host UI subsystem.
#[derive(Debug, Error)]
pub enum UiError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Event loop error: {0}")]
    EventLoop(String),
    #[error("Window error: {0}")]
    Window(String),
    #[error("Framebuffer surface error: {0}")]
    Surface(String),
    #[error("UI/VM communication channel closed")]
    ChannelClosed,
}

/// 2D guest framebuffer in `0x00RRGGBB` pixel format (row-major).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    /// Row-major `0x00RRGGBB` pixels (`width * height` entries).
    pub pixels: Vec<u32>,
}

impl Framebuffer {
    /// Creates a black (`0x0000_0000`) framebuffer of `width x height` pixels.
    pub fn blank(width: u32, height: u32) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        Self {
            width,
            height,
            pixels: vec![0u32; len],
        }
    }

    /// Converts packed 4-byte-per-pixel BGRA bytes (`[B, G, R, A]`, e.g. `virtio-gpu`
    /// `B8G8R8A8_UNORM` / `B8G8R8X8_UNORM`) into `0x00RRGGBB` pixels.
    ///
    /// If `bytes` contains fewer than `width * height * 4` bytes, remaining pixels are black.
    pub fn from_bgra_bytes(width: u32, height: u32, bytes: &[u8]) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        let mut pixels = vec![0u32; len];
        for (dst, chunk) in pixels.iter_mut().zip(bytes.chunks_exact(4)) {
            let b = chunk[0] as u32;
            let g = chunk[1] as u32;
            let r = chunk[2] as u32;
            *dst = (r << 16) | (g << 8) | b;
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    /// Converts packed 4-byte-per-pixel RGBA bytes (`[R, G, B, A]`) into `0x00RRGGBB` pixels.
    pub fn from_rgba_bytes(width: u32, height: u32, bytes: &[u8]) -> Self {
        let len = (width as usize).saturating_mul(height as usize);
        let mut pixels = vec![0u32; len];
        for (dst, chunk) in pixels.iter_mut().zip(bytes.chunks_exact(4)) {
            let r = chunk[0] as u32;
            let g = chunk[1] as u32;
            let b = chunk[2] as u32;
            *dst = (r << 16) | (g << 8) | b;
        }
        Self {
            width,
            height,
            pixels,
        }
    }
}

/// Mouse button identifier for guest input events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Input events sent from the host UI to the VM (`virtio-input`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InputEvent {
    /// Keyboard key press/release using Linux evdev keycodes (`KEY_*`).
    Key { linux_code: u16, pressed: bool },
    /// Absolute pointer position within `[0, max_x] x [0, max_y]`.
    MouseMoveAbs {
        x: u32,
        y: u32,
        max_x: u32,
        max_y: u32,
    },
    /// Mouse button press or release.
    MouseButton { button: MouseButton, pressed: bool },
    /// Vertical scroll wheel delta (positive = up, negative = down).
    MouseWheel { delta: i32 },
}

/// Host-level VM & emulator control actions triggered by toolbar buttons, hotkeys, or serial escapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ControlAction {
    SaveSnapshot,
    LoadSnapshot,
    ToggleNetwork,
    Reset,
    LockRam,
    Quit,
    RefreshEmulators,
    StopEmulator,
    ToggleMute,
    WindowGeometry {
        parent_x11_window: Option<u64>,
        parent_win32_hwnd: Option<isize>,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
}

/// Passphrase-carrying security actions sent from the GUI lock overlay to the VM worker.
#[derive(Clone)]
pub enum SecurityAction {
    /// Lock and encrypt guest RAM using the supplied passphrase.
    LockRam(Zeroizing<Vec<u8>>),
    /// Unlock and decrypt guest RAM using the supplied passphrase.
    UnlockRam(Zeroizing<Vec<u8>>),
}

impl fmt::Debug for SecurityAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockRam(_) => f.write_str("SecurityAction::LockRam([REDACTED])"),
            Self::UnlockRam(_) => f.write_str("SecurityAction::UnlockRam([REDACTED])"),
        }
    }
}

/// String-carrying emulator actions sent from the in-window Emulators menu to the worker thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EmulatorAction {
    LaunchEmulator { console_id: String, rom_path: String },
    InstallEmulators { target: String },
}

/// ROM entry displayed inside the in-window Emulators menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatorRomItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

/// Console entry displayed inside the in-window Emulators menu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatorConsoleItem {
    pub id: String,
    pub name: String,
    pub engine_label: String,
    pub installed: bool,
    pub engine_path: Option<String>,
    pub bios_required: bool,
    pub bios_found: bool,
    pub bios_hint: String,
    pub roms: Vec<EmulatorRomItem>,
}

/// Shared state for the in-window portable Emulators menu overlay.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatorMenuData {
    pub consoles: Vec<EmulatorConsoleItem>,
    pub active_console: Option<String>,
    pub active_rom: Option<String>,
    pub status_banner: String,
    pub installing: bool,
    pub muted: bool,
}

/// Alias for [`EmulatorMenuData`].
pub type EmulatorsMenuState = EmulatorMenuData;

/// Live VM status displayed in the UI toolbar and waiting screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiStatus {
    pub vm_name: String,
    pub ram_mb: u64,
    pub cpu_mode: String,
    pub net_enabled: bool,
    pub mips: f64,
    pub last_message: String,
    #[serde(default)]
    pub ram_locked: bool,
    #[serde(default)]
    pub lock_error: String,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub has_session_passphrase: bool,
}

impl Default for UiStatus {
    fn default() -> Self {
        Self {
            vm_name: "default".to_string(),
            ram_mb: 512,
            cpu_mode: "interpreter".to_string(),
            net_enabled: false,
            mips: 0.0,
            last_message: String::new(),
            ram_locked: false,
            lock_error: String::new(),
            ephemeral: false,
            encrypted: false,
            has_session_passphrase: false,
        }
    }
}

/// Guest framebuffer scaling mode inside the host display viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScaleMode {
    /// Preserve aspect ratio centered with black letterboxing.
    #[default]
    Fit,
    /// Stretch framebuffer to fill the entire viewport.
    Fill,
    /// Render 1:1 native guest pixels centered (falls back to Fit if window is smaller).
    Native,
}

impl ScaleMode {
    /// Cycles to the next scaling mode (`Fit -> Fill -> Native -> Fit`).
    pub fn next(self) -> Self {
        match self {
            Self::Fit => Self::Fill,
            Self::Fill => Self::Native,
            Self::Native => Self::Fit,
        }
    }

    /// Short human-readable label for toolbar and HUD display.
    pub fn label(self) -> &'static str {
        match self {
            Self::Fit => "Fit",
            Self::Fill => "Fill",
            Self::Native => "1:1",
        }
    }

    /// Parses a scaling mode string (`"fit"`, `"fill"`, `"native"`, `"1:1"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fit" | "aspect" | "contain" => Some(Self::Fit),
            "fill" | "stretch" => Some(Self::Fill),
            "native" | "1:1" | "pixel" => Some(Self::Native),
            _ => None,
        }
    }
}

/// Configuration for the host 2D display window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowConfig {
    pub title: String,
    pub width: u32,
    pub height: u32,
    #[serde(default)]
    pub fullscreen: bool,
    #[serde(default)]
    pub scale_mode: ScaleMode,
    #[serde(default)]
    pub show_hud: bool,
    /// Exclude the native Win32 window from screen-capture APIs (`WDA_EXCLUDEFROMCAPTURE`).
    #[serde(default)]
    pub protect_screen: bool,
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            title: "IsoVM".to_string(),
            width: 1024,
            height: 768,
            fullscreen: false,
            scale_mode: ScaleMode::Fit,
            show_hud: false,
            protect_screen: false,
        }
    }
}

/// Host-side (UI thread) handle for receiving latest guest frames/status and sending input/controls.
#[derive(Debug)]
pub struct UiHostHandle {
    input_tx: mpsc::Sender<InputEvent>,
    control_tx: mpsc::Sender<ControlAction>,
    emulator_action_tx: mpsc::Sender<EmulatorAction>,
    security_action_tx: mpsc::Sender<SecurityAction>,
    framebuffer: Arc<Mutex<Option<Framebuffer>>>,
    frame_gen: Arc<AtomicU64>,
    status: Arc<Mutex<UiStatus>>,
    status_gen: Arc<AtomicU64>,
    emulator_menu: Arc<Mutex<EmulatorMenuData>>,
    emulator_menu_gen: Arc<AtomicU64>,
    vm_shutdown: Arc<AtomicBool>,
}

impl UiHostHandle {
    /// Sends an input event to the VM worker.
    pub fn send_input(&self, event: InputEvent) -> Result<(), UiError> {
        self.input_tx.send(event).map_err(|_| UiError::ChannelClosed)
    }

    /// Sends a host control action to the VM worker.
    pub fn send_control(&self, action: ControlAction) -> Result<(), UiError> {
        self.control_tx
            .send(action)
            .map_err(|_| UiError::ChannelClosed)
    }

    /// Sends an emulator action (launch ROM / install portable engine) to the worker.
    pub fn send_emulator_action(&self, action: EmulatorAction) -> Result<(), UiError> {
        self.emulator_action_tx
            .send(action)
            .map_err(|_| UiError::ChannelClosed)
    }

    /// Sends a passphrase-carrying security action (lock/unlock RAM) to the VM worker.
    pub fn send_security_action(&self, action: SecurityAction) -> Result<(), UiError> {
        self.security_action_tx
            .send(action)
            .map_err(|_| UiError::ChannelClosed)
    }

    /// Moves out the latest published framebuffer (if any) without cloning pixel memory.
    pub fn take_framebuffer(&self) -> Option<Framebuffer> {
        let mut guard = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        guard.take()
    }

    /// Clones the latest published framebuffer without consuming it.
    pub fn peek_framebuffer(&self) -> Option<Framebuffer> {
        let guard = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Returns a snapshot of the current `UiStatus`.
    pub fn status(&self) -> UiStatus {
        let guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Returns a snapshot of the current `EmulatorMenuData`.
    pub fn emulator_menu(&self) -> EmulatorMenuData {
        let guard = self
            .emulator_menu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Monotonically increasing counter incremented each time the VM publishes a new frame.
    pub fn frame_generation(&self) -> u64 {
        self.frame_gen.load(Ordering::Acquire)
    }

    /// Monotonically increasing counter incremented each time the VM updates `UiStatus`.
    pub fn status_generation(&self) -> u64 {
        self.status_gen.load(Ordering::Acquire)
    }

    /// Monotonically increasing counter incremented each time `EmulatorMenuData` is updated.
    pub fn emulator_menu_generation(&self) -> u64 {
        self.emulator_menu_gen.load(Ordering::Acquire)
    }

    /// Returns `true` if the VM worker has signaled that it has shut down.
    pub fn is_vm_shutdown(&self) -> bool {
        self.vm_shutdown.load(Ordering::Acquire)
    }
}

/// VM-side (worker thread) handle for publishing frames/status and polling input/control events.
#[derive(Debug)]
pub struct UiVmHandle {
    input_rx: mpsc::Receiver<InputEvent>,
    control_rx: mpsc::Receiver<ControlAction>,
    emulator_action_rx: mpsc::Receiver<EmulatorAction>,
    security_action_rx: mpsc::Receiver<SecurityAction>,
    framebuffer: Arc<Mutex<Option<Framebuffer>>>,
    frame_gen: Arc<AtomicU64>,
    status: Arc<Mutex<UiStatus>>,
    status_gen: Arc<AtomicU64>,
    emulator_menu: Arc<Mutex<EmulatorMenuData>>,
    emulator_menu_gen: Arc<AtomicU64>,
    vm_shutdown: Arc<AtomicBool>,
}

impl UiVmHandle {
    /// Publishes a new guest framebuffer, overwriting any unconsumed previous frame so the UI
    /// never falls behind a stale frame queue.
    pub fn publish_framebuffer(&self, fb: Framebuffer) {
        let mut guard = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(fb);
        self.frame_gen.fetch_add(1, Ordering::Release);
    }

    /// Zeroizes and clears any pending guest framebuffer (used when locking RAM).
    pub fn clear_framebuffer(&self) {
        let mut guard = self.framebuffer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut fb) = guard.take() {
            fb.pixels.zeroize();
        }
        self.frame_gen.fetch_add(1, Ordering::Release);
    }

    /// Replaces the shared `UiStatus`.
    pub fn update_status(&self, status: UiStatus) {
        let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        *guard = status;
        self.status_gen.fetch_add(1, Ordering::Release);
    }

    /// Mutates the shared `UiStatus` in place and marks it updated.
    pub fn modify_status<F>(&self, f: F)
    where
        F: FnOnce(&mut UiStatus),
    {
        let mut guard = self.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
        self.status_gen.fetch_add(1, Ordering::Release);
    }

    /// Replaces the shared `EmulatorMenuData`.
    pub fn update_emulator_menu(&self, menu: EmulatorMenuData) {
        let mut guard = self
            .emulator_menu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = menu;
        self.emulator_menu_gen.fetch_add(1, Ordering::Release);
    }

    /// Mutates the shared `EmulatorMenuData` in place and marks it updated.
    pub fn modify_emulator_menu<F>(&self, f: F)
    where
        F: FnOnce(&mut EmulatorMenuData),
    {
        let mut guard = self
            .emulator_menu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        f(&mut guard);
        self.emulator_menu_gen.fetch_add(1, Ordering::Release);
    }

    /// Non-blocking receive of a single `InputEvent`.
    pub fn try_recv_input(&self) -> Option<InputEvent> {
        self.input_rx.try_recv().ok()
    }

    /// Drains all currently queued `InputEvent`s without blocking.
    pub fn drain_inputs(&self) -> Vec<InputEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.input_rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Non-blocking receive of a single `ControlAction`.
    pub fn try_recv_control(&self) -> Option<ControlAction> {
        self.control_rx.try_recv().ok()
    }

    /// Drains all currently queued `ControlAction`s without blocking.
    pub fn drain_controls(&self) -> Vec<ControlAction> {
        let mut out = Vec::new();
        while let Ok(action) = self.control_rx.try_recv() {
            out.push(action);
        }
        out
    }

    /// Non-blocking receive of a single `EmulatorAction`.
    pub fn try_recv_emulator_action(&self) -> Option<EmulatorAction> {
        self.emulator_action_rx.try_recv().ok()
    }

    /// Drains all currently queued `EmulatorAction`s without blocking.
    pub fn drain_emulator_actions(&self) -> Vec<EmulatorAction> {
        let mut out = Vec::new();
        while let Ok(action) = self.emulator_action_rx.try_recv() {
            out.push(action);
        }
        out
    }

    /// Non-blocking receive of a single `SecurityAction`.
    pub fn try_recv_security_action(&self) -> Option<SecurityAction> {
        self.security_action_rx.try_recv().ok()
    }

    /// Drains all currently queued `SecurityAction`s without blocking.
    pub fn drain_security_actions(&self) -> Vec<SecurityAction> {
        let mut out = Vec::new();
        while let Ok(action) = self.security_action_rx.try_recv() {
            out.push(action);
        }
        out
    }

    /// Signals the host UI window to exit cleanly.
    pub fn notify_shutdown(&self) {
        self.vm_shutdown.store(true, Ordering::Release);
    }
}

/// Creates a connected `(UiHostHandle, UiVmHandle)` pair.
pub fn create_ui_channels() -> (UiHostHandle, UiVmHandle) {
    let (input_tx, input_rx) = mpsc::channel();
    let (control_tx, control_rx) = mpsc::channel();
    let (emulator_action_tx, emulator_action_rx) = mpsc::channel();
    let (security_action_tx, security_action_rx) = mpsc::channel();
    let framebuffer = Arc::new(Mutex::new(None));
    let frame_gen = Arc::new(AtomicU64::new(0));
    let status = Arc::new(Mutex::new(UiStatus::default()));
    let status_gen = Arc::new(AtomicU64::new(0));
    let emulator_menu = Arc::new(Mutex::new(EmulatorMenuData::default()));
    let emulator_menu_gen = Arc::new(AtomicU64::new(0));
    let vm_shutdown = Arc::new(AtomicBool::new(false));

    let host = UiHostHandle {
        input_tx,
        control_tx,
        emulator_action_tx,
        security_action_tx,
        framebuffer: Arc::clone(&framebuffer),
        frame_gen: Arc::clone(&frame_gen),
        status: Arc::clone(&status),
        status_gen: Arc::clone(&status_gen),
        emulator_menu: Arc::clone(&emulator_menu),
        emulator_menu_gen: Arc::clone(&emulator_menu_gen),
        vm_shutdown: Arc::clone(&vm_shutdown),
    };

    let vm = UiVmHandle {
        input_rx,
        control_rx,
        emulator_action_rx,
        security_action_rx,
        framebuffer,
        frame_gen,
        status,
        status_gen,
        emulator_menu,
        emulator_menu_gen,
        vm_shutdown,
    };

    (host, vm)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}

    #[test]
    fn handles_are_send() {
        assert_send::<UiHostHandle>();
        assert_send::<UiVmHandle>();
    }

    #[test]
    fn framebuffer_blank_and_bgra_conversion() {
        let blank = Framebuffer::blank(4, 3);
        assert_eq!(blank.width, 4);
        assert_eq!(blank.height, 3);
        assert_eq!(blank.pixels.len(), 12);
        assert!(blank.pixels.iter().all(|&p| p == 0));

        // BGRA: [B, G, R, A] -> 0x00RRGGBB
        let bgra = [
            0x33, 0x22, 0x11, 0xFF, // pixel 0: R=0x11, G=0x22, B=0x33
            0xAA, 0xBB, 0xCC, 0x00, // pixel 1: R=0xCC, G=0xBB, B=0xAA
        ];
        let fb = Framebuffer::from_bgra_bytes(2, 1, &bgra);
        assert_eq!(fb.pixels, vec![0x0011_2233, 0x00CC_BBAA]);

        // Short input leaves trailing pixels black.
        let fb_short = Framebuffer::from_bgra_bytes(2, 2, &bgra);
        assert_eq!(fb_short.pixels, vec![0x0011_2233, 0x00CC_BBAA, 0, 0]);
    }

    #[test]
    fn channels_latest_frame_overwrite_and_events() {
        let (host, vm) = create_ui_channels();
        assert_eq!(host.frame_generation(), 0);
        assert!(host.take_framebuffer().is_none());

        // Publish two frames before UI reads: second overwrites first.
        vm.publish_framebuffer(Framebuffer {
            width: 1,
            height: 1,
            pixels: vec![0x0011_1111],
        });
        vm.publish_framebuffer(Framebuffer {
            width: 1,
            height: 1,
            pixels: vec![0x0022_2222],
        });
        assert_eq!(host.frame_generation(), 2);
        let latest = host.take_framebuffer().expect("frame should exist");
        assert_eq!(latest.pixels, vec![0x0022_2222]);
        assert!(host.take_framebuffer().is_none());

        // Status updates
        vm.modify_status(|s| {
            s.vm_name = "alpine".to_string();
            s.ram_mb = 1024;
            s.net_enabled = true;
            s.mips = 123.4;
            s.last_message = "Snapshot saved".to_string();
        });
        assert_eq!(host.status_generation(), 1);
        let st = host.status();
        assert_eq!(st.vm_name, "alpine");
        assert_eq!(st.ram_mb, 1024);
        assert!(st.net_enabled);

        // Input and control channels
        host.send_input(InputEvent::Key {
            linux_code: keymap::KEY_A,
            pressed: true,
        })
        .unwrap();
        host.send_input(InputEvent::MouseWheel { delta: -1 })
            .unwrap();
        let inputs = vm.drain_inputs();
        assert_eq!(inputs.len(), 2);
        assert_eq!(
            inputs[0],
            InputEvent::Key {
                linux_code: keymap::KEY_A,
                pressed: true
            }
        );

        host.send_control(ControlAction::SaveSnapshot).unwrap();
        host.send_control(ControlAction::ToggleNetwork).unwrap();
        assert_eq!(
            vm.drain_controls(),
            vec![ControlAction::SaveSnapshot, ControlAction::ToggleNetwork]
        );

        assert!(!host.is_vm_shutdown());
        vm.notify_shutdown();
        assert!(host.is_vm_shutdown());
    }

    #[test]
    fn security_action_channel_and_redacted_debug() {
        let (host, vm) = create_ui_channels();
        let lock_act = SecurityAction::LockRam(Zeroizing::new(b"top-secret".to_vec()));
        let unlock_act = SecurityAction::UnlockRam(Zeroizing::new(b"top-secret".to_vec()));
        let dbg_lock = format!("{lock_act:?}");
        let dbg_unlock = format!("{unlock_act:?}");
        assert!(dbg_lock.contains("[REDACTED]"));
        assert!(!dbg_lock.contains("top-secret"));
        assert!(dbg_unlock.contains("[REDACTED]"));
        assert!(!dbg_unlock.contains("top-secret"));

        host.send_security_action(lock_act).unwrap();
        host.send_security_action(unlock_act).unwrap();
        let drained = vm.drain_security_actions();
        assert_eq!(drained.len(), 2);
        assert!(matches!(drained[0], SecurityAction::LockRam(ref p) if p.as_slice() == b"top-secret"));
        assert!(matches!(drained[1], SecurityAction::UnlockRam(ref p) if p.as_slice() == b"top-secret"));

        vm.publish_framebuffer(Framebuffer {
            width: 2,
            height: 2,
            pixels: vec![0x00AA_BBCC; 4],
        });
        vm.clear_framebuffer();
        assert!(host.take_framebuffer().is_none());
    }
}
