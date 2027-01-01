//! RetroPad input state, keyboard-to-RetroPad mapper, and zero-dependency USB/Bluetooth gamepad reader.

/// Standard Libretro Joypad button IDs (`RETRO_DEVICE_ID_JOYPAD_*`).
pub const JOYPAD_B: u32 = 0;
pub const JOYPAD_Y: u32 = 1;
pub const JOYPAD_SELECT: u32 = 2;
pub const JOYPAD_START: u32 = 3;
pub const JOYPAD_UP: u32 = 4;
pub const JOYPAD_DOWN: u32 = 5;
pub const JOYPAD_LEFT: u32 = 6;
pub const JOYPAD_RIGHT: u32 = 7;
pub const JOYPAD_A: u32 = 8;
pub const JOYPAD_X: u32 = 9;
pub const JOYPAD_L: u32 = 10;
pub const JOYPAD_R: u32 = 11;
pub const JOYPAD_L2: u32 = 12;
pub const JOYPAD_R2: u32 = 13;
pub const JOYPAD_L3: u32 = 14;
pub const JOYPAD_R3: u32 = 15;

// Linux evdev keycodes (matching `vm_ui::keymap`).
const KEY_BACKSPACE: u16 = 14;
const KEY_Q: u16 = 16;
const KEY_W: u16 = 17;
const KEY_E: u16 = 18;
const KEY_R: u16 = 19;
const KEY_ENTER: u16 = 28;
const KEY_A: u16 = 30;
const KEY_S: u16 = 31;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_Z: u16 = 44;
const KEY_X: u16 = 45;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_KPENTER: u16 = 96;
const KEY_UP: u16 = 103;
const KEY_LEFT: u16 = 105;
const KEY_RIGHT: u16 = 106;
const KEY_DOWN: u16 = 108;

/// Standard 16-button RetroPad bitmask plus dual analog stick axes (`-32768..=32767`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetroPadState {
    pub buttons: u16,
    pub left_x: i16,
    pub left_y: i16,
    pub right_x: i16,
    pub right_y: i16,
}

impl RetroPadState {
    /// Sets or clears a `JOYPAD_*` button bit.
    pub fn set_button(&mut self, id: u32, pressed: bool) {
        if id < 16 {
            let mask = 1u16 << id;
            if pressed {
                self.buttons |= mask;
            } else {
                self.buttons &= !mask;
            }
        }
    }

    /// Returns `true` if `JOYPAD_*` button `id` is currently pressed.
    pub fn is_pressed(&self, id: u32) -> bool {
        id < 16 && (self.buttons & (1u16 << id)) != 0
    }

    /// Updates RetroPad state from a Linux evdev keyboard keycode event.
    ///
    /// Default mapping:
    /// - Arrow keys: D-Pad
    /// - `Z`: B, `X`: A, `A`: Y, `S`: X
    /// - `Q`: L, `W`: R, `E`: L2, `R`: R2
    /// - `Enter`: Start, `RightShift` / `LeftShift` / `Backspace`: Select
    pub fn apply_linux_key(&mut self, linux_code: u16, pressed: bool) -> bool {
        let button = match linux_code {
            KEY_UP => JOYPAD_UP,
            KEY_DOWN => JOYPAD_DOWN,
            KEY_LEFT => JOYPAD_LEFT,
            KEY_RIGHT => JOYPAD_RIGHT,
            KEY_Z => JOYPAD_B,
            KEY_X => JOYPAD_A,
            KEY_A => JOYPAD_Y,
            KEY_S => JOYPAD_X,
            KEY_Q => JOYPAD_L,
            KEY_W => JOYPAD_R,
            KEY_E => JOYPAD_L2,
            KEY_R => JOYPAD_R2,
            KEY_ENTER | KEY_KPENTER => JOYPAD_START,
            KEY_RIGHTSHIFT | KEY_LEFTSHIFT | KEY_BACKSPACE => JOYPAD_SELECT,
            _ => return false,
        };
        self.set_button(button, pressed);
        true
    }

    /// Merges two RetroPad states (e.g. keyboard + USB/Bluetooth controller).
    pub fn merge(&self, other: &RetroPadState) -> RetroPadState {
        RetroPadState {
            buttons: self.buttons | other.buttons,
            left_x: if other.left_x.unsigned_abs() > self.left_x.unsigned_abs() {
                other.left_x
            } else {
                self.left_x
            },
            left_y: if other.left_y.unsigned_abs() > self.left_y.unsigned_abs() {
                other.left_y
            } else {
                self.left_y
            },
            right_x: if other.right_x.unsigned_abs() > self.right_x.unsigned_abs() {
                other.right_x
            } else {
                self.right_x
            },
            right_y: if other.right_y.unsigned_abs() > self.right_y.unsigned_abs() {
                other.right_y
            } else {
                self.right_y
            },
        }
    }
}

fn apply_deadzone(val: i16, deadzone: i16) -> i16 {
    if val.saturating_abs() < deadzone {
        0
    } else {
        val
    }
}

/// Live USB/Bluetooth gamepad reader (zero external crate dependencies).
///
/// - Linux: non-blocking reads from `/dev/input/js0` with automatic hotplug reconnect.
/// - Windows: dynamic `xinput1_4.dll` / `xinput9_1_0.dll` `XInputGetState`.
pub struct GamepadReader {
    inner: platform::PlatformGamepad,
}

impl Default for GamepadReader {
    fn default() -> Self {
        Self::new()
    }
}

impl GamepadReader {
    pub fn new() -> Self {
        Self {
            inner: platform::PlatformGamepad::new(),
        }
    }

    /// Polls any pending hardware gamepad events and returns the current controller state.
    pub fn poll(&mut self) -> RetroPadState {
        self.inner.poll()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::CString;
    use std::time::{Duration, Instant};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JsEvent {
        time: u32,
        value: i16,
        kind: u8,
        number: u8,
    }

    const JS_EVENT_BUTTON: u8 = 0x01;
    const JS_EVENT_AXIS: u8 = 0x02;
    const JS_EVENT_INIT: u8 = 0x80;

    pub struct PlatformGamepad {
        fd: Option<libc::c_int>,
        state: RetroPadState,
        last_probe: Instant,
    }

    impl PlatformGamepad {
        pub fn new() -> Self {
            let mut pad = Self {
                fd: None,
                state: RetroPadState::default(),
                last_probe: Instant::now()
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or_else(Instant::now),
            };
            pad.try_open();
            pad
        }

        fn try_open(&mut self) {
            if self.fd.is_some() {
                return;
            }
            self.last_probe = Instant::now();
            for idx in 0..4 {
                let path = CString::new(format!("/dev/input/js{idx}")).unwrap();
                // Safety: opening Linux joystick device non-blocking read-only.
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
                if fd >= 0 {
                    self.fd = Some(fd);
                    self.state = RetroPadState::default();
                    return;
                }
            }
        }

        pub fn poll(&mut self) -> RetroPadState {
            if self.fd.is_none() {
                if self.last_probe.elapsed() >= Duration::from_secs(2) {
                    self.try_open();
                }
                return self.state;
            }

            let fd = self.fd.unwrap();
            let mut ev = JsEvent {
                time: 0,
                value: 0,
                kind: 0,
                number: 0,
            };
            let ev_size = std::mem::size_of::<JsEvent>();

            loop {
                // Safety: reading a single fixed-size `js_event` struct from non-blocking fd.
                let n = unsafe {
                    libc::read(fd, (&mut ev as *mut JsEvent).cast::<libc::c_void>(), ev_size)
                };
                if n == ev_size as isize {
                    let kind = ev.kind & !JS_EVENT_INIT;
                    match kind {
                        JS_EVENT_BUTTON => {
                            let pressed = ev.value != 0;
                            let mapped = match ev.number {
                                0 => Some(JOYPAD_B),
                                1 => Some(JOYPAD_A),
                                2 => Some(JOYPAD_Y),
                                3 => Some(JOYPAD_X),
                                4 => Some(JOYPAD_L),
                                5 => Some(JOYPAD_R),
                                6 => Some(JOYPAD_SELECT),
                                7 => Some(JOYPAD_START),
                                9 => Some(JOYPAD_L3),
                                10 => Some(JOYPAD_R3),
                                _ => None,
                            };
                            if let Some(btn) = mapped {
                                self.state.set_button(btn, pressed);
                            }
                        }
                        JS_EVENT_AXIS => match ev.number {
                            0 => self.state.left_x = apply_deadzone(ev.value, 4096),
                            1 => self.state.left_y = apply_deadzone(ev.value, 4096),
                            2 => self.state.set_button(JOYPAD_L2, ev.value > 0),
                            3 => self.state.right_x = apply_deadzone(ev.value, 4096),
                            4 => self.state.right_y = apply_deadzone(ev.value, 4096),
                            5 => self.state.set_button(JOYPAD_R2, ev.value > 0),
                            6 => {
                                self.state.set_button(JOYPAD_LEFT, ev.value < -16000);
                                self.state.set_button(JOYPAD_RIGHT, ev.value > 16000);
                            }
                            7 => {
                                self.state.set_button(JOYPAD_UP, ev.value < -16000);
                                self.state.set_button(JOYPAD_DOWN, ev.value > 16000);
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                } else if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::Interrupted
                    {
                        break;
                    }
                    // Device disconnected.
                    unsafe { libc::close(fd) };
                    self.fd = None;
                    self.state = RetroPadState::default();
                    break;
                } else {
                    break;
                }
            }

            self.state
        }
    }

    impl Drop for PlatformGamepad {
        fn drop(&mut self) {
            if let Some(fd) = self.fd.take() {
                // Safety: closing valid joystick file descriptor.
                unsafe { libc::close(fd) };
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    #[derive(Default)]
    struct XInputGamepad {
        w_buttons: u16,
        b_left_trigger: u8,
        b_right_trigger: u8,
        s_thumb_lx: i16,
        s_thumb_ly: i16,
        s_thumb_rx: i16,
        s_thumb_ry: i16,
    }

    #[repr(C)]
    #[derive(Default)]
    struct XInputState {
        dw_packet_number: u32,
        gamepad: XInputGamepad,
    }

    type XInputGetStateFn = unsafe extern "system" fn(u32, *mut XInputState) -> u32;

    pub struct PlatformGamepad {
        module: *mut c_void,
        get_state: Option<XInputGetStateFn>,
    }

    // Safety: module handle and function pointer are process-wide immutable pointers.
    unsafe impl Send for PlatformGamepad {}

    impl PlatformGamepad {
        pub fn new() -> Self {
            for dll in ["xinput1_4.dll", "xinput9_1_0.dll", "xinput1_3.dll"] {
                let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
                // Safety: loading standard Windows XInput DLL dynamically.
                let module = unsafe { LoadLibraryW(wide.as_ptr()) };
                if !module.is_null() {
                    let sym = b"XInputGetState\0";
                    let proc = unsafe { GetProcAddress(module, sym.as_ptr()) };
                    if let Some(f) = proc {
                        let func: XInputGetStateFn = unsafe { std::mem::transmute(f) };
                        return Self {
                            module,
                            get_state: Some(func),
                        };
                    }
                    unsafe { FreeLibrary(module) };
                }
            }
            Self {
                module: std::ptr::null_mut(),
                get_state: None,
            }
        }

        pub fn poll(&mut self) -> RetroPadState {
            let Some(get_state) = self.get_state else {
                return RetroPadState::default();
            };
            let mut raw = XInputState::default();
            // Safety: calling dynamically resolved XInputGetState for controller 0.
            let res = unsafe { get_state(0, &mut raw) };
            if res != 0 {
                return RetroPadState::default();
            }

            let gp = &raw.gamepad;
            let b = gp.w_buttons;
            let mut state = RetroPadState::default();
            state.set_button(JOYPAD_UP, (b & 0x0001) != 0);
            state.set_button(JOYPAD_DOWN, (b & 0x0002) != 0);
            state.set_button(JOYPAD_LEFT, (b & 0x0004) != 0);
            state.set_button(JOYPAD_RIGHT, (b & 0x0008) != 0);
            state.set_button(JOYPAD_START, (b & 0x0010) != 0);
            state.set_button(JOYPAD_SELECT, (b & 0x0020) != 0);
            state.set_button(JOYPAD_L3, (b & 0x0040) != 0);
            state.set_button(JOYPAD_R3, (b & 0x0080) != 0);
            state.set_button(JOYPAD_L, (b & 0x0100) != 0);
            state.set_button(JOYPAD_R, (b & 0x0200) != 0);
            state.set_button(JOYPAD_B, (b & 0x1000) != 0); // Xbox A -> RetroPad South (B)
            state.set_button(JOYPAD_A, (b & 0x2000) != 0); // Xbox B -> RetroPad East (A)
            state.set_button(JOYPAD_Y, (b & 0x4000) != 0); // Xbox X -> RetroPad West (Y)
            state.set_button(JOYPAD_X, (b & 0x8000) != 0); // Xbox Y -> RetroPad North (X)
            state.set_button(JOYPAD_L2, gp.b_left_trigger > 64);
            state.set_button(JOYPAD_R2, gp.b_right_trigger > 64);

            state.left_x = apply_deadzone(gp.s_thumb_lx, 4096);
            // XInput Y is positive-up; Libretro Y is positive-down.
            state.left_y = apply_deadzone(gp.s_thumb_ly.saturating_neg(), 4096);
            state.right_x = apply_deadzone(gp.s_thumb_rx, 4096);
            state.right_y = apply_deadzone(gp.s_thumb_ry.saturating_neg(), 4096);
            state
        }
    }

    impl Drop for PlatformGamepad {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // Safety: freeing loaded XInput DLL.
                unsafe { FreeLibrary(self.module) };
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub struct PlatformGamepad;

    impl PlatformGamepad {
        pub fn new() -> Self {
            Self
        }

        pub fn poll(&mut self) -> RetroPadState {
            RetroPadState::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_to_retropad_mapping_and_merge() {
        let mut kb = RetroPadState::default();
        assert!(kb.apply_linux_key(KEY_UP, true));
        assert!(kb.apply_linux_key(KEY_Z, true));
        assert!(kb.apply_linux_key(KEY_ENTER, true));
        assert!(!kb.apply_linux_key(999, true));

        assert!(kb.is_pressed(JOYPAD_UP));
        assert!(kb.is_pressed(JOYPAD_B));
        assert!(kb.is_pressed(JOYPAD_START));
        assert!(!kb.is_pressed(JOYPAD_A));

        let mut gp = RetroPadState::default();
        gp.set_button(JOYPAD_A, true);
        gp.left_x = 20000;

        let merged = kb.merge(&gp);
        assert!(merged.is_pressed(JOYPAD_UP));
        assert!(merged.is_pressed(JOYPAD_B));
        assert!(merged.is_pressed(JOYPAD_A));
        assert_eq!(merged.left_x, 20000);

        kb.apply_linux_key(KEY_Z, false);
        assert!(!kb.is_pressed(JOYPAD_B));
    }

    #[test]
    fn gamepad_reader_new_and_poll_never_panics() {
        // Verifies `checked_sub` initialization and non-blocking poll when no joystick is attached.
        let mut reader = GamepadReader::new();
        let _state = reader.poll();
    }
}
