//! Headless serial console helpers: cross-platform raw terminal RAII guard and
//! `Ctrl+A` escape sequence decoder.

use crate::{ControlAction, UiError};

#[cfg(unix)]
mod platform {
    use std::mem::MaybeUninit;

    use crate::UiError;

    pub struct RawTerminalState {
        fd: libc::c_int,
        original: Option<libc::termios>,
    }

    impl RawTerminalState {
        pub fn enter() -> Result<Self, UiError> {
            let fd = libc::STDIN_FILENO;
            // Safety: standard POSIX query on stdin file descriptor.
            let is_tty = unsafe { libc::isatty(fd) } == 1;
            if !is_tty {
                // Gracefully degrade to line mode when stdin is not a TTY (e.g. pipes/CI tests).
                return Ok(Self { fd, original: None });
            }

            let mut orig = MaybeUninit::<libc::termios>::zeroed();
            // Safety: fd is a valid TTY and orig points to writable termios storage.
            if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
                return Err(UiError::Io(std::io::Error::last_os_error()));
            }
            // Safety: tcgetattr succeeded and initialized orig.
            let original = unsafe { orig.assume_init() };
            let mut raw = original;

            // Put stdin into character-at-a-time raw mode while keeping OPOST intact so
            // host status lines and guest newlines render cleanly.
            raw.c_iflag &= !(libc::IGNBRK
                | libc::BRKINT
                | libc::PARMRK
                | libc::ISTRIP
                | libc::INLCR
                | libc::IGNCR
                | libc::ICRNL
                | libc::IXON);
            raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
            raw.c_cflag &= !(libc::CSIZE | libc::PARENB);
            raw.c_cflag |= libc::CS8;
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;

            // Safety: raw is a valid initialized termios struct.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err(UiError::Io(std::io::Error::last_os_error()));
            }

            Ok(Self {
                fd,
                original: Some(original),
            })
        }

        pub fn is_raw(&self) -> bool {
            self.original.is_some()
        }
    }

    impl Drop for RawTerminalState {
        fn drop(&mut self) {
            if let Some(orig) = &self.original {
                // Safety: restoring previously saved termios state on stdin.
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, orig);
                }
            }
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
        ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    use crate::UiError;

    pub struct RawTerminalState {
        // Stored as isize so RawTerminalGuard remains Send across platforms.
        input_handle: Option<(isize, CONSOLE_MODE)>,
        output_handle: Option<(isize, CONSOLE_MODE)>,
    }

    impl RawTerminalState {
        pub fn enter() -> Result<Self, UiError> {
            // Safety: Win32 console handle queries and mode configuration.
            unsafe {
                let in_handle = GetStdHandle(STD_INPUT_HANDLE);
                if in_handle.is_null() || in_handle == INVALID_HANDLE_VALUE {
                    return Ok(Self {
                        input_handle: None,
                        output_handle: None,
                    });
                }

                let mut orig_in: CONSOLE_MODE = 0;
                if GetConsoleMode(in_handle, &mut orig_in) == 0 {
                    // Stdin is piped/redirected (not a console): gracefully degrade to line mode.
                    return Ok(Self {
                        input_handle: None,
                        output_handle: None,
                    });
                }

                let base_raw =
                    orig_in & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT);
                let vt_raw = base_raw | ENABLE_VIRTUAL_TERMINAL_INPUT;
                if SetConsoleMode(in_handle, vt_raw) == 0 && SetConsoleMode(in_handle, base_raw) == 0
                {
                    return Err(UiError::Io(std::io::Error::last_os_error()));
                }

                // Best-effort: enable VT/ANSI escape processing on stdout.
                let mut saved_out = None;
                let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
                if !out_handle.is_null() && out_handle != INVALID_HANDLE_VALUE {
                    let mut orig_out: CONSOLE_MODE = 0;
                    if GetConsoleMode(out_handle, &mut orig_out) != 0 {
                        let new_out = orig_out | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
                        if new_out != orig_out && SetConsoleMode(out_handle, new_out) != 0 {
                            saved_out = Some((out_handle as isize, orig_out));
                        }
                    }
                }

                Ok(Self {
                    input_handle: Some((in_handle as isize, orig_in)),
                    output_handle: saved_out,
                })
            }
        }

        pub fn is_raw(&self) -> bool {
            self.input_handle.is_some()
        }
    }

    impl Drop for RawTerminalState {
        fn drop(&mut self) {
            // Safety: restoring previously saved Windows console modes.
            unsafe {
                if let Some((handle, orig_mode)) = self.input_handle {
                    let _ = SetConsoleMode(handle as HANDLE, orig_mode);
                }
                if let Some((handle, orig_mode)) = self.output_handle {
                    let _ = SetConsoleMode(handle as HANDLE, orig_mode);
                }
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use crate::UiError;

    pub struct RawTerminalState;

    impl RawTerminalState {
        pub fn enter() -> Result<Self, UiError> {
            Ok(Self)
        }

        pub fn is_raw(&self) -> bool {
            false
        }
    }
}

/// RAII guard that switches the host terminal into raw mode (when stdin is a TTY/console)
/// and restores the original terminal settings automatically on `Drop`.
///
/// When stdin is not a TTY (e.g., pipes, redirected files, or automated test harnesses),
/// `RawTerminalGuard::enter()` succeeds and degrades gracefully to line mode (`is_raw() == false`).
pub struct RawTerminalGuard {
    state: platform::RawTerminalState,
}

impl RawTerminalGuard {
    /// Attempts to switch stdin into raw mode.
    pub fn enter() -> Result<Self, UiError> {
        Ok(Self {
            state: platform::RawTerminalState::enter()?,
        })
    }

    /// Returns `true` if raw mode is active, or `false` if stdin is not a TTY.
    pub fn is_raw(&self) -> bool {
        self.state.is_raw()
    }
}

/// Output produced by [`SerialEscapeDecoder::feed_byte`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialEscapeOutput {
    /// Forward a single byte to the guest UART.
    Byte(u8),
    /// Trigger a host VM control action.
    Control(ControlAction),
}

/// Stateful decoder for `Ctrl+A` (`0x01`) serial console escape sequences:
/// - `Ctrl+A`, `x` -> [`ControlAction::Quit`]
/// - `Ctrl+A`, `s` -> [`ControlAction::SaveSnapshot`]
/// - `Ctrl+A`, `r` -> [`ControlAction::LoadSnapshot`]
/// - `Ctrl+A`, `n` -> [`ControlAction::ToggleNetwork`]
/// - `Ctrl+A`, `l` -> [`ControlAction::LockRam`]
/// - `Ctrl+A`, `a` -> literal `0x01` byte forwarded to guest
#[derive(Debug, Default, Clone)]
pub struct SerialEscapeDecoder {
    escape_pending: bool,
}

impl SerialEscapeDecoder {
    /// Escape prefix byte (`Ctrl+A`).
    pub const ESCAPE_BYTE: u8 = 0x01;

    /// Creates a new decoder in normal pass-through state.
    pub fn new() -> Self {
        Self {
            escape_pending: false,
        }
    }

    /// Returns `true` if the previous byte was `Ctrl+A` and the decoder is awaiting the command key.
    pub fn is_escape_pending(&self) -> bool {
        self.escape_pending
    }

    /// Feeds one byte from host stdin into the decoder.
    pub fn feed_byte(&mut self, byte: u8) -> Option<SerialEscapeOutput> {
        if self.escape_pending {
            if byte == Self::ESCAPE_BYTE {
                // Keep awaiting the command key if Ctrl+A is repeated.
                return None;
            }
            self.escape_pending = false;
            return match byte {
                b'x' => Some(SerialEscapeOutput::Control(ControlAction::Quit)),
                b's' => Some(SerialEscapeOutput::Control(ControlAction::SaveSnapshot)),
                b'r' => Some(SerialEscapeOutput::Control(ControlAction::LoadSnapshot)),
                b'n' => Some(SerialEscapeOutput::Control(ControlAction::ToggleNetwork)),
                b'l' => Some(SerialEscapeOutput::Control(ControlAction::LockRam)),
                b'a' => Some(SerialEscapeOutput::Byte(Self::ESCAPE_BYTE)),
                _ => None,
            };
        }

        if byte == Self::ESCAPE_BYTE {
            self.escape_pending = true;
            None
        } else {
            Some(SerialEscapeOutput::Byte(byte))
        }
    }

    /// Feeds a slice of bytes from host stdin, returning guest UART bytes and any triggered
    /// control actions in order.
    pub fn feed_slice(&mut self, bytes: &[u8]) -> (Vec<u8>, Vec<ControlAction>) {
        let mut guest_bytes = Vec::with_capacity(bytes.len());
        let mut actions = Vec::new();
        for &b in bytes {
            match self.feed_byte(b) {
                Some(SerialEscapeOutput::Byte(out)) => guest_bytes.push(out),
                Some(SerialEscapeOutput::Control(act)) => actions.push(act),
                None => {}
            }
        }
        (guest_bytes, actions)
    }
}

/// Short help string summarizing headless serial console escape keys.
pub fn escape_help_text() -> &'static str {
    "Serial console active (Ctrl+A x: quit, s: snapshot, r: restore, n: toggle net, l: lock RAM, a: send Ctrl+A)"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_bytes_pass_through() {
        let mut dec = SerialEscapeDecoder::new();
        let (guest, actions) = dec.feed_slice(b"hello\r\n");
        assert_eq!(guest, b"hello\r\n");
        assert!(actions.is_empty());
        assert!(!dec.is_escape_pending());
    }

    #[test]
    fn ctrl_a_escape_commands() {
        let mut dec = SerialEscapeDecoder::new();

        assert_eq!(dec.feed_byte(0x01), None);
        assert!(dec.is_escape_pending());
        assert_eq!(
            dec.feed_byte(b'x'),
            Some(SerialEscapeOutput::Control(ControlAction::Quit))
        );
        assert!(!dec.is_escape_pending());

        assert_eq!(dec.feed_byte(0x01), None);
        assert_eq!(
            dec.feed_byte(b's'),
            Some(SerialEscapeOutput::Control(ControlAction::SaveSnapshot))
        );

        assert_eq!(dec.feed_byte(0x01), None);
        assert_eq!(
            dec.feed_byte(b'r'),
            Some(SerialEscapeOutput::Control(ControlAction::LoadSnapshot))
        );

        assert_eq!(dec.feed_byte(0x01), None);
        assert_eq!(
            dec.feed_byte(b'n'),
            Some(SerialEscapeOutput::Control(ControlAction::ToggleNetwork))
        );

        assert_eq!(dec.feed_byte(0x01), None);
        assert_eq!(
            dec.feed_byte(b'l'),
            Some(SerialEscapeOutput::Control(ControlAction::LockRam))
        );

        // Ctrl+A followed by 'a' emits literal 0x01 to guest.
        assert_eq!(dec.feed_byte(0x01), None);
        assert_eq!(dec.feed_byte(b'a'), Some(SerialEscapeOutput::Byte(0x01)));
    }

    #[test]
    fn unknown_escape_is_consumed_and_recovers() {
        let mut dec = SerialEscapeDecoder::new();
        let (guest, actions) = dec.feed_slice(&[b'A', 0x01, b'?', b'B']);
        assert_eq!(guest, b"AB");
        assert!(actions.is_empty());
        assert!(!dec.is_escape_pending());
    }

    #[test]
    fn escape_spanning_multiple_slices() {
        let mut dec = SerialEscapeDecoder::new();
        let (g1, a1) = dec.feed_slice(&[b'l', b's', 0x01]);
        assert_eq!(g1, b"ls");
        assert!(a1.is_empty());
        assert!(dec.is_escape_pending());

        let (g2, a2) = dec.feed_slice(&[b's', b'\n']);
        assert_eq!(g2, b"\n");
        assert_eq!(a2, vec![ControlAction::SaveSnapshot]);
        assert!(!dec.is_escape_pending());
    }

    #[test]
    fn repeated_ctrl_a_stays_in_escape_mode() {
        let mut dec = SerialEscapeDecoder::new();
        let (guest, actions) = dec.feed_slice(&[0x01, 0x01, b'a']);
        assert_eq!(guest, vec![0x01]);
        assert!(actions.is_empty());
    }
}
