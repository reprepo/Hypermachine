//! Passphrase acquisition helpers: `--passphrase-env`, `--passphrase-file`, and cross-platform
//! echoless interactive terminal prompts (Unix `termios` / Windows console mode) with RAII restore
//! and automatic `zeroize` cleanup.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use clap::Args;
use zeroize::Zeroizing;

/// Reusable CLI flags for non-interactive passphrase input without exposing secrets in `argv`/`ps`.
#[derive(Debug, Clone, Args, Default)]
pub struct PassphraseArgs {
    /// Read encryption passphrase from the named environment variable
    #[arg(long, value_name = "VAR")]
    pub passphrase_env: Option<String>,
    /// Read encryption passphrase from a file (trailing CR/LF trimmed)
    #[arg(long, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
}

impl PassphraseArgs {
    /// Returns `true` if either `--passphrase-env` or `--passphrase-file` was supplied.
    pub fn is_specified(&self) -> bool {
        self.passphrase_env.is_some() || self.passphrase_file.is_some()
    }
}

/// Resolves a passphrase from `--passphrase-env`, `--passphrase-file`, or an echoless interactive
/// terminal prompt. When `confirm` is `true` and prompting interactively, asks for confirmation.
pub fn resolve_passphrase(
    args: &PassphraseArgs,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if args.passphrase_env.is_some() && args.passphrase_file.is_some() {
        return Err("cannot specify both --passphrase-env and --passphrase-file".to_string());
    }

    if let Some(var) = &args.passphrase_env {
        let val = std::env::var(var)
            .map_err(|_| format!("environment variable '{var}' is not set or not valid UTF-8"))?;
        let mut bytes = Zeroizing::new(val.into_bytes());
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        if bytes.is_empty() {
            return Err(format!("passphrase in environment variable '{var}' is empty"));
        }
        return Ok(bytes);
    }

    if let Some(path) = &args.passphrase_file {
        let raw = std::fs::read(path)
            .map_err(|e| format!("failed to read passphrase file {}: {e}", path.display()))?;
        let mut bytes = Zeroizing::new(raw);
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        if bytes.is_empty() {
            return Err(format!(
                "passphrase file {} is empty",
                path.display()
            ));
        }
        return Ok(bytes);
    }

    let first = prompt_passphrase_echoless(prompt)?;
    if confirm {
        let second = prompt_passphrase_echoless("Confirm passphrase: ")?;
        if first.as_slice() != second.as_slice() {
            return Err("passphrases do not match".to_string());
        }
    }
    Ok(first)
}

#[cfg(unix)]
mod echo_guard {
    use std::mem::MaybeUninit;

    pub struct EchoOffGuard {
        fd: libc::c_int,
        original: Option<libc::termios>,
    }

    impl EchoOffGuard {
        pub fn enter() -> Result<Self, String> {
            let fd = libc::STDIN_FILENO;
            // Safety: POSIX isatty check on standard input descriptor.
            if unsafe { libc::isatty(fd) } != 1 {
                return Ok(Self { fd, original: None });
            }
            let mut orig = MaybeUninit::<libc::termios>::zeroed();
            // Safety: fd is a valid TTY and orig points to writable termios storage.
            if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
                return Err(format!(
                    "failed to query terminal attributes: {}",
                    std::io::Error::last_os_error()
                ));
            }
            // Safety: tcgetattr succeeded.
            let original = unsafe { orig.assume_init() };
            let mut no_echo = original;
            no_echo.c_lflag &= !libc::ECHO;
            no_echo.c_lflag |= libc::ECHONL;
            // Safety: no_echo is a valid termios struct.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
                return Err(format!(
                    "failed to disable terminal echo: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self {
                fd,
                original: Some(original),
            })
        }

        pub fn is_tty(&self) -> bool {
            self.original.is_some()
        }
    }

    impl Drop for EchoOffGuard {
        fn drop(&mut self) {
            if let Some(orig) = &self.original {
                // Safety: restoring previously saved termios settings.
                unsafe {
                    let _ = libc::tcsetattr(self.fd, libc::TCSANOW, orig);
                }
            }
        }
    }
}

#[cfg(windows)]
mod echo_guard {
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, SetConsoleMode, CONSOLE_MODE, ENABLE_ECHO_INPUT,
        STD_INPUT_HANDLE,
    };

    pub struct EchoOffGuard {
        handle: Option<(isize, CONSOLE_MODE)>,
    }

    impl EchoOffGuard {
        pub fn enter() -> Result<Self, String> {
            // Safety: Win32 console handle queries and mode configuration.
            unsafe {
                let h = GetStdHandle(STD_INPUT_HANDLE);
                if h.is_null() || h == INVALID_HANDLE_VALUE {
                    return Ok(Self { handle: None });
                }
                let mut orig: CONSOLE_MODE = 0;
                if GetConsoleMode(h, &mut orig) == 0 {
                    return Ok(Self { handle: None });
                }
                let no_echo = orig & !ENABLE_ECHO_INPUT;
                if SetConsoleMode(h, no_echo) == 0 {
                    return Err(format!(
                        "failed to disable Windows console echo: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                Ok(Self {
                    handle: Some((h as isize, orig)),
                })
            }
        }

        pub fn is_tty(&self) -> bool {
            self.handle.is_some()
        }
    }

    impl Drop for EchoOffGuard {
        fn drop(&mut self) {
            if let Some((h, orig)) = self.handle {
                // Safety: restoring previously saved Windows console mode.
                unsafe {
                    let _ = SetConsoleMode(h as HANDLE, orig);
                }
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod echo_guard {
    pub struct EchoOffGuard;

    impl EchoOffGuard {
        pub fn enter() -> Result<Self, String> {
            Ok(Self)
        }

        pub fn is_tty(&self) -> bool {
            false
        }
    }
}

/// Prompts for a passphrase on stderr and reads one line from stdin with terminal echo disabled.
///
/// Reads byte-by-byte directly into a [`Zeroizing<Vec<u8>>`] so no extra buffered copies remain.
pub fn prompt_passphrase_echoless(prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut stderr = io::stderr();
    write!(stderr, "{prompt}")
        .and_then(|()| stderr.flush())
        .map_err(|e| format!("failed to write passphrase prompt: {e}"))?;

    let guard = echo_guard::EchoOffGuard::enter()?;
    let is_tty = guard.is_tty();

    let mut stdin = io::stdin();
    let mut pass = Zeroizing::new(Vec::with_capacity(64));
    let mut byte = [0u8; 1];

    loop {
        match stdin.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    pass.push(byte[0]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                drop(guard);
                if is_tty {
                    let _ = writeln!(io::stderr());
                }
                return Err("passphrase prompt interrupted".to_string());
            }
            Err(e) => {
                drop(guard);
                return Err(format!("failed to read passphrase from stdin: {e}"));
            }
        }
    }

    drop(guard);
    #[cfg(windows)]
    if is_tty {
        let _ = writeln!(io::stderr());
    }
    #[cfg(not(windows))]
    let _ = is_tty;

    if pass.is_empty() {
        return Err("passphrase must not be empty".to_string());
    }
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_file_reads_and_trims_crlf() {
        let path = std::env::temp_dir().join(format!(
            "isovm-passfile-test-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, b"hunter2-secret\r\n").unwrap();

        let args = PassphraseArgs {
            passphrase_env: None,
            passphrase_file: Some(path.clone()),
        };
        let pass = resolve_passphrase(&args, "Pass: ", true).unwrap();
        assert_eq!(pass.as_slice(), b"hunter2-secret");

        // Empty file (only newlines) must be rejected.
        std::fs::write(&path, b"\r\n").unwrap();
        let err = resolve_passphrase(&args, "Pass: ", false).unwrap_err();
        assert!(err.contains("empty"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn passphrase_env_reads_and_rejects_conflict() {
        let var = format!("ISOVM_TEST_PASSPHRASE_{}", std::process::id());
        std::env::set_var(&var, "env-secret-42\n");

        let args = PassphraseArgs {
            passphrase_env: Some(var.clone()),
            passphrase_file: None,
        };
        let pass = resolve_passphrase(&args, "Pass: ", true).unwrap();
        assert_eq!(pass.as_slice(), b"env-secret-42");

        // Specifying both env and file is rejected.
        let both = PassphraseArgs {
            passphrase_env: Some(var.clone()),
            passphrase_file: Some(PathBuf::from("/tmp/unused")),
        };
        let err = resolve_passphrase(&both, "Pass: ", false).unwrap_err();
        assert!(err.contains("cannot specify both"));

        std::env::remove_var(&var);
    }
}
