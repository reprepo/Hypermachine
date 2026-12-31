//! User-space process sandboxing (Windows Job Object, Restricted Token, Mitigations; Linux rlimit/seccomp).

#[cfg(unix)]
mod unix_impl;
#[cfg(windows)]
mod windows_impl;

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed host overhead added to guest RAM for the hard sandbox memory ceiling (128 MiB).
pub const SANDBOX_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;

/// Configuration for process-level VM sandboxing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub guest_ram_bytes: u64,
    pub allow_jit: bool,
    pub two_process_isolation: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            guest_ram_bytes: 512 * 1024 * 1024,
            allow_jit: false,
            two_process_isolation: false,
        }
    }
}

impl SandboxConfig {
    /// Total memory ceiling enforced by the sandbox (`guest_ram_bytes + SANDBOX_OVERHEAD_BYTES`).
    pub fn memory_limit_bytes(&self) -> u64 {
        self.guest_ram_bytes.saturating_add(SANDBOX_OVERHEAD_BYTES)
    }
}

/// Errors produced when configuring or enforcing OS sandbox boundaries.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("invalid sandbox configuration: {0}")]
    InvalidConfig(String),
    #[error("platform sandbox error in {operation} (code {code}): {message}")]
    PlatformError {
        operation: &'static str,
        code: i64,
        message: String,
    },
    #[error("failed to spawn sandboxed worker: {0}")]
    SpawnFailed(#[from] std::io::Error),
    #[error("failed waiting for sandboxed worker: {0}")]
    WaitFailed(String),
    #[error("sandboxing is unsupported on platform: {0}")]
    UnsupportedPlatform(&'static str),
}

/// Report describing which OS-level protections were successfully activated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SandboxStatus {
    pub platform: &'static str,
    pub memory_limit_bytes: u64,
    pub job_or_rlimit_applied: bool,
    pub restricted_token_or_no_new_privs: bool,
    pub mitigations_or_seccomp_applied: bool,
    pub dynamic_code_prohibited: bool,
    pub notes: Vec<String>,
}

/// Handle to a sandboxed worker subprocess launched by [`spawn_sandboxed_worker`].
pub struct SandboxedChild {
    #[cfg(windows)]
    inner: windows_impl::WindowsChild,
    #[cfg(unix)]
    inner: unix_impl::UnixChild,
}

impl SandboxedChild {
    /// OS process identifier (PID) of the sandboxed worker.
    pub fn id(&self) -> u32 {
        self.inner.id()
    }

    /// Block until the sandboxed worker exits and return its exit code.
    pub fn wait(&mut self) -> Result<i32, SandboxError> {
        self.inner.wait()
    }

    /// Forcefully terminate the sandboxed worker (and its Job Object on Windows).
    pub fn kill(&mut self) -> Result<(), SandboxError> {
        self.inner.kill()
    }
}

/// Apply user-space sandbox restrictions to the current process.
///
/// - **Windows:** Job Object (memory/process/UI/kill-on-close limits) + Process Mitigation Policies
///   (DEP, ASLR, no child processes, and Dynamic Code prohibition when `!config.allow_jit`).
/// - **Linux/Unix:** `setrlimit` (`RLIMIT_CORE=0`, `RLIMIT_NOFILE`, `RLIMIT_AS`),
///   `PR_SET_NO_NEW_PRIVS`, and an x86_64 `seccomp-bpf` filter blocking privilege/exec escapes.
pub fn apply_self_sandbox(config: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
    validate_config(config)?;

    #[cfg(windows)]
    {
        windows_impl::apply_self_sandbox(config)
    }
    #[cfg(unix)]
    {
        unix_impl::apply_self_sandbox(config)
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
    }
}

/// Launch a worker executable inside an OS sandbox boundary.
///
/// - **Windows:** Creates a Job Object and a Low Integrity Restricted Token (`S-1-16-4096`),
///   spawns the worker suspended via `CreateProcessAsUserW` (falling back to `CreateProcessW`),
///   assigns it to the Job Object, and resumes execution.
/// - **Linux/Unix:** Applies `setrlimit` and `PR_SET_NO_NEW_PRIVS` in `pre_exec` before `execve`.
pub fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> Result<SandboxedChild, SandboxError> {
    validate_config(config)?;

    #[cfg(windows)]
    {
        let inner = windows_impl::spawn_sandboxed_worker(exe, args, config)?;
        Ok(SandboxedChild { inner })
    }
    #[cfg(unix)]
    {
        let inner = unix_impl::spawn_sandboxed_worker(exe, args, config)?;
        Ok(SandboxedChild { inner })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (exe, args);
        Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
    }
}

fn validate_config(config: &SandboxConfig) -> Result<(), SandboxError> {
    if config.guest_ram_bytes == 0 {
        return Err(SandboxError::InvalidConfig(
            "guest_ram_bytes must be greater than zero".to_string(),
        ));
    }
    Ok(())
}

/// Format an executable path and argument list into a Windows `CommandLineToArgvW`-compatible command line.
#[allow(dead_code)]
pub(crate) fn format_windows_command_line(exe: &Path, args: &[String]) -> String {
    let mut out = String::new();
    push_windows_arg(&mut out, &exe.to_string_lossy());
    for arg in args {
        out.push(' ');
        push_windows_arg(&mut out, arg);
    }
    out
}

#[allow(dead_code)]
fn push_windows_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }

    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn memory_limit_adds_overhead_without_overflow() {
        let cfg = SandboxConfig {
            guest_ram_bytes: 512 * 1024 * 1024,
            allow_jit: false,
            two_process_isolation: true,
        };
        assert_eq!(cfg.memory_limit_bytes(), 640 * 1024 * 1024);

        let max_cfg = SandboxConfig {
            guest_ram_bytes: u64::MAX,
            allow_jit: false,
            two_process_isolation: false,
        };
        assert_eq!(max_cfg.memory_limit_bytes(), u64::MAX);
    }

    #[test]
    fn zero_ram_config_is_rejected() {
        let cfg = SandboxConfig {
            guest_ram_bytes: 0,
            allow_jit: false,
            two_process_isolation: false,
        };
        assert!(matches!(
            apply_self_sandbox(&cfg),
            Err(SandboxError::InvalidConfig(_))
        ));
        assert!(matches!(
            spawn_sandboxed_worker(Path::new("/bin/true"), &[], &cfg),
            Err(SandboxError::InvalidConfig(_))
        ));
    }

    #[test]
    fn windows_command_line_quoting_handles_spaces_and_quotes() {
        let exe = PathBuf::from(r"C:\Program Files\IsoVM\isovm.exe");
        let args = vec![
            "--ram".to_string(),
            "512M".to_string(),
            r#"--label=my "vm" path\"#.to_string(),
        ];
        let cmd = format_windows_command_line(&exe, &args);
        assert_eq!(
            cmd,
            r#""C:\Program Files\IsoVM\isovm.exe" --ram 512M "--label=my \"vm\" path\\""#
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn linux_x86_64_seccomp_bpf_program_blocks_and_allows_expected_syscalls() {
        use crate::unix_impl::seccomp::{
            build_x86_64_filter, deny_eperm_action, AUDIT_ARCH_X86_64, BLOCKED_X86_64_SYSCALLS,
            BPF_JMP_JEQ_K, BPF_LD_W_ABS, BPF_RET_K, SECCOMP_RET_ALLOW,
        };

        let prog = build_x86_64_filter();

        // Tiny deterministic evaluator for our classic BPF program over (arch, nr).
        let eval = |arch: u32, nr: u32| -> u32 {
            let mut pc = 0usize;
            let mut acc = 0u32;
            while pc < prog.len() {
                let insn = prog[pc];
                match insn.code {
                    BPF_LD_W_ABS => {
                        acc = match insn.k {
                            0 => nr,
                            4 => arch,
                            other => panic!("unexpected seccomp_data offset {other}"),
                        };
                        pc += 1;
                    }
                    BPF_JMP_JEQ_K => {
                        let offset = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                        pc += 1 + offset;
                    }
                    BPF_RET_K => return insn.k,
                    other => panic!("unexpected BPF opcode {other:#x}"),
                }
            }
            panic!("BPF program fell off end without RET");
        };

        let deny = deny_eperm_action();

        // Every listed dangerous syscall must be denied with EPERM on x86_64.
        for &nr in BLOCKED_X86_64_SYSCALLS {
            assert_eq!(
                eval(AUDIT_ARCH_X86_64, nr),
                deny,
                "expected syscall {nr} to be denied"
            );
        }

        // Common safe syscalls (read=0, write=1, mmap=9, futex=202, exit_group=231) must be allowed.
        for &nr in &[0u32, 1, 9, 202, 231] {
            assert_eq!(
                eval(AUDIT_ARCH_X86_64, nr),
                SECCOMP_RET_ALLOW,
                "expected safe syscall {nr} to be allowed"
            );
        }

        // Non-x86_64 compat ABI (e.g. AUDIT_ARCH_I386 = 0x40000003) must be denied.
        assert_eq!(eval(0x4000_0003, 0), deny);
    }

    #[cfg(unix)]
    #[test]
    fn unix_spawn_sandboxed_worker_runs_harmless_command() {
        let cfg = SandboxConfig {
            guest_ram_bytes: 64 * 1024 * 1024,
            allow_jit: false,
            two_process_isolation: true,
        };
        let true_path = if Path::new("/bin/true").exists() {
            Path::new("/bin/true")
        } else {
            Path::new("/usr/bin/true")
        };
        if true_path.exists() {
            let mut child = spawn_sandboxed_worker(true_path, &[], &cfg)
                .expect("expected sandboxed worker spawn to succeed");
            assert!(child.id() > 0);
            let exit_code = child.wait().expect("expected wait to succeed");
            assert_eq!(exit_code, 0);
        }
    }
}
