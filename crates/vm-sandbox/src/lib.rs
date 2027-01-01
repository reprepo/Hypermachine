//! User-space process sandboxing (Windows Job Object, Restricted Token, Mitigations; Linux rlimit/seccomp)
//! and hardened external child-process launch helpers.

#[cfg(unix)]
mod unix_impl;
#[cfg(windows)]
mod windows_impl;

use std::path::Path;
use std::process::{Child, Command};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Fixed host overhead added to guest RAM for the hard sandbox memory ceiling (128 MiB).
pub const SANDBOX_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;

/// Safe baseline environment variables allowed on Unix child processes.
#[cfg(not(windows))]
const BASE_ALLOWED_ENV_KEYS: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM", "TZ"];

/// Additional environment variables allowed on Unix when GUI display access is requested.
#[cfg(not(windows))]
const UNIX_GUI_ENV_KEYS: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XAUTHORITY"];

/// Safe baseline environment variables allowed on Windows child processes (matched case-insensitively).
#[cfg(windows)]
const BASE_ALLOWED_ENV_KEYS: &[&str] = &[
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "LOCALAPPDATA",
    "USERPROFILE",
    "APPDATA",
    "SYSTEMDRIVE",
    "PROGRAMDATA",
];

fn default_true() -> bool {
    true
}

/// Configuration for process-level VM sandboxing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub guest_ram_bytes: u64,
    pub allow_jit: bool,
    pub two_process_isolation: bool,
    /// Enforce strict Win32 Job Object UI restrictions (`JOB_OBJECT_UILIMIT_*`).
    ///
    /// Defaults to `true` in [`SandboxConfig::for_guest_ram`] / [`Default`] for headless
    /// and worker processes. GUI host processes that create Win32 windows, DPI/DWM surfaces,
    /// or IME contexts should set this to `false`.
    #[serde(default = "default_true")]
    pub restrict_ui: bool,
    /// Drop the Windows worker token integrity level to Low IL (`S-1-16-4096`).
    ///
    /// Defaults to `false` because Low-IL processes cannot open user-writable Medium-IL
    /// `.isodisk` / `.isosnap` files for read/write under Windows Mandatory Integrity Control
    /// (`NO_WRITE_UP`). Even when `false`, the worker still runs under a Restricted Token
    /// (`DISABLE_MAX_PRIVILEGE`), hardened Job Object limits, sanitized environment, and
    /// Process Mitigation Policies. Callers that do not require RW host file access may opt
    /// into `low_integrity = true`.
    #[serde(default)]
    pub low_integrity: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self::for_guest_ram(512 * 1024 * 1024)
    }
}

impl SandboxConfig {
    /// Construct a hardened default [`SandboxConfig`] for `guest_ram_bytes`.
    pub fn for_guest_ram(guest_ram_bytes: u64) -> Self {
        Self {
            guest_ram_bytes,
            allow_jit: false,
            two_process_isolation: false,
            restrict_ui: true,
            low_integrity: false,
        }
    }

    /// Total memory ceiling enforced by the sandbox (`guest_ram_bytes + SANDBOX_OVERHEAD_BYTES`).
    pub fn memory_limit_bytes(&self) -> u64 {
        self.guest_ram_bytes.saturating_add(SANDBOX_OVERHEAD_BYTES)
    }
}

/// Configuration for sandboxing external child processes (such as QEMU or `swtpm`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChildProcessSandbox {
    pub memory_limit_bytes: Option<u64>,
    pub allow_gui_env: bool,
    pub extra_allowed_env: Vec<String>,
    pub close_extra_fds: bool,
    pub kill_on_parent_exit: bool,
    pub no_new_privs: bool,
    pub disable_core_dumps: bool,
}

impl Default for ChildProcessSandbox {
    fn default() -> Self {
        Self {
            memory_limit_bytes: None,
            allow_gui_env: false,
            extra_allowed_env: Vec::new(),
            close_extra_fds: true,
            kill_on_parent_exit: true,
            no_new_privs: true,
            disable_core_dumps: true,
        }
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

    /// Block until the sandboxed worker exits and return its exit code
    /// (on Unix, signal termination returns `128 + signal`).
    pub fn wait(&mut self) -> Result<i32, SandboxError> {
        self.inner.wait()
    }

    /// Forcefully terminate the sandboxed worker (and its Job Object on Windows).
    pub fn kill(&mut self) -> Result<(), SandboxError> {
        self.inner.kill()
    }
}

/// RAII guard holding an OS job object attached to an external child process.
///
/// On Windows, dropping this guard closes the Job Object handle, terminating the
/// attached child process tree via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub struct SandboxJobGuard {
    #[cfg(windows)]
    _inner: windows_impl::WindowsJobGuard,
    #[cfg(not(windows))]
    _private: (),
}

/// Capture a sanitized allowlist of environment variables from the current process environment.
///
/// - **Unix:** `PATH`, `LANG`, `LC_ALL`, `TERM`, `TZ`, plus `DISPLAY`, `WAYLAND_DISPLAY`,
///   `XDG_RUNTIME_DIR`, `XAUTHORITY` when `allow_gui_env` is `true`.
/// - **Windows:** `SystemRoot`, `WINDIR`, `TEMP`, `TMP`, `PATH`, `PATHEXT`, `COMSPEC`,
///   `LOCALAPPDATA`, `USERPROFILE`, `APPDATA`, `SYSTEMDRIVE`, `PROGRAMDATA`
///   (matched ASCII case-insensitively).
///
/// Sensitive host variables such as `LD_PRELOAD`, `LD_LIBRARY_PATH`, `SSH_AUTH_SOCK`,
/// `HTTP_PROXY`, `HTTPS_PROXY`, cloud credentials (`AWS_*`), and tokens are never leaked
/// unless explicitly listed in `extra_keys`.
pub fn sanitized_env_allowlist(
    allow_gui_env: bool,
    extra_keys: &[String],
) -> Vec<(String, String)> {
    sanitized_env_allowlist_from(std::env::vars(), allow_gui_env, extra_keys)
}

pub(crate) fn sanitized_env_allowlist_from<I>(
    env_vars: I,
    allow_gui_env: bool,
    extra_keys: &[String],
) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (String, String)>,
{
    let is_allowed_key = |key: &str| -> bool {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return false;
        }
        #[cfg(windows)]
        {
            let _ = allow_gui_env;
            BASE_ALLOWED_ENV_KEYS
                .iter()
                .any(|allowed| key.eq_ignore_ascii_case(allowed))
                || extra_keys
                    .iter()
                    .any(|allowed| !allowed.is_empty() && key.eq_ignore_ascii_case(allowed))
        }
        #[cfg(not(windows))]
        {
            BASE_ALLOWED_ENV_KEYS.contains(&key)
                || (allow_gui_env && UNIX_GUI_ENV_KEYS.contains(&key))
                || extra_keys.iter().any(|allowed| allowed == key)
        }
    };

    let mut result: Vec<(String, String)> = env_vars
        .into_iter()
        .filter(|(k, v)| is_allowed_key(k) && !v.contains('\0'))
        .collect();

    #[cfg(windows)]
    result.sort_by(|(a, _), (b, _)| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()));
    #[cfg(not(windows))]
    result.sort_by(|(a, _), (b, _)| a.cmp(b));

    result
}

/// Configure an external [`Command`] (such as QEMU or `swtpm`) with sanitized environment
/// variables and OS-level pre-exec hardening.
///
/// Clears the inherited environment and repopulates it strictly from [`sanitized_env_allowlist`].
/// On Unix, registers a `pre_exec` hook applying `PR_SET_PDEATHSIG(SIGKILL)` (with parent-PID
/// race check), `PR_SET_DUMPABLE(0)`, `RLIMIT_CORE=0`, `PR_SET_NO_NEW_PRIVS`, optional memory
/// `RLIMIT_AS`/`RLIMIT_DATA`, and closing inherited file descriptors >= 3.
pub fn configure_external_command(cmd: &mut Command, cfg: &ChildProcessSandbox) {
    cmd.env_clear();
    for (k, v) in sanitized_env_allowlist(cfg.allow_gui_env, &cfg.extra_allowed_env) {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    unix_impl::configure_external_command(cmd, cfg);
}

/// Attach an already-spawned external child process to an OS sandbox job container.
///
/// - **Windows:** Creates a Job Object with
///   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`
///   plus optional `JOB_OBJECT_LIMIT_JOB_MEMORY`, assigns the child process handle to it,
///   and returns `Ok(Some(SandboxJobGuard))`. Dropping the guard closes the Job Object handle.
/// - **Unix:** Returns `Ok(None)` (parent-death and resource limits are applied via
///   [`configure_external_command`]).
pub fn attach_child_to_sandbox_job(
    child: &Child,
    memory_limit_bytes: Option<u64>,
) -> Result<Option<SandboxJobGuard>, SandboxError> {
    if memory_limit_bytes == Some(0) {
        return Err(SandboxError::InvalidConfig(
            "memory_limit_bytes must be greater than zero when specified".to_string(),
        ));
    }

    #[cfg(windows)]
    {
        let inner = windows_impl::attach_child_to_sandbox_job(child, memory_limit_bytes)?;
        Ok(Some(SandboxJobGuard { _inner: inner }))
    }
    #[cfg(not(windows))]
    {
        let _ = child;
        Ok(None)
    }
}

/// Apply user-space sandbox restrictions to the current process (fail-closed / `strict = true`).
///
/// - **Windows:** Job Object (memory/process/UI/kill-on-close/die-on-unhandled-exception limits)
///   + Process Mitigation Policies (DEP, ASLR, no child processes, and Dynamic Code prohibition
///   when `!config.allow_jit`).
/// - **Linux/Unix:** `setrlimit` (`RLIMIT_CORE=0`, `RLIMIT_MEMLOCK=0`, `RLIMIT_NOFILE`,
///   `RLIMIT_AS`), `PR_SET_DUMPABLE(0)`, `PR_SET_NO_NEW_PRIVS`, and an x86_64 `seccomp-bpf`
///   filter blocking privilege/exec/process-creation/kernel-attack-surface escapes.
pub fn apply_self_sandbox(config: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
    apply_self_sandbox_with_strict(config, true)
}

/// Apply user-space sandbox restrictions to the current process with explicit strictness control.
///
/// When `strict` is `true`, failures to enforce mandatory kernel restrictions (such as
/// `PR_SET_NO_NEW_PRIVS` or `seccomp-bpf` on Linux, or Job Object assignment on Windows)
/// return `Err(SandboxError::...)` instead of continuing degraded.
pub fn apply_self_sandbox_with_strict(
    config: &SandboxConfig,
    strict: bool,
) -> Result<SandboxStatus, SandboxError> {
    validate_config(config)?;

    #[cfg(windows)]
    {
        windows_impl::apply_self_sandbox(config, strict)
    }
    #[cfg(unix)]
    {
        unix_impl::apply_self_sandbox(config, strict)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = strict;
        Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
    }
}

/// Launch a worker executable inside an OS sandbox boundary (fail-closed / `strict = true`).
///
/// - **Windows:** Creates a hardened Job Object and a Low Integrity Restricted Token
///   (`S-1-16-4096`), builds an explicit sanitized Unicode environment block, spawns the worker
///   suspended via `CreateProcessAsUserW` (failing closed instead of falling back to unrestricted
///   `CreateProcessW`), assigns it to the Job Object, and resumes execution.
/// - **Linux/Unix:** Sanitizes the environment, closes inherited FDs >= 3, and applies
///   `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_DUMPABLE(0)`, `setrlimit`, and `PR_SET_NO_NEW_PRIVS`
///   in `pre_exec` before `execve`.
pub fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> Result<SandboxedChild, SandboxError> {
    spawn_sandboxed_worker_with_strict(exe, args, config, true)
}

/// Launch a worker executable inside an OS sandbox boundary with explicit strictness control.
///
/// When `strict` is `false`, allows controlled fallback (e.g. `CreateProcessW` + Job Object on
/// Windows when `CreateProcessAsUserW` is denied, or best-effort `PR_SET_NO_NEW_PRIVS` on Unix).
pub fn spawn_sandboxed_worker_with_strict(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
    strict: bool,
) -> Result<SandboxedChild, SandboxError> {
    validate_config(config)?;

    #[cfg(windows)]
    {
        let inner = windows_impl::spawn_sandboxed_worker(exe, args, config, strict)?;
        Ok(SandboxedChild { inner })
    }
    #[cfg(unix)]
    {
        let inner = unix_impl::spawn_sandboxed_worker(exe, args, config, strict)?;
        Ok(SandboxedChild { inner })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (exe, args, strict);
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

/// Build a UTF-16 double-null-terminated environment block suitable for Windows
/// `CreateProcessW` / `CreateProcessAsUserW` with `CREATE_UNICODE_ENVIRONMENT`.
#[allow(dead_code)]
pub(crate) fn build_windows_env_block(vars: &[(String, String)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    sorted.sort_by(|(a, _), (b, _)| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()));

    let mut block = Vec::new();
    for (k, v) in sorted {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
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
            two_process_isolation: true,
            ..SandboxConfig::for_guest_ram(512 * 1024 * 1024)
        };
        assert_eq!(cfg.memory_limit_bytes(), 640 * 1024 * 1024);

        let max_cfg = SandboxConfig::for_guest_ram(u64::MAX);
        assert_eq!(max_cfg.memory_limit_bytes(), u64::MAX);
    }

    #[test]
    fn zero_ram_config_is_rejected() {
        let cfg = SandboxConfig::for_guest_ram(0);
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
    fn child_process_sandbox_defaults_are_hardened() {
        let cfg = ChildProcessSandbox::default();
        assert_eq!(cfg.memory_limit_bytes, None);
        assert!(!cfg.allow_gui_env);
        assert!(cfg.extra_allowed_env.is_empty());
        assert!(cfg.close_extra_fds);
        assert!(cfg.kill_on_parent_exit);
        assert!(cfg.no_new_privs);
        assert!(cfg.disable_core_dumps);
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

    #[test]
    fn windows_env_block_is_sorted_and_double_null_terminated() {
        let vars = vec![
            ("TEMP".to_string(), r"C:\Temp".to_string()),
            ("Path".to_string(), r"C:\Windows\System32".to_string()),
        ];
        let block = build_windows_env_block(&vars);
        let expected: Vec<u16> = "Path=C:\\Windows\\System32\0TEMP=C:\\Temp\0\0"
            .encode_utf16()
            .collect();
        assert_eq!(block, expected);

        // Empty block is still double-null terminated.
        assert_eq!(build_windows_env_block(&[]), vec![0u16, 0u16]);
    }

    #[test]
    fn sanitized_env_allowlist_strips_secrets_and_toggles_gui() {
        let mock_env: Vec<(String, String)> = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
            ("TERM".into(), "xterm-256color".into()),
            ("DISPLAY".into(), ":0".into()),
            ("WAYLAND_DISPLAY".into(), "wayland-0".into()),
            ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
            ("XAUTHORITY".into(), "/home/user/.Xauthority".into()),
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("LD_LIBRARY_PATH".into(), "/tmp/libs".into()),
            ("SSH_AUTH_SOCK".into(), "/tmp/ssh-agent.sock".into()),
            ("HTTP_PROXY".into(), "http://proxy:8080".into()),
            ("HTTPS_PROXY".into(), "https://proxy:8443".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "super-secret".into()),
            ("CUSTOM_SAFE_VAR".into(), "ok".into()),
        ];

        // Without GUI or extra keys: only baseline safe vars remain.
        let headless = sanitized_env_allowlist_from(mock_env.clone(), false, &[]);
        let keys: Vec<&str> = headless.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"PATH"));
        assert!(!keys.contains(&"LD_PRELOAD"));
        assert!(!keys.contains(&"LD_LIBRARY_PATH"));
        assert!(!keys.contains(&"SSH_AUTH_SOCK"));
        assert!(!keys.contains(&"HTTP_PROXY"));
        assert!(!keys.contains(&"HTTPS_PROXY"));
        assert!(!keys.contains(&"AWS_SECRET_ACCESS_KEY"));
        assert!(!keys.contains(&"CUSTOM_SAFE_VAR"));
        #[cfg(not(windows))]
        {
            assert!(keys.contains(&"LANG"));
            assert!(keys.contains(&"TERM"));
            assert!(!keys.contains(&"DISPLAY"));
            assert!(!keys.contains(&"WAYLAND_DISPLAY"));
            assert!(!keys.contains(&"XDG_RUNTIME_DIR"));
            assert!(!keys.contains(&"XAUTHORITY"));
        }

        // With GUI + extra key enabled: GUI vars and explicit extra key are included, secrets still stripped.
        let with_gui = sanitized_env_allowlist_from(
            mock_env,
            true,
            &["CUSTOM_SAFE_VAR".to_string()],
        );
        let gui_keys: Vec<&str> = with_gui.iter().map(|(k, _)| k.as_str()).collect();
        assert!(gui_keys.contains(&"CUSTOM_SAFE_VAR"));
        assert!(!gui_keys.contains(&"LD_PRELOAD"));
        assert!(!gui_keys.contains(&"SSH_AUTH_SOCK"));
        assert!(!gui_keys.contains(&"HTTP_PROXY"));
        assert!(!gui_keys.contains(&"AWS_SECRET_ACCESS_KEY"));
        #[cfg(not(windows))]
        {
            assert!(gui_keys.contains(&"DISPLAY"));
            assert!(gui_keys.contains(&"WAYLAND_DISPLAY"));
            assert!(gui_keys.contains(&"XDG_RUNTIME_DIR"));
            assert!(gui_keys.contains(&"XAUTHORITY"));
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn linux_x86_64_seccomp_bpf_program_blocks_and_allows_expected_syscalls() {
        use crate::unix_impl::seccomp::{
            build_x86_64_filter, deny_enosys_action, deny_eperm_action, AUDIT_ARCH_X86_64,
            BLOCKED_X86_64_SYSCALLS, BPF_JMP_JEQ_K, BPF_JMP_JGE_K, BPF_LD_W_ABS, BPF_RET_K,
            ENOSYS_X86_64_SYSCALLS, SECCOMP_RET_ALLOW, X32_SYSCALL_BIT,
        };

        let prog = build_x86_64_filter();

        // Deterministic evaluator for our classic BPF program over (arch, nr).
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
                    BPF_JMP_JGE_K => {
                        let offset = if acc >= insn.k { insn.jt } else { insn.jf } as usize;
                        pc += 1 + offset;
                    }
                    BPF_RET_K => return insn.k,
                    other => panic!("unexpected BPF opcode {other:#x}"),
                }
            }
            panic!("BPF program fell off end without RET");
        };

        let deny = deny_eperm_action();
        let deny_enosys = deny_enosys_action();

        // Syscalls in ENOSYS_X86_64_SYSCALLS (like clone3=435) must return ENOSYS so glibc
        // gracefully falls back to clone(56) instead of failing thread creation with EPERM.
        for &nr in ENOSYS_X86_64_SYSCALLS {
            assert_eq!(
                eval(AUDIT_ARCH_X86_64, nr),
                deny_enosys,
                "expected syscall {nr} to return ENOSYS"
            );
        }
        assert_eq!(eval(AUDIT_ARCH_X86_64, 435), deny_enosys); // clone3

        // Every listed dangerous syscall must be denied with EPERM on x86_64.
        for &nr in BLOCKED_X86_64_SYSCALLS {
            assert_eq!(
                eval(AUDIT_ARCH_X86_64, nr),
                deny,
                "expected syscall {nr} to be denied"
            );
        }

        // Explicitly verify newly hardened syscalls are denied with EPERM.
        for &nr in &[
            57u32, // fork
            58,    // vfork
            310,   // process_vm_readv
            311,   // process_vm_writev
            425,   // io_uring_setup
            321,   // bpf
            323,   // userfaultfd
            298,   // perf_event_open
            272,   // unshare
            308,   // setns
            135,   // personality
            320,   // kexec_file_load
            175,   // init_module
            313,   // finit_module
            176,   // delete_module
            117,   // setresuid
            113,   // setreuid
            119,   // setresgid
            114,   // setregid
            168,   // swapoff
            166,   // umount2
            155,   // pivot_root
        ] {
            assert_eq!(
                eval(AUDIT_ARCH_X86_64, nr),
                deny,
                "expected hardened syscall {nr} to be denied"
            );
        }

        // x32 ABI syscalls (nr >= 0x4000_0000) MUST be denied even on AUDIT_ARCH_X86_64.
        assert_eq!(eval(AUDIT_ARCH_X86_64, X32_SYSCALL_BIT), deny);
        assert_eq!(eval(AUDIT_ARCH_X86_64, 0x4000_003b), deny); // x32 execve
        assert_eq!(eval(AUDIT_ARCH_X86_64, 0x4000_0208), deny); // x32 execve_compat
        assert_eq!(eval(AUDIT_ARCH_X86_64, u32::MAX), deny);

        // Common safe syscalls (read=0, write=1, mmap=9, clone=56, futex=202, exit_group=231)
        // must remain allowed so Rust threads/std/sockets continue working.
        for &nr in &[0u32, 1, 9, 56, 202, 231] {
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
            two_process_isolation: true,
            ..SandboxConfig::for_guest_ram(64 * 1024 * 1024)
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

    #[cfg(unix)]
    #[test]
    fn unix_configure_external_command_scrubs_env_and_closes_extra_fds() {
        use std::os::unix::io::FromRawFd;

        // Spawn /bin/sh with tainted env explicitly injected before configure_external_command
        // AND verify configure_external_command clears it and strips secrets.
        let mut cmd = Command::new("/bin/sh");
        cmd.env("LD_PRELOAD", "/tmp/should_not_leak.so");
        cmd.env("AWS_SECRET_ACCESS_KEY", "top-secret-token");
        cmd.env("SSH_AUTH_SOCK", "/tmp/fake-ssh.sock");
        cmd.env("HTTP_PROXY", "http://127.0.0.1:9999");

        // Also open a non-CLOEXEC pipe fd >= 3 to confirm close_extra_fds closes it across exec.
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // Ensure read end does NOT have FD_CLOEXEC set.
        let leaked_fd = fds[0];
        assert!(leaked_fd >= 3);
        unsafe {
            let flags = libc::fcntl(leaked_fd, libc::F_GETFD);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(leaked_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC),
                0
            );
        }
        // Keep owning Files so both ends are always closed in the parent after the test.
        let _read_guard = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let _write_guard = unsafe { std::fs::File::from_raw_fd(fds[1]) };

        let cfg = ChildProcessSandbox::default();
        configure_external_command(&mut cmd, &cfg);
        cmd.args([
            "-c",
            &format!(
                "env; \
                 if [ -e /proc/self/fd/{leaked_fd} ]; then echo LEAKED_FD_OPEN; else echo LEAKED_FD_CLOSED; fi; \
                 grep -E '^(NoNewPrivs):' /proc/self/status 2>/dev/null || true; \
                 echo CORE_LIMIT=$(ulimit -c)"
            ),
        ]);

        let output = cmd
            .output()
            .expect("expected configured external command to spawn and exit");
        assert!(
            output.status.success(),
            "child failed: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("LD_PRELOAD="),
            "LD_PRELOAD leaked into child env:\n{stdout}"
        );
        assert!(
            !stdout.contains("AWS_SECRET_ACCESS_KEY="),
            "AWS_SECRET_ACCESS_KEY leaked into child env:\n{stdout}"
        );
        assert!(
            !stdout.contains("SSH_AUTH_SOCK="),
            "SSH_AUTH_SOCK leaked into child env:\n{stdout}"
        );
        assert!(
            !stdout.contains("HTTP_PROXY="),
            "HTTP_PROXY leaked into child env:\n{stdout}"
        );
        assert!(
            stdout.contains("CORE_LIMIT=0"),
            "expected RLIMIT_CORE=0 in child:\n{stdout}"
        );
        #[cfg(target_os = "linux")]
        {
            assert!(
                stdout.contains("LEAKED_FD_CLOSED"),
                "inherited extra FD {leaked_fd} was not closed in child:\n{stdout}"
            );
            assert!(
                stdout.contains("NoNewPrivs:\t1"),
                "expected NoNewPrivs: 1 in child /proc/self/status:\n{stdout}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_spawn_sandboxed_worker_reports_signal_exit_as_128_plus_signal() {
        let cfg = SandboxConfig {
            two_process_isolation: true,
            ..SandboxConfig::for_guest_ram(64 * 1024 * 1024)
        };
        let args = vec!["-c".to_string(), "kill -TERM $$".to_string()];
        let mut child = spawn_sandboxed_worker(Path::new("/bin/sh"), &args, &cfg)
            .expect("expected sandboxed worker spawn to succeed");
        let code = child.wait().expect("expected wait to succeed");
        assert_eq!(code, 128 + libc::SIGTERM);
    }

    #[cfg(unix)]
    #[test]
    fn unix_configure_external_command_preserves_exec_error_reporting() {
        let mut cmd = Command::new("/nonexistent/isovm-sandbox-binary-that-does-not-exist");
        configure_external_command(&mut cmd, &ChildProcessSandbox::default());
        let err = cmd
            .spawn()
            .expect_err("expected missing binary to still report NotFound error");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn unix_attach_child_to_sandbox_job_returns_none_and_rejects_zero_limit() {
        let mut child = Command::new("/bin/true")
            .spawn()
            .expect("expected /bin/true to spawn");
        assert!(matches!(
            attach_child_to_sandbox_job(&child, Some(0)),
            Err(SandboxError::InvalidConfig(_))
        ));
        let guard = attach_child_to_sandbox_job(&child, Some(64 * 1024 * 1024))
            .expect("expected Ok(None) on Unix");
        assert!(guard.is_none());
        let _ = child.wait();
    }

    #[test]
    fn sandbox_config_for_guest_ram_and_serde_defaults() {
        let cfg = SandboxConfig::for_guest_ram(256 * 1024 * 1024);
        assert_eq!(cfg.guest_ram_bytes, 256 * 1024 * 1024);
        assert!(!cfg.allow_jit);
        assert!(!cfg.two_process_isolation);
        assert!(cfg.restrict_ui);
        assert!(!cfg.low_integrity);

        let def = SandboxConfig::default();
        assert!(def.restrict_ui);
        assert!(!def.low_integrity);
    }

    #[cfg(unix)]
    #[test]
    fn unix_rlimit_as_includes_headroom_and_768mib_floor() {
        let small = SandboxConfig::for_guest_ram(64 * 1024 * 1024);
        assert_eq!(
            crate::unix_impl::unix_rlimit_as_bytes(&small),
            768 * 1024 * 1024
        );

        let mid = SandboxConfig::for_guest_ram(512 * 1024 * 1024);
        assert_eq!(
            crate::unix_impl::unix_rlimit_as_bytes(&mid),
            (512 + 384) * 1024 * 1024
        );

        let large = SandboxConfig::for_guest_ram(1024 * 1024 * 1024);
        assert_eq!(
            crate::unix_impl::unix_rlimit_as_bytes(&large),
            (1024 + 384) * 1024 * 1024
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_sanitized_env_allowlist_includes_profile_and_system_keys() {
        let mock_env: Vec<(String, String)> = vec![
            ("USERPROFILE".into(), r"C:\Users\alice".into()),
            ("APPDATA".into(), r"C:\Users\alice\AppData\Roaming".into()),
            ("SYSTEMDRIVE".into(), "C:".into()),
            ("PROGRAMDATA".into(), r"C:\ProgramData".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "secret".into()),
        ];
        let allowed = sanitized_env_allowlist_from(mock_env, false, &[]);
        let keys: Vec<&str> = allowed.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"USERPROFILE"));
        assert!(keys.contains(&"APPDATA"));
        assert!(keys.contains(&"SYSTEMDRIVE"));
        assert!(keys.contains(&"PROGRAMDATA"));
        assert!(!keys.contains(&"AWS_SECRET_ACCESS_KEY"));
    }
}
