//! Zero-admin Unix / Linux sandboxing:
//! `setrlimit`, `PR_SET_DUMPABLE`, `PR_SET_PDEATHSIG`, `PR_SET_NO_NEW_PRIVS`,
//! inherited FD sanitization, and Linux x86_64 `seccomp-bpf` syscall filtering.

use std::io::ErrorKind;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command};

use crate::{ChildProcessSandbox, SandboxConfig, SandboxError, SandboxStatus};

/// Virtual address space headroom added to `guest_ram_bytes` for Unix `RLIMIT_AS` (384 MiB).
/// Accounts for Rust/glibc allocator arenas, thread stacks, zstd encoder/decoder working memory,
/// and Cranelift JIT executable mappings (virtual address space, not resident RAM).
pub(crate) const UNIX_RLIMIT_AS_OVERHEAD_BYTES: u64 = 384 * 1024 * 1024;
/// Minimum virtual address space ceiling (768 MiB) so Rust's allocator arenas, thread stacks,
/// zstd streaming buffers, and Cranelift JIT mappings work reliably under `RLIMIT_AS`.
pub(crate) const MIN_UNIX_RLIMIT_AS_BYTES: u64 = 768 * 1024 * 1024;
/// Maximum open file descriptors permitted inside the sandboxed worker.
const SANDBOX_MAX_NOFILE: u64 = 256;

/// Compute the virtual address space (`RLIMIT_AS`) ceiling for a Unix sandboxed process.
pub(crate) fn unix_rlimit_as_bytes(config: &SandboxConfig) -> u64 {
    config
        .guest_ram_bytes
        .saturating_add(UNIX_RLIMIT_AS_OVERHEAD_BYTES)
        .max(MIN_UNIX_RLIMIT_AS_BYTES)
}

/// Sandboxed Unix worker process handle.
pub(crate) struct UnixChild {
    child: Child,
    waited: bool,
}

impl UnixChild {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn wait(&mut self) -> Result<i32, SandboxError> {
        let status = self
            .child
            .wait()
            .map_err(|e| SandboxError::WaitFailed(e.to_string()))?;
        self.waited = true;
        if let Some(code) = status.code() {
            Ok(code)
        } else if let Some(sig) = status.signal() {
            Ok(128 + sig)
        } else {
            Ok(-1)
        }
    }

    pub(crate) fn kill(&mut self) -> Result<(), SandboxError> {
        if let Err(err) = self.child.kill() {
            if err.kind() != ErrorKind::InvalidInput {
                return Err(SandboxError::SpawnFailed(err));
            }
        }
        let _ = self.child.wait();
        self.waited = true;
        Ok(())
    }
}

impl Drop for UnixChild {
    fn drop(&mut self) {
        if !self.waited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Cap a POSIX resource limit without ever attempting to raise its hard limit or overflowing `rlim_t`.
/// Safe to invoke inside `CommandExt::pre_exec` (only calls `getrlimit`/`setrlimit`).
unsafe fn set_rlimit_capped(resource: libc::c_int, desired: u64) -> Result<(), std::io::Error> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if libc::getrlimit(resource as _, &mut cur) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let desired_rlim = desired.min(libc::rlim_t::MAX as u64) as libc::rlim_t;
    let capped = if cur.rlim_max == libc::RLIM_INFINITY {
        desired_rlim
    } else {
        desired_rlim.min(cur.rlim_max)
    };

    let next = libc::rlimit {
        rlim_cur: capped.min(cur.rlim_cur),
        rlim_max: capped,
    };
    if libc::setrlimit(resource as _, &next) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Best-effort `RLIMIT_MEMLOCK=0` helper (async-signal-safe).
unsafe fn set_rlimit_memlock_zero() {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let _ = set_rlimit_capped(libc::RLIMIT_MEMLOCK as libc::c_int, 0);
    }
}

/// Parse an ASCII decimal file descriptor name from a NUL-terminated `d_name` slice.
#[cfg(target_os = "linux")]
fn parse_fd_name(bytes: &[u8]) -> Option<libc::c_int> {
    let mut val: u32 = 0;
    let mut saw_digit = false;
    for &b in bytes {
        if b == 0 {
            break;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        saw_digit = true;
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    if !saw_digit {
        return None;
    }
    libc::c_int::try_from(val).ok()
}

/// Mark an open non-CLOEXEC FD as `FD_CLOEXEC` (falling back to `close`) so inherited FDs >= 3
/// are closed atomically on `execve` while preserving Rust's internal `FD_CLOEXEC` error pipe.
unsafe fn close_or_cloexec_fd(fd: libc::c_int) {
    let flags = libc::fcntl(fd, libc::F_GETFD);
    if flags >= 0 && (flags & libc::FD_CLOEXEC) == 0 {
        if libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) != 0 {
            let _ = libc::close(fd);
        }
    }
}

/// Ensure all inherited file descriptors `>= min_fd` are closed across `execve`, keeping
/// stdin/stdout/stderr (0, 1, 2) and Rust's internal `FD_CLOEXEC` exec-error pipe intact.
///
/// Async-signal-safe (zero heap allocations); safe to call inside `CommandExt::pre_exec`.
unsafe fn close_fds_from(min_fd: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        // Linux 5.11+: `close_range(min_fd, u32::MAX, CLOSE_RANGE_CLOEXEC)` marks every FD >= min_fd
        // as FD_CLOEXEC in one syscall without breaking Rust's internal CLOEXEC exec-error pipe.
        const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
        let rc = libc::syscall(
            libc::SYS_close_range,
            min_fd as libc::c_uint,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        );
        if rc == 0 {
            return;
        }

        // Fallback 1 (older Linux): scan `/proc/self/fd` using raw `getdents64` on a stack buffer.
        let dir_fd = libc::open(
            b"/proc/self/fd\0".as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        );
        if dir_fd >= 0 {
            let mut buf = [0u8; 4096];
            loop {
                let nread = libc::syscall(
                    libc::SYS_getdents64,
                    dir_fd,
                    buf.as_mut_ptr(),
                    buf.len(),
                );
                if nread <= 0 {
                    break;
                }
                let total = nread as usize;
                let mut pos = 0usize;
                // struct linux_dirent64: d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + d_name(...)
                while pos + 19 < total {
                    let reclen = u16::from_ne_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
                    if reclen < 20 || pos + reclen > total {
                        break;
                    }
                    let name_slice = &buf[pos + 19..pos + reclen];
                    if let Some(fd) = parse_fd_name(name_slice) {
                        if fd >= min_fd && fd != dir_fd {
                            close_or_cloexec_fd(fd);
                        }
                    }
                    pos += reclen;
                }
            }
            let _ = libc::close(dir_fd);
            return;
        }
    }

    // Fallback 2 (non-Linux Unix or /proc unavailable): bounded scan up to RLIMIT_NOFILE.
    let mut max_fd: i64 = 4096;
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if libc::getrlimit(libc::RLIMIT_NOFILE as _, &mut rl) == 0 && rl.rlim_cur != libc::RLIM_INFINITY
    {
        max_fd = (rl.rlim_cur as i64).clamp(i64::from(min_fd), 65536);
    }
    for fd in min_fd..(max_fd as libc::c_int) {
        close_or_cloexec_fd(fd);
    }
}

/// Set `PR_SET_PDEATHSIG(SIGKILL)` and immediately verify parent PID to close the fork/prctl race.
#[cfg(target_os = "linux")]
unsafe fn enforce_pdeathsig_or_exit(parent_pid: libc::pid_t) {
    let _ = libc::prctl(
        libc::PR_SET_PDEATHSIG,
        libc::SIGKILL as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    );
    if libc::getppid() != parent_pid {
        libc::_exit(128 + libc::SIGKILL);
    }
}

/// Disable ptrace attachment and core dumps from peer host processes (`PR_SET_DUMPABLE(0)`).
#[cfg(target_os = "linux")]
unsafe fn set_non_dumpable() -> Result<(), std::io::Error> {
    if libc::prctl(
        libc::PR_SET_DUMPABLE,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
        0 as libc::c_ulong,
    ) != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn apply_rlimits(config: &SandboxConfig, notes: &mut Vec<String>) -> bool {
    let mut applied_any = false;
    let mem_limit = unix_rlimit_as_bytes(config);

    unsafe {
        if set_rlimit_capped(libc::RLIMIT_CORE as libc::c_int, 0).is_ok() {
            applied_any = true;
        } else {
            notes.push("RLIMIT_CORE could not be lowered".to_string());
        }

        // Best-effort RLIMIT_MEMLOCK=0 (ignore if unsupported/disallowed).
        set_rlimit_memlock_zero();

        if set_rlimit_capped(libc::RLIMIT_NOFILE as libc::c_int, SANDBOX_MAX_NOFILE).is_ok() {
            applied_any = true;
        } else {
            notes.push("RLIMIT_NOFILE could not be lowered".to_string());
        }

        if set_rlimit_capped(libc::RLIMIT_AS as libc::c_int, mem_limit).is_ok() {
            applied_any = true;
        } else if set_rlimit_capped(libc::RLIMIT_DATA as libc::c_int, mem_limit).is_ok() {
            applied_any = true;
            notes.push("Applied RLIMIT_DATA fallback instead of RLIMIT_AS".to_string());
        } else {
            notes.push("RLIMIT_AS/RLIMIT_DATA could not be applied".to_string());
        }
    }

    applied_any
}

#[cfg(target_os = "linux")]
fn apply_no_new_privs() -> Result<(), SandboxError> {
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::PlatformError {
            operation: "prctl(PR_SET_NO_NEW_PRIVS)",
            code: i64::from(err.raw_os_error().unwrap_or(-1)),
            message: err.to_string(),
        });
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod seccomp {
    /// Classic BPF instruction (`struct sock_filter`).
    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct SockFilter {
        pub(crate) code: u16,
        pub(crate) jt: u8,
        pub(crate) jf: u8,
        pub(crate) k: u32,
    }

    /// Classic BPF program descriptor (`struct sock_fprog`).
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    pub(crate) const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    pub(crate) const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    pub(crate) const BPF_JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    pub(crate) const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

    pub(crate) const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    pub(crate) const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    pub(crate) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    pub(crate) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;

    /// Linux x86_64 syscalls denied with `ENOSYS` instead of `EPERM` so glibc gracefully
    /// falls back to the legacy syscall (e.g. `clone` 56) instead of failing thread creation.
    pub(crate) const ENOSYS_X86_64_SYSCALLS: &[u32] = &[
        // glibc >= 2.34's pthread_create tries clone3 first and only falls back to clone(56)
        // when clone3 returns ENOSYS; returning EPERM causes std::thread::spawn to fail.
        435, // clone3
    ];

    /// Linux x86_64 syscall numbers denied with `EPERM` by the sandbox filter.
    /// Note: `clone` (56) is intentionally kept allowed so Rust threads continue to function.
    pub(crate) const BLOCKED_X86_64_SYSCALLS: &[u32] = &[
        // Execution & process creation escapes
        59,  // execve
        322, // execveat
        57,  // fork
        58,  // vfork
        // Cross-process inspection & memory access
        101, // ptrace
        310, // process_vm_readv
        311, // process_vm_writev
        // High-risk kernel attack surface
        425, // io_uring_setup
        321, // bpf
        323, // userfaultfd
        298, // perf_event_open
        // Namespaces & execution domain manipulation
        272, // unshare
        308, // setns
        135, // personality
        // Filesystem, mount, swap, and root changes
        165, // mount
        166, // umount2
        155, // pivot_root
        161, // chroot
        167, // swapon
        168, // swapoff
        // Kernel image & module loading / reboot
        246, // kexec_load
        320, // kexec_file_load
        175, // init_module
        313, // finit_module
        176, // delete_module
        169, // reboot
        // Credential changes
        105, // setuid
        113, // setreuid
        117, // setresuid
        106, // setgid
        114, // setregid
        119, // setresgid
    ];

    pub(crate) fn deny_eperm_action() -> u32 {
        SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0x0000_ffff)
    }

    pub(crate) fn deny_enosys_action() -> u32 {
        SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & 0x0000_ffff)
    }

    /// Build a seccomp-bpf program that:
    /// 1. Validates `arch == AUDIT_ARCH_X86_64` (denies i386 / compat ABIs).
    /// 2. Rejects x32 ABI syscalls (`nr >= 0x4000_0000`).
    /// 3. Returns `ENOSYS` for `ENOSYS_X86_64_SYSCALLS` (e.g. `clone3`) so glibc falls back cleanly.
    /// 4. Denies all listed dangerous x86_64 syscalls with `EPERM`.
    /// 5. Allows remaining syscalls required by Rust std/threads/sockets.
    pub(crate) fn build_x86_64_filter() -> Vec<SockFilter> {
        let deny_eperm = deny_eperm_action();
        let deny_enosys = deny_enosys_action();
        let enosys_count = ENOSYS_X86_64_SYSCALLS.len();
        let eperm_count = BLOCKED_X86_64_SYSCALLS.len();
        assert!(
            enosys_count + eperm_count + 1 <= usize::from(u8::MAX),
            "seccomp denylist exceeds single-byte BPF jump offset"
        );
        let mut prog = Vec::with_capacity(enosys_count + eperm_count + 9);

        // 0: Load `seccomp_data.arch` (offset 4)
        prog.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        });
        // 1: If arch == AUDIT_ARCH_X86_64 jump over deny (jt = 1), else fall through to deny (jf = 0)
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH_X86_64,
        });
        // 2: Deny non-x86_64 compat ABI
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });
        // 3: Load `seccomp_data.nr` (offset 0)
        prog.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
        // 4: Reject x32 ABI syscalls (`nr >= __X32_SYSCALL_BIT`): fall through to deny (jt = 0),
        //    otherwise jump over deny (jf = 1) into the x86_64 syscall denylist.
        prog.push(SockFilter {
            code: BPF_JMP_JGE_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        // 5: Deny x32 ABI syscall
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });
        // 6..6+enosys_count: Jump to ENOSYS instruction at `6 + enosys_count + eperm_count + 2`.
        for (i, &nr) in ENOSYS_X86_64_SYSCALLS.iter().enumerate() {
            let jt = (enosys_count + eperm_count + 1 - i) as u8;
            prog.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: nr,
            });
        }
        // 6+enosys_count..6+enosys_count+eperm_count: Jump to EPERM instruction at
        // `6 + enosys_count + eperm_count + 1`.
        for (i, &nr) in BLOCKED_X86_64_SYSCALLS.iter().enumerate() {
            let jt = (eperm_count - i) as u8;
            prog.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: nr,
            });
        }
        // 6+enosys_count+eperm_count: Default allow
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // 6+enosys_count+eperm_count+1: Deny with EPERM
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_eperm,
        });
        // 6+enosys_count+eperm_count+2: Deny with ENOSYS
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny_enosys,
        });

        prog
    }

    pub(crate) fn install_x86_64_filter() -> Result<(), crate::SandboxError> {
        let filter = build_x86_64_filter();
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };

        // Prefer `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)` so all
        // existing threads receive the filter atomically; fall back to `prctl(PR_SET_SECCOMP)`
        // if the kernel returns ENOSYS or EINVAL.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                &prog as *const SockFprog,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        if rc > 0 {
            return Err(crate::SandboxError::PlatformError {
                operation: "seccomp(SECCOMP_FILTER_FLAG_TSYNC)",
                code: rc as i64,
                message: format!("failed to synchronize seccomp filter with thread {rc}"),
            });
        }

        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(-1);
        if raw != libc::ENOSYS && raw != libc::EINVAL {
            return Err(crate::SandboxError::PlatformError {
                operation: "seccomp(SECCOMP_SET_MODE_FILTER)",
                code: i64::from(raw),
                message: err.to_string(),
            });
        }

        let prctl_rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &prog as *const SockFprog as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if prctl_rc != 0 {
            let prctl_err = std::io::Error::last_os_error();
            return Err(crate::SandboxError::PlatformError {
                operation: "prctl(PR_SET_SECCOMP)",
                code: i64::from(prctl_err.raw_os_error().unwrap_or(-1)),
                message: prctl_err.to_string(),
            });
        }
        Ok(())
    }
}

pub(crate) fn apply_self_sandbox(
    config: &SandboxConfig,
    strict: bool,
) -> Result<SandboxStatus, SandboxError> {
    let mut notes = Vec::new();
    let rlimit_applied = apply_rlimits(config, &mut notes);

    #[cfg(target_os = "linux")]
    if let Err(err) = unsafe { set_non_dumpable() } {
        notes.push(format!("PR_SET_DUMPABLE(0) failed: {err}"));
    }

    #[cfg(target_os = "linux")]
    let no_new_privs_applied = match apply_no_new_privs() {
        Ok(()) => true,
        Err(err) => {
            if strict {
                return Err(err);
            }
            notes.push(format!("PR_SET_NO_NEW_PRIVS failed: {err}"));
            false
        }
    };
    #[cfg(not(target_os = "linux"))]
    let no_new_privs_applied = {
        let _ = strict;
        false
    };

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let seccomp_applied = if no_new_privs_applied {
        match seccomp::install_x86_64_filter() {
            Ok(()) => true,
            Err(err) => {
                if strict {
                    return Err(err);
                }
                notes.push(format!("seccomp-bpf filter skipped: {err}"));
                false
            }
        }
    } else {
        notes.push("seccomp-bpf skipped because PR_SET_NO_NEW_PRIVS was not active".to_string());
        false
    };
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let seccomp_applied = {
        notes.push("seccomp-bpf filter is only installed on Linux x86_64".to_string());
        false
    };

    let platform = if cfg!(target_os = "linux") {
        "linux"
    } else {
        "unix"
    };

    Ok(SandboxStatus {
        platform,
        memory_limit_bytes: unix_rlimit_as_bytes(config),
        job_or_rlimit_applied: rlimit_applied,
        restricted_token_or_no_new_privs: no_new_privs_applied,
        mitigations_or_seccomp_applied: seccomp_applied,
        dynamic_code_prohibited: false,
        notes,
    })
}

pub(crate) fn configure_external_command(cmd: &mut Command, cfg: &ChildProcessSandbox) {
    #[cfg(target_os = "linux")]
    let parent_pid = unsafe { libc::getpid() };

    let memory_limit = cfg.memory_limit_bytes;
    let close_extra_fds = cfg.close_extra_fds;
    let kill_on_parent_exit = cfg.kill_on_parent_exit;
    let no_new_privs = cfg.no_new_privs;
    let disable_core_dumps = cfg.disable_core_dumps;

    // SAFETY: The `pre_exec` closure only invokes async-signal-safe syscalls
    // (`prctl`, `getppid`, `_exit`, `close_range`/`open`/`getdents64`/`fcntl`/`close`,
    // `getrlimit`, `setrlimit`) with zero heap allocations.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if kill_on_parent_exit {
                enforce_pdeathsig_or_exit(parent_pid);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = kill_on_parent_exit;

            if close_extra_fds {
                close_fds_from(3);
            }

            if disable_core_dumps {
                let _ = set_rlimit_capped(libc::RLIMIT_CORE as libc::c_int, 0);
                #[cfg(target_os = "linux")]
                let _ = set_non_dumpable();
            }

            if let Some(limit) = memory_limit {
                if set_rlimit_capped(libc::RLIMIT_AS as libc::c_int, limit).is_err() {
                    let _ = set_rlimit_capped(libc::RLIMIT_DATA as libc::c_int, limit);
                }
            }

            #[cfg(target_os = "linux")]
            if no_new_privs {
                let rc = libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if rc != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = no_new_privs;

            Ok(())
        });
    }
}

pub(crate) fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
    strict: bool,
) -> Result<UnixChild, SandboxError> {
    let mem_limit = unix_rlimit_as_bytes(config);
    #[cfg(target_os = "linux")]
    let parent_pid = unsafe { libc::getpid() };

    let mut cmd = Command::new(exe);
    cmd.args(args);
    cmd.env_clear();
    for (k, v) in crate::sanitized_env_allowlist(false, &[]) {
        cmd.env(k, v);
    }

    // SAFETY: The `pre_exec` closure only invokes async-signal-safe syscalls
    // (`prctl`, `getppid`, `_exit`, `close_range`/`open`/`getdents64`/`fcntl`/`close`,
    // `getrlimit`, `setrlimit`). Note: seccomp-bpf denying `execve` must NOT be installed
    // before `execve`; the worker installs it via `apply_self_sandbox`.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "linux")]
            enforce_pdeathsig_or_exit(parent_pid);

            close_fds_from(3);

            let _ = set_rlimit_capped(libc::RLIMIT_CORE as libc::c_int, 0);
            #[cfg(target_os = "linux")]
            let _ = set_non_dumpable();

            set_rlimit_memlock_zero();
            let _ = set_rlimit_capped(libc::RLIMIT_NOFILE as libc::c_int, SANDBOX_MAX_NOFILE);
            if set_rlimit_capped(libc::RLIMIT_AS as libc::c_int, mem_limit).is_err() {
                let _ = set_rlimit_capped(libc::RLIMIT_DATA as libc::c_int, mem_limit);
            }

            #[cfg(target_os = "linux")]
            {
                let rc = libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
                if rc != 0 && strict {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = strict;

            Ok(())
        });
    }

    let child = cmd.spawn()?;
    Ok(UnixChild {
        child,
        waited: false,
    })
}
