//! Zero-admin Unix / Linux sandboxing:
//! `setrlimit`, `PR_SET_NO_NEW_PRIVS`, and Linux x86_64 `seccomp-bpf` syscall filtering.

use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};

use crate::{SandboxConfig, SandboxError, SandboxStatus};

/// Minimum virtual address space ceiling (512 MiB) so Rust's allocator and thread stacks work.
const MIN_UNIX_RLIMIT_AS_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum open file descriptors permitted inside the sandboxed worker.
const SANDBOX_MAX_NOFILE: u64 = 256;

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
        Ok(status.code().unwrap_or(-1))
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

/// Cap a POSIX resource limit without ever attempting to raise its hard limit.
/// Safe to invoke inside `CommandExt::pre_exec` (only calls `getrlimit`/`setrlimit`).
unsafe fn set_rlimit_capped(
    resource: libc::c_int,
    desired: u64,
) -> Result<(), std::io::Error> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if libc::getrlimit(resource as _, &mut cur) != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let desired_rlim = desired as libc::rlim_t;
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

fn apply_rlimits(config: &SandboxConfig, notes: &mut Vec<String>) -> bool {
    let mut applied_any = false;
    let mem_limit = config.memory_limit_bytes().max(MIN_UNIX_RLIMIT_AS_BYTES);

    unsafe {
        if set_rlimit_capped(libc::RLIMIT_CORE as libc::c_int, 0).is_ok() {
            applied_any = true;
        } else {
            notes.push("RLIMIT_CORE could not be lowered".to_string());
        }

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
    pub(crate) const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

    pub(crate) const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    pub(crate) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    pub(crate) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

    /// Linux x86_64 syscall numbers denied by the sandbox filter.
    pub(crate) const BLOCKED_X86_64_SYSCALLS: &[u32] = &[
        59,  // execve
        322, // execveat
        101, // ptrace
        165, // mount
        246, // kexec_load
        169, // reboot
        167, // swapon
        161, // chroot
        105, // setuid
        106, // setgid
    ];

    pub(crate) fn deny_eperm_action() -> u32 {
        SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0x0000_ffff)
    }

    /// Build a seccomp-bpf program that validates `AUDIT_ARCH_X86_64`, denies the blocked
    /// syscalls with `EPERM`, and allows all remaining syscalls required by Rust std/sockets.
    pub(crate) fn build_x86_64_filter() -> Vec<SockFilter> {
        let deny = deny_eperm_action();
        let count = BLOCKED_X86_64_SYSCALLS.len();
        let mut prog = Vec::with_capacity(count + 6);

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
            k: deny,
        });
        // 3: Load `seccomp_data.nr` (offset 0)
        prog.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
        // 4..4+count: Jump to deny instruction at index `4 + count + 1` if syscall matches.
        for (i, &nr) in BLOCKED_X86_64_SYSCALLS.iter().enumerate() {
            let jt = (count - i) as u8;
            prog.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: nr,
            });
        }
        // 4+count: Default allow
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // 4+count+1: Deny with EPERM
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: deny,
        });

        prog
    }

    pub(crate) fn install_x86_64_filter() -> Result<(), crate::SandboxError> {
        let filter = build_x86_64_filter();
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &prog as *const SockFprog as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(crate::SandboxError::PlatformError {
                operation: "prctl(PR_SET_SECCOMP)",
                code: i64::from(err.raw_os_error().unwrap_or(-1)),
                message: err.to_string(),
            });
        }
        Ok(())
    }
}

pub(crate) fn apply_self_sandbox(config: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
    let mut notes = Vec::new();
    let rlimit_applied = apply_rlimits(config, &mut notes);

    #[cfg(target_os = "linux")]
    let no_new_privs_applied = match apply_no_new_privs() {
        Ok(()) => true,
        Err(err) => {
            notes.push(format!("PR_SET_NO_NEW_PRIVS failed: {err}"));
            false
        }
    };
    #[cfg(not(target_os = "linux"))]
    let no_new_privs_applied = false;

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let seccomp_applied = if no_new_privs_applied {
        match seccomp::install_x86_64_filter() {
            Ok(()) => true,
            Err(err) => {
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
        memory_limit_bytes: config.memory_limit_bytes(),
        job_or_rlimit_applied: rlimit_applied,
        restricted_token_or_no_new_privs: no_new_privs_applied,
        mitigations_or_seccomp_applied: seccomp_applied,
        dynamic_code_prohibited: false,
        notes,
    })
}

pub(crate) fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> Result<UnixChild, SandboxError> {
    let mem_limit = config.memory_limit_bytes().max(MIN_UNIX_RLIMIT_AS_BYTES);
    let mut cmd = Command::new(exe);
    cmd.args(args);

    // SAFETY: The `pre_exec` closure only invokes async-signal-safe syscalls
    // (`getrlimit`, `setrlimit`, and on Linux `prctl`). Note: seccomp-bpf denying `execve`
    // must NOT be installed before `execve`; the worker installs it via `apply_self_sandbox`.
    unsafe {
        cmd.pre_exec(move || {
            let _ = set_rlimit_capped(libc::RLIMIT_CORE as libc::c_int, 0);
            let _ = set_rlimit_capped(libc::RLIMIT_NOFILE as libc::c_int, SANDBOX_MAX_NOFILE);
            if set_rlimit_capped(libc::RLIMIT_AS as libc::c_int, mem_limit).is_err() {
                let _ = set_rlimit_capped(libc::RLIMIT_DATA as libc::c_int, mem_limit);
            }
            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                );
            }
            Ok(())
        });
    }

    let child = cmd.spawn()?;
    Ok(UnixChild {
        child,
        waited: false,
    })
}
