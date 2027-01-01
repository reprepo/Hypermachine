//! Zero-admin Windows user-space sandboxing:
//! Job Objects, Restricted Tokens + Low Integrity Level, sanitized Unicode environment blocks,
//! and Process Mitigation Policies.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Child;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetHandleInformation, GetLastError, LocalFree, SetHandleInformation, FALSE,
    HANDLE, HANDLE_FLAG_INHERIT, HLOCAL, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, GetLengthSid, SetTokenInformation, TokenIntegrityLevel,
    DISABLE_MAX_PRIVILEGE, PSID, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_ASLR_POLICY, PROCESS_MITIGATION_CHILD_PROCESS_POLICY,
    PROCESS_MITIGATION_DEP_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, SE_GROUP_INTEGRITY,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken, ProcessASLRPolicy,
    ProcessChildProcessPolicy, ProcessDEPPolicy, ProcessDynamicCodePolicy, ResumeThread,
    SetProcessMitigationPolicy, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};

use crate::{
    build_windows_env_block, format_windows_command_line, sanitized_env_allowlist, SandboxConfig,
    SandboxError, SandboxStatus,
};

/// Keeps self-assigned Job Object handles open for the lifetime of the process so
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` does not terminate the process prematurely.
static SELF_JOB_HANDLES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// Windows Job Object RAII guard for external child processes (e.g., QEMU / swtpm).
pub(crate) struct WindowsJobGuard {
    job_handle: HANDLE,
}

// SAFETY: Win32 Job Object handles are kernel handles safe to send across threads.
unsafe impl Send for WindowsJobGuard {}

impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.job_handle.is_null() {
                CloseHandle(self.job_handle);
                self.job_handle = std::ptr::null_mut();
            }
        }
    }
}

/// Windows sandboxed worker process handle (holds both Process and Job Object handles).
pub(crate) struct WindowsChild {
    process_handle: HANDLE,
    job_handle: HANDLE,
    pid: u32,
    waited: bool,
}

// SAFETY: Win32 Process and Job Object handles are kernel handles safe to send across threads.
unsafe impl Send for WindowsChild {}

impl WindowsChild {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn wait(&mut self) -> Result<i32, SandboxError> {
        let wait_res = unsafe { WaitForSingleObject(self.process_handle, INFINITE) };
        if wait_res != WAIT_OBJECT_0 {
            return Err(last_error("WaitForSingleObject"));
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(self.process_handle, &mut exit_code) };
        if ok == FALSE {
            return Err(last_error("GetExitCodeProcess"));
        }
        self.waited = true;
        Ok(exit_code as i32)
    }

    pub(crate) fn kill(&mut self) -> Result<(), SandboxError> {
        unsafe {
            if !self.job_handle.is_null() {
                let _ = TerminateJobObject(self.job_handle, 1);
            }
            if !self.process_handle.is_null() {
                let _ = TerminateProcess(self.process_handle, 1);
            }
        }
        self.waited = true;
        Ok(())
    }
}

impl Drop for WindowsChild {
    fn drop(&mut self) {
        unsafe {
            if !self.waited && !self.job_handle.is_null() {
                let _ = TerminateJobObject(self.job_handle, 1);
            }
            if !self.process_handle.is_null() {
                CloseHandle(self.process_handle);
                self.process_handle = std::ptr::null_mut();
            }
            if !self.job_handle.is_null() {
                CloseHandle(self.job_handle);
                self.job_handle = std::ptr::null_mut();
            }
        }
    }
}

fn last_error(operation: &'static str) -> SandboxError {
    let code = unsafe { GetLastError() };
    let io_err = std::io::Error::from_raw_os_error(code as i32);
    SandboxError::PlatformError {
        operation,
        code: i64::from(code),
        message: io_err.to_string(),
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn path_to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Create and configure a Windows Job Object with memory, active-process, kill-on-close,
/// die-on-unhandled-exception, and strict UI/handle limits.
fn create_sandbox_job(config: &SandboxConfig) -> Result<HANDLE, SandboxError> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(last_error("CreateJobObjectW"));
    }

    let mut ext_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    ext_limits.BasicLimitInformation.ActiveProcessLimit = 1;
    ext_limits.JobMemoryLimit = usize::try_from(config.memory_limit_bytes()).unwrap_or(usize::MAX);

    let ok_limits = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &ext_limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok_limits == FALSE {
        let err = last_error("SetInformationJobObject(ExtendedLimit)");
        unsafe {
            CloseHandle(job);
        }
        return Err(err);
    }

    if config.restrict_ui {
        let ui_restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_HANDLES,
        };

        let ok_ui = unsafe {
            SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                &ui_restrictions as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ok_ui == FALSE {
            let err = last_error("SetInformationJobObject(BasicUIRestrictions)");
            unsafe {
                CloseHandle(job);
            }
            return Err(err);
        }
    }

    Ok(job)
}

/// Attach an external child process (e.g., QEMU or swtpm) to a dedicated Windows Job Object.
pub(crate) fn attach_child_to_sandbox_job(
    child: &Child,
    memory_limit_bytes: Option<u64>,
) -> Result<WindowsJobGuard, SandboxError> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(last_error("CreateJobObjectW"));
    }

    let mut ext_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut flags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if let Some(mem) = memory_limit_bytes {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext_limits.JobMemoryLimit = usize::try_from(mem).unwrap_or(usize::MAX);
    }
    ext_limits.BasicLimitInformation.LimitFlags = flags;

    let ok_limits = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &ext_limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok_limits == FALSE {
        let err = last_error("SetInformationJobObject(ExtendedLimit)");
        unsafe {
            CloseHandle(job);
        }
        return Err(err);
    }

    let child_handle = child.as_raw_handle() as HANDLE;
    let ok_assign = unsafe { AssignProcessToJobObject(job, child_handle) };
    if ok_assign == FALSE {
        let err = last_error("AssignProcessToJobObject(external_child)");
        unsafe {
            CloseHandle(job);
        }
        return Err(err);
    }

    Ok(WindowsJobGuard { job_handle: job })
}

/// Create a restricted primary token with `DISABLE_MAX_PRIVILEGE`, optionally dropping its
/// mandatory integrity level to Low IL (`S-1-16-4096`) when `low_integrity` is `true`.
///
/// Leaving `low_integrity = false` preserves Medium IL so the worker can open user-writable
/// `.isodisk` / `.isosnap` files while still stripping privileges and enforcing Job Object
/// and Process Mitigation Policy boundaries.
fn create_restricted_token(low_integrity: bool) -> Result<HANDLE, SandboxError> {
    let mut current_token: HANDLE = std::ptr::null_mut();
    let desired_access =
        TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
    let ok_open =
        unsafe { OpenProcessToken(GetCurrentProcess(), desired_access, &mut current_token) };
    if ok_open == FALSE {
        return Err(last_error("OpenProcessToken"));
    }

    let mut restricted: HANDLE = std::ptr::null_mut();
    let ok_restrict = unsafe {
        CreateRestrictedToken(
            current_token,
            DISABLE_MAX_PRIVILEGE,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted,
        )
    };
    unsafe {
        CloseHandle(current_token);
    }
    if ok_restrict == FALSE {
        return Err(last_error("CreateRestrictedToken"));
    }

    if !low_integrity {
        return Ok(restricted);
    }

    // Apply Low Integrity Level SID ("S-1-16-4096") using a single contiguous, properly aligned
    // buffer containing `TOKEN_MANDATORY_LABEL` immediately followed by the copied SID bytes.
    let low_integrity_sid_str = to_wide_null("S-1-16-4096");
    let mut low_sid: PSID = std::ptr::null_mut();
    let ok_sid = unsafe { ConvertStringSidToSidW(low_integrity_sid_str.as_ptr(), &mut low_sid) };
    if ok_sid == FALSE {
        let err = last_error("ConvertStringSidToSidW");
        unsafe {
            CloseHandle(restricted);
        }
        return Err(err);
    }

    let sid_len = unsafe { GetLengthSid(low_sid) } as usize;
    let header_len = std::mem::size_of::<TOKEN_MANDATORY_LABEL>();
    let total_len = match header_len.checked_add(sid_len) {
        Some(len) if u32::try_from(len).is_ok() => len,
        _ => {
            unsafe {
                LocalFree(low_sid as HLOCAL);
                CloseHandle(restricted);
            }
            return Err(SandboxError::InvalidConfig(
                "TOKEN_MANDATORY_LABEL buffer length overflow".to_string(),
            ));
        }
    };

    // Allocate usize-aligned storage so both TOKEN_MANDATORY_LABEL (pointer-aligned) and
    // the trailing SID (4-byte aligned; header_len is a multiple of pointer size) are aligned.
    let word_count = total_len.div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0usize; word_count];
    let base_ptr = buf.as_mut_ptr() as *mut u8;
    let sid_dst = unsafe { base_ptr.add(header_len) };

    unsafe {
        std::ptr::copy_nonoverlapping(low_sid as *const u8, sid_dst, sid_len);
        let tml = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid_dst as PSID,
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        std::ptr::write(base_ptr as *mut TOKEN_MANDATORY_LABEL, tml);
        LocalFree(low_sid as HLOCAL);
    }

    let ok_set = unsafe {
        SetTokenInformation(
            restricted,
            TokenIntegrityLevel,
            base_ptr as *const c_void,
            total_len as u32,
        )
    };

    if ok_set == FALSE {
        let err = last_error("SetTokenInformation(TokenIntegrityLevel)");
        unsafe {
            CloseHandle(restricted);
        }
        return Err(err);
    }

    Ok(restricted)
}

/// Apply Windows process mitigation policies to the current process.
fn apply_process_mitigations(config: &SandboxConfig, notes: &mut Vec<String>) -> (bool, bool) {
    let mut any_applied = false;
    let mut dynamic_code_prohibited = false;

    // 1. DEP (permanent on 64-bit Windows already, so ignore failure gracefully)
    unsafe {
        let mut dep: PROCESS_MITIGATION_DEP_POLICY = std::mem::zeroed();
        dep.Anonymous.Flags = 0x1 | 0x2; // Enable | DisableAtlThunkEmulation
        dep.Permanent = 1;
        if SetProcessMitigationPolicy(
            ProcessDEPPolicy,
            &dep as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_MITIGATION_DEP_POLICY>(),
        ) != FALSE
        {
            any_applied = true;
        } else {
            notes.push("ProcessDEPPolicy already fixed by 64-bit Windows or unsupported".to_string());
        }
    }

    // 2. ASLR (bottom-up + force relocate + high entropy)
    unsafe {
        let mut aslr: PROCESS_MITIGATION_ASLR_POLICY = std::mem::zeroed();
        aslr.Anonymous.Flags = 0x1 | 0x2 | 0x4;
        if SetProcessMitigationPolicy(
            ProcessASLRPolicy,
            &aslr as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_MITIGATION_ASLR_POLICY>(),
        ) != FALSE
        {
            any_applied = true;
        } else {
            notes.push(format!(
                "ProcessASLRPolicy skipped (win32 error {})",
                GetLastError()
            ));
        }
    }

    // 3. No Child Process Creation
    unsafe {
        let mut child: PROCESS_MITIGATION_CHILD_PROCESS_POLICY = std::mem::zeroed();
        child.Anonymous.Flags = 0x1; // NoChildProcessCreation
        if SetProcessMitigationPolicy(
            ProcessChildProcessPolicy,
            &child as *const _ as *const c_void,
            std::mem::size_of::<PROCESS_MITIGATION_CHILD_PROCESS_POLICY>(),
        ) != FALSE
        {
            any_applied = true;
        } else {
            notes.push(format!(
                "ProcessChildProcessPolicy skipped (win32 error {})",
                GetLastError()
            ));
        }
    }

    // 4. Dynamic Code Prohibition (Arbitrary Code Guard) when JIT is disabled
    if !config.allow_jit {
        unsafe {
            let mut dyn_code: PROCESS_MITIGATION_DYNAMIC_CODE_POLICY = std::mem::zeroed();
            dyn_code.Anonymous.Flags = 0x1; // ProhibitDynamicCode
            if SetProcessMitigationPolicy(
                ProcessDynamicCodePolicy,
                &dyn_code as *const _ as *const c_void,
                std::mem::size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(),
            ) != FALSE
            {
                any_applied = true;
                dynamic_code_prohibited = true;
            } else {
                notes.push(format!(
                    "ProcessDynamicCodePolicy skipped (win32 error {})",
                    GetLastError()
                ));
            }
        }
    } else {
        notes.push("ProcessDynamicCodePolicy disabled because allow_jit=true".to_string());
    }

    (any_applied, dynamic_code_prohibited)
}

pub(crate) fn apply_self_sandbox(
    config: &SandboxConfig,
    strict: bool,
) -> Result<SandboxStatus, SandboxError> {
    let mut notes = Vec::new();
    let mut job_applied = false;

    match create_sandbox_job(config) {
        Ok(job) => {
            let ok = unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) };
            if ok != FALSE {
                job_applied = true;
                if let Ok(mut guard) = SELF_JOB_HANDLES.lock() {
                    guard.push(job as usize);
                }
            } else {
                let err = last_error("AssignProcessToJobObject(self)");
                unsafe {
                    CloseHandle(job);
                }
                if strict {
                    return Err(err);
                }
                notes.push(format!("{err}"));
            }
        }
        Err(err) => {
            if strict {
                return Err(err);
            }
            notes.push(format!("Job Object creation skipped: {err}"));
        }
    }

    let (mitigations_applied, dynamic_code_prohibited) =
        apply_process_mitigations(config, &mut notes);

    if !config.restrict_ui {
        notes.push("Job Object UI restrictions disabled (restrict_ui=false)".to_string());
    }
    notes.push(
        "Restricted Token (with optional Low Integrity Level) is applied when launching worker via spawn_sandboxed_worker"
            .to_string(),
    );

    Ok(SandboxStatus {
        platform: "windows",
        memory_limit_bytes: config.memory_limit_bytes(),
        job_or_rlimit_applied: job_applied,
        restricted_token_or_no_new_privs: false,
        mitigations_or_seccomp_applied: mitigations_applied,
        dynamic_code_prohibited,
        notes,
    })
}

/// RAII guard that temporarily enables `HANDLE_FLAG_INHERIT` on valid std handles and
/// cleans up an optional `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` attribute list on drop.
struct StdHandleInheritance {
    stdin: HANDLE,
    stdout: HANDLE,
    stderr: HANDLE,
    inherit_handles: Vec<HANDLE>,
    saved_flags: Vec<(HANDLE, u32)>,
    attr_buf: Vec<usize>,
    attr_list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

impl StdHandleInheritance {
    fn prepare() -> Self {
        let stdin = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };

        let mut inherit_handles = Vec::with_capacity(3);
        let mut saved_flags = Vec::with_capacity(3);

        for h in [stdin, stdout, stderr] {
            if h.is_null() || h == INVALID_HANDLE_VALUE || inherit_handles.contains(&h) {
                continue;
            }
            let mut orig_flags: u32 = 0;
            let got = unsafe { GetHandleInformation(h, &mut orig_flags) };
            if got != FALSE {
                if (orig_flags & HANDLE_FLAG_INHERIT) == 0 {
                    let ok = unsafe {
                        SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
                    };
                    if ok == FALSE {
                        continue;
                    }
                    saved_flags.push((h, orig_flags));
                }
                inherit_handles.push(h);
            }
        }

        let mut state = Self {
            stdin,
            stdout,
            stderr,
            inherit_handles,
            saved_flags,
            attr_buf: Vec::new(),
            attr_list: std::ptr::null_mut(),
        };

        // Prefer `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so ONLY the explicit std handles are
        // inherited by the child process (no stray inheritable parent handles leak).
        if !state.inherit_handles.is_empty() {
            let mut bytes_needed: usize = 0;
            unsafe {
                let _ = InitializeProcThreadAttributeList(
                    std::ptr::null_mut(),
                    1,
                    0,
                    &mut bytes_needed,
                );
            }
            if bytes_needed > 0 {
                let words = bytes_needed.div_ceil(std::mem::size_of::<usize>());
                state.attr_buf = vec![0usize; words];
                let list_ptr = state.attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
                let init_ok = unsafe {
                    InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut bytes_needed)
                };
                if init_ok != FALSE {
                    let update_ok = unsafe {
                        UpdateProcThreadAttribute(
                            list_ptr,
                            0,
                            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                            state.inherit_handles.as_ptr() as *const c_void,
                            state.inherit_handles.len() * std::mem::size_of::<HANDLE>(),
                            std::ptr::null_mut(),
                            std::ptr::null(),
                        )
                    };
                    if update_ok != FALSE {
                        state.attr_list = list_ptr;
                    } else {
                        unsafe {
                            DeleteProcThreadAttributeList(list_ptr);
                        }
                    }
                }
            }
        }

        state
    }

    fn has_inheritable_stdio(&self) -> bool {
        !self.inherit_handles.is_empty()
    }

    fn has_attr_list(&self) -> bool {
        !self.attr_list.is_null()
    }
}

impl Drop for StdHandleInheritance {
    fn drop(&mut self) {
        if !self.attr_list.is_null() {
            unsafe {
                DeleteProcThreadAttributeList(self.attr_list);
            }
            self.attr_list = std::ptr::null_mut();
        }
        for &(h, orig_flags) in &self.saved_flags {
            unsafe {
                let _ = SetHandleInformation(
                    h,
                    HANDLE_FLAG_INHERIT,
                    orig_flags & HANDLE_FLAG_INHERIT,
                );
            }
        }
    }
}

pub(crate) fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
    strict: bool,
) -> Result<WindowsChild, SandboxError> {
    let job = create_sandbox_job(config)?;

    let app_wide = path_to_wide_null(exe);
    let cmdline_str = format_windows_command_line(exe, args);
    let mut cmdline_wide = to_wide_null(&cmdline_str);
    let env_vars = sanitized_env_allowlist(false, &[]);
    let env_block = build_windows_env_block(&env_vars);

    let stdio = StdHandleInheritance::prepare();
    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    let b_inherit_handles = if stdio.has_inheritable_stdio() {
        TRUE
    } else {
        FALSE
    };

    let mut si_ex: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    if stdio.has_inheritable_stdio() {
        si_ex.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si_ex.StartupInfo.hStdInput = stdio.stdin;
        si_ex.StartupInfo.hStdOutput = stdio.stdout;
        si_ex.StartupInfo.hStdError = stdio.stderr;
    }
    if stdio.has_attr_list() {
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si_ex.lpAttributeList = stdio.attr_list;
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    } else {
        si_ex.StartupInfo.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    }
    let si_ptr: *const STARTUPINFOW = &si_ex.StartupInfo;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // Launch suspended with Restricted Token (optionally Low IL) and sanitized Unicode environment.
    let mut spawned = false;
    let mut restricted_err: Option<SandboxError> = None;
    match create_restricted_token(config.low_integrity) {
        Ok(token) => {
            let ok = unsafe {
                CreateProcessAsUserW(
                    token,
                    app_wide.as_ptr(),
                    cmdline_wide.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    b_inherit_handles,
                    creation_flags,
                    env_block.as_ptr() as *const c_void,
                    std::ptr::null(),
                    si_ptr,
                    &mut pi,
                )
            };
            let err = if ok == FALSE {
                Some(last_error("CreateProcessAsUserW"))
            } else {
                None
            };
            unsafe {
                CloseHandle(token);
            }
            if let Some(e) = err {
                restricted_err = Some(e);
            } else {
                spawned = true;
            }
        }
        Err(err) => {
            restricted_err = Some(err);
        }
    }

    // Fail-closed in strict mode: never silently downgrade from Restricted Token to unrestricted CreateProcessW.
    if !spawned {
        if strict {
            unsafe {
                CloseHandle(job);
            }
            return Err(restricted_err.unwrap_or_else(|| SandboxError::PlatformError {
                operation: "CreateProcessAsUserW",
                code: -1,
                message: "restricted token spawn failed in strict mode".to_string(),
            }));
        }

        let mut fallback_cmdline = to_wide_null(&cmdline_str);
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                fallback_cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                b_inherit_handles,
                creation_flags,
                env_block.as_ptr() as *const c_void,
                std::ptr::null(),
                si_ptr,
                &mut pi,
            )
        };
        if ok == FALSE {
            let err = last_error("CreateProcessW");
            unsafe {
                CloseHandle(job);
            }
            return Err(err);
        }
    }

    // Assign suspended child to the Job Object before resuming its main thread.
    let ok_assign = unsafe { AssignProcessToJobObject(job, pi.hProcess) };
    if ok_assign == FALSE {
        let err = last_error("AssignProcessToJobObject");
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(err);
    }

    let resume_res = unsafe { ResumeThread(pi.hThread) };
    unsafe {
        CloseHandle(pi.hThread);
    }
    if resume_res == u32::MAX {
        let err = last_error("ResumeThread");
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(job);
        }
        return Err(err);
    }

    Ok(WindowsChild {
        process_handle: pi.hProcess,
        job_handle: job,
        pid: pi.dwProcessId,
        waited: false,
    })
}
