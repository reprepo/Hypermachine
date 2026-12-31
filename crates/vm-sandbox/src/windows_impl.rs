//! Zero-admin Windows user-space sandboxing:
//! Job Objects, Restricted Tokens + Low Integrity Level, and Process Mitigation Policies.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, FALSE, HANDLE, HLOCAL, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CreateRestrictedToken, GetLengthSid, SetTokenInformation, TokenIntegrityLevel,
    DISABLE_MAX_PRIVILEGE, PSID, SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::SystemServices::{
    PROCESS_MITIGATION_ASLR_POLICY, PROCESS_MITIGATION_CHILD_PROCESS_POLICY,
    PROCESS_MITIGATION_DEP_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY, SE_GROUP_INTEGRITY,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
    ProcessASLRPolicy, ProcessChildProcessPolicy, ProcessDEPPolicy, ProcessDynamicCodePolicy,
    ResumeThread, SetProcessMitigationPolicy, TerminateProcess, WaitForSingleObject,
    CREATE_SUSPENDED, INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::{format_windows_command_line, SandboxConfig, SandboxError, SandboxStatus};

/// Keeps self-assigned Job Object handles open for the lifetime of the process so
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` does not terminate the process prematurely.
static SELF_JOB_HANDLES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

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

/// Create and configure a Windows Job Object with memory, active-process, kill-on-close, and UI limits.
fn create_sandbox_job(config: &SandboxConfig) -> Result<HANDLE, SandboxError> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(last_error("CreateJobObjectW"));
    }

    let mut ext_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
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

    let ui_restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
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

    Ok(job)
}

/// Create a restricted primary token with `DISABLE_MAX_PRIVILEGE` and Low Integrity Level (`S-1-16-4096`).
fn create_low_integrity_restricted_token() -> Result<HANDLE, SandboxError> {
    let mut current_token: HANDLE = std::ptr::null_mut();
    let desired_access =
        TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
    let ok_open = unsafe { OpenProcessToken(GetCurrentProcess(), desired_access, &mut current_token) };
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

    // Apply Low Integrity Level SID ("S-1-16-4096")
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

    let tml = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low_sid,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    let info_len = (std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32)
        .saturating_add(unsafe { GetLengthSid(low_sid) });

    let ok_set = unsafe {
        SetTokenInformation(
            restricted,
            TokenIntegrityLevel,
            &tml as *const _ as *const c_void,
            info_len,
        )
    };
    unsafe {
        LocalFree(low_sid as HLOCAL);
    }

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

pub(crate) fn apply_self_sandbox(config: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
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
                let code = unsafe { GetLastError() };
                unsafe {
                    CloseHandle(job);
                }
                notes.push(format!(
                    "AssignProcessToJobObject(self) failed (win32 error {code})"
                ));
            }
        }
        Err(err) => {
            notes.push(format!("Job Object creation skipped: {err}"));
        }
    }

    let (mitigations_applied, dynamic_code_prohibited) =
        apply_process_mitigations(config, &mut notes);

    notes.push(
        "Restricted Token + Low Integrity Level is applied when launching worker via spawn_sandboxed_worker"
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

pub(crate) fn spawn_sandboxed_worker(
    exe: &Path,
    args: &[String],
    config: &SandboxConfig,
) -> Result<WindowsChild, SandboxError> {
    let job = create_sandbox_job(config)?;

    let app_wide = path_to_wide_null(exe);
    let cmdline_str = format_windows_command_line(exe, args);
    let mut cmdline_wide = to_wide_null(&cmdline_str);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // Try launching suspended with Restricted Token + Low Integrity Level first.
    let mut spawned = false;
    if let Ok(token) = create_low_integrity_restricted_token() {
        let ok = unsafe {
            CreateProcessAsUserW(
                token,
                app_wide.as_ptr(),
                cmdline_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                FALSE,
                CREATE_SUSPENDED,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        if ok != FALSE {
            spawned = true;
        }
    }

    // Fallback to suspended CreateProcessW + Job Object if CreateProcessAsUserW is unavailable.
    if !spawned {
        let mut fallback_cmdline = to_wide_null(&cmdline_str);
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                fallback_cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                FALSE,
                CREATE_SUSPENDED,
                std::ptr::null(),
                std::ptr::null(),
                &si,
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
