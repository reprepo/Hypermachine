//! Native dynamic-library (`isovm.dll` / `libisovm.so`) C-ABI entrypoint for IsoVM.
//!
//! Enables running the full native IsoVM runtime (Cranelift JIT, `winit` GUI, AES-256-GCM
//! encryption, ephemeral mode, RAM locking, QEMU x86_64) on Windows via PowerShell P/Invoke
//! (`portable/Run-IsoVM.ps1`) without shipping an `isovm.exe` binary.

use std::ffi::{c_char, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// Runs IsoVM with a standard C-style `argc`/`argv` array of NUL-terminated UTF-8 strings.
///
/// - `argv[0]` should be the program name (e.g. `"isovm"`). If `argc <= 0` or `argv` is null,
///   invokes IsoVM with `["isovm"]`.
/// - Returns the CLI exit code (`0` on success, non-zero on error, `-1` if a panic is caught).
///
/// # Safety
/// If `argc > 0` and `argv` is non-null, `argv` must point to `argc` valid pointers, each
/// pointing to a NUL-terminated UTF-8 C string (or null, which is treated as an empty string).
#[no_mangle]
pub unsafe extern "C" fn isovm_run_argv(argc: i32, argv: *const *const u8) -> i32 {
    isovm_cli::set_hosted_in_dll(true);
    let args = collect_argv(argc, argv);
    match catch_unwind(AssertUnwindSafe(move || isovm_cli::run_from_args(args))) {
        Ok(code) => code,
        Err(_) => -1,
    }
}

/// Runs IsoVM from a single NUL-terminated UTF-8 command-line argument string (excluding `argv[0]`).
///
/// Example: `"run --encrypt --ephemeral --headless"`.
///
/// # Safety
/// `cmdline_utf8` may be null (treated as empty arguments), or must point to a valid
/// NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn isovm_run_cmdline(cmdline_utf8: *const u8) -> i32 {
    isovm_cli::set_hosted_in_dll(true);
    let mut args = vec!["isovm".to_string()];
    if !cmdline_utf8.is_null() {
        let cstr = CStr::from_ptr(cmdline_utf8 as *const c_char);
        let cmdline = cstr.to_string_lossy();
        args.extend(split_cmdline(&cmdline));
    }
    match catch_unwind(AssertUnwindSafe(move || isovm_cli::run_from_args(args))) {
        Ok(code) => code,
        Err(_) => -1,
    }
}

unsafe fn collect_argv(argc: i32, argv: *const *const u8) -> Vec<String> {
    if argc <= 0 || argv.is_null() {
        return vec!["isovm".to_string()];
    }
    let slice = std::slice::from_raw_parts(argv, argc as usize);
    let mut out = Vec::with_capacity(slice.len());
    for &ptr in slice {
        if ptr.is_null() {
            out.push(String::new());
        } else {
            let s = CStr::from_ptr(ptr as *const c_char)
                .to_string_lossy()
                .into_owned();
            out.push(s);
        }
    }
    out
}

/// Splits a UTF-8 command line into arguments, respecting single quotes, double quotes,
/// and backslash escapes inside double quotes or unquoted tokens.
pub fn split_cmdline(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = cmdline.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' || next == '\\' {
                            current.push(chars.next().unwrap());
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                c if c.is_whitespace() => {
                    if in_token {
                        args.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    in_token = true;
                    if let Some(&next) = chars.peek() {
                        if next == '"' || next == '\'' || next == '\\' || next.is_whitespace() {
                            current.push(chars.next().unwrap());
                        } else {
                            // Preserve Windows paths like C:\Users\name\disk.isodisk
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                }
                _ => {
                    in_token = true;
                    current.push(ch);
                }
            },
            _ => unreachable!(),
        }
    }

    if in_token {
        args.push(current);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn split_cmdline_handles_quotes_spaces_and_windows_paths() {
        assert_eq!(
            split_cmdline(r#"run --disk "C:\My VMs\secret.isodisk" --encrypt --ephemeral"#),
            vec![
                "run",
                "--disk",
                r#"C:\My VMs\secret.isodisk"#,
                "--encrypt",
                "--ephemeral",
            ]
        );
        assert_eq!(
            split_cmdline("disk create 'path with spaces.isodisk' --size-gb 4"),
            vec!["disk", "create", "path with spaces.isodisk", "--size-gb", "4"]
        );
        assert_eq!(
            split_cmdline(r#"run --disk C:\Users\test\vm.isodisk"#),
            vec!["run", "--disk", r#"C:\Users\test\vm.isodisk"#]
        );
        assert!(split_cmdline("   \t  ").is_empty());
    }

    #[test]
    fn c_abi_run_argv_and_cmdline_return_zero_on_help() {
        let a0 = CString::new("isovm").unwrap();
        let a1 = CString::new("--help").unwrap();
        let ptrs = [a0.as_ptr() as *const u8, a1.as_ptr() as *const u8];
        let rc = unsafe { isovm_run_argv(ptrs.len() as i32, ptrs.as_ptr()) };
        assert_eq!(rc, 0);

        let cmd = CString::new("--help").unwrap();
        let rc2 = unsafe { isovm_run_cmdline(cmd.as_ptr() as *const u8) };
        assert_eq!(rc2, 0);
    }

    #[test]
    fn c_abi_run_argv_handles_disk_inspect_roundtrip() {
        let dir = std::env::temp_dir().join(format!("isovm-dll-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let disk_path = dir.join("dll_test.isodisk");
        let pass_path = dir.join("pass.txt");
        std::fs::write(&pass_path, "dll-secret-pass\n").unwrap();

        let args_create = [
            CString::new("isovm").unwrap(),
            CString::new("disk").unwrap(),
            CString::new("create").unwrap(),
            CString::new(disk_path.to_str().unwrap()).unwrap(),
            CString::new("--size-gb").unwrap(),
            CString::new("1").unwrap(),
            CString::new("--encrypt").unwrap(),
            CString::new("--passphrase-file").unwrap(),
            CString::new(pass_path.to_str().unwrap()).unwrap(),
        ];
        let ptrs: Vec<*const u8> = args_create.iter().map(|s| s.as_ptr() as *const u8).collect();
        let rc = unsafe { isovm_run_argv(ptrs.len() as i32, ptrs.as_ptr()) };
        assert_eq!(rc, 0);
        assert!(disk_path.is_file());

        let cmd_inspect =
            CString::new(format!("disk inspect \"{}\"", disk_path.to_str().unwrap())).unwrap();
        let rc_inspect = unsafe { isovm_run_cmdline(cmd_inspect.as_ptr() as *const u8) };
        assert_eq!(rc_inspect, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
