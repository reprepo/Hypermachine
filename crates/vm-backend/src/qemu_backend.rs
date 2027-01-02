//! Plan B backend wrapping a portable `qemu-system-*` subprocess for RISC-V and x86_64
//! (Linux, Windows 10, Windows 11, and Legacy Windows/ReactOS) with automatic hardware
//! acceleration (KVM / WHPX / HVF) and zero-admin TCG fallback.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rv64_core::CpuMode;
use zeroize::Zeroizing;

use crate::vnc_client::VncClient;
use crate::{BackendError, VmBackend};

/// Guest operating system family used to select QEMU machine/CPU/device defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GuestOs {
    #[default]
    Linux,
    Windows,
}

impl GuestOs {
    /// Parses a guest OS label (`"linux"`, `"windows"`, `"win"`, `"win10"`, `"win11"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" => Some(Self::Linux),
            "windows" | "win" | "win10" | "win11" => Some(Self::Windows),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
        }
    }
}

/// Pre-configured x86_64 Windows guest profiles with recommended hardware settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsProfile {
    /// Windows 11: 4 GiB RAM, 4 vCPUs, UEFI (OVMF), SATA, e1000e, TPM 2.0, 64 GiB disk.
    Win11,
    /// Windows 10: 2 GiB RAM, 2 vCPUs, UEFI (OVMF), SATA, e1000e, no TPM, 40 GiB disk.
    Win10,
    /// Legacy Windows (Windows 7 / Tiny10 / ReactOS): 1 GiB RAM, 2 vCPUs, SeaBIOS, IDE, e1000e, 20 GiB disk.
    Legacy,
}

impl WindowsProfile {
    /// Parses a Windows profile name (`"win11"`, `"win10"`, `"legacy"`, `"win7"`, `"tiny10"`, `"reactos"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "win11" | "windows11" | "windows-11" | "11" => Some(Self::Win11),
            "win10" | "windows10" | "windows-10" | "10" => Some(Self::Win10),
            "legacy" | "win7" | "windows7" | "windows-7" | "tiny10" | "reactos" | "xp" => {
                Some(Self::Legacy)
            }
            _ => None,
        }
    }

    /// Returns the canonical lowercase profile name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Win11 => "win11",
            Self::Win10 => "win10",
            Self::Legacy => "legacy",
        }
    }

    /// Returns recommended `(ram_mb, cpus, firmware_mode, disk_bus, nic_model, tpm, disk_gb)`.
    pub fn defaults(self) -> (u64, u32, FirmwareMode, DiskBus, NicModel, bool, u64) {
        match self {
            Self::Win11 => (
                4096,
                4,
                FirmwareMode::Uefi,
                DiskBus::Sata,
                NicModel::E1000e,
                true,
                64,
            ),
            Self::Win10 => (
                2048,
                2,
                FirmwareMode::Uefi,
                DiskBus::Sata,
                NicModel::E1000e,
                false,
                40,
            ),
            Self::Legacy => (
                1024,
                2,
                FirmwareMode::Bios,
                DiskBus::Ide,
                NicModel::E1000e,
                false,
                20,
            ),
        }
    }
}

/// QEMU CPU accelerator selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QemuAccel {
    #[default]
    Auto,
    Kvm,
    Whpx,
    Hvf,
    Tcg,
}

impl QemuAccel {
    /// Parses an accelerator name (`"auto"`, `"kvm"`, `"whpx"`, `"hvf"`, `"tcg"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "kvm" => Some(Self::Kvm),
            "whpx" => Some(Self::Whpx),
            "hvf" => Some(Self::Hvf),
            "tcg" => Some(Self::Tcg),
            _ => None,
        }
    }

    /// Returns the canonical lowercase accelerator name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Kvm => "kvm",
            Self::Whpx => "whpx",
            Self::Hvf => "hvf",
            Self::Tcg => "tcg",
        }
    }
}

/// Guest firmware mode for x86_64 machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirmwareMode {
    #[default]
    Auto,
    Uefi,
    Bios,
}

impl FirmwareMode {
    /// Parses a firmware mode name (`"auto"`, `"uefi"`, `"ovmf"`, `"bios"`, `"seabios"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "uefi" | "ovmf" | "efi" => Some(Self::Uefi),
            "bios" | "seabios" | "legacy" => Some(Self::Bios),
            _ => None,
        }
    }

    /// Returns the canonical lowercase firmware mode label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Uefi => "uefi",
            Self::Bios => "bios",
        }
    }
}

/// Virtual storage controller bus attached to the primary guest disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiskBus {
    #[default]
    Virtio,
    Sata,
    Ide,
}

impl DiskBus {
    /// Parses a disk bus name (`"virtio"`, `"sata"`, `"ahci"`, `"ide"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "virtio" | "virtio-blk" => Some(Self::Virtio),
            "sata" | "ahci" => Some(Self::Sata),
            "ide" => Some(Self::Ide),
            _ => None,
        }
    }

    /// Returns the canonical lowercase disk bus label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::Sata => "sata",
            Self::Ide => "ide",
        }
    }
}

/// Virtual network interface card model for x86_64 guests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NicModel {
    #[default]
    Virtio,
    E1000e,
}

impl NicModel {
    /// Parses a NIC model name (`"virtio"`, `"e1000e"`, `"e1000"`).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "virtio" | "virtio-net" => Some(Self::Virtio),
            "e1000e" | "e1000" | "intel" => Some(Self::E1000e),
            _ => None,
        }
    }

    /// Returns the canonical lowercase NIC model label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Virtio => "virtio",
            Self::E1000e => "e1000e",
        }
    }
}

/// QEMU graphical/console display mode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum QemuDisplay {
    Native,
    Vnc(String),
    #[default]
    Headless,
}

/// Detected host tools, firmware, and acceleration capabilities for x86_64 QEMU VMs.
#[derive(Debug, Clone)]
pub struct X86HostCapabilities {
    pub qemu_x86_64: Option<PathBuf>,
    pub qemu_img: Option<PathBuf>,
    pub swtpm: Option<PathBuf>,
    pub ovmf_code: Option<PathBuf>,
    pub ovmf_vars_template: Option<PathBuf>,
    pub kvm_available: bool,
    pub recommended_accel: &'static str,
}

fn is_kvm_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[allow(dead_code)]
fn win_hv_platform_dll_path(system_root: Option<&std::ffi::OsStr>) -> PathBuf {
    let root = system_root
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("WinHvPlatform.dll")
}

/// Resolves the best concrete [`QemuAccel`] for `requested` and guest `arch`.
pub fn resolve_accel(requested: QemuAccel, arch: &str) -> QemuAccel {
    if requested != QemuAccel::Auto {
        return requested;
    }
    if !arch.eq_ignore_ascii_case("x86_64") {
        return QemuAccel::Tcg;
    }

    #[cfg(target_os = "linux")]
    {
        if is_kvm_available() {
            QemuAccel::Kvm
        } else {
            QemuAccel::Tcg
        }
    }

    #[cfg(target_os = "windows")]
    {
        // WHPX is paired with `-accel tcg` fallback in `build_qemu_args_with_sockets`,
        // so emitting WHPX here safely falls back to TCG if Hyper-V is disabled.
        let dll_path = win_hv_platform_dll_path(std::env::var_os("SystemRoot").as_deref());
        if dll_path.is_file() {
            QemuAccel::Whpx
        } else {
            QemuAccel::Tcg
        }
    }

    #[cfg(target_os = "macos")]
    {
        if cfg!(target_arch = "x86_64") {
            QemuAccel::Hvf
        } else {
            QemuAccel::Tcg
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        QemuAccel::Tcg
    }
}

fn portable_qemu_dirs_from_exe(exe_path: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Some(exe_dir) = exe_path.and_then(|p| p.parent()) {
        dirs.push(exe_dir.join("qemu").join("bin"));
        dirs.push(exe_dir.join("qemu"));
        if let Some(parent_dir) = exe_dir.parent() {
            dirs.push(parent_dir.join("qemu").join("bin"));
            dirs.push(parent_dir.join("qemu"));
        }
        dirs.push(exe_dir.to_path_buf());
    }

    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME") {
        let base = PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("isovm")
            .join("qemu");
        dirs.push(base.join("bin"));
        dirs.push(base);
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            let base = PathBuf::from(local_app_data).join("IsoVM").join("qemu");
            dirs.push(base.join("bin"));
            dirs.push(base);
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let p = PathBuf::from(profile);
            dirs.push(p.join("scoop").join("apps").join("qemu").join("current"));
            dirs.push(p.join("scoop").join("shims"));
        }
    }

    dirs
}

fn portable_qemu_dirs() -> Vec<PathBuf> {
    let exe = std::env::current_exe().ok();
    portable_qemu_dirs_from_exe(exe.as_deref())
}

fn find_executable(base_name: &str) -> Option<PathBuf> {
    let exe_name = if cfg!(windows) && !base_name.ends_with(".exe") {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };

    let mut search_dirs = portable_qemu_dirs();

    if let Some(path_var) = std::env::var_os("PATH") {
        search_dirs.extend(std::env::split_paths(&path_var));
    }

    #[cfg(windows)]
    {
        search_dirs.push(PathBuf::from(r"C:\Program Files\qemu"));
        search_dirs.push(PathBuf::from(r"C:\Program Files (x86)\qemu"));
    }

    for dir in search_dirs {
        let candidate = dir.join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if cfg!(windows) && exe_name != base_name {
            let plain = dir.join(base_name);
            if plain.is_file() {
                return Some(plain);
            }
        }
    }

    None
}

/// Escapes commas in values interpolated into comma-separated QEMU option strings.
pub fn escape_qemu_value(s: &str) -> String {
    s.replace(',', ",,")
}

/// Validates a QEMU `-vnc` listen address.
///
/// Unless `allow_remote` is `true`, only loopback bindings (`127.0.0.1:<d>`, `localhost:<d>`,
/// `[::1]:<d>`) and Unix domain sockets (`unix:<path>`) are accepted.
pub fn validate_vnc_addr(addr: &str, allow_remote: bool) -> Result<(), BackendError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(BackendError::Config(
            "VNC listen address must not be empty".to_string(),
        ));
    }
    if allow_remote {
        return Ok(());
    }

    // QEMU accepts optional comma-separated flags after the endpoint (e.g. "127.0.0.1:0,password=on").
    let endpoint = trimmed.split(',').next().unwrap_or("").trim();
    let is_loopback = endpoint
        .strip_prefix("127.0.0.1:")
        .is_some_and(|rest| !rest.is_empty())
        || endpoint
            .strip_prefix("[::1]:")
            .is_some_and(|rest| !rest.is_empty())
        || (endpoint
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("localhost:"))
            && endpoint.len() > 10)
        || endpoint
            .strip_prefix("unix:")
            .is_some_and(|rest| !rest.is_empty());

    if is_loopback {
        Ok(())
    } else {
        Err(BackendError::Config(format!(
            "refusing non-loopback VNC listen address '{addr}': bind to 127.0.0.1:<display>, \
             localhost:<display>, [::1]:<display>, or unix:<path>, or explicitly set vnc_allow_remote"
        )))
    }
}

fn is_secboot_ovmf_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.contains("secboot") || lower.contains(".ms.") || lower.contains("secure-code")
}

/// Searches standard and portable directories for an OVMF UEFI `(CODE, VARS)` firmware pair.
///
/// When `secure_boot` is `true`, Secure Boot-capable OVMF pairs (`*secboot*`, `*.ms.*`,
/// `edk2-x86_64-secure-code.fd`) are prioritized before falling back to standard OVMF builds.
pub fn find_ovmf_pair_for_profile(
    qemu_bin: Option<&Path>,
    secure_boot: bool,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut candidates: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();

    if secure_boot {
        if let Some(bin) = qemu_bin {
            if let Some(qemu_dir) = bin.parent() {
                candidates.push((
                    qemu_dir.join("share").join("edk2-x86_64-secure-code.fd"),
                    Some(qemu_dir.join("share").join("edk2-i386-vars.fd")),
                ));
                candidates.push((
                    qemu_dir
                        .join("share")
                        .join("qemu")
                        .join("edk2-x86_64-secure-code.fd"),
                    Some(qemu_dir.join("share").join("qemu").join("edk2-i386-vars.fd")),
                ));
                candidates.push((
                    qemu_dir.join("OVMF_CODE_4M.secboot.fd"),
                    Some(qemu_dir.join("OVMF_VARS_4M.ms.fd")),
                ));
                candidates.push((
                    qemu_dir.join("OVMF_CODE_4M.ms.fd"),
                    Some(qemu_dir.join("OVMF_VARS_4M.ms.fd")),
                ));
                candidates.push((
                    qemu_dir.join("OVMF_CODE.secboot.fd"),
                    Some(qemu_dir.join("OVMF_VARS.secboot.fd")),
                ));
            }
        }

        for dir in portable_qemu_dirs() {
            candidates.push((
                dir.join("share").join("edk2-x86_64-secure-code.fd"),
                Some(dir.join("share").join("edk2-i386-vars.fd")),
            ));
            candidates.push((
                dir.join("OVMF_CODE_4M.secboot.fd"),
                Some(dir.join("OVMF_VARS_4M.ms.fd")),
            ));
            candidates.push((
                dir.join("OVMF_CODE_4M.ms.fd"),
                Some(dir.join("OVMF_VARS_4M.ms.fd")),
            ));
            candidates.push((
                dir.join("OVMF_CODE.secboot.fd"),
                Some(dir.join("OVMF_VARS.secboot.fd")),
            ));
        }

        #[cfg(unix)]
        {
            candidates.push((
                PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"),
                Some(PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.ms.fd"),
                Some(PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/OVMF/OVMF_CODE.secboot.fd"),
                Some(PathBuf::from("/usr/share/OVMF/OVMF_VARS.ms.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE.secboot.fd"),
                Some(PathBuf::from("/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.4m.fd"),
                Some(PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_CODE.secboot.fd"),
                Some(PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_VARS.fd")),
            ));
            candidates.push((
                PathBuf::from("/usr/share/qemu/edk2-x86_64-secure-code.fd"),
                Some(PathBuf::from("/usr/share/qemu/edk2-i386-vars.fd")),
            ));
        }

        #[cfg(windows)]
        {
            candidates.push((
                PathBuf::from(r"C:\Program Files\qemu\share\edk2-x86_64-secure-code.fd"),
                Some(PathBuf::from(
                    r"C:\Program Files\qemu\share\edk2-i386-vars.fd",
                )),
            ));
            candidates.push((
                PathBuf::from(r"C:\Program Files (x86)\qemu\share\edk2-x86_64-secure-code.fd"),
                Some(PathBuf::from(
                    r"C:\Program Files (x86)\qemu\share\edk2-i386-vars.fd",
                )),
            ));
        }
    }

    // 1. Firmware bundled alongside the discovered QEMU binary.
    if let Some(bin) = qemu_bin {
        if let Some(qemu_dir) = bin.parent() {
            candidates.push((
                qemu_dir.join("share").join("edk2-x86_64-code.fd"),
                Some(qemu_dir.join("share").join("edk2-i386-vars.fd")),
            ));
            candidates.push((
                qemu_dir.join("share").join("qemu").join("edk2-x86_64-code.fd"),
                Some(qemu_dir.join("share").join("qemu").join("edk2-i386-vars.fd")),
            ));
            candidates.push((
                qemu_dir.join("OVMF_CODE_4M.fd"),
                Some(qemu_dir.join("OVMF_VARS_4M.fd")),
            ));
            candidates.push((
                qemu_dir.join("OVMF_CODE.fd"),
                Some(qemu_dir.join("OVMF_VARS.fd")),
            ));
        }
    }

    // 2. Portable IsoVM QEMU directories.
    for dir in portable_qemu_dirs() {
        candidates.push((
            dir.join("share").join("edk2-x86_64-code.fd"),
            Some(dir.join("share").join("edk2-i386-vars.fd")),
        ));
        candidates.push((
            dir.join("OVMF_CODE_4M.fd"),
            Some(dir.join("OVMF_VARS_4M.fd")),
        ));
        candidates.push((dir.join("OVMF_CODE.fd"), Some(dir.join("OVMF_VARS.fd"))));
    }

    // 3. Standard OS package locations.
    #[cfg(unix)]
    {
        candidates.push((
            PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"),
            Some(PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        ));
        candidates.push((
            PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"),
            Some(PathBuf::from("/usr/share/OVMF/OVMF_VARS.fd")),
        ));
        candidates.push((
            PathBuf::from("/usr/share/edk2/ovmf/OVMF_CODE.fd"),
            Some(PathBuf::from("/usr/share/edk2/ovmf/OVMF_VARS.fd")),
        ));
        candidates.push((
            PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_CODE.4m.fd"),
            Some(PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_VARS.4m.fd")),
        ));
        candidates.push((
            PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd"),
            Some(PathBuf::from("/usr/share/edk2-ovmf/x64/OVMF_VARS.fd")),
        ));
        candidates.push((
            PathBuf::from("/usr/share/qemu/edk2-x86_64-code.fd"),
            Some(PathBuf::from("/usr/share/qemu/edk2-i386-vars.fd")),
        ));
        candidates.push((PathBuf::from("/usr/share/qemu/OVMF.fd"), None));
    }

    #[cfg(windows)]
    {
        candidates.push((
            PathBuf::from(r"C:\Program Files\qemu\share\edk2-x86_64-code.fd"),
            Some(PathBuf::from(
                r"C:\Program Files\qemu\share\edk2-i386-vars.fd",
            )),
        ));
        candidates.push((
            PathBuf::from(r"C:\Program Files (x86)\qemu\share\edk2-x86_64-code.fd"),
            Some(PathBuf::from(
                r"C:\Program Files (x86)\qemu\share\edk2-i386-vars.fd",
            )),
        ));
    }

    for (code, vars) in candidates {
        if code.is_file() {
            let valid_vars = vars.filter(|v| v.is_file());
            return (Some(code), valid_vars);
        }
    }

    (None, None)
}

fn find_ovmf_pair(qemu_bin: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    find_ovmf_pair_for_profile(qemu_bin, false)
}

fn find_matching_ovmf_vars_template(code_path: &Path, qemu_bin: Option<&Path>) -> Option<PathBuf> {
    if let (Some(parent), Some(file_name)) = (
        code_path.parent(),
        code_path.file_name().and_then(|n| n.to_str()),
    ) {
        let lower = file_name.to_ascii_lowercase();
        let mut sibling_names: Vec<String> = Vec::new();
        if lower.contains("ovmf_code_4m.secboot") || lower.contains("ovmf_code_4m.ms") {
            sibling_names.push("OVMF_VARS_4M.ms.fd".to_string());
            sibling_names.push("OVMF_VARS_4M.fd".to_string());
        } else if lower == "ovmf_code_4m.fd" {
            sibling_names.push("OVMF_VARS_4M.fd".to_string());
        } else if lower.contains("ovmf_code.secboot") {
            sibling_names.push("OVMF_VARS.secboot.fd".to_string());
            sibling_names.push("OVMF_VARS.ms.fd".to_string());
            sibling_names.push("OVMF_VARS.fd".to_string());
        } else if lower == "ovmf_code.4m.fd" {
            sibling_names.push("OVMF_VARS.4m.fd".to_string());
        } else if lower.contains("edk2-x86_64") {
            sibling_names.push("edk2-i386-vars.fd".to_string());
            sibling_names.push("edk2-x86_64-vars.fd".to_string());
        }
        if file_name.contains("CODE") {
            sibling_names.push(file_name.replace("CODE", "VARS"));
        }
        for candidate_name in sibling_names {
            let candidate = parent.join(candidate_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    find_ovmf_pair_for_profile(qemu_bin, is_secboot_ovmf_path(code_path)).1
}

/// Ensures an x86_64 UEFI [`QemuConfig`] has a persistent writable `OVMF_VARS.fd` copy
/// alongside `disk_path` whenever an `OVMF_CODE` image is configured or discovered and
/// `ovmf_vars_path` is not explicitly set.
pub fn ensure_persistent_ovmf_vars(
    config: &mut QemuConfig,
    qemu_bin: Option<&Path>,
) -> Result<(), BackendError> {
    if !config.arch.eq_ignore_ascii_case("x86_64") || config.firmware_mode == FirmwareMode::Bios {
        return Ok(());
    }

    let wants_uefi = config.firmware_mode == FirmwareMode::Uefi
        || (config.firmware_mode == FirmwareMode::Auto
            && (config.guest_os == GuestOs::Windows || config.ovmf_code_path.is_some()));
    if !wants_uefi {
        return Ok(());
    }

    let secure_boot = config.guest_os == GuestOs::Windows && config.tpm_enabled;
    if config.ovmf_code_path.is_none() {
        let (code, _vars) = find_ovmf_pair_for_profile(qemu_bin, secure_boot);
        config.ovmf_code_path = code;
    }

    if config.ovmf_vars_path.is_none() {
        if let (Some(code_path), Some(disk_path)) = (&config.ovmf_code_path, &config.disk_path) {
            if let Some(vars_template) = find_matching_ovmf_vars_template(code_path, qemu_bin) {
                let vm_dir = match disk_path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                let dest_vars = vm_dir.join("OVMF_VARS.fd");
                if !dest_vars.exists() {
                    std::fs::create_dir_all(vm_dir)?;
                    std::fs::copy(&vars_template, &dest_vars)?;
                }
                config.ovmf_vars_path = Some(dest_vars);
            }
        }
    }

    Ok(())
}

/// Probes the host environment for `qemu-system-x86_64`, `qemu-img`, `swtpm`, OVMF UEFI
/// firmware, and hardware virtualization capabilities.
pub fn probe_x86_host() -> X86HostCapabilities {
    let qemu_x86_64 = find_executable("qemu-system-x86_64");
    let qemu_img = find_executable("qemu-img");
    let swtpm = find_executable("swtpm");
    let (ovmf_code, ovmf_vars_template) = find_ovmf_pair(qemu_x86_64.as_deref());
    let kvm_available = is_kvm_available();
    let recommended_accel = match resolve_accel(QemuAccel::Auto, "x86_64") {
        QemuAccel::Kvm => "kvm",
        QemuAccel::Whpx => "whpx",
        QemuAccel::Hvf => "hvf",
        QemuAccel::Tcg | QemuAccel::Auto => "tcg",
    };

    X86HostCapabilities {
        qemu_x86_64,
        qemu_img,
        swtpm,
        ovmf_code,
        ovmf_vars_template,
        kvm_available,
        recommended_accel,
    }
}

/// Returns `true` if `path` is a QCOW2 image with encryption enabled (`crypt_method != 0`:
/// `1` = AES, `2` = LUKS).
pub fn is_qcow2_encrypted(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 36];
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    if &header[0..4] != b"QFI\xfb" {
        return false;
    }
    let crypt_method = u32::from_be_bytes([header[32], header[33], header[34], header[35]]);
    crypt_method != 0
}

static SECRET_FILE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Owner-only temporary secret file used to pass LUKS passphrases to `qemu-img` and `qemu-system-*`
/// without exposing them in process command lines (`ps`). Overwrites with zeros and deletes on drop.
struct SecureTempSecretFile {
    dir: PathBuf,
    path: PathBuf,
    len: usize,
    wiped: bool,
}

impl SecureTempSecretFile {
    fn create(passphrase: &[u8]) -> Result<Self, BackendError> {
        let seq = SECRET_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isovm-sec-{}-{}",
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let path = dir.join("luks.key");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(passphrase)?;
        file.sync_all()?;
        Ok(Self {
            dir,
            path,
            len: passphrase.len(),
            wiped: false,
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn wipe_and_remove(&mut self) {
        if self.wiped {
            return;
        }
        self.wiped = true;
        if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.len.max(64)];
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

impl Drop for SecureTempSecretFile {
    fn drop(&mut self) {
        self.wipe_and_remove();
    }
}

/// Creates a LUKS-encrypted QCOW2 virtual disk image using `qemu-img` and a secure temporary key
/// file (never passing the passphrase on the command line).
pub fn create_x86_disk_encrypted(
    path: &Path,
    size_gb: u64,
    passphrase: &[u8],
) -> Result<String, BackendError> {
    if size_gb == 0 {
        return Err(BackendError::Config(
            "disk size must be at least 1 GiB".to_string(),
        ));
    }
    if passphrase.is_empty() {
        return Err(BackendError::Config(
            "passphrase must not be empty for encrypted QCOW2 disk".to_string(),
        ));
    }
    let qemu_img = find_executable("qemu-img").ok_or_else(|| {
        BackendError::Config(
            "creating an encrypted QCOW2 disk requires 'qemu-img' on PATH or in portable qemu/"
                .to_string(),
        )
    })?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let mut secret_file = SecureTempSecretFile::create(passphrase)?;
    let secret_obj = format!(
        "secret,id=sec0,file={}",
        escape_qemu_value(&secret_file.path().to_string_lossy())
    );

    let mut cmd = Command::new(&qemu_img);
    let img_sb = vm_sandbox::ChildProcessSandbox {
        memory_limit_bytes: None,
        allow_gui_env: false,
        extra_allowed_env: Vec::new(),
        close_extra_fds: true,
        kill_on_parent_exit: true,
        no_new_privs: true,
        disable_core_dumps: true,
    };
    vm_sandbox::configure_external_command(&mut cmd, &img_sb);
    let output = cmd
        .args([
            "create",
            "-f",
            "qcow2",
            "--object",
            &secret_obj,
            "-o",
            "encrypt.format=luks,encrypt.key-secret=sec0",
        ])
        .arg(path)
        .arg(format!("{size_gb}G"))
        .output()
        .map_err(|e| {
            BackendError::Execution(format!(
                "failed to invoke qemu-img '{}': {e}",
                qemu_img.display()
            ))
        })?;
    secret_file.wipe_and_remove();

    if output.status.success() {
        Ok("qcow2".to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(BackendError::Execution(format!(
            "qemu-img create (LUKS) failed with status {}: {}",
            output.status,
            stderr.trim()
        )))
    }
}

/// Auto-detects the QEMU image format (`"qcow2"`, `"vhdx"`, `"vmdk"`, or `"raw"`)
/// by inspecting magic header bytes first and falling back to the file extension.
pub fn detect_disk_format(path: &Path) -> &'static str {
    if let Ok(mut file) = std::fs::File::open(path) {
        let mut magic = [0u8; 8];
        if let Ok(n) = file.read(&mut magic) {
            if n >= 4 && &magic[..4] == b"QFI\xfb" {
                return "qcow2";
            }
            if n >= 8 && &magic[..8] == b"vhdxfile" {
                return "vhdx";
            }
            if n >= 4 && &magic[..4] == b"KDMV" {
                return "vmdk";
            }
        }
    }

    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("qcow2") => "qcow2",
        Some("vhdx") => "vhdx",
        Some("vmdk") => "vmdk",
        _ => "raw",
    }
}

/// Creates a virtual disk image for an x86_64 guest.
///
/// When `prefer_qcow2` is `true` and `qemu-img` is available, creates a dynamically growing
/// QCOW2 image and returns `"qcow2"`. Otherwise allocates a zero-admin sparse raw file and
/// returns `"raw"`.
pub fn create_x86_disk(
    path: &Path,
    size_gb: u64,
    prefer_qcow2: bool,
) -> Result<String, BackendError> {
    if size_gb == 0 {
        return Err(BackendError::Config(
            "disk size must be at least 1 GiB".to_string(),
        ));
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if prefer_qcow2 {
        if let Some(qemu_img) = find_executable("qemu-img") {
            let mut cmd = Command::new(&qemu_img);
            let img_sb = vm_sandbox::ChildProcessSandbox {
                memory_limit_bytes: None,
                allow_gui_env: false,
                extra_allowed_env: Vec::new(),
                close_extra_fds: true,
                kill_on_parent_exit: true,
                no_new_privs: true,
                disable_core_dumps: true,
            };
            vm_sandbox::configure_external_command(&mut cmd, &img_sb);
            let output = cmd
                .args(["create", "-f", "qcow2"])
                .arg(path)
                .arg(format!("{size_gb}G"))
                .output()
                .map_err(|e| {
                    BackendError::Execution(format!(
                        "failed to invoke qemu-img '{}': {e}",
                        qemu_img.display()
                    ))
                })?;

            if output.status.success() {
                return Ok("qcow2".to_string());
            }

            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(BackendError::Execution(format!(
                "qemu-img create failed with status {}: {}",
                output.status,
                stderr.trim()
            )));
        }
    }

    let size_bytes = size_gb
        .checked_mul(1024 * 1024 * 1024)
        .ok_or_else(|| BackendError::Config(format!("disk size {size_gb} GiB overflows u64")))?;
    let file = std::fs::File::create(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;

        const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                h_device: *mut std::ffi::c_void,
                dw_io_control_code: u32,
                lp_in_buffer: *const std::ffi::c_void,
                n_in_buffer_size: u32,
                lp_out_buffer: *mut std::ffi::c_void,
                n_out_buffer_size: u32,
                lp_bytes_returned: *mut u32,
                lp_overlapped: *mut std::ffi::c_void,
            ) -> i32;
        }

        let mut bytes_returned: u32 = 0;
        let _ = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
    }
    file.set_len(size_bytes)?;
    Ok("raw".to_string())
}

/// Configuration for [`QemuTcgBackend`] (Plan B portable QEMU subprocess).
#[derive(Clone)]
pub struct QemuConfig {
    /// Explicit path to `qemu-system-*` binary (defaults to `qemu-system-<arch>` on `PATH` or portable dirs).
    pub qemu_binary: Option<PathBuf>,
    /// Guest target architecture: `"riscv64"` (default) or `"x86_64"`.
    pub arch: String,
    /// Guest RAM size in bytes.
    pub ram_bytes: u64,
    /// Optional firmware/BIOS path (`-bios`).
    pub firmware_path: Option<PathBuf>,
    /// Optional kernel path (`-kernel`).
    pub kernel_path: Option<PathBuf>,
    /// Optional initrd path (`-initrd`).
    pub initrd_path: Option<PathBuf>,
    /// Optional primary disk image path.
    pub disk_path: Option<PathBuf>,
    /// Kernel command line (`-append`).
    pub bootargs: String,
    /// Enable QEMU user-mode networking (`-netdev user`).
    pub net_enabled: bool,
    /// Run without a graphical QEMU window (`-nographic`).
    pub headless: bool,
    /// Optional extra QEMU CLI arguments.
    pub extra_args: Vec<String>,
    /// Guest operating system family (`Linux` or `Windows`).
    pub guest_os: GuestOs,
    /// Number of virtual CPUs (`-smp`, default `1`).
    pub cpus: u32,
    /// CPU accelerator (`Tcg` default for backward compatibility; `Auto` for Windows profiles).
    pub accel: QemuAccel,
    /// Firmware mode for x86_64 (`Auto`, `Uefi`, or `Bios`).
    pub firmware_mode: FirmwareMode,
    /// Read-only OVMF UEFI code image (`OVMF_CODE*.fd`).
    pub ovmf_code_path: Option<PathBuf>,
    /// Per-VM writable OVMF UEFI NVRAM variable store (`OVMF_VARS*.fd`).
    pub ovmf_vars_path: Option<PathBuf>,
    /// Primary installation ISO attached as a virtual CD-ROM.
    pub iso_path: Option<PathBuf>,
    /// Optional secondary ISO attached as a second CD-ROM (e.g. `virtio-win.iso`).
    pub drivers_iso_path: Option<PathBuf>,
    /// Storage bus for the primary disk (`Virtio`, `Sata`, or `Ide`).
    pub disk_bus: DiskBus,
    /// Virtual NIC model for x86_64 (`Virtio` or `E1000e`).
    pub nic_model: NicModel,
    /// Enable software TPM 2.0 via `swtpm` (required for Windows 11).
    pub tpm_enabled: bool,
    /// Directory storing persistent `swtpm` TPM 2.0 state.
    pub tpm_state_dir: Option<PathBuf>,
    /// Optional VNC listen address (e.g. `"127.0.0.1:0"` -> `-vnc 127.0.0.1:0`).
    pub vnc: Option<String>,
    /// Policy flag indicating whether LAN isolation is desired.
    pub block_lan: bool,
    /// Enable QEMU Linux seccomp sandbox (`-sandbox on,...`). Defaults to `true`.
    pub qemu_sandbox: bool,
    /// Allow non-loopback VNC listen addresses (e.g. `0.0.0.0:0`). Defaults to `false`.
    pub vnc_allow_remote: bool,
    /// Optional local TCP socket port for an external filtered network bridge
    /// (`-netdev socket,id=net0,connect=127.0.0.1:<port>`).
    pub net_socket_port: Option<u16>,
    /// Launch native QEMU graphical window in fullscreen mode (`-full-screen`).
    pub fullscreen: bool,
    /// Enable virtual Intel HD Audio (`ich9-intel-hda` + `hda-duplex`) for graphical guests.
    pub audio: bool,
    /// Ephemeral snapshot mode (`-snapshot`, plus temporary OVMF NVRAM): zero writes to backing disk.
    pub ephemeral: bool,
    /// Whether the primary QCOW2 disk uses LUKS encryption (also auto-detected from header).
    pub disk_encrypted: bool,
    /// Optional passphrase for unlocking a LUKS-encrypted QCOW2 disk (redacted in `Debug`).
    pub disk_passphrase: Option<Zeroizing<Vec<u8>>>,
    /// Embed QEMU's display inside Hypermachine's native `vm-ui` window via local loopback VNC
    /// + TCP HMP monitor (enables toolbar, F5/F6 snapshots, air-gap, and screen-capture protection).
    pub embedded_ui: bool,
}

impl fmt::Debug for QemuConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QemuConfig")
            .field("qemu_binary", &self.qemu_binary)
            .field("arch", &self.arch)
            .field("ram_bytes", &self.ram_bytes)
            .field("disk_path", &self.disk_path)
            .field("guest_os", &self.guest_os)
            .field("cpus", &self.cpus)
            .field("accel", &self.accel)
            .field("ephemeral", &self.ephemeral)
            .field("disk_encrypted", &self.disk_encrypted)
            .field(
                "disk_passphrase",
                &self.disk_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

impl Default for QemuConfig {
    fn default() -> Self {
        Self {
            qemu_binary: None,
            arch: "riscv64".to_string(),
            ram_bytes: 512 * 1024 * 1024,
            firmware_path: None,
            kernel_path: None,
            initrd_path: None,
            disk_path: None,
            bootargs: String::new(),
            net_enabled: false,
            headless: true,
            extra_args: Vec::new(),
            guest_os: GuestOs::Linux,
            cpus: 1,
            accel: QemuAccel::Tcg,
            firmware_mode: FirmwareMode::Auto,
            ovmf_code_path: None,
            ovmf_vars_path: None,
            iso_path: None,
            drivers_iso_path: None,
            disk_bus: DiskBus::Virtio,
            nic_model: NicModel::Virtio,
            tpm_enabled: false,
            tpm_state_dir: None,
            vnc: None,
            block_lan: true,
            qemu_sandbox: true,
            vnc_allow_remote: false,
            net_socket_port: None,
            fullscreen: false,
            audio: false,
            ephemeral: false,
            disk_encrypted: false,
            disk_passphrase: None,
            embedded_ui: false,
        }
    }
}

impl QemuConfig {
    /// Builds a [`QemuConfig`] pre-populated with recommended settings for a [`WindowsProfile`].
    pub fn for_windows_profile(profile: WindowsProfile) -> Self {
        let (ram_mb, cpus, firmware_mode, disk_bus, nic_model, tpm_enabled, _disk_gb) =
            profile.defaults();
        Self {
            arch: "x86_64".to_string(),
            ram_bytes: ram_mb * 1024 * 1024,
            guest_os: GuestOs::Windows,
            cpus,
            accel: QemuAccel::Auto,
            firmware_mode,
            disk_bus,
            nic_model,
            tpm_enabled,
            headless: false,
            ..Self::default()
        }
    }

    /// Returns the resolved display mode for this configuration.
    pub fn display_mode(&self) -> QemuDisplay {
        if let Some(addr) = &self.vnc {
            QemuDisplay::Vnc(addr.clone())
        } else if self.headless {
            QemuDisplay::Headless
        } else {
            QemuDisplay::Native
        }
    }
}

/// Resolves the QEMU executable path from `config`, checking portable directories and `PATH`.
pub fn resolve_qemu_binary(config: &QemuConfig) -> PathBuf {
    if let Some(bin) = &config.qemu_binary {
        return bin.clone();
    }
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };
    let base_name = format!("qemu-system-{arch}");
    if let Some(found) = find_executable(&base_name) {
        return found;
    }
    if cfg!(windows) {
        PathBuf::from(format!("{base_name}.exe"))
    } else {
        PathBuf::from(base_name)
    }
}

/// Constructs the QEMU command-line arguments for a given [`QemuConfig`] without a TPM socket.
pub fn build_qemu_args(config: &QemuConfig) -> Vec<String> {
    build_qemu_args_with_tpm(config, None)
}

/// Constructs the QEMU command-line arguments for a given [`QemuConfig`], optionally attaching
/// an active `swtpm` TPM 2.0 control socket.
pub fn build_qemu_args_with_tpm(config: &QemuConfig, tpm_sock: Option<&Path>) -> Vec<String> {
    build_qemu_args_with_sockets(config, tpm_sock, None)
}

/// Returns `true` when `config` selects the legacy i440FX `-machine pc` x86_64 machine type
/// (Windows guest with IDE disk bus and SeaBIOS firmware).
pub fn is_legacy_pc_machine(config: &QemuConfig) -> bool {
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };
    arch.eq_ignore_ascii_case("x86_64")
        && config.guest_os == GuestOs::Windows
        && config.disk_bus == DiskBus::Ide
        && config.firmware_mode == FirmwareMode::Bios
}

/// Constructs the QEMU command-line arguments for a given [`QemuConfig`], optionally attaching
/// an active `swtpm` TPM 2.0 control socket and/or a private QMP Unix control socket.
pub fn build_qemu_args_with_sockets(
    config: &QemuConfig,
    tpm_sock: Option<&Path>,
    qmp_sock: Option<&Path>,
) -> Vec<String> {
    build_qemu_args_full(config, tpm_sock, qmp_sock, None)
}

/// Returns `true` when `qemu_exe`'s parent directory contains `SDL2.dll` (as shipped by
/// official Windows QEMU / Scoop / Winget builds), indicating `-display sdl` is available.
fn dir_has_sdl2_dll(dir: &Path) -> bool {
    dir.join("SDL2.dll").is_file() || dir.join("sdl2.dll").is_file()
}

fn prefer_sdl_display_for_qemu_exe(qemu_exe: Option<&Path>) -> bool {
    qemu_exe
        .and_then(Path::parent)
        .is_some_and(dir_has_sdl2_dll)
}

/// Constructs the QEMU command-line arguments for a given [`QemuConfig`], optionally attaching
/// a `swtpm` socket, a QMP control socket, and a LUKS secret key file (`-object secret,id=sec0,...`).
pub fn build_qemu_args_full(
    config: &QemuConfig,
    tpm_sock: Option<&Path>,
    qmp_sock: Option<&Path>,
    disk_secret_file: Option<&Path>,
) -> Vec<String> {
    build_qemu_args_with_display(config, tpm_sock, qmp_sock, disk_secret_file, false)
}

fn build_qemu_args_with_display(
    config: &QemuConfig,
    tpm_sock: Option<&Path>,
    qmp_sock: Option<&Path>,
    disk_secret_file: Option<&Path>,
    prefer_sdl_display: bool,
) -> Vec<String> {
    build_qemu_args_internal(
        config,
        tpm_sock,
        qmp_sock,
        disk_secret_file,
        prefer_sdl_display,
        None,
    )
}

fn build_qemu_args_internal(
    config: &QemuConfig,
    tpm_sock: Option<&Path>,
    qmp_sock: Option<&Path>,
    disk_secret_file: Option<&Path>,
    prefer_sdl_display: bool,
    hmp_port: Option<u16>,
) -> Vec<String> {
    let mut args = Vec::new();
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };
    let is_x86_64 = arch.eq_ignore_ascii_case("x86_64");
    let is_windows = config.guest_os == GuestOs::Windows;
    let is_legacy_pc = is_legacy_pc_machine(config);

    // 0. Hardening baseline: never load host config files or unexpected default devices.
    args.push("-nodefaults".to_string());
    args.push("-no-user-config".to_string());

    if cfg!(target_os = "linux") && config.qemu_sandbox {
        args.push("-sandbox".to_string());
        args.push(
            "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny".to_string(),
        );
    }

    // 1. Accelerator selection (with automatic TCG fallback chains where appropriate).
    let effective_accel = resolve_accel(config.accel, arch);
    let tcg_spec = if is_x86_64 && config.cpus > 1 {
        "tcg,thread=multi"
    } else {
        "tcg"
    };
    match config.accel {
        QemuAccel::Kvm => {
            args.push("-accel".to_string());
            args.push("kvm".to_string());
        }
        QemuAccel::Whpx => {
            args.push("-accel".to_string());
            args.push("whpx,kernel-irqchip=off".to_string());
            args.push("-accel".to_string());
            args.push(tcg_spec.to_string());
        }
        QemuAccel::Hvf => {
            args.push("-accel".to_string());
            args.push("hvf".to_string());
        }
        QemuAccel::Tcg => {
            args.push("-accel".to_string());
            args.push(tcg_spec.to_string());
        }
        QemuAccel::Auto => match effective_accel {
            QemuAccel::Kvm => {
                args.push("-accel".to_string());
                args.push("kvm".to_string());
                args.push("-accel".to_string());
                args.push(tcg_spec.to_string());
            }
            QemuAccel::Whpx => {
                args.push("-accel".to_string());
                args.push("whpx,kernel-irqchip=off".to_string());
                args.push("-accel".to_string());
                args.push(tcg_spec.to_string());
            }
            QemuAccel::Hvf => {
                args.push("-accel".to_string());
                args.push("hvf".to_string());
                args.push("-accel".to_string());
                args.push(tcg_spec.to_string());
            }
            QemuAccel::Tcg | QemuAccel::Auto => {
                args.push("-accel".to_string());
                args.push(tcg_spec.to_string());
            }
        },
    }

    // Determine whether Secure Boot OVMF requires Q35 SMM mode.
    let uses_secboot_ovmf = config
        .ovmf_code_path
        .as_deref()
        .is_some_and(is_secboot_ovmf_path);
    let uefi_selected = is_x86_64
        && match config.firmware_mode {
            FirmwareMode::Uefi => true,
            FirmwareMode::Auto => config.ovmf_code_path.is_some(),
            FirmwareMode::Bios => false,
        };
    let needs_smm = is_x86_64 && is_windows && uefi_selected && uses_secboot_ovmf;

    // 2. Machine, RAM, SMP, and CPU/RTC/boot flags.
    args.push("-machine".to_string());
    if is_x86_64 {
        let mut machine = if is_legacy_pc {
            "pc".to_string()
        } else if needs_smm {
            "q35,smm=on".to_string()
        } else {
            "q35".to_string()
        };
        if effective_accel == QemuAccel::Whpx {
            // Disable HPET under WHPX to prevent Linux/Ubuntu boot timer deadlocks.
            machine.push_str(",hpet=off");
        }
        args.push(machine);
    } else {
        args.push("virt".to_string());
    }

    let ram_mb = (config.ram_bytes / (1024 * 1024)).max(64);
    args.push("-m".to_string());
    args.push(format!("{ram_mb}M"));

    if config.cpus > 1 {
        args.push("-smp".to_string());
        args.push(format!(
            "{},sockets=1,cores={},threads=1",
            config.cpus, config.cpus
        ));
    }

    if is_x86_64 {
        // Cap KVM guest physical address width to 39 bits (512 GiB) for guests <= 32 GiB RAM
        // so OVMF UEFI does not trigger a #PF crash on hosts advertising >39-bit phys-bits.
        let kvm_phys_bits = if effective_accel == QemuAccel::Kvm && ram_mb <= 32768 {
            ",host-phys-bits=on,host-phys-bits-limit=39"
        } else {
            ""
        };
        if is_windows {
            args.push("-cpu".to_string());
            if effective_accel == QemuAccel::Kvm {
                args.push(format!(
                    "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer{kvm_phys_bits}"
                ));
            } else if effective_accel == QemuAccel::Whpx {
                args.push("max,vmx=off,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time".to_string());
            } else {
                args.push("max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time".to_string());
            }
            args.push("-rtc".to_string());
            args.push("base=localtime,clock=host".to_string());
            args.push("-boot".to_string());
            args.push("menu=on".to_string());
        } else {
            args.push("-cpu".to_string());
            if effective_accel == QemuAccel::Kvm {
                args.push(format!("host{kvm_phys_bits}"));
            } else if effective_accel == QemuAccel::Hvf {
                args.push("host".to_string());
            } else if effective_accel == QemuAccel::Whpx {
                args.push("qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16".to_string());
            } else {
                args.push("max".to_string());
            }
        }
    }

    // 3. Firmware (UEFI OVMF pflash CODE+VARS or BIOS).
    if is_x86_64 {
        match config.firmware_mode {
            FirmwareMode::Uefi | FirmwareMode::Auto => {
                if let (Some(code), Some(vars)) =
                    (&config.ovmf_code_path, &config.ovmf_vars_path)
                {
                    if needs_smm {
                        args.push("-global".to_string());
                        args.push("driver=cfi.pflash01,property=secure,value=on".to_string());
                    }
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,readonly=on,file={}",
                        escape_qemu_value(&code.to_string_lossy())
                    ));
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,file={}",
                        escape_qemu_value(&vars.to_string_lossy())
                    ));
                } else if let Some(code) = &config.ovmf_code_path {
                    // Split EDK2/OVMF code images (e.g. edk2-x86_64-code.fd, 3.6 MiB)
                    // cannot be loaded via `-bios` (QEMU fails with "could not load PC BIOS").
                    // Attach as read-only pflash so UEFI boots even without a VARS template.
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,readonly=on,file={}",
                        escape_qemu_value(&code.to_string_lossy())
                    ));
                } else if let Some(fw) = &config.firmware_path {
                    args.push("-bios".to_string());
                    args.push(fw.to_string_lossy().into_owned());
                }
            }
            FirmwareMode::Bios => {
                if let Some(fw) = &config.firmware_path {
                    args.push("-bios".to_string());
                    args.push(fw.to_string_lossy().into_owned());
                }
            }
        }
    } else if let Some(fw) = &config.firmware_path {
        args.push("-bios".to_string());
        args.push(fw.to_string_lossy().into_owned());
    }

    // 4. Direct kernel boot (Linux / RISC-V).
    if let Some(kernel) = &config.kernel_path {
        args.push("-kernel".to_string());
        args.push(kernel.to_string_lossy().into_owned());
    }

    if let Some(initrd) = &config.initrd_path {
        args.push("-initrd".to_string());
        args.push(initrd.to_string_lossy().into_owned());
    }

    if config.kernel_path.is_some() && !config.bootargs.is_empty() {
        args.push("-append".to_string());
        args.push(config.bootargs.clone());
    }

    // 5. Primary disk attachment with format auto-detection, ephemeral `-snapshot`, and LUKS secret.
    if config.ephemeral {
        args.push("-snapshot".to_string());
    }

    if let Some(sec_path) = disk_secret_file {
        args.push("-object".to_string());
        args.push(format!(
            "secret,id=sec0,file={}",
            escape_qemu_value(&sec_path.to_string_lossy())
        ));
    }

    if let Some(disk) = &config.disk_path {
        let fmt = detect_disk_format(disk);
        let disk_str = escape_qemu_value(&disk.to_string_lossy());
        let enc_opt = if disk_secret_file.is_some() {
            ",encrypt.key-secret=sec0"
        } else {
            ""
        };
        match config.disk_bus {
            DiskBus::Virtio => {
                args.push("-drive".to_string());
                args.push(format!("file={disk_str},format={fmt},if=virtio{enc_opt}"));
            }
            DiskBus::Sata => {
                args.push("-drive".to_string());
                args.push(format!(
                    "id=disk0,if=none,format={fmt},file={disk_str}{enc_opt}"
                ));
                args.push("-device".to_string());
                args.push("ide-hd,drive=disk0,bus=ide.0".to_string());
            }
            DiskBus::Ide => {
                args.push("-drive".to_string());
                args.push(format!(
                    "file={disk_str},format={fmt},media=disk,if=ide{enc_opt}"
                ));
            }
        }
    }

    // 6. Primary installation ISO and optional secondary drivers ISO CD-ROMs.
    if let Some(iso) = &config.iso_path {
        let iso_raw = iso.to_string_lossy();
        if is_x86_64 && config.disk_bus != DiskBus::Ide {
            let iso_escaped = escape_qemu_value(&iso_raw);
            args.push("-drive".to_string());
            args.push(format!(
                "id=cd0,if=none,media=cdrom,readonly=on,file={iso_escaped}"
            ));
            args.push("-device".to_string());
            args.push("ide-cd,drive=cd0,bus=ide.1".to_string());
        } else {
            args.push("-cdrom".to_string());
            args.push(iso_raw.into_owned());
        }
    }

    if let Some(drivers_iso) = &config.drivers_iso_path {
        let drivers_escaped = escape_qemu_value(&drivers_iso.to_string_lossy());
        if is_x86_64 {
            let dev_arg = if is_legacy_pc {
                "ide-cd,drive=cd1,bus=ide.1,unit=1"
            } else if config.disk_bus == DiskBus::Ide {
                "ide-cd,drive=cd1,bus=ide.3"
            } else {
                "ide-cd,drive=cd1,bus=ide.2"
            };
            args.push("-drive".to_string());
            args.push(format!(
                "id=cd1,if=none,media=cdrom,readonly=on,file={drivers_escaped}"
            ));
            args.push("-device".to_string());
            args.push(dev_arg.to_string());
        } else {
            args.push("-drive".to_string());
            args.push(format!("file={drivers_escaped},media=cdrom,readonly=on"));
        }
    }

    // 7. Networking (fail-closed when block_lan is set and no socket bridge is attached).
    if config.net_enabled {
        args.push("-netdev".to_string());
        if let Some(port) = config.net_socket_port {
            args.push(format!("socket,id=net0,connect=127.0.0.1:{port}"));
        } else if config.block_lan {
            args.push("user,id=net0,restrict=on".to_string());
        } else {
            args.push("user,id=net0".to_string());
        }
        args.push("-device".to_string());
        if is_x86_64 {
            match config.nic_model {
                NicModel::E1000e => args.push("e1000e,netdev=net0".to_string()),
                NicModel::Virtio => args.push("virtio-net-pci,netdev=net0".to_string()),
            }
        } else {
            args.push("virtio-net-device,netdev=net0".to_string());
        }
    } else {
        args.push("-nic".to_string());
        args.push("none".to_string());
    }

    // 8. Display, serial console, & USB tablet pointer input (explicit under `-nodefaults`).
    if let Some(vnc_addr) = &config.vnc {
        args.push("-vnc".to_string());
        if config.audio && is_x86_64 && !config.embedded_ui {
            args.push(format!("{vnc_addr},audiodev=snd0"));
        } else {
            args.push(vnc_addr.clone());
        }
        if is_x86_64 {
            if is_windows {
                args.push("-vga".to_string());
                args.push("std".to_string());
            } else {
                args.push("-device".to_string());
                args.push("virtio-vga".to_string());
            }
            args.push("-device".to_string());
            args.push("qemu-xhci".to_string());
            args.push("-device".to_string());
            args.push("usb-tablet".to_string());
        }
    } else if config.headless {
        args.push("-nographic".to_string());
        args.push("-serial".to_string());
        args.push("stdio".to_string());
    } else {
        if prefer_sdl_display && !config.extra_args.iter().any(|a| a == "-display") {
            args.push("-display".to_string());
            args.push("sdl".to_string());
        }
        if config.fullscreen {
            args.push("-full-screen".to_string());
        }
        if is_x86_64 {
            if is_windows {
                args.push("-vga".to_string());
                args.push("std".to_string());
            } else {
                args.push("-device".to_string());
                args.push("virtio-vga".to_string());
            }
            args.push("-device".to_string());
            args.push("qemu-xhci".to_string());
            args.push("-device".to_string());
            args.push("usb-tablet".to_string());
            if !is_windows {
                args.push("-serial".to_string());
                args.push("stdio".to_string());
            }
        } else {
            args.push("-serial".to_string());
            args.push("stdio".to_string());
        }
    }

    // 8b. Optional virtual Intel HD Audio (HDA) device for graphical/VNC x86_64 guests.
    if config.audio && (!config.headless || config.vnc.is_some()) && is_x86_64 {
        let driver = if config.vnc.is_some() && !config.embedded_ui {
            "none"
        } else {
            default_host_audio_driver()
        };
        args.push("-audiodev".to_string());
        args.push(format!("{driver},id=snd0"));
        args.push("-device".to_string());
        args.push("ich9-intel-hda".to_string());
        args.push("-device".to_string());
        args.push("hda-duplex,audiodev=snd0".to_string());
    }

    // 9. Optional software TPM 2.0 device.
    if let Some(sock) = tpm_sock {
        args.push("-chardev".to_string());
        args.push(format!(
            "socket,id=chrtpm,path={}",
            escape_qemu_value(&sock.to_string_lossy())
        ));
        args.push("-tpmdev".to_string());
        args.push("emulator,id=tpm0,chardev=chrtpm".to_string());
        args.push("-device".to_string());
        args.push("tpm-tis,tpmdev=tpm0".to_string());
    }

    // 10. Optional QMP control channel (Unix).
    if let Some(qmp) = qmp_sock {
        args.push("-qmp".to_string());
        args.push(format!(
            "unix:{},server=on,wait=off",
            escape_qemu_value(&qmp.to_string_lossy())
        ));
    }

    // 11. Optional cross-platform loopback HMP monitor (used for embedded vm-ui snapshots & control).
    if let Some(port) = hmp_port {
        args.push("-monitor".to_string());
        args.push(format!("tcp:127.0.0.1:{port},server=on,wait=off"));
    }

    args.extend(config.extra_args.iter().cloned());
    args
}

/// Selects the default native QEMU `-audiodev` backend for the host OS.
pub fn default_host_audio_driver() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            let base = PathBuf::from(xdg);
            if base.join("pipewire-0").exists() {
                return "pipewire";
            }
            if base.join("pulse").join("native").exists() {
                return "pa";
            }
        }
        "alsa"
    }
    #[cfg(windows)]
    {
        "dsound"
    }
    #[cfg(target_os = "macos")]
    {
        "coreaudio"
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        "none"
    }
}

#[cfg(unix)]
static RUNTIME_DIR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Executes a single QMP JSON command against a running QEMU Unix control socket.
#[cfg(unix)]
pub fn qmp_execute(sock_path: &Path, command_json: &str) -> Result<String, BackendError> {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        BackendError::Execution(format!(
            "failed to connect to QMP socket '{}': {e}",
            sock_path.display()
        ))
    })?;
    let timeout = Duration::from_millis(500);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let reader_stream = stream.try_clone().map_err(|e| {
        BackendError::Execution(format!("failed to clone QMP socket stream: {e}"))
    })?;
    let mut reader = BufReader::new(reader_stream);

    // 1. Read the QMP greeting line (`{"QMP": ...}`).
    let mut greeting = String::new();
    let n = reader.read_line(&mut greeting).map_err(|e| {
        BackendError::Execution(format!("failed to read QMP greeting: {e}"))
    })?;
    if n == 0 {
        return Err(BackendError::Execution(
            "QMP socket closed before greeting".to_string(),
        ));
    }

    let mut send_and_read = |cmd: &str| -> Result<String, BackendError> {
        stream
            .write_all(cmd.as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .map_err(|e| BackendError::Execution(format!("failed to write QMP command: {e}")))?;

        for _ in 0..32 {
            let mut line = String::new();
            let read_bytes = reader.read_line(&mut line).map_err(|e| {
                BackendError::Execution(format!("failed to read QMP response: {e}"))
            })?;
            if read_bytes == 0 {
                return Err(BackendError::Execution(
                    "QMP socket closed before command response".to_string(),
                ));
            }
            let trimmed = line.trim();
            if trimmed.contains("\"return\"") || trimmed.contains("\"error\"") {
                return Ok(trimmed.to_string());
            }
        }
        Err(BackendError::Execution(
            "QMP command exceeded maximum event lines before response".to_string(),
        ))
    };

    // 2. Negotiate QMP capabilities.
    let cap_reply = send_and_read(r#"{"execute":"qmp_capabilities"}"#)?;
    if cap_reply.contains("\"error\"") {
        return Err(BackendError::Execution(format!(
            "QMP qmp_capabilities failed: {cap_reply}"
        )));
    }

    // 3. Execute requested command.
    let reply = send_and_read(command_json)?;
    if reply.contains("\"error\"") {
        return Err(BackendError::Execution(format!(
            "QMP command failed: {reply}"
        )));
    }
    Ok(reply)
}

/// Allocates an ephemeral loopback TCP port on `127.0.0.1`.
fn allocate_loopback_port() -> Result<u16, BackendError> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
        BackendError::Execution(format!("failed to allocate loopback TCP port: {e}"))
    })?;
    Ok(listener.local_addr()?.port())
}

/// Allocates a free local VNC display number (`10..=200` -> TCP port `5910..=6100`).
fn allocate_vnc_display_port() -> Result<(u16, u16), BackendError> {
    for disp in 10u16..=200u16 {
        let port = 5900 + disp;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok((disp, port));
        }
    }
    Err(BackendError::Execution(
        "no free loopback VNC port found in 5910..=6100".to_string(),
    ))
}

/// Strips ANSI CSI escape sequences and carriage returns from QEMU HMP console output.
fn strip_hmp_control_chars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc_c in chars.by_ref() {
                    if ('@'..='~').contains(&esc_c) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || c == '\x08' {
            continue;
        }
        out.push(c);
    }
    out
}

/// Executes a single QEMU HMP monitor command over loopback TCP (`-monitor tcp:127.0.0.1:<port>,server=on,wait=off`).
pub fn hmp_execute(port: u16, command: &str, timeout: Duration) -> Result<String, BackendError> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let connect_deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = loop {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => break s,
            Err(e) => {
                if Instant::now() >= connect_deadline {
                    return Err(BackendError::Execution(format!(
                        "failed to connect to QEMU HMP monitor on 127.0.0.1:{port}: {e}"
                    )));
                }
                thread::sleep(Duration::from_millis(40));
            }
        }
    };
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_read_timeout(Some(Duration::from_millis(120)));

    // 1. Drain initial greeting until `(qemu)` prompt appears.
    let mut buf = [0u8; 4096];
    let mut greeting = String::new();
    let greet_deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < greet_deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                greeting.push_str(&String::from_utf8_lossy(&buf[..n]));
                if greeting.contains("(qemu)") {
                    break;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if !greeting.is_empty() {
                    break;
                }
            }
            Err(e) => {
                return Err(BackendError::Execution(format!(
                    "failed reading QEMU HMP greeting: {e}"
                )));
            }
        }
    }

    // 2. Send HMP command.
    stream
        .write_all(command.as_bytes())
        .and_then(|_| stream.write_all(b"\r\n"))
        .and_then(|_| stream.flush())
        .map_err(|e| BackendError::Execution(format!("failed to write HMP command: {e}")))?;

    // 3. Read output until the next `(qemu)` prompt arrives.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut raw_reply = String::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw_reply.push_str(&String::from_utf8_lossy(&buf[..n]));
                let clean = strip_hmp_control_chars(&raw_reply);
                if clean.trim_end().ends_with("(qemu)") {
                    break;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                return Err(BackendError::Execution(format!(
                    "failed reading QEMU HMP reply for '{command}': {e}"
                )));
            }
        }
    }

    let cleaned = strip_hmp_control_chars(&raw_reply);
    let mut lines: Vec<&str> = cleaned.lines().map(str::trim).collect();
    if let Some(first) = lines.first() {
        let stripped_first = first.trim_start_matches("(qemu)").trim();
        if stripped_first == command.trim() {
            lines.remove(0);
        }
    }
    while let Some(last) = lines.last() {
        if last.is_empty() || *last == "(qemu)" {
            lines.pop();
        } else {
            break;
        }
    }
    Ok(lines.join("\n"))
}

fn snapshot_tag_from_path(path: &Path) -> String {
    let raw = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("live");
    let sanitized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(40)
        .collect();
    if sanitized.is_empty() {
        "isovm_live".to_string()
    } else if sanitized.starts_with("isovm_") {
        sanitized
    } else {
        format!("isovm_{sanitized}")
    }
}

fn is_hmp_error(output: &str) -> bool {
    let low = output.to_ascii_lowercase();
    low.contains("error:")
        || low.contains("could not")
        || low.contains("failed")
        || low.contains("unknown command")
        || low.contains("cannot ")
        || low.contains("does not support")
        || low.contains("device not found")
        || low.contains("no block")
}

fn is_hmp_state_blocked_error(output: &str) -> bool {
    let low = output.to_ascii_lowercase();
    low.contains("migration blocker")
        || low.contains("non-migratable")
        || low.contains("not migratable")
        || low.contains("whpx")
        || low.contains("dirty")
        || low.contains("does not support")
        || low.contains("vmstate")
        || low.contains("cannot save")
}

fn parse_hmp_block_device_id(info_block: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    let mut preferred_name: Option<String> = None;

    for line in info_block.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let dev_id = lhs.split_whitespace().next().unwrap_or("").trim();
        if dev_id.is_empty() {
            continue;
        }
        let id_low = dev_id.to_ascii_lowercase();
        let rhs_low = rhs.to_ascii_lowercase();
        if id_low.starts_with("cd")
            || id_low.contains("cdrom")
            || id_low.contains("-cd")
            || id_low.starts_with("floppy")
            || id_low.starts_with("pflash")
            || rhs_low.contains("removable")
        {
            continue;
        }
        if rhs_low.contains(".qcow2") || rhs_low.contains("qcow2") {
            return Some(dev_id.to_string());
        }
        if matches!(id_low.as_str(), "disk0" | "virtio0" | "ide0-hd0") && preferred_name.is_none() {
            preferred_name = Some(dev_id.to_string());
        }
        if fallback.is_none() {
            fallback = Some(dev_id.to_string());
        }
    }

    preferred_name.or(fallback)
}

fn hmp_snapshot_exists(info_snapshots: &str, tag: &str) -> bool {
    info_snapshots
        .lines()
        .any(|line| line.split_whitespace().any(|tok| tok == tag))
}

/// Plan B [`VmBackend`] implementation delegating execution to a portable `qemu-system-*` process.
pub struct QemuTcgBackend {
    config: QemuConfig,
    child: Option<Child>,
    child_stdin: Option<ChildStdin>,
    serial_out: Arc<Mutex<VecDeque<u8>>>,
    reader_thread: Option<JoinHandle<()>>,
    swtpm_child: Option<Child>,
    tpm_sock_path: Option<PathBuf>,
    tpm_sock_dir: Option<PathBuf>,
    tpm_auto_state_dir: Option<PathBuf>,
    qmp_sock_path: Option<PathBuf>,
    qmp_dir_path: Option<PathBuf>,
    net_bridge: Option<vm_net::QemuNetBridge>,
    sandbox_jobs: Vec<vm_sandbox::SandboxJobGuard>,
    ephemeral_ovmf_vars: Option<PathBuf>,
    disk_secret_file: Option<SecureTempSecretFile>,
    vnc_client: Option<VncClient>,
    hmp_port: Option<u16>,
}

impl QemuTcgBackend {
    /// Spawns a `qemu-system-*` subprocess (and `swtpm` if TPM 2.0 is enabled).
    pub fn spawn(config: QemuConfig) -> Result<Self, BackendError> {
        let mut backend = Self {
            config,
            child: None,
            child_stdin: None,
            serial_out: Arc::new(Mutex::new(VecDeque::new())),
            reader_thread: None,
            swtpm_child: None,
            tpm_sock_path: None,
            tpm_sock_dir: None,
            tpm_auto_state_dir: None,
            qmp_sock_path: None,
            qmp_dir_path: None,
            net_bridge: None,
            sandbox_jobs: Vec::new(),
            ephemeral_ovmf_vars: None,
            disk_secret_file: None,
            vnc_client: None,
            hmp_port: None,
        };
        backend.spawn_process()?;
        Ok(backend)
    }

    /// Returns a reference to the active [`QemuConfig`].
    pub fn config(&self) -> &QemuConfig {
        &self.config
    }

    /// Returns the path to the active QMP Unix control socket, if any.
    pub fn qmp_socket_path(&self) -> Option<&Path> {
        self.qmp_sock_path.as_deref()
    }

    /// Returns the loopback TCP port of the active [`vm_net::QemuNetBridge`], if any.
    pub fn net_bridge_port(&self) -> Option<u16> {
        self.net_bridge.as_ref().map(|b| b.port())
    }

    /// Returns `true` when QEMU manages its own graphical window (or display) instead of
    /// headless serial mode or Hypermachine's embedded `vm-ui` window.
    pub fn uses_native_display(&self) -> bool {
        !self.config.headless && !self.config.embedded_ui
    }

    /// Returns the loopback TCP port of the active HMP monitor, if any.
    pub fn hmp_port(&self) -> Option<u16> {
        self.hmp_port
    }

    fn stop_embedded_ui(&mut self) {
        if let Some(mut vnc) = self.vnc_client.take() {
            vnc.stop();
        }
        self.hmp_port = None;
    }

    /// Returns `true` if the QEMU subprocess is still running.
    pub fn is_running(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(Some(_)) => {
                self.child = None;
                self.child_stdin = None;
                self.stop_embedded_ui();
                self.terminate_swtpm();
                self.cleanup_qmp_socket();
                self.stop_net_bridge();
                self.sandbox_jobs.clear();
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Requests a graceful ACPI powerdown over QMP (on Unix) or HMP monitor and waits up to
    /// `timeout` for the QEMU subprocess to exit cleanly.
    ///
    /// Returns `Ok(true)` if QEMU exited within `timeout` (or was not running), or `Ok(false)`
    /// if the guest is still running after `timeout`.
    pub fn graceful_powerdown(&mut self, timeout: Duration) -> Result<bool, BackendError> {
        if self.child.is_none() {
            return Ok(true);
        }

        if let Some(port) = self.hmp_port {
            let _ = hmp_execute(port, "system_powerdown", Duration::from_millis(500));
        }

        #[cfg(unix)]
        if let Some(sock) = self.qmp_sock_path.as_deref() {
            let _ = qmp_execute(sock, r#"{"execute":"system_powerdown"}"#);
        }

        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Ok(Some(_)) = child.try_wait() {
                    self.child = None;
                    self.child_stdin = None;
                    self.stop_embedded_ui();
                    if let Some(handle) = self.reader_thread.take() {
                        let _ = handle.join();
                    }
                    self.terminate_swtpm();
                    self.cleanup_qmp_socket();
                    self.stop_net_bridge();
                    self.sandbox_jobs.clear();
                    return Ok(true);
                }
            } else {
                return Ok(true);
            }

            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Non-blocking poll for QEMU subprocess exit.
    ///
    /// Returns `Ok(Some(exit_code))` once QEMU has exited (performing full cleanup of
    /// `swtpm`, QMP socket, network bridge, sandbox jobs, and reader thread), or `Ok(None)`
    /// while QEMU is still running.
    pub fn try_wait(&mut self) -> Result<Option<i32>, BackendError> {
        let Some(child) = self.child.as_mut() else {
            return Err(BackendError::Execution(
                "QEMU subprocess is not running".to_string(),
            ));
        };
        match child.try_wait()? {
            Some(status) => {
                self.child = None;
                self.child_stdin = None;
                self.stop_embedded_ui();
                if let Some(handle) = self.reader_thread.take() {
                    let _ = handle.join();
                }
                self.terminate_swtpm();
                self.cleanup_qmp_socket();
                self.stop_net_bridge();
                self.sandbox_jobs.clear();
                Ok(Some(status.code().unwrap_or(-1)))
            }
            None => Ok(None),
        }
    }

    /// Blocks until the QEMU subprocess exits and returns its exit code, cleaning up any
    /// companion `swtpm` daemon, QMP socket, network bridge, sandbox jobs, and serial reader thread.
    pub fn wait(&mut self) -> Result<i32, BackendError> {
        self.child_stdin = None;
        let Some(mut child) = self.child.take() else {
            return Err(BackendError::Execution(
                "QEMU subprocess is not running".to_string(),
            ));
        };
        let status = child.wait()?;
        self.stop_embedded_ui();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        self.terminate_swtpm();
        self.cleanup_qmp_socket();
        self.stop_net_bridge();
        self.sandbox_jobs.clear();
        Ok(status.code().unwrap_or(-1))
    }

    fn prepare_qmp_socket(&mut self) -> Result<Option<PathBuf>, BackendError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let seq = RUNTIME_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("isovm-qmp-{}-{}", std::process::id(), seq));
            std::fs::create_dir_all(&dir)?;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            let sock = dir.join("qmp.sock");
            let _ = std::fs::remove_file(&sock);
            self.qmp_dir_path = Some(dir);
            self.qmp_sock_path = Some(sock.clone());
            Ok(Some(sock))
        }
        #[cfg(not(unix))]
        {
            Ok(None)
        }
    }

    fn cleanup_qmp_socket(&mut self) {
        if let Some(sock) = self.qmp_sock_path.take() {
            let _ = std::fs::remove_file(sock);
        }
        if let Some(dir) = self.qmp_dir_path.take() {
            let _ = std::fs::remove_dir(dir);
        }
    }

    fn start_swtpm_if_needed(&mut self) -> Result<Option<PathBuf>, BackendError> {
        if !self.config.tpm_enabled {
            return Ok(None);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let swtpm_bin = find_executable("swtpm").ok_or_else(|| {
                BackendError::Config(
                    "TPM 2.0 enabled for Windows 11 but 'swtpm' was not found; install swtpm or disable tpm"
                        .to_string(),
                )
            })?;

            let tpm_dir = match self.config.tpm_state_dir.clone() {
                Some(dir) => dir,
                None => {
                    let seq = RUNTIME_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let dir = std::env::temp_dir()
                        .join(format!("isovm-tpm-{}-{}", std::process::id(), seq));
                    self.tpm_auto_state_dir = Some(dir.clone());
                    dir
                }
            };
            if let Err(e) = std::fs::create_dir_all(&tpm_dir)
                .and_then(|()| std::fs::set_permissions(&tpm_dir, std::fs::Permissions::from_mode(0o700)))
            {
                self.terminate_swtpm();
                return Err(BackendError::Io(e));
            }

            // Place the swtpm control socket in a dedicated comma-free temp dir so commas in
            // `tpm_state_dir` never break `--ctrl type=unixio,path=...` option parsing.
            let sock_seq = RUNTIME_DIR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let sock_base = {
                let td = std::env::temp_dir();
                if td.to_string_lossy().contains(',') {
                    PathBuf::from("/tmp")
                } else {
                    td
                }
            };
            let sock_dir =
                sock_base.join(format!("isovm-tpm-sock-{}-{}", std::process::id(), sock_seq));
            if let Err(e) = std::fs::create_dir_all(&sock_dir)
                .and_then(|()| std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)))
            {
                self.terminate_swtpm();
                return Err(BackendError::Io(e));
            }
            self.tpm_sock_dir = Some(sock_dir.clone());

            let sock_path = sock_dir.join("swtpm-sock");
            let _ = std::fs::remove_file(&sock_path);
            self.tpm_sock_path = Some(sock_path.clone());

            let mut swtpm_cmd = Command::new(&swtpm_bin);
            if self.config.qemu_sandbox {
                let swtpm_sb = vm_sandbox::ChildProcessSandbox {
                    memory_limit_bytes: None,
                    allow_gui_env: false,
                    extra_allowed_env: Vec::new(),
                    close_extra_fds: true,
                    kill_on_parent_exit: true,
                    no_new_privs: true,
                    disable_core_dumps: true,
                };
                vm_sandbox::configure_external_command(&mut swtpm_cmd, &swtpm_sb);
            }

            swtpm_cmd.arg("socket");
            // `swtpm --tpmstate` splits comma-separated sub-options and does not percent-decode
            // URIs, so when `tpm_dir` contains `,` we pass it via the documented `TPM_PATH`
            // environment variable instead (set after `configure_external_command` env_clear).
            let tpm_dir_str = tpm_dir.to_string_lossy();
            if tpm_dir_str.contains(',') {
                swtpm_cmd.env("TPM_PATH", &tpm_dir);
            } else {
                swtpm_cmd
                    .arg("--tpmstate")
                    .arg(format!("dir={tpm_dir_str}"));
            }

            let mut swtpm = match swtpm_cmd
                .arg("--ctrl")
                .arg(format!(
                    "type=unixio,path={},terminate",
                    sock_path.to_string_lossy()
                ))
                .arg("--terminate")
                .arg("--tpm2")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
            {
                Ok(child) => child,
                Err(e) => {
                    self.terminate_swtpm();
                    return Err(BackendError::Execution(format!(
                        "failed to spawn swtpm '{}': {e}",
                        swtpm_bin.display()
                    )));
                }
            };

            if self.config.qemu_sandbox {
                match vm_sandbox::attach_child_to_sandbox_job(&swtpm, None) {
                    Ok(Some(guard)) => self.sandbox_jobs.push(guard),
                    Ok(None) => {}
                    Err(e) => {
                        let _ = swtpm.kill();
                        let _ = swtpm.wait();
                        self.terminate_swtpm();
                        return Err(BackendError::Execution(format!(
                            "failed to attach swtpm to sandbox job: {e}"
                        )));
                    }
                }
            }

            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while !sock_path.exists() {
                if let Ok(Some(status)) = swtpm.try_wait() {
                    self.sandbox_jobs.clear();
                    self.terminate_swtpm();
                    return Err(BackendError::Execution(format!(
                        "swtpm exited prematurely with status {status}"
                    )));
                }
                if std::time::Instant::now() >= deadline {
                    let _ = swtpm.kill();
                    let _ = swtpm.wait();
                    self.sandbox_jobs.clear();
                    self.terminate_swtpm();
                    return Err(BackendError::Execution(format!(
                        "timed out waiting for swtpm socket '{}'",
                        sock_path.display()
                    )));
                }
                thread::sleep(Duration::from_millis(20));
            }

            self.swtpm_child = Some(swtpm);
            Ok(Some(sock_path))
        }

        #[cfg(not(unix))]
        {
            Err(BackendError::Config(
                "TPM 2.0 via swtpm is currently supported on Unix hosts only; launch with --no-tpm (or set tpm = false in vm.toml) on Windows hosts"
                    .to_string(),
            ))
        }
    }

    fn stop_net_bridge(&mut self) {
        if let Some(bridge) = self.net_bridge.take() {
            bridge.stop();
        }
    }

    fn spawn_process(&mut self) -> Result<(), BackendError> {
        self.terminate_process();

        if let Some(vnc_addr) = &self.config.vnc {
            validate_vnc_addr(vnc_addr, self.config.vnc_allow_remote)?;
        }

        let exe = resolve_qemu_binary(&self.config);
        let mut effective_config = self.config.clone();

        if effective_config.ephemeral {
            // In ephemeral mode, never create or modify a persistent OVMF_VARS.fd on disk:
            // copy any configured or template NVRAM into a temporary file deleted on exit.
            let is_x86_64 = effective_config.arch.eq_ignore_ascii_case("x86_64");
            let wants_uefi = is_x86_64
                && effective_config.firmware_mode != FirmwareMode::Bios
                && (effective_config.firmware_mode == FirmwareMode::Uefi
                    || effective_config.guest_os == GuestOs::Windows
                    || effective_config.ovmf_code_path.is_some());
            if wants_uefi {
                let secure_boot =
                    effective_config.guest_os == GuestOs::Windows && effective_config.tpm_enabled;
                if effective_config.ovmf_code_path.is_none() {
                    let (code, _vars) = find_ovmf_pair_for_profile(Some(&exe), secure_boot);
                    effective_config.ovmf_code_path = code;
                }
                let src_vars = effective_config.ovmf_vars_path.clone().or_else(|| {
                    effective_config
                        .ovmf_code_path
                        .as_deref()
                        .and_then(|c| find_matching_ovmf_vars_template(c, Some(&exe)))
                });
                if let Some(vars_src) = src_vars {
                    if vars_src.is_file() {
                        let seq = SECRET_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let tmp_vars = std::env::temp_dir().join(format!(
                            "isovm-ephem-ovmf-{}-{}.fd",
                            std::process::id(),
                            seq
                        ));
                        std::fs::copy(&vars_src, &tmp_vars)?;
                        effective_config.ovmf_vars_path = Some(tmp_vars.clone());
                        self.ephemeral_ovmf_vars = Some(tmp_vars);
                    }
                }
            }
        } else {
            ensure_persistent_ovmf_vars(&mut self.config, Some(&exe))?;
            effective_config = self.config.clone();
        }

        // Prepare secure temporary key file for LUKS-encrypted QCOW2 disks.
        let disk_needs_luks = effective_config
            .disk_path
            .as_deref()
            .is_some_and(|p| effective_config.disk_encrypted || is_qcow2_encrypted(p));
        if disk_needs_luks {
            let pass = effective_config.disk_passphrase.as_deref().ok_or_else(|| {
                BackendError::Config(
                    "QCOW2 disk is LUKS-encrypted; provide a passphrase (--encrypt / --passphrase-env / --passphrase-file)"
                        .to_string(),
                )
            })?;
            if pass.is_empty() {
                return Err(BackendError::Config(
                    "QCOW2 LUKS passphrase must not be empty".to_string(),
                ));
            }
            self.disk_secret_file = Some(SecureTempSecretFile::create(pass)?);
        }

        if effective_config.net_enabled
            && effective_config.block_lan
            && effective_config.net_socket_port.is_none()
        {
            let bridge = vm_net::QemuNetBridge::start(vm_net::NetConfig {
                enabled: true,
                block_lan: true,
                ..vm_net::NetConfig::default()
            })
            .map_err(|e| {
                BackendError::Execution(format!("failed to start QEMU network bridge: {e}"))
            })?;
            effective_config.net_socket_port = Some(bridge.port());
            self.net_bridge = Some(bridge);
        }

        let tpm_sock = match self.start_swtpm_if_needed() {
            Ok(s) => s,
            Err(e) => {
                self.stop_net_bridge();
                self.cleanup_ephemeral_and_secrets();
                self.sandbox_jobs.clear();
                return Err(e);
            }
        };
        let qmp_sock = match self.prepare_qmp_socket() {
            Ok(s) => s,
            Err(e) => {
                self.terminate_swtpm();
                self.stop_net_bridge();
                self.cleanup_ephemeral_and_secrets();
                self.sandbox_jobs.clear();
                return Err(e);
            }
        };

        let embedded_ports = if effective_config.embedded_ui {
            let (vnc_disp, vnc_port) = allocate_vnc_display_port()?;
            let hmp_port = allocate_loopback_port()?;
            effective_config.vnc = Some(format!("127.0.0.1:{vnc_disp}"));
            effective_config.headless = false;
            Some((vnc_port, hmp_port))
        } else {
            None
        };

        let prefer_sdl = !effective_config.embedded_ui
            && cfg!(target_os = "windows")
            && prefer_sdl_display_for_qemu_exe(Some(&exe));
        let args = build_qemu_args_internal(
            &effective_config,
            tpm_sock.as_deref(),
            qmp_sock.as_deref(),
            self.disk_secret_file.as_ref().map(|s| s.path()),
            prefer_sdl,
            embedded_ports.map(|(_, hmp)| hmp),
        );

        let mut cmd = Command::new(&exe);
        let qemu_job_mem_limit = Some(self.config.ram_bytes.saturating_add(1024 * 1024 * 1024));
        if self.config.qemu_sandbox {
            let is_native_gui = self.config.display_mode() == QemuDisplay::Native;
            // On Linux, `memory_limit_bytes` sets virtual address space (`RLIMIT_AS`). QEMU TCG
            // reserves ~1 GiB for its translation buffer plus guest RAM, VRAM, and thread stacks,
            // and native GTK/SDL Mesa drivers map large GPU regions. On Windows, Job Object limits
            // committed RAM rather than virtual reservations.
            let qemu_rlimit_as = if is_native_gui {
                None
            } else {
                Some(self.config.ram_bytes.saturating_add(2 * 1024 * 1024 * 1024))
            };
            let qemu_sb = vm_sandbox::ChildProcessSandbox {
                memory_limit_bytes: qemu_rlimit_as,
                allow_gui_env: is_native_gui,
                extra_allowed_env: Vec::new(),
                close_extra_fds: true,
                kill_on_parent_exit: true,
                no_new_privs: true,
                disable_core_dumps: true,
            };
            vm_sandbox::configure_external_command(&mut cmd, &qemu_sb);
        }

        let mut child = match cmd
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                self.terminate_swtpm();
                self.cleanup_qmp_socket();
                self.stop_net_bridge();
                self.sandbox_jobs.clear();
                return Err(BackendError::Execution(format!(
                    "failed to spawn QEMU binary '{}': {e}",
                    exe.display()
                )));
            }
        };

        if self.config.qemu_sandbox {
            match vm_sandbox::attach_child_to_sandbox_job(&child, qemu_job_mem_limit) {
                Ok(Some(guard)) => self.sandbox_jobs.push(guard),
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    self.terminate_swtpm();
                    self.cleanup_qmp_socket();
                    self.stop_net_bridge();
                    self.sandbox_jobs.clear();
                    return Err(BackendError::Execution(format!(
                        "failed to attach QEMU to sandbox job: {e}"
                    )));
                }
            }
        }

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();

        if let Some(mut out) = stdout {
            let serial_buf = Arc::clone(&self.serial_out);
            let handle = thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                loop {
                    match out.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut guard = serial_buf.lock().unwrap_or_else(|e| e.into_inner());
                            guard.extend(&chunk[..n]);
                        }
                        Err(_) => break,
                    }
                }
            });
            self.reader_thread = Some(handle);
        }

        self.child_stdin = stdin;
        self.child = Some(child);

        if let Some((vnc_port, hmp_port)) = embedded_ports {
            self.hmp_port = Some(hmp_port);
            self.vnc_client = Some(VncClient::connect_loopback(vnc_port));
        }

        // Once QEMU has started and read `-object secret,id=sec0,file=...`, immediately zeroize
        // and unlink the temporary LUKS key file so no secret remains on disk during execution.
        if self.disk_secret_file.is_some() {
            if let Some(ref sock) = qmp_sock {
                let deadline = std::time::Instant::now() + Duration::from_millis(400);
                while !sock.exists() && std::time::Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(15));
                }
            } else {
                thread::sleep(Duration::from_millis(150));
            }
            if let Some(mut sec) = self.disk_secret_file.take() {
                sec.wipe_and_remove();
            }
        }
        Ok(())
    }

    fn cleanup_ephemeral_and_secrets(&mut self) {
        if let Some(mut sec) = self.disk_secret_file.take() {
            sec.wipe_and_remove();
        }
        if let Some(vars) = self.ephemeral_ovmf_vars.take() {
            let _ = std::fs::remove_file(vars);
        }
    }

    fn terminate_swtpm(&mut self) {
        if let Some(mut swtpm) = self.swtpm_child.take() {
            let exited = matches!(swtpm.try_wait(), Ok(Some(_)));
            if !exited {
                let _ = swtpm.kill();
                let _ = swtpm.wait();
            }
        }
        if let Some(sock) = self.tpm_sock_path.take() {
            let _ = std::fs::remove_file(sock);
        }
        if let Some(sock_dir) = self.tpm_sock_dir.take() {
            let _ = std::fs::remove_dir(sock_dir);
        }
        if let Some(auto_state_dir) = self.tpm_auto_state_dir.take() {
            let _ = std::fs::remove_dir_all(auto_state_dir);
        }
    }

    /// Terminates the QEMU subprocess (attempting a graceful QMP/HMP `quit` before `kill`)
    /// and cleans up `swtpm`, QMP sockets, VNC/HMP handles, network bridge, sandbox jobs, and reader thread.
    pub fn terminate_process(&mut self) {
        self.child_stdin = None;
        let hmp_port = self.hmp_port.take();
        if let Some(mut vnc) = self.vnc_client.take() {
            vnc.stop();
        }
        if let Some(mut child) = self.child.take() {
            let mut exited_gracefully = false;
            if let Some(port) = hmp_port {
                if hmp_execute(port, "quit", Duration::from_millis(300)).is_ok() {
                    let deadline = std::time::Instant::now() + Duration::from_millis(350);
                    while std::time::Instant::now() < deadline {
                        if let Ok(Some(_)) = child.try_wait() {
                            exited_gracefully = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(15));
                    }
                }
            }
            #[cfg(unix)]
            if !exited_gracefully {
                if let Some(sock) = self.qmp_sock_path.as_deref() {
                    if qmp_execute(sock, r#"{"execute":"quit"}"#).is_ok() {
                        let deadline = std::time::Instant::now() + Duration::from_millis(300);
                        while std::time::Instant::now() < deadline {
                            if let Ok(Some(_)) = child.try_wait() {
                                exited_gracefully = true;
                                break;
                            }
                            thread::sleep(Duration::from_millis(15));
                        }
                    }
                }
            }

            if !exited_gracefully {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        self.terminate_swtpm();
        self.cleanup_qmp_socket();
        self.stop_net_bridge();
        self.cleanup_ephemeral_and_secrets();
        self.sandbox_jobs.clear();
    }

    fn restore_disk_snapshot_offline(&mut self, tag: &str) -> Result<(), BackendError> {
        let Some(disk_path) = self.config.disk_path.clone() else {
            return Err(BackendError::Snapshot(
                "cannot restore QCOW2 disk snapshot: no virtual disk configured".to_string(),
            ));
        };
        if detect_disk_format(&disk_path) != "qcow2" {
            return Err(BackendError::Snapshot(
                "offline disk snapshot restore requires a QCOW2 virtual disk".to_string(),
            ));
        }
        if let Some(port) = self.hmp_port {
            if let Ok(info_out) = hmp_execute(port, "info snapshots", Duration::from_secs(5)) {
                if !hmp_snapshot_exists(&info_out, tag) {
                    return Err(BackendError::Snapshot(format!(
                        "snapshot '{tag}' not found in QCOW2 disk (press F5 to save first)"
                    )));
                }
            }
        }

        let qemu_img = find_executable("qemu-img").ok_or_else(|| {
            BackendError::Snapshot(
                "qemu-img binary not found; cannot apply QCOW2 disk snapshot".to_string(),
            )
        })?;

        self.terminate_process();

        let mut last_err = String::new();
        let mut applied = false;
        for attempt in 0..2 {
            match Command::new(&qemu_img)
                .arg("snapshot")
                .arg("-a")
                .arg(tag)
                .arg(&disk_path)
                .output()
            {
                Ok(out) if out.status.success() => {
                    applied = true;
                    break;
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    last_err = if !stderr.is_empty() { stderr } else { stdout };
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
            if attempt == 0 {
                thread::sleep(Duration::from_millis(300));
            }
        }

        let spawn_res = self.spawn_process();
        if !applied {
            return Err(BackendError::Snapshot(format!(
                "QCOW2 disk snapshot restore failed: {last_err}"
            )));
        }
        spawn_res?;
        eprintln!(
            "[isovm] QCOW2 disk snapshot '{tag}' restored via qemu-img and VM restarted."
        );
        Ok(())
    }
}

impl Drop for QemuTcgBackend {
    fn drop(&mut self) {
        self.terminate_process();
        self.config.disk_passphrase = None;
    }
}

impl VmBackend for QemuTcgBackend {
    fn ram_bytes(&self) -> u64 {
        self.config.ram_bytes
    }

    fn step_batch(&mut self, _max_instructions: u64) -> Result<u64, BackendError> {
        let Some(child) = self.child.as_mut() else {
            return Err(BackendError::Execution(
                "QEMU subprocess is not running".to_string(),
            ));
        };

        match child.try_wait()? {
            Some(status) => {
                self.child = None;
                self.child_stdin = None;
                self.stop_embedded_ui();
                self.terminate_swtpm();
                self.cleanup_qmp_socket();
                self.stop_net_bridge();
                self.sandbox_jobs.clear();
                Err(BackendError::Execution(format!(
                    "QEMU subprocess exited with status {status}"
                )))
            }
            None => {
                // Yield briefly while the external QEMU process runs asynchronously.
                thread::sleep(Duration::from_millis(5));
                Ok(0)
            }
        }
    }

    fn reset(&mut self) -> Result<(), BackendError> {
        if let Some(port) = self.hmp_port {
            if hmp_execute(port, "system_reset", Duration::from_secs(3)).is_ok() {
                return Ok(());
            }
        }
        self.serial_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.spawn_process()
    }

    fn save_snapshot(&mut self, path: &Path) -> Result<(), BackendError> {
        let Some(port) = self.hmp_port else {
            return Err(BackendError::Snapshot(
                "QEMU HMP monitor is not active; launch in native vm-ui mode for QCOW2/live snapshots"
                    .to_string(),
            ));
        };
        if self.config.ephemeral {
            return Err(BackendError::Snapshot(
                "snapshots are disabled in --ephemeral mode".to_string(),
            ));
        }
        let tag = snapshot_tag_from_path(path);
        let out = hmp_execute(port, &format!("savevm {tag}"), Duration::from_secs(45))?;
        if !is_hmp_error(&out) {
            eprintln!("[isovm] Live QEMU snapshot '{tag}' saved (RAM + QCOW2).");
            return Ok(());
        }

        if is_hmp_state_blocked_error(&out) {
            let is_qcow2 = self
                .config
                .disk_path
                .as_deref()
                .is_some_and(|p| detect_disk_format(p) == "qcow2");
            if !is_qcow2 {
                return Err(BackendError::Snapshot(format!(
                    "live savevm blocked by accelerator and disk is not QCOW2: {out}"
                )));
            }
            let block_info = hmp_execute(port, "info block", Duration::from_secs(5))?;
            let dev_id = parse_hmp_block_device_id(&block_info)
                .unwrap_or_else(|| "virtio0".to_string());
            let _ = hmp_execute(
                port,
                &format!("snapshot_delete_blkdev_internal {dev_id} {tag}"),
                Duration::from_secs(10),
            );
            let disk_out = hmp_execute(
                port,
                &format!("snapshot_blkdev_internal {dev_id} {tag}"),
                Duration::from_secs(30),
            )?;
            if !is_hmp_error(&disk_out) {
                eprintln!(
                    "[isovm] QCOW2 disk-only snapshot '{tag}' saved on '{dev_id}' (WHPX does not support live RAM savevm)."
                );
                return Ok(());
            }
            return Err(BackendError::Snapshot(format!(
                "QCOW2 disk snapshot on '{dev_id}' failed: {disk_out}"
            )));
        }

        Err(BackendError::Snapshot(format!(
            "QEMU savevm '{tag}' failed: {out}"
        )))
    }

    fn load_snapshot(&mut self, path: &Path) -> Result<(), BackendError> {
        let Some(port) = self.hmp_port else {
            return Err(BackendError::Snapshot(
                "QEMU HMP monitor is not active; launch in native vm-ui mode for QCOW2/live snapshots"
                    .to_string(),
            ));
        };
        let tag = snapshot_tag_from_path(path);
        let effective_accel = resolve_accel(self.config.accel, &self.config.arch);
        if effective_accel == QemuAccel::Whpx {
            return self.restore_disk_snapshot_offline(&tag);
        }

        let out = hmp_execute(port, &format!("loadvm {tag}"), Duration::from_secs(45))?;
        if !is_hmp_error(&out) {
            eprintln!("[isovm] Live QEMU snapshot '{tag}' restored (RAM + QCOW2).");
            return Ok(());
        }

        let low = out.to_ascii_lowercase();
        if low.contains("disk-only snapshot")
            || low.contains("does not exist in one or more devices")
            || low.contains("no vm state")
            || is_hmp_state_blocked_error(&out)
        {
            return self.restore_disk_snapshot_offline(&tag);
        }

        Err(BackendError::Snapshot(format!(
            "QEMU loadvm '{tag}' failed: {out}"
        )))
    }

    fn set_network_enabled(&mut self, enabled: bool) {
        self.config.net_enabled = enabled;
        if let Some(bridge) = &self.net_bridge {
            bridge.set_enabled(enabled);
        }
        if let Some(port) = self.hmp_port {
            let state = if enabled { "on" } else { "off" };
            let _ = hmp_execute(
                port,
                &format!("set_link net0 {state}"),
                Duration::from_millis(500),
            );
        }
        #[cfg(unix)]
        if self.child.is_some() {
            if let Some(sock) = self.qmp_sock_path.as_deref() {
                let cmd = format!(
                    r#"{{"execute":"set_link","arguments":{{"name":"net0","up":{}}}}}"#,
                    if enabled { "true" } else { "false" }
                );
                let _ = qmp_execute(sock, &cmd);
            }
        }
    }

    fn is_network_enabled(&self) -> bool {
        self.config.net_enabled
    }

    fn push_serial_input(&mut self, data: &[u8]) {
        if let Some(stdin) = self.child_stdin.as_mut() {
            let _ = stdin.write_all(data);
            let _ = stdin.flush();
        }
    }

    fn drain_serial_output(&mut self) -> Vec<u8> {
        let mut guard = self.serial_out.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain(..).collect()
    }

    fn latest_framebuffer(&mut self) -> Option<(u32, u32, Vec<u32>)> {
        self.vnc_client
            .as_ref()
            .and_then(VncClient::take_latest_framebuffer)
    }

    fn push_key_event(&mut self, linux_code: u16, pressed: bool) {
        if let Some(vnc) = self.vnc_client.as_ref() {
            vnc.send_key(linux_code, pressed);
        }
    }

    fn push_mouse_abs(&mut self, x: u32, y: u32, max_x: u32, max_y: u32) {
        if let Some(vnc) = self.vnc_client.as_ref() {
            vnc.send_mouse_abs(x, y, max_x, max_y);
        }
    }

    fn push_mouse_button(&mut self, linux_btn_code: u16, pressed: bool) {
        if let Some(vnc) = self.vnc_client.as_ref() {
            vnc.send_mouse_button(linux_btn_code, pressed);
        }
    }

    fn push_mouse_wheel(&mut self, delta: i32) {
        if let Some(vnc) = self.vnc_client.as_ref() {
            vnc.send_mouse_wheel(delta);
        }
    }

    fn total_instructions(&self) -> u64 {
        0
    }

    fn cpu_mode(&self) -> CpuMode {
        CpuMode::Jit
    }

    fn set_cpu_mode(&mut self, _mode: CpuMode) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qemu_args_riscv64_offline_and_online() {
        let cfg = QemuConfig {
            qemu_binary: None,
            arch: "riscv64".to_string(),
            ram_bytes: 512 * 1024 * 1024,
            firmware_path: Some(PathBuf::from("images/fw_jump.bin")),
            kernel_path: Some(PathBuf::from("images/Image")),
            initrd_path: Some(PathBuf::from("images/initrd.cpio")),
            disk_path: Some(PathBuf::from("disk.img")),
            bootargs: "console=ttyS0 rw".to_string(),
            net_enabled: false,
            headless: true,
            extra_args: vec![],
            ..QemuConfig::default()
        };

        let args = build_qemu_args(&cfg);
        assert!(args.contains(&"-nodefaults".to_string()));
        assert!(args.contains(&"-no-user-config".to_string()));
        assert!(args.windows(2).any(|w| w == ["-accel", "tcg"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "virt"]));
        assert!(args.windows(2).any(|w| w == ["-m", "512M"]));
        assert!(args.windows(2).any(|w| w == ["-bios", "images/fw_jump.bin"]));
        assert!(args.windows(2).any(|w| w == ["-kernel", "images/Image"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-initrd", "images/initrd.cpio"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-append", "console=ttyS0 rw"]));
        assert!(args.windows(2).any(|w| w == ["-nic", "none"]));
        assert!(args.contains(&"-nographic".to_string()));
        assert!(args.windows(2).any(|w| w == ["-serial", "stdio"]));

        // Default `block_lan = true` without an external socket bridge fails closed with `restrict=on`.
        let mut net_cfg = cfg.clone();
        net_cfg.net_enabled = true;
        let net_args = build_qemu_args(&net_cfg);
        assert!(net_args
            .windows(2)
            .any(|w| w == ["-netdev", "user,id=net0,restrict=on"]));
        assert!(!net_args
            .windows(2)
            .any(|w| w == ["-netdev", "user,id=net0"]));
        assert!(net_args
            .windows(2)
            .any(|w| w == ["-device", "virtio-net-device,netdev=net0"]));

        // Explicit `block_lan = false` emits unrestricted SLIRP.
        let mut open_net_cfg = net_cfg.clone();
        open_net_cfg.block_lan = false;
        let open_net_args = build_qemu_args(&open_net_cfg);
        assert!(open_net_args
            .windows(2)
            .any(|w| w == ["-netdev", "user,id=net0"]));

        // External filtered socket bridge attaches `-netdev socket,id=net0,connect=127.0.0.1:<port>`.
        let mut sock_net_cfg = net_cfg;
        sock_net_cfg.net_socket_port = Some(12345);
        let sock_net_args = build_qemu_args(&sock_net_cfg);
        assert!(sock_net_args
            .windows(2)
            .any(|w| w == ["-netdev", "socket,id=net0,connect=127.0.0.1:12345"]));
    }

    #[test]
    fn qemu_args_x86_64_selects_q35_cpu_and_pci_net() {
        let cfg = QemuConfig {
            arch: "x86_64".to_string(),
            ram_bytes: 1024 * 1024 * 1024,
            net_enabled: true,
            headless: false,
            accel: QemuAccel::Tcg,
            ..QemuConfig::default()
        };
        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-machine", "q35"]));
        assert!(args.windows(2).any(|w| w == ["-cpu", "max"]));
        assert!(args.windows(2).any(|w| w == ["-m", "1024M"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "virtio-net-pci,netdev=net0"]));
        assert!(args.windows(2).any(|w| w == ["-serial", "stdio"]));

        let mut kvm_cfg = cfg;
        kvm_cfg.accel = QemuAccel::Kvm;
        let kvm_args = build_qemu_args(&kvm_cfg);
        assert!(kvm_args
            .windows(2)
            .any(|w| w == ["-cpu", "host,host-phys-bits=on,host-phys-bits-limit=39"]));
    }

    #[test]
    fn qemu_args_windows11_full_profile() {
        assert_eq!(
            WindowsProfile::Win11.defaults(),
            (
                4096,
                4,
                FirmwareMode::Uefi,
                DiskBus::Sata,
                NicModel::E1000e,
                true,
                64
            )
        );
        assert_eq!(
            WindowsProfile::Win10.defaults(),
            (
                2048,
                2,
                FirmwareMode::Uefi,
                DiskBus::Sata,
                NicModel::E1000e,
                false,
                40
            )
        );

        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.accel = QemuAccel::Kvm;
        cfg.ovmf_code_path = Some(PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd"));
        cfg.ovmf_vars_path = Some(PathBuf::from("vms/win11/OVMF_VARS.fd"));
        cfg.disk_path = Some(PathBuf::from("vms/win11/disk.qcow2"));
        cfg.iso_path = Some(PathBuf::from("isos/Win11.iso"));
        cfg.drivers_iso_path = Some(PathBuf::from("isos/virtio-win.iso"));
        cfg.net_enabled = true;

        let args = build_qemu_args_with_tpm(&cfg, Some(Path::new("/tmp/swtpm-sock")));

        assert!(args.windows(2).any(|w| w == ["-accel", "kvm"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "q35"]));
        assert!(args.windows(2).any(|w| w == ["-m", "4096M"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-smp", "4,sockets=1,cores=4,threads=1"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-cpu",
                "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,host-phys-bits=on,host-phys-bits-limit=39",
            ]
        }));
        assert!(args
            .windows(2)
            .any(|w| w == ["-rtc", "base=localtime,clock=host"]));
        assert!(args.windows(2).any(|w| w == ["-boot", "menu=on"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            ]
        }));
        assert!(args
            .windows(2)
            .any(|w| w == ["-drive", "if=pflash,format=raw,file=vms/win11/OVMF_VARS.fd"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=disk0,if=none,format=qcow2,file=vms/win11/disk.qcow2",
            ]
        }));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "ide-hd,drive=disk0,bus=ide.0"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=cd0,if=none,media=cdrom,readonly=on,file=isos/Win11.iso",
            ]
        }));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "ide-cd,drive=cd0,bus=ide.1"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=cd1,if=none,media=cdrom,readonly=on,file=isos/virtio-win.iso",
            ]
        }));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "ide-cd,drive=cd1,bus=ide.2"]));
        assert!(args.windows(2).any(|w| w == ["-vga", "std"]));
        assert!(args.windows(2).any(|w| w == ["-device", "qemu-xhci"]));
        assert!(args.windows(2).any(|w| w == ["-device", "usb-tablet"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-netdev", "user,id=net0,restrict=on"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "e1000e,netdev=net0"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-chardev", "socket,id=chrtpm,path=/tmp/swtpm-sock"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-tpmdev", "emulator,id=tpm0,chardev=chrtpm"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "tpm-tis,tpmdev=tpm0"]));

        // Verify TCG mode switches Hyper-V CPU flags to `max,...`.
        let mut tcg_cfg = cfg;
        tcg_cfg.accel = QemuAccel::Tcg;
        let tcg_args = build_qemu_args(&tcg_cfg);
        assert!(tcg_args.windows(2).any(|w| {
            w == [
                "-cpu",
                "max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time",
            ]
        }));
    }

    #[test]
    fn qemu_args_windows_legacy_with_vnc_and_airgap() {
        assert_eq!(
            WindowsProfile::Legacy.defaults(),
            (
                1024,
                2,
                FirmwareMode::Bios,
                DiskBus::Ide,
                NicModel::E1000e,
                false,
                20
            )
        );

        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Legacy);
        cfg.accel = QemuAccel::Tcg;
        cfg.disk_path = Some(PathBuf::from("vms/legacy/disk.raw"));
        cfg.iso_path = Some(PathBuf::from("isos/tiny10.iso"));
        cfg.net_enabled = false;
        cfg.vnc = Some("127.0.0.1:0".to_string());

        assert_eq!(
            cfg.display_mode(),
            QemuDisplay::Vnc("127.0.0.1:0".to_string())
        );

        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-accel", "tcg,thread=multi"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "pc"]));
        assert!(args.windows(2).any(|w| w == ["-m", "1024M"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-smp", "2,sockets=1,cores=2,threads=1"]));
        assert!(args.windows(2).any(|w| {
            w == [
                "-cpu",
                "max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time",
            ]
        }));
        assert!(!args.contains(&"-bios".to_string()));
        assert!(!args.iter().any(|a| a.contains("if=pflash")));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "file=vms/legacy/disk.raw,format=raw,media=disk,if=ide",
            ]
        }));
        assert!(args.windows(2).any(|w| w == ["-cdrom", "isos/tiny10.iso"]));
        assert!(args.windows(2).any(|w| w == ["-nic", "none"]));
        assert!(args.windows(2).any(|w| w == ["-vnc", "127.0.0.1:0"]));
        assert!(args.windows(2).any(|w| w == ["-vga", "std"]));
        assert!(args.windows(2).any(|w| w == ["-device", "qemu-xhci"]));
        assert!(args.windows(2).any(|w| w == ["-device", "usb-tablet"]));
        assert!(!args.contains(&"-nographic".to_string()));
    }

    #[test]
    fn detect_disk_format_magic_and_extension_fallback() {
        let tmp_qcow2 = std::env::temp_dir().join(format!(
            "isovm-test-magic-{}.img",
            std::process::id()
        ));
        {
            let mut f = std::fs::File::create(&tmp_qcow2).expect("create temp disk");
            f.write_all(b"QFI\xfb\x00\x00\x00\x03")
                .expect("write qcow2 magic");
        }
        assert_eq!(detect_disk_format(&tmp_qcow2), "qcow2");
        let _ = std::fs::remove_file(&tmp_qcow2);

        assert_eq!(detect_disk_format(Path::new("nonexistent.qcow2")), "qcow2");
        assert_eq!(detect_disk_format(Path::new("nonexistent.vhdx")), "vhdx");
        assert_eq!(detect_disk_format(Path::new("nonexistent.vmdk")), "vmdk");
        assert_eq!(detect_disk_format(Path::new("nonexistent.raw")), "raw");
        assert_eq!(detect_disk_format(Path::new("nonexistent.img")), "raw");
    }

    #[test]
    fn create_x86_disk_sparse_raw_fallback() {
        let tmp_raw = std::env::temp_dir().join(format!(
            "isovm-test-sparse-{}.raw",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_raw);

        assert!(create_x86_disk(&tmp_raw, 0, false).is_err());

        let fmt = create_x86_disk(&tmp_raw, 1, false).expect("create sparse 1 GiB raw disk");
        assert_eq!(fmt, "raw");

        let meta = std::fs::metadata(&tmp_raw).expect("stat sparse raw disk");
        assert_eq!(meta.len(), 1024 * 1024 * 1024);

        let _ = std::fs::remove_file(&tmp_raw);
    }

    #[test]
    fn probe_x86_host_and_enum_parsers() {
        let caps = probe_x86_host();
        assert!(matches!(
            caps.recommended_accel,
            "kvm" | "whpx" | "hvf" | "tcg"
        ));

        assert_eq!(GuestOs::parse("linux"), Some(GuestOs::Linux));
        assert_eq!(GuestOs::parse("Windows"), Some(GuestOs::Windows));
        assert_eq!(GuestOs::parse("unknown"), None);

        assert_eq!(WindowsProfile::parse("win11"), Some(WindowsProfile::Win11));
        assert_eq!(WindowsProfile::parse("win10"), Some(WindowsProfile::Win10));
        assert_eq!(
            WindowsProfile::parse("tiny10"),
            Some(WindowsProfile::Legacy)
        );
        assert_eq!(
            WindowsProfile::parse("reactos"),
            Some(WindowsProfile::Legacy)
        );
        assert_eq!(WindowsProfile::parse("nope"), None);

        assert_eq!(QemuAccel::parse("auto"), Some(QemuAccel::Auto));
        assert_eq!(QemuAccel::parse("kvm"), Some(QemuAccel::Kvm));
        assert_eq!(QemuAccel::parse("whpx"), Some(QemuAccel::Whpx));
        assert_eq!(QemuAccel::parse("hvf"), Some(QemuAccel::Hvf));
        assert_eq!(QemuAccel::parse("tcg"), Some(QemuAccel::Tcg));

        assert_eq!(FirmwareMode::parse("uefi"), Some(FirmwareMode::Uefi));
        assert_eq!(FirmwareMode::parse("bios"), Some(FirmwareMode::Bios));
        assert_eq!(FirmwareMode::parse("auto"), Some(FirmwareMode::Auto));

        assert_eq!(DiskBus::parse("virtio"), Some(DiskBus::Virtio));
        assert_eq!(DiskBus::parse("sata"), Some(DiskBus::Sata));
        assert_eq!(DiskBus::parse("ide"), Some(DiskBus::Ide));

        assert_eq!(NicModel::parse("virtio"), Some(NicModel::Virtio));
        assert_eq!(NicModel::parse("e1000e"), Some(NicModel::E1000e));

        assert_eq!(resolve_accel(QemuAccel::Auto, "riscv64"), QemuAccel::Tcg);
        assert_eq!(resolve_accel(QemuAccel::Tcg, "x86_64"), QemuAccel::Tcg);
        assert_eq!(resolve_accel(QemuAccel::Kvm, "x86_64"), QemuAccel::Kvm);
    }

    #[test]
    fn escape_qemu_value_and_comma_paths_in_args() {
        assert_eq!(escape_qemu_value("plain/path.qcow2"), "plain/path.qcow2");
        assert_eq!(
            escape_qemu_value("/tmp/a,b/c,d.qcow2"),
            "/tmp/a,,b/c,,d.qcow2"
        );

        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.accel = QemuAccel::Tcg;
        cfg.ovmf_code_path = Some(PathBuf::from("/fw/a,b/OVMF_CODE_4M.secboot.fd"));
        cfg.ovmf_vars_path = Some(PathBuf::from("/vm/a,b/OVMF_VARS.fd"));
        cfg.disk_path = Some(PathBuf::from("/vm/a,b/disk,0.qcow2"));
        cfg.iso_path = Some(PathBuf::from("/iso/win,11.iso"));
        cfg.drivers_iso_path = Some(PathBuf::from("/iso/virtio,win.iso"));

        let args = build_qemu_args_with_sockets(
            &cfg,
            Some(Path::new("/run/a,b/swtpm-sock")),
            Some(Path::new("/run/a,b/qmp.sock")),
        );

        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "if=pflash,format=raw,readonly=on,file=/fw/a,,b/OVMF_CODE_4M.secboot.fd",
            ]
        }));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "if=pflash,format=raw,file=/vm/a,,b/OVMF_VARS.fd",
            ]
        }));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=disk0,if=none,format=qcow2,file=/vm/a,,b/disk,,0.qcow2",
            ]
        }));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=cd0,if=none,media=cdrom,readonly=on,file=/iso/win,,11.iso",
            ]
        }));
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                "id=cd1,if=none,media=cdrom,readonly=on,file=/iso/virtio,,win.iso",
            ]
        }));
        assert!(args.windows(2).any(|w| {
            w == ["-chardev", "socket,id=chrtpm,path=/run/a,,b/swtpm-sock"]
        }));
        assert!(args.windows(2).any(|w| {
            w == ["-qmp", "unix:/run/a,,b/qmp.sock,server=on,wait=off"]
        }));
    }

    #[test]
    fn qemu_hardening_nodefaults_no_user_config_and_linux_sandbox() {
        let mut cfg = QemuConfig::default();
        let args = build_qemu_args(&cfg);
        assert!(args.contains(&"-nodefaults".to_string()));
        assert!(args.contains(&"-no-user-config".to_string()));

        #[cfg(target_os = "linux")]
        assert!(args.windows(2).any(|w| {
            w == [
                "-sandbox",
                "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            ]
        }));

        cfg.qemu_sandbox = false;
        let unsandboxed = build_qemu_args(&cfg);
        assert!(!unsandboxed.contains(&"-sandbox".to_string()));
    }

    #[test]
    fn vnc_validation_enforces_loopback_by_default() {
        assert!(validate_vnc_addr("127.0.0.1:0", false).is_ok());
        assert!(validate_vnc_addr("127.0.0.1:1,password=on", false).is_ok());
        assert!(validate_vnc_addr("localhost:1", false).is_ok());
        assert!(validate_vnc_addr("[::1]:0", false).is_ok());
        assert!(validate_vnc_addr("unix:/tmp/isovm-vnc.sock", false).is_ok());

        assert!(validate_vnc_addr("0.0.0.0:0", false).is_err());
        assert!(validate_vnc_addr(":0", false).is_err());
        assert!(validate_vnc_addr("192.168.1.50:0", false).is_err());
        assert!(validate_vnc_addr("[::]:0", false).is_err());
        assert!(validate_vnc_addr("", false).is_err());

        // Explicitly allowing remote VNC permits non-loopback addresses.
        assert!(validate_vnc_addr("0.0.0.0:0", true).is_ok());
        assert!(validate_vnc_addr(":0", true).is_ok());

        // Spawning with a non-loopback VNC address fails fast before executing QEMU.
        let cfg = QemuConfig {
            qemu_binary: Some(PathBuf::from("/nonexistent/qemu-system-x86_64")),
            vnc: Some("0.0.0.0:0".to_string()),
            vnc_allow_remote: false,
            ..QemuConfig::default()
        };
        let err = QemuTcgBackend::spawn(cfg).err().expect("should reject remote VNC");
        assert!(
            err.to_string().contains("non-loopback VNC"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn uefi_code_without_vars_uses_readonly_pflash_not_bios() {
        let mut cfg = QemuConfig::default();
        cfg.arch = "x86_64".to_string();
        cfg.accel = QemuAccel::Tcg;
        cfg.firmware_mode = FirmwareMode::Uefi;
        cfg.ovmf_code_path = Some(PathBuf::from(
            r"C:\Users\reporei\scoop\apps\qemu\current\share\edk2-x86_64-code.fd",
        ));
        cfg.ovmf_vars_path = None;

        let args = build_qemu_args(&cfg);
        assert!(
            !args.iter().any(|a| a == "-bios"),
            "split edk2/OVMF code must never use -bios: {args:?}"
        );
        assert!(args.windows(2).any(|w| {
            w == [
                "-drive",
                r"if=pflash,format=raw,readonly=on,file=C:\Users\reporei\scoop\apps\qemu\current\share\edk2-x86_64-code.fd",
            ]
        }));
    }

    #[test]
    fn windows11_secboot_enables_smm_and_secure_pflash() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.accel = QemuAccel::Tcg;
        cfg.ovmf_code_path = Some(PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"));
        cfg.ovmf_vars_path = Some(PathBuf::from("vms/win11/OVMF_VARS.fd"));

        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-machine", "q35,smm=on"]));
        assert!(args.windows(2).any(|w| {
            w == ["-global", "driver=cfi.pflash01,property=secure,value=on"]
        }));
    }

    #[test]
    fn ensure_persistent_ovmf_vars_copies_once_and_preserves_existing() {
        let base = std::env::temp_dir().join(format!(
            "isovm-test-ovmf-persist-{}",
            std::process::id()
        ));
        let fw_dir = base.join("fw");
        let vm_dir = base.join("vm");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&fw_dir).unwrap();
        std::fs::create_dir_all(&vm_dir).unwrap();

        let code = fw_dir.join("OVMF_CODE_4M.secboot.fd");
        let vars_tpl = fw_dir.join("OVMF_VARS_4M.ms.fd");
        std::fs::write(&code, b"CODE").unwrap();
        std::fs::write(&vars_tpl, b"TEMPLATE_VARS").unwrap();

        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.ovmf_code_path = Some(code);
        cfg.ovmf_vars_path = None;
        cfg.disk_path = Some(vm_dir.join("disk.qcow2"));

        ensure_persistent_ovmf_vars(&mut cfg, None).unwrap();
        let expected_vars = vm_dir.join("OVMF_VARS.fd");
        assert_eq!(cfg.ovmf_vars_path.as_deref(), Some(expected_vars.as_path()));
        assert_eq!(std::fs::read(&expected_vars).unwrap(), b"TEMPLATE_VARS");

        // Simulate guest modifying NVRAM; subsequent calls must NOT overwrite it.
        std::fs::write(&expected_vars, b"PERSISTED_BOOT_ENTRY").unwrap();
        cfg.ovmf_vars_path = None;
        ensure_persistent_ovmf_vars(&mut cfg, None).unwrap();
        assert_eq!(cfg.ovmf_vars_path.as_deref(), Some(expected_vars.as_path()));
        assert_eq!(
            std::fs::read(&expected_vars).unwrap(),
            b"PERSISTED_BOOT_ENTRY"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn qmp_execute_handles_greeting_events_and_response() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "isovm-test-qmp-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("qmp.sock");

        let listener = UnixListener::bind(&sock).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let reader_stream = stream.try_clone().unwrap();
            let mut reader = BufReader::new(reader_stream);

            stream
                .write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":10}}}}\n")
                .unwrap();

            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("qmp_capabilities"));
            stream.write_all(b"{\"return\":{}}\n").unwrap();

            line.clear();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("set_link"));
            // Emit an async event before the actual command return to verify event skipping.
            stream
                .write_all(b"{\"event\":\"NIC_RX_FILTER_CHANGED\"}\n")
                .unwrap();
            stream.write_all(b"{\"return\":{}}\n").unwrap();
        });

        let reply = qmp_execute(
            &sock,
            r#"{"execute":"set_link","arguments":{"name":"net0","up":false}}"#,
        )
        .unwrap();
        assert_eq!(reply, r#"{"return":{}}"#);
        server.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qemu_net_bridge_wires_socket_netdev_and_cleans_up() {
        // 1. Verify QemuNetBridge port wires cleanly into `-netdev socket,id=net0,connect=127.0.0.1:<port>`.
        let bridge = vm_net::QemuNetBridge::start(vm_net::NetConfig {
            enabled: true,
            block_lan: true,
            ..vm_net::NetConfig::default()
        })
        .expect("start QemuNetBridge");
        let port = bridge.port();
        assert!(port > 0);
        assert!(bridge.is_enabled());

        let cfg = QemuConfig {
            arch: "x86_64".to_string(),
            net_enabled: true,
            block_lan: true,
            net_socket_port: Some(port),
            ..QemuConfig::default()
        };
        let args = build_qemu_args(&cfg);
        assert!(args
            .windows(2)
            .any(|w| w == ["-netdev", &format!("socket,id=net0,connect=127.0.0.1:{port}")]));
        assert!(!args.iter().any(|a| a.starts_with("user,id=net0")));

        bridge.set_enabled(false);
        assert!(!bridge.is_enabled());
        bridge.stop();

        // 2. On Unix, verify QemuTcgBackend::spawn auto-starts QemuNetBridge, passes its
        //    loopback socket port to the child, toggles it, and tears it down cleanly.
        #[cfg(unix)]
        if let Some(echo_bin) = ["/bin/echo", "/usr/bin/echo"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        {
            let cfg = QemuConfig {
                qemu_binary: Some(echo_bin),
                arch: "riscv64".to_string(),
                ram_bytes: 64 * 1024 * 1024,
                net_enabled: true,
                block_lan: true,
                headless: true,
                ..QemuConfig::default()
            };
            let mut backend = QemuTcgBackend::spawn(cfg).expect("spawn mock QEMU with bridge");
            let bound_port = backend
                .net_bridge_port()
                .expect("QemuNetBridge should be started when net_enabled && block_lan");
            assert!(bound_port > 0);

            backend.set_network_enabled(false);
            assert!(!backend.is_network_enabled());

            let exit_code = backend.wait().expect("wait for mock QEMU");
            assert_eq!(exit_code, 0);
            assert!(
                backend.net_bridge_port().is_none(),
                "QemuNetBridge should be stopped after wait()"
            );

            let out = String::from_utf8_lossy(&backend.drain_serial_output()).into_owned();
            let expected_arg = format!("-netdev socket,id=net0,connect=127.0.0.1:{bound_port}");
            assert!(
                out.contains(&expected_arg),
                "expected '{expected_arg}' in spawned QEMU args, got: {out}"
            );
        }
    }

    #[test]
    fn qemu_args_fullscreen_and_audio_options() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.fullscreen = true;
        cfg.audio = true;
        let args = build_qemu_args(&cfg);
        assert!(args.contains(&"-full-screen".to_string()));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "ich9-intel-hda"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "hda-duplex,audiodev=snd0"]));
        assert!(args
            .windows(2)
            .any(|w| w[0] == "-audiodev" && w[1].ends_with(",id=snd0")));

        // VNC + audio routes audio through VNC Extended Audio (`audiodev=snd0` with `none`).
        cfg.vnc = Some("127.0.0.1:0".to_string());
        let vnc_args = build_qemu_args(&cfg);
        assert!(!vnc_args.contains(&"-full-screen".to_string()));
        assert!(vnc_args
            .windows(2)
            .any(|w| w == ["-vnc", "127.0.0.1:0,audiodev=snd0"]));
        assert!(vnc_args
            .windows(2)
            .any(|w| w == ["-audiodev", "none,id=snd0"]));

        // Regression test: `--headless --vnc --audio` must still emit `-audiodev none,id=snd0`
        // so QEMU does not crash with "Audio backend 'snd0' not found".
        cfg.headless = true;
        let headless_vnc_args = build_qemu_args(&cfg);
        assert!(headless_vnc_args
            .windows(2)
            .any(|w| w == ["-vnc", "127.0.0.1:0,audiodev=snd0"]));
        assert!(headless_vnc_args
            .windows(2)
            .any(|w| w == ["-audiodev", "none,id=snd0"]));
        assert!(headless_vnc_args
            .windows(2)
            .any(|w| w == ["-device", "ich9-intel-hda"]));
        assert!(headless_vnc_args
            .windows(2)
            .any(|w| w == ["-device", "hda-duplex,audiodev=snd0"]));
    }

    #[test]
    fn kvm_host_phys_bits_limit_applied_up_to_32gib_and_omitted_above() {
        // Linux KVM <= 32 GiB
        let mut linux_32g = QemuConfig {
            arch: "x86_64".to_string(),
            ram_bytes: 32768 * 1024 * 1024,
            accel: QemuAccel::Kvm,
            guest_os: GuestOs::Linux,
            ..QemuConfig::default()
        };
        let args = build_qemu_args(&linux_32g);
        assert!(args
            .windows(2)
            .any(|w| w == ["-cpu", "host,host-phys-bits=on,host-phys-bits-limit=39"]));

        // Linux KVM > 32 GiB omits host-phys-bits-limit=39
        linux_32g.ram_bytes = 32769 * 1024 * 1024;
        let args_big = build_qemu_args(&linux_32g);
        assert!(args_big.windows(2).any(|w| w == ["-cpu", "host"]));

        // Windows KVM > 32 GiB omits host-phys-bits-limit=39
        let mut win_big = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        win_big.accel = QemuAccel::Kvm;
        win_big.ram_bytes = 65536 * 1024 * 1024;
        let win_big_args = build_qemu_args(&win_big);
        assert!(win_big_args.windows(2).any(|w| {
            w == [
                "-cpu",
                "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer",
            ]
        }));
    }

    #[test]
    fn legacy_pc_profile_drivers_iso_uses_ide1_unit1() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Legacy);
        cfg.accel = QemuAccel::Tcg;
        cfg.disk_path = Some(PathBuf::from("vms/legacy/disk.raw"));
        cfg.iso_path = Some(PathBuf::from("isos/win7.iso"));
        cfg.drivers_iso_path = Some(PathBuf::from("isos/virtio-win.iso"));

        assert!(is_legacy_pc_machine(&cfg));
        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-machine", "pc"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "ide-cd,drive=cd1,bus=ide.1,unit=1"]));
        assert!(!args
            .iter()
            .any(|a| a.contains("bus=ide.3") || a.contains("bus=ide.2")));
    }

    #[test]
    fn portable_qemu_dirs_checks_parent_install_dir_and_whpx_uses_systemroot() {
        let exe = Path::new("/opt/isovm/bin/isovm");
        let dirs = portable_qemu_dirs_from_exe(Some(exe));
        assert!(dirs.contains(&PathBuf::from("/opt/isovm/bin/qemu/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/isovm/bin/qemu")));
        assert!(dirs.contains(&PathBuf::from("/opt/isovm/qemu/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/isovm/qemu")));

        assert_eq!(
            win_hv_platform_dll_path(Some(std::ffi::OsStr::new(r"D:\WinOS"))),
            PathBuf::from(r"D:\WinOS").join("System32").join("WinHvPlatform.dll")
        );
        assert_eq!(
            win_hv_platform_dll_path(None),
            PathBuf::from(r"C:\Windows")
                .join("System32")
                .join("WinHvPlatform.dll")
        );
    }

    #[test]
    fn whpx_linux_uses_hpet_off_safe_cpu_and_mttcg_fallback() {
        let mut cfg = QemuConfig::default();
        cfg.arch = "x86_64".to_string();
        cfg.accel = QemuAccel::Whpx;
        cfg.guest_os = GuestOs::Linux;
        cfg.cpus = 2;
        let args = build_qemu_args(&cfg);
        assert!(args
            .windows(2)
            .any(|w| w == ["-accel", "whpx,kernel-irqchip=off"]));
        assert!(args.windows(2).any(|w| w == ["-accel", "tcg,thread=multi"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "q35,hpet=off"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-cpu", "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16"]));
    }

    #[cfg(unix)]
    #[test]
    fn qemu_sandbox_false_skips_child_sandbox_configuration() {
        use std::os::unix::fs::PermissionsExt;

        let script = std::env::temp_dir().join(format!(
            "isovm-test-sb-probe-{}.sh",
            std::process::id()
        ));
        std::fs::write(
            &script,
            "#!/bin/sh\ngrep -E '^NoNewPrivs:' /proc/self/status 2>/dev/null || echo NoNewPrivs:unknown\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let run_probe = |sandbox: bool| -> String {
            let cfg = QemuConfig {
                qemu_binary: Some(script.clone()),
                arch: "riscv64".to_string(),
                ram_bytes: 64 * 1024 * 1024,
                headless: true,
                qemu_sandbox: sandbox,
                ..QemuConfig::default()
            };
            let mut be = QemuTcgBackend::spawn(cfg).expect("spawn probe script");
            let code = be.wait().expect("wait probe script");
            assert_eq!(code, 0);
            String::from_utf8_lossy(&be.drain_serial_output()).into_owned()
        };

        let out_sandboxed = run_probe(true);
        let out_unsandboxed = run_probe(false);
        let _ = std::fs::remove_file(&script);

        #[cfg(target_os = "linux")]
        {
            assert!(
                out_sandboxed.contains("NoNewPrivs:\t1"),
                "expected NoNewPrivs=1 when qemu_sandbox=true, got: {out_sandboxed}"
            );
            assert!(
                out_unsandboxed.contains("NoNewPrivs:\t0"),
                "expected NoNewPrivs=0 when qemu_sandbox=false, got: {out_unsandboxed}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (out_sandboxed, out_unsandboxed);
        }
    }

    #[cfg(unix)]
    #[test]
    fn swtpm_handles_comma_state_dir_auto_terminates_and_cleans_up() {
        use std::os::unix::net::UnixStream;

        if find_executable("swtpm").is_none() {
            return;
        }

        // 1. Comma in explicit persistent tpm_state_dir: must start cleanly, write state inside
        //    that exact directory, exit automatically when control client disconnects, and remove
        //    only the temporary socket directory (preserving the user's state dir).
        let state_dir = std::env::temp_dir().join(format!(
            "isovm-test-tpm,comma-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&state_dir);

        let mut be = QemuTcgBackend {
            config: QemuConfig {
                tpm_enabled: true,
                tpm_state_dir: Some(state_dir.clone()),
                ..QemuConfig::default()
            },
            child: None,
            child_stdin: None,
            serial_out: Arc::new(Mutex::new(VecDeque::new())),
            reader_thread: None,
            swtpm_child: None,
            tpm_sock_path: None,
            tpm_sock_dir: None,
            tpm_auto_state_dir: None,
            qmp_sock_path: None,
            qmp_dir_path: None,
            net_bridge: None,
            sandbox_jobs: Vec::new(),
            ephemeral_ovmf_vars: None,
            disk_secret_file: None,
            vnc_client: None,
            hmp_port: None,
        };

        let sock = be
            .start_swtpm_if_needed()
            .expect("swtpm should start with comma in tpm_state_dir")
            .expect("socket path should be returned");
        assert!(sock.exists());
        assert!(!sock.to_string_lossy().contains(','));
        let sock_dir = be.tpm_sock_dir.clone().expect("socket dir tracked");

        // Send TPM2 CMD_INIT (2, 0) + CMD_SHUTDOWN (3) and disconnect; `--terminate` + `,terminate`
        // should cause swtpm to exit on its own.
        {
            let mut stream = UnixStream::connect(&sock).expect("connect to swtpm ctrl socket");
            stream.write_all(&2u32.to_be_bytes()).unwrap();
            stream.write_all(&0u32.to_be_bytes()).unwrap();
            let mut resp = [0u8; 4];
            stream.read_exact(&mut resp).unwrap();
            assert_eq!(u32::from_be_bytes(resp), 0);

            stream.write_all(&3u32.to_be_bytes()).unwrap();
            stream.read_exact(&mut resp).unwrap();
            assert_eq!(u32::from_be_bytes(resp), 0);
        }

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut auto_exited = false;
        while std::time::Instant::now() < deadline {
            if let Some(child) = be.swtpm_child.as_mut() {
                if let Ok(Some(_)) = child.try_wait() {
                    auto_exited = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            auto_exited,
            "swtpm should terminate automatically when client disconnects"
        );
        assert!(
            state_dir.join("tpm2-00.permall").is_file(),
            "swtpm should store TPM state inside comma-containing directory"
        );

        be.terminate_swtpm();
        assert!(!sock.exists(), "swtpm socket should be cleaned up");
        assert!(!sock_dir.exists(), "swtpm socket dir should be cleaned up");
        assert!(state_dir.is_dir(), "user-provided tpm_state_dir must be preserved");
        let _ = std::fs::remove_dir_all(&state_dir);

        // 2. When `tpm_state_dir` is None, auto-created temp state dir is removed on cleanup.
        be.config.tpm_state_dir = None;
        let sock2 = be
            .start_swtpm_if_needed()
            .expect("swtpm should start with auto temp dir")
            .expect("socket path");
        let auto_state_dir = be
            .tpm_auto_state_dir
            .clone()
            .expect("auto state dir tracked");
        let sock_dir2 = be.tpm_sock_dir.clone().expect("socket dir tracked");
        assert!(auto_state_dir.is_dir());
        assert!(sock2.exists());

        be.terminate_swtpm();
        assert!(!sock2.exists());
        assert!(!sock_dir2.exists());
        assert!(
            !auto_state_dir.exists(),
            "auto-created temp TPM state dir must be removed in terminate_swtpm"
        );
    }

    #[test]
    fn qemu_args_ephemeral_snapshot_and_luks_secret() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        cfg.disk_path = Some(PathBuf::from("vms/win11/secret.qcow2"));
        cfg.ephemeral = true;
        cfg.disk_encrypted = true;
        cfg.disk_passphrase = Some(Zeroizing::new(b"super-secret".to_vec()));

        // Debug must redact passphrase.
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret"));

        let args = build_qemu_args_full(
            &cfg,
            None,
            None,
            Some(Path::new("/tmp/isovm-sec-test/luks.key")),
        );
        assert!(args.contains(&"-snapshot".to_string()));
        assert!(args
            .windows(2)
            .any(|w| w == ["-object", "secret,id=sec0,file=/tmp/isovm-sec-test/luks.key"]));
        assert!(args
            .iter()
            .any(|a| a.contains("encrypt.key-secret=sec0") && a.contains("secret.qcow2")));
    }

    #[test]
    fn qcow2_encrypted_header_detection_and_qemu_img_luks_create() {
        let seq = SECRET_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("isovm-luks-test-{}-{}", std::process::id(), seq));
        std::fs::create_dir_all(&dir).unwrap();

        // Synthetic QCOW2 header with crypt_method = 2 (LUKS) vs 0 (plain).
        let enc_hdr_path = dir.join("fake_luks.qcow2");
        let mut hdr = [0u8; 64];
        hdr[0..4].copy_from_slice(b"QFI\xfb");
        hdr[4..8].copy_from_slice(&3u32.to_be_bytes());
        hdr[32..36].copy_from_slice(&2u32.to_be_bytes()); // LUKS
        std::fs::write(&enc_hdr_path, &hdr).unwrap();
        assert!(is_qcow2_encrypted(&enc_hdr_path));

        let plain_hdr_path = dir.join("fake_plain.qcow2");
        hdr[32..36].copy_from_slice(&0u32.to_be_bytes());
        std::fs::write(&plain_hdr_path, &hdr).unwrap();
        assert!(!is_qcow2_encrypted(&plain_hdr_path));

        // If `qemu-img` is installed on the host, test real LUKS QCOW2 creation & detection.
        if find_executable("qemu-img").is_some() {
            let real_luks = dir.join("real_luks.qcow2");
            let fmt = create_x86_disk_encrypted(&real_luks, 1, b"test-luks-passphrase").unwrap();
            assert_eq!(fmt, "qcow2");
            assert!(is_qcow2_encrypted(&real_luks));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linux_x86_uses_virtio_vga_and_sdl_display_when_available() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Legacy);
        cfg.guest_os = GuestOs::Linux;
        cfg.firmware_mode = FirmwareMode::Uefi;
        cfg.disk_bus = DiskBus::Virtio;
        cfg.nic_model = NicModel::Virtio;
        cfg.fullscreen = true;

        // Native GUI with SDL available -> -display sdl + -full-screen + -device virtio-vga.
        let args_sdl = build_qemu_args_with_display(&cfg, None, None, None, true);
        assert!(args_sdl.windows(2).any(|w| w == ["-display", "sdl"]));
        assert!(args_sdl.contains(&"-full-screen".to_string()));
        assert!(args_sdl.windows(2).any(|w| w == ["-device", "virtio-vga"]));
        assert!(!args_sdl.windows(2).any(|w| w == ["-vga", "std"]));

        // User-supplied -display in extra_args must not be duplicated.
        let mut cfg_custom = cfg.clone();
        cfg_custom.extra_args = vec!["-display".to_string(), "gtk".to_string()];
        let args_custom = build_qemu_args_with_display(&cfg_custom, None, None, None, true);
        assert_eq!(
            args_custom.iter().filter(|a| a.as_str() == "-display").count(),
            1
        );

        // VNC mode uses virtio-vga for Linux and never emits -display sdl.
        let mut cfg_vnc = cfg.clone();
        cfg_vnc.vnc = Some("127.0.0.1:0".to_string());
        let args_vnc = build_qemu_args_with_display(&cfg_vnc, None, None, None, true);
        assert!(args_vnc.windows(2).any(|w| w == ["-device", "virtio-vga"]));
        assert!(!args_vnc.windows(2).any(|w| w == ["-display", "sdl"]));

        // SDL2.dll detection helper works on temp directory.
        let seq = SECRET_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("isovm-sdl-test-{}-{}", std::process::id(), seq));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_qemu = dir.join("qemu-system-x86_64.exe");
        std::fs::write(&fake_qemu, b"").unwrap();
        assert!(!prefer_sdl_display_for_qemu_exe(Some(&fake_qemu)));
        std::fs::write(dir.join("SDL2.dll"), b"").unwrap();
        assert!(prefer_sdl_display_for_qemu_exe(Some(&fake_qemu)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn embedded_ui_args_enable_host_audio_loopback_vnc_and_hmp_monitor() {
        let mut cfg = QemuConfig::for_windows_profile(WindowsProfile::Legacy);
        cfg.guest_os = GuestOs::Linux;
        cfg.firmware_mode = FirmwareMode::Uefi;
        cfg.disk_bus = DiskBus::Virtio;
        cfg.nic_model = NicModel::Virtio;
        cfg.audio = true;
        cfg.embedded_ui = true;
        cfg.vnc = Some("127.0.0.1:10".to_string());

        let args = build_qemu_args_internal(&cfg, None, None, None, true, Some(44444));
        assert!(args.windows(2).any(|w| w == ["-vnc", "127.0.0.1:10"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-monitor", "tcp:127.0.0.1:44444,server=on,wait=off"]));
        assert!(args.windows(2).any(|w| w == ["-device", "virtio-vga"]));
        assert!(!args.windows(2).any(|w| w == ["-display", "sdl"]));
        let expected_audio = format!("{},id=snd0", default_host_audio_driver());
        assert!(args
            .windows(2)
            .any(|w| w == ["-audiodev", expected_audio.as_str()]));
    }

    #[test]
    fn hmp_helpers_parse_block_device_and_snapshot_tags() {
        assert_eq!(
            snapshot_tag_from_path(Path::new("snapshots/live.isosnap")),
            "isovm_live"
        );
        assert_eq!(
            snapshot_tag_from_path(Path::new("isovm_custom.isosnap")),
            "isovm_custom"
        );

        let info_block = "\
pflash0: edk2-x86_64-code.fd (raw, read-only)\n\
    Attached to: /machine/system.flash0\n\
virtio0 (#block112): C:\\vms\\ubuntu\\disk.qcow2 (qcow2)\n\
    Attached to: /machine/peripheral-anon/device[1]/virtio-backend\n\
cd0: [not inserted]\n\
    Removable device: not locked, tray closed\n";
        assert_eq!(
            parse_hmp_block_device_id(info_block).as_deref(),
            Some("virtio0")
        );

        let info_snaps = "\
List of snapshots present on all disks:\n\
ID        TAG               VM SIZE                DATE     VM CLOCK     ICOUNT\n\
--        isovm_live            0 B 2027-01-02 12:30:00 00:00:00.000          0\n";
        assert!(hmp_snapshot_exists(info_snaps, "isovm_live"));
        assert!(!hmp_snapshot_exists(info_snaps, "isovm_other"));
    }
}
