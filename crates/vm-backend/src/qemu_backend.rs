//! Plan B backend wrapping a portable `qemu-system-*` subprocess for RISC-V and x86_64
//! (Linux, Windows 10, Windows 11, and Legacy Windows/ReactOS) with automatic hardware
//! acceleration (KVM / WHPX / HVF) and zero-admin TCG fallback.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rv64_core::CpuMode;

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
        // WHPX is paired with `-accel tcg` fallback in `build_qemu_args_with_tpm`,
        // so emitting WHPX here safely falls back to TCG if Hyper-V is disabled.
        if Path::new(r"C:\Windows\System32\WinHvPlatform.dll").is_file() {
            QemuAccel::Whpx
        } else {
            QemuAccel::Tcg
        }
    }

    #[cfg(target_os = "macos")]
    {
        QemuAccel::Hvf
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        QemuAccel::Tcg
    }
}

fn portable_qemu_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            dirs.push(exe_dir.join("qemu").join("bin"));
            dirs.push(exe_dir.join("qemu"));
            dirs.push(exe_dir.to_path_buf());
        }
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

fn find_ovmf_pair(qemu_bin: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut candidates: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();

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
            let output = Command::new(&qemu_img)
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
    file.set_len(size_bytes)?;
    Ok("raw".to_string())
}

/// Configuration for [`QemuTcgBackend`] (Plan B portable QEMU subprocess).
#[derive(Debug, Clone)]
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
    let mut args = Vec::new();
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };
    let is_x86_64 = arch.eq_ignore_ascii_case("x86_64");
    let is_windows = config.guest_os == GuestOs::Windows;

    // 1. Accelerator selection (with automatic TCG fallback chains where appropriate).
    let effective_accel = resolve_accel(config.accel, arch);
    match config.accel {
        QemuAccel::Kvm => {
            args.push("-accel".to_string());
            args.push("kvm".to_string());
        }
        QemuAccel::Whpx => {
            args.push("-accel".to_string());
            args.push("whpx,kernel-irqchip=off".to_string());
            args.push("-accel".to_string());
            args.push("tcg".to_string());
        }
        QemuAccel::Hvf => {
            args.push("-accel".to_string());
            args.push("hvf".to_string());
        }
        QemuAccel::Tcg => {
            args.push("-accel".to_string());
            args.push("tcg".to_string());
        }
        QemuAccel::Auto => match effective_accel {
            QemuAccel::Kvm => {
                args.push("-accel".to_string());
                args.push("kvm".to_string());
                args.push("-accel".to_string());
                args.push("tcg".to_string());
            }
            QemuAccel::Whpx => {
                args.push("-accel".to_string());
                args.push("whpx,kernel-irqchip=off".to_string());
                args.push("-accel".to_string());
                args.push("tcg".to_string());
            }
            QemuAccel::Hvf => {
                args.push("-accel".to_string());
                args.push("hvf".to_string());
                args.push("-accel".to_string());
                args.push("tcg".to_string());
            }
            QemuAccel::Tcg | QemuAccel::Auto => {
                args.push("-accel".to_string());
                args.push("tcg".to_string());
            }
        },
    }

    // 2. Machine, RAM, SMP, and Windows CPU/RTC/boot flags.
    args.push("-machine".to_string());
    if is_x86_64 {
        args.push("q35".to_string());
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

    if is_x86_64 && is_windows {
        args.push("-cpu".to_string());
        if effective_accel == QemuAccel::Kvm {
            args.push(
                "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer"
                    .to_string(),
            );
        } else {
            args.push("max,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time".to_string());
        }
        args.push("-rtc".to_string());
        args.push("base=localtime,clock=host".to_string());
        args.push("-boot".to_string());
        args.push("menu=on".to_string());
    }

    // 3. Firmware (UEFI OVMF pflash CODE+VARS or BIOS).
    if is_x86_64 {
        match config.firmware_mode {
            FirmwareMode::Uefi => {
                if let (Some(code), Some(vars)) =
                    (&config.ovmf_code_path, &config.ovmf_vars_path)
                {
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,readonly=on,file={}",
                        code.to_string_lossy()
                    ));
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,file={}",
                        vars.to_string_lossy()
                    ));
                } else if let Some(fw) = config
                    .ovmf_code_path
                    .as_ref()
                    .or(config.firmware_path.as_ref())
                {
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
            FirmwareMode::Auto => {
                if let (Some(code), Some(vars)) =
                    (&config.ovmf_code_path, &config.ovmf_vars_path)
                {
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,readonly=on,file={}",
                        code.to_string_lossy()
                    ));
                    args.push("-drive".to_string());
                    args.push(format!(
                        "if=pflash,format=raw,file={}",
                        vars.to_string_lossy()
                    ));
                } else if let Some(fw) = config
                    .ovmf_code_path
                    .as_ref()
                    .or(config.firmware_path.as_ref())
                {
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

    // 5. Primary disk attachment with format auto-detection.
    if let Some(disk) = &config.disk_path {
        let fmt = detect_disk_format(disk);
        let disk_str = disk.to_string_lossy();
        match config.disk_bus {
            DiskBus::Virtio => {
                args.push("-drive".to_string());
                args.push(format!("file={disk_str},format={fmt},if=virtio"));
            }
            DiskBus::Sata => {
                args.push("-drive".to_string());
                args.push(format!("id=disk0,if=none,format={fmt},file={disk_str}"));
                args.push("-device".to_string());
                args.push("ide-hd,drive=disk0,bus=ide.0".to_string());
            }
            DiskBus::Ide => {
                args.push("-drive".to_string());
                args.push(format!("file={disk_str},format={fmt},media=disk,if=ide"));
            }
        }
    }

    // 6. Primary installation ISO and optional secondary drivers ISO CD-ROMs.
    if let Some(iso) = &config.iso_path {
        let iso_str = iso.to_string_lossy();
        if is_x86_64 && config.disk_bus != DiskBus::Ide {
            args.push("-drive".to_string());
            args.push(format!(
                "id=cd0,if=none,media=cdrom,readonly=on,file={iso_str}"
            ));
            args.push("-device".to_string());
            args.push("ide-cd,drive=cd0,bus=ide.1".to_string());
        } else {
            args.push("-cdrom".to_string());
            args.push(iso_str.into_owned());
        }
    }

    if let Some(drivers_iso) = &config.drivers_iso_path {
        let drivers_str = drivers_iso.to_string_lossy();
        if is_x86_64 {
            let bus = if config.disk_bus == DiskBus::Ide {
                "ide.3"
            } else {
                "ide.2"
            };
            args.push("-drive".to_string());
            args.push(format!(
                "id=cd1,if=none,media=cdrom,readonly=on,file={drivers_str}"
            ));
            args.push("-device".to_string());
            args.push(format!("ide-cd,drive=cd1,bus={bus}"));
        } else {
            args.push("-drive".to_string());
            args.push(format!("file={drivers_str},media=cdrom,readonly=on"));
        }
    }

    // 7. Networking.
    if config.net_enabled {
        args.push("-netdev".to_string());
        args.push("user,id=net0".to_string());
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

    // 8. Display & USB tablet pointer input.
    if let Some(vnc_addr) = &config.vnc {
        args.push("-vnc".to_string());
        args.push(vnc_addr.clone());
        if is_x86_64 {
            args.push("-vga".to_string());
            args.push("std".to_string());
            args.push("-device".to_string());
            args.push("qemu-xhci".to_string());
            args.push("-device".to_string());
            args.push("usb-tablet".to_string());
        }
    } else if config.headless {
        args.push("-nographic".to_string());
    } else if is_x86_64 {
        args.push("-vga".to_string());
        args.push("std".to_string());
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

    // 9. Optional software TPM 2.0 device.
    if let Some(sock) = tpm_sock {
        args.push("-chardev".to_string());
        args.push(format!("socket,id=chrtpm,path={}", sock.to_string_lossy()));
        args.push("-tpmdev".to_string());
        args.push("emulator,id=tpm0,chardev=chrtpm".to_string());
        args.push("-device".to_string());
        args.push("tpm-tis,tpmdev=tpm0".to_string());
    }

    args.extend(config.extra_args.iter().cloned());
    args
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
        };
        backend.spawn_process()?;
        Ok(backend)
    }

    /// Returns a reference to the active [`QemuConfig`].
    pub fn config(&self) -> &QemuConfig {
        &self.config
    }

    /// Returns `true` when QEMU manages its own graphical window (or display) instead of
    /// headless serial mode.
    pub fn uses_native_display(&self) -> bool {
        !self.config.headless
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
                self.terminate_swtpm();
                false
            }
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// Blocks until the QEMU subprocess exits and returns its exit code, cleaning up any
    /// companion `swtpm` daemon and serial reader thread.
    pub fn wait(&mut self) -> Result<i32, BackendError> {
        self.child_stdin = None;
        let Some(mut child) = self.child.take() else {
            return Err(BackendError::Execution(
                "QEMU subprocess is not running".to_string(),
            ));
        };
        let status = child.wait()?;
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        self.terminate_swtpm();
        Ok(status.code().unwrap_or(-1))
    }

    fn start_swtpm_if_needed(&mut self) -> Result<Option<PathBuf>, BackendError> {
        if !self.config.tpm_enabled {
            return Ok(None);
        }

        #[cfg(unix)]
        {
            let swtpm_bin = find_executable("swtpm").ok_or_else(|| {
                BackendError::Config(
                    "TPM 2.0 enabled for Windows 11 but 'swtpm' was not found; install swtpm or disable tpm"
                        .to_string(),
                )
            })?;

            let tpm_dir = self.config.tpm_state_dir.clone().unwrap_or_else(|| {
                std::env::temp_dir().join(format!("isovm-tpm-{}", std::process::id()))
            });
            std::fs::create_dir_all(&tpm_dir)?;

            let sock_path = tpm_dir.join("swtpm-sock");
            let _ = std::fs::remove_file(&sock_path);

            let mut swtpm = Command::new(&swtpm_bin)
                .arg("socket")
                .arg("--tpmstate")
                .arg(format!("dir={}", tpm_dir.to_string_lossy()))
                .arg("--ctrl")
                .arg(format!("type=unixio,path={}", sock_path.to_string_lossy()))
                .arg("--tpm2")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(|e| {
                    BackendError::Execution(format!(
                        "failed to spawn swtpm '{}': {e}",
                        swtpm_bin.display()
                    ))
                })?;

            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while !sock_path.exists() {
                if let Ok(Some(status)) = swtpm.try_wait() {
                    return Err(BackendError::Execution(format!(
                        "swtpm exited prematurely with status {status}"
                    )));
                }
                if std::time::Instant::now() >= deadline {
                    let _ = swtpm.kill();
                    let _ = swtpm.wait();
                    return Err(BackendError::Execution(format!(
                        "timed out waiting for swtpm socket '{}'",
                        sock_path.display()
                    )));
                }
                thread::sleep(Duration::from_millis(20));
            }

            self.swtpm_child = Some(swtpm);
            self.tpm_sock_path = Some(sock_path.clone());
            Ok(Some(sock_path))
        }

        #[cfg(not(unix))]
        {
            Err(BackendError::Config(
                "TPM 2.0 enabled for Windows 11 but 'swtpm' was not found; install swtpm or disable tpm"
                    .to_string(),
            ))
        }
    }

    fn spawn_process(&mut self) -> Result<(), BackendError> {
        self.terminate_process();

        let tpm_sock = self.start_swtpm_if_needed()?;
        let exe = resolve_qemu_binary(&self.config);
        let args = build_qemu_args_with_tpm(&self.config, tpm_sock.as_deref());

        let mut child = match Command::new(&exe)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                self.terminate_swtpm();
                return Err(BackendError::Execution(format!(
                    "failed to spawn QEMU binary '{}': {e}",
                    exe.display()
                )));
            }
        };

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
        Ok(())
    }

    fn terminate_swtpm(&mut self) {
        if let Some(mut swtpm) = self.swtpm_child.take() {
            let _ = swtpm.kill();
            let _ = swtpm.wait();
        }
        if let Some(sock) = self.tpm_sock_path.take() {
            let _ = std::fs::remove_file(sock);
        }
    }

    fn terminate_process(&mut self) {
        self.child_stdin = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
        self.terminate_swtpm();
    }
}

impl Drop for QemuTcgBackend {
    fn drop(&mut self) {
        self.terminate_process();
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
                self.terminate_swtpm();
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
        self.serial_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.spawn_process()
    }

    fn save_snapshot(&mut self, _path: &Path) -> Result<(), BackendError> {
        Err(BackendError::Snapshot(
            "live .isosnap snapshots are not supported by qemu-tcg backend; use rv64 backend"
                .to_string(),
        ))
    }

    fn load_snapshot(&mut self, _path: &Path) -> Result<(), BackendError> {
        Err(BackendError::Snapshot(
            "live .isosnap snapshots are not supported by qemu-tcg backend; use rv64 backend"
                .to_string(),
        ))
    }

    fn set_network_enabled(&mut self, enabled: bool) {
        self.config.net_enabled = enabled;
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
        None
    }

    fn push_key_event(&mut self, _linux_code: u16, _pressed: bool) {}

    fn push_mouse_abs(&mut self, _x: u32, _y: u32, _max_x: u32, _max_y: u32) {}

    fn push_mouse_button(&mut self, _linux_btn_code: u16, _pressed: bool) {}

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

        let mut net_cfg = cfg.clone();
        net_cfg.net_enabled = true;
        let net_args = build_qemu_args(&net_cfg);
        assert!(net_args
            .windows(2)
            .any(|w| w == ["-netdev", "user,id=net0"]));
        assert!(net_args
            .windows(2)
            .any(|w| w == ["-device", "virtio-net-device,netdev=net0"]));
    }

    #[test]
    fn qemu_args_x86_64_selects_q35_and_pci_net() {
        let cfg = QemuConfig {
            arch: "x86_64".to_string(),
            ram_bytes: 1024 * 1024 * 1024,
            net_enabled: true,
            headless: false,
            ..QemuConfig::default()
        };
        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-machine", "q35"]));
        assert!(args.windows(2).any(|w| w == ["-m", "1024M"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["-device", "virtio-net-pci,netdev=net0"]));
        assert!(args.windows(2).any(|w| w == ["-serial", "stdio"]));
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
                "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer",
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
        assert!(args.windows(2).any(|w| w == ["-netdev", "user,id=net0"]));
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
        assert!(args.windows(2).any(|w| w == ["-accel", "tcg"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "q35"]));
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
}
