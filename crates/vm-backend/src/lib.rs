//! Common `VmBackend` trait supporting Plan A (`Rv64Backend`) and Plan B (`QemuTcgBackend`).

#[cfg(not(target_arch = "wasm32"))]
pub mod qemu_backend;
pub mod rv64_backend;
#[cfg(not(target_arch = "wasm32"))]
pub mod vnc_client;

use std::fmt;
use std::path::{Path, PathBuf};

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
pub use qemu_backend::{
    build_qemu_args, build_qemu_args_full, build_qemu_args_with_sockets, build_qemu_args_with_tpm,
    create_x86_disk, create_x86_disk_encrypted, detect_disk_format, ensure_persistent_ovmf_vars,
    escape_qemu_value, find_ovmf_pair_for_profile, is_legacy_pc_machine, is_qcow2_encrypted,
    probe_x86_host, resolve_accel, resolve_qemu_binary, validate_vnc_addr, DiskBus, FirmwareMode,
    GuestOs, NicModel, QemuAccel, QemuConfig, QemuDisplay, QemuTcgBackend, WindowsProfile,
    X86HostCapabilities,
};
pub use rv64_backend::{InMemoryImages, MachineStateSnapshot, Rv64Backend, MAX_DISPLAY_DIM};
pub use rv64_core::CpuMode;
pub use vm_net::NetConfig;

/// Errors returned by VM backend initialization, execution, and snapshotting.
#[derive(Debug, Error)]
pub enum BackendError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("VM configuration error: {0}")]
    Config(String),
    #[error("Snapshot error: {0}")]
    Snapshot(String),
    #[error("Execution error: {0}")]
    Execution(String),
    #[error("Storage error: {0}")]
    Storage(#[from] vm_storage::StorageError),
}

/// Configuration for the native Rust RV64GC backend ([`Rv64Backend`], Plan A).
#[derive(Clone)]
pub struct Rv64Config {
    /// Guest DRAM size in bytes (e.g. `512 * 1024 * 1024`).
    pub ram_bytes: u64,
    /// CPU execution mode (`Interpreter`, `BlockCache`, or `Jit`).
    pub cpu_mode: CpuMode,
    /// Optional firmware binary (e.g. OpenSBI `fw_jump.bin`) loaded at `0x8000_0000`.
    pub firmware_path: Option<PathBuf>,
    /// Optional kernel image loaded at `0x8020_0000` (if firmware present) or `0x8000_0000`.
    pub kernel_path: Option<PathBuf>,
    /// Optional initramfs archive loaded near top of DRAM below the DTB (4 KiB aligned).
    pub initrd_path: Option<PathBuf>,
    /// Optional virtual disk image (`.isodisk` CoW image or raw `.img` file).
    pub disk_path: Option<PathBuf>,
    /// Kernel command-line arguments embedded in `/chosen/bootargs`.
    /// When empty, a sensible default is generated automatically.
    pub bootargs: String,
    /// User-mode virtual network configuration (`vm-net`).
    pub net_config: NetConfig,
    /// VirtIO-GPU 2D display width in pixels.
    pub display_width: u32,
    /// VirtIO-GPU 2D display height in pixels.
    pub display_height: u32,
    /// Ephemeral RAM-only mode: backing disk is opened read-only with an in-memory CoW overlay.
    pub ephemeral: bool,
    /// Optional passphrase for unlocking an encrypted `.isodisk` (redacted in `Debug`, zeroized on drop).
    pub disk_passphrase: Option<Zeroizing<Vec<u8>>>,
    /// Attempt best-effort OS swap locking (`mlock`/`VirtualLock` + `MADV_DONTDUMP`) on guest DRAM.
    pub lock_ram_swap: bool,
}

impl fmt::Debug for Rv64Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rv64Config")
            .field("ram_bytes", &self.ram_bytes)
            .field("cpu_mode", &self.cpu_mode)
            .field("firmware_path", &self.firmware_path)
            .field("kernel_path", &self.kernel_path)
            .field("initrd_path", &self.initrd_path)
            .field("disk_path", &self.disk_path)
            .field("bootargs", &self.bootargs)
            .field("net_config", &self.net_config)
            .field("display_width", &self.display_width)
            .field("display_height", &self.display_height)
            .field("ephemeral", &self.ephemeral)
            .field(
                "disk_passphrase",
                &self.disk_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("lock_ram_swap", &self.lock_ram_swap)
            .finish()
    }
}

impl Default for Rv64Config {
    fn default() -> Self {
        Self {
            ram_bytes: 512 * 1024 * 1024,
            cpu_mode: CpuMode::Interpreter,
            firmware_path: None,
            kernel_path: None,
            initrd_path: None,
            disk_path: None,
            bootargs: String::new(),
            net_config: NetConfig::default(),
            display_width: 1024,
            display_height: 768,
            ephemeral: false,
            disk_passphrase: None,
            lock_ram_swap: true,
        }
    }
}

/// Abstract virtual machine backend interface implemented by Plan A (`Rv64Backend`)
/// and Plan B (`QemuTcgBackend`).
pub trait VmBackend: Send {
    fn ram_bytes(&self) -> u64;
    fn step_batch(&mut self, max_instructions: u64) -> Result<u64, BackendError>;
    fn reset(&mut self) -> Result<(), BackendError>;
    fn save_snapshot(&mut self, path: &Path) -> Result<(), BackendError>;
    fn load_snapshot(&mut self, path: &Path) -> Result<(), BackendError>;
    fn set_network_enabled(&mut self, enabled: bool);
    fn is_network_enabled(&self) -> bool;
    fn push_serial_input(&mut self, data: &[u8]);
    fn drain_serial_output(&mut self) -> Vec<u8>;
    fn latest_framebuffer(&mut self) -> Option<(u32, u32, Vec<u32>)>;
    fn push_key_event(&mut self, linux_code: u16, pressed: bool);
    fn push_mouse_abs(&mut self, x: u32, y: u32, max_x: u32, max_y: u32);
    fn push_mouse_button(&mut self, linux_btn_code: u16, pressed: bool);
    fn push_mouse_wheel(&mut self, _delta: i32) {}
    fn total_instructions(&self) -> u64;
    fn cpu_mode(&self) -> CpuMode;
    fn set_cpu_mode(&mut self, mode: CpuMode);
}
