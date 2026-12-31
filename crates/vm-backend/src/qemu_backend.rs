//! Plan B fallback backend wrapping a portable `qemu-system-*` subprocess with TCG acceleration.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rv64_core::CpuMode;

use crate::{BackendError, VmBackend};

/// Configuration for [`QemuTcgBackend`] (Plan B portable QEMU TCG subprocess).
#[derive(Debug, Clone)]
pub struct QemuConfig {
    /// Explicit path to `qemu-system-*` binary (defaults to `qemu-system-<arch>` on `PATH`).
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
    /// Optional disk image path attached via VirtIO block.
    pub disk_path: Option<PathBuf>,
    /// Kernel command line (`-append`).
    pub bootargs: String,
    /// Enable QEMU user-mode networking (`-netdev user`).
    pub net_enabled: bool,
    /// Run without a graphical QEMU window (`-nographic`).
    pub headless: bool,
    /// Optional extra QEMU CLI arguments.
    pub extra_args: Vec<String>,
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
        }
    }
}

/// Resolves the QEMU executable path from `config`.
pub fn resolve_qemu_binary(config: &QemuConfig) -> PathBuf {
    if let Some(bin) = &config.qemu_binary {
        return bin.clone();
    }
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };
    if cfg!(windows) {
        PathBuf::from(format!("qemu-system-{arch}.exe"))
    } else {
        PathBuf::from(format!("qemu-system-{arch}"))
    }
}

/// Constructs the QEMU command-line arguments for a given [`QemuConfig`].
pub fn build_qemu_args(config: &QemuConfig) -> Vec<String> {
    let mut args = Vec::new();
    let arch = if config.arch.is_empty() {
        "riscv64"
    } else {
        config.arch.as_str()
    };

    args.push("-accel".to_string());
    args.push("tcg".to_string());

    args.push("-machine".to_string());
    if arch.eq_ignore_ascii_case("x86_64") {
        args.push("q35".to_string());
    } else {
        args.push("virt".to_string());
    }

    let ram_mb = (config.ram_bytes / (1024 * 1024)).max(64);
    args.push("-m".to_string());
    args.push(format!("{ram_mb}M"));

    if let Some(fw) = &config.firmware_path {
        args.push("-bios".to_string());
        args.push(fw.to_string_lossy().into_owned());
    }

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

    if let Some(disk) = &config.disk_path {
        args.push("-drive".to_string());
        args.push(format!(
            "file={},format=raw,if=virtio",
            disk.to_string_lossy()
        ));
    }

    if config.net_enabled {
        args.push("-netdev".to_string());
        args.push("user,id=net0".to_string());
        args.push("-device".to_string());
        if arch.eq_ignore_ascii_case("x86_64") {
            args.push("virtio-net-pci,netdev=net0".to_string());
        } else {
            args.push("virtio-net-device,netdev=net0".to_string());
        }
    } else {
        args.push("-nic".to_string());
        args.push("none".to_string());
    }

    if config.headless {
        args.push("-nographic".to_string());
    } else {
        args.push("-serial".to_string());
        args.push("stdio".to_string());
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
}

impl QemuTcgBackend {
    /// Spawns a `qemu-system-*` subprocess with TCG acceleration and piped serial stdio.
    pub fn spawn(config: QemuConfig) -> Result<Self, BackendError> {
        let mut backend = Self {
            config,
            child: None,
            child_stdin: None,
            serial_out: Arc::new(Mutex::new(VecDeque::new())),
            reader_thread: None,
        };
        backend.spawn_process()?;
        Ok(backend)
    }

    fn spawn_process(&mut self) -> Result<(), BackendError> {
        self.terminate_process();

        let exe = resolve_qemu_binary(&self.config);
        let args = build_qemu_args(&self.config);

        let mut child = Command::new(&exe)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                BackendError::Execution(format!(
                    "failed to spawn QEMU binary '{}': {e}",
                    exe.display()
                ))
            })?;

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

    fn terminate_process(&mut self) {
        self.child_stdin = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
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
                Err(BackendError::Execution(format!(
                    "QEMU subprocess exited with status {status}"
                )))
            }
            None => {
                // Yield briefly while the external QEMU TCG process runs asynchronously.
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
        };

        let args = build_qemu_args(&cfg);
        assert!(args.windows(2).any(|w| w == ["-accel", "tcg"]));
        assert!(args.windows(2).any(|w| w == ["-machine", "virt"]));
        assert!(args.windows(2).any(|w| w == ["-m", "512M"]));
        assert!(args.windows(2).any(|w| w == ["-bios", "images/fw_jump.bin"]));
        assert!(args.windows(2).any(|w| w == ["-kernel", "images/Image"]));
        assert!(args.windows(2).any(|w| w == ["-initrd", "images/initrd.cpio"]));
        assert!(args.windows(2).any(|w| w == ["-append", "console=ttyS0 rw"]));
        assert!(args.windows(2).any(|w| w == ["-nic", "none"]));
        assert!(args.contains(&"-nographic".to_string()));

        let mut net_cfg = cfg.clone();
        net_cfg.net_enabled = true;
        let net_args = build_qemu_args(&net_cfg);
        assert!(net_args.windows(2).any(|w| w == ["-netdev", "user,id=net0"]));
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
}
