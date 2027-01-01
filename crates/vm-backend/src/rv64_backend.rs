//! Plan A native Rust 64-bit RISC-V (`RV64GC`) virtual machine backend.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use rv64_core::{
    memmap, ClintSnapshot, Cpu, CpuMode, CpuSnapshot, MmioDevice, PlicSnapshot, SystemBus,
};
use serde::{Deserialize, Serialize};
use vm_devices::virtio::REG_STATUS;
use vm_devices::{
    build_boot_rom, build_fdt, FdtConfig, GpuFramebufferState, Uart16550, UartShared, UartSnapshot,
    VirtioBlk, VirtioGpu, VirtioGpuSnapshot, VirtioInput, VirtioInputHandle, VirtioMmio,
    VirtioMmioState, VirtioNet, VirtioRng,
};
use vm_net::UserNet;
use vm_storage::{
    BlockDevice, CowDisk, RawDisk, SnapshotStats, StorageError, BLOCK_SIZE, ISODISK_MAGIC,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{BackendError, Rv64Config, VmBackend};

/// Maximum allowed VirtIO-GPU display width or height in pixels.
pub const MAX_DISPLAY_DIM: u32 = 8192;

fn current_unix_timestamp() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0u64
    }
}

/// Deterministic serialized snapshot of all non-DRAM machine state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineStateSnapshot {
    pub cpu: CpuSnapshot,
    pub clint: ClintSnapshot,
    pub plic: PlicSnapshot,
    pub uart: UartSnapshot,
    pub boot_rom: Vec<u8>,
    pub total_instructions: u64,
    pub virtio_blk_mmio: Option<VirtioMmioState>,
    pub virtio_net_mmio: Option<VirtioMmioState>,
    pub virtio_gpu_mmio: Option<VirtioMmioState>,
    pub virtio_gpu_state: Option<VirtioGpuSnapshot>,
    pub virtio_kbd_mmio: Option<VirtioMmioState>,
    pub virtio_mouse_mmio: Option<VirtioMmioState>,
    pub virtio_rng_mmio: Option<VirtioMmioState>,
}

/// Thin `MmioDevice` adapter wrapping `Arc<Mutex<T>>` so `Rv64Backend` retains typed access
/// to every peripheral for live snapshotting and reset without touching the DRAM fast path.
struct SharedMmio<T: MmioDevice> {
    name: String,
    inner: Arc<Mutex<T>>,
}

impl<T: MmioDevice> SharedMmio<T> {
    fn new(inner: Arc<Mutex<T>>) -> Self {
        let name = inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .name()
            .to_owned();
        Self { name, inner }
    }
}

impl<T: MmioDevice> MmioDevice for SharedMmio<T> {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&mut self, offset: u64, size: usize) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read(offset, size)
    }

    fn write(&mut self, offset: u64, size: usize, value: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(offset, size, value);
    }

    fn poll(&mut self, dram: &mut [u8], dram_base: u64) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .poll(dram, dram_base)
    }

    fn irq_pending(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .irq_pending()
    }
}

/// Pre-loaded guest image buffers for filesystem-free environments (WebAssembly / Python embedded).
#[derive(Debug, Clone, Default)]
pub struct InMemoryImages {
    pub firmware: Option<Vec<u8>>,
    pub kernel: Option<Vec<u8>>,
    pub initrd: Option<Vec<u8>>,
}

struct SharedCowDisk(Arc<Mutex<CowDisk>>);

impl BlockDevice for SharedCowDisk {
    fn size_bytes(&self) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .size_bytes()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_at(offset, data)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .flush()
    }
}

/// Encrypted in-memory VM snapshot stored while the VM is in Lock mode.
struct LockedVmState {
    envelope: Vec<u8>,
}

impl Drop for LockedVmState {
    fn drop(&mut self) {
        self.envelope.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct LockedMachineBundle {
    machine: MachineStateSnapshot,
    fb_width: u32,
    fb_height: u32,
    fb_pixels: Vec<u32>,
}

/// Ephemeral RAM-only CoW overlay backed by a read-only [`RawDisk`].
struct EphemeralRawOverlay {
    backing: RawDisk,
    blocks: HashMap<u64, Vec<u8>>,
}

impl EphemeralRawOverlay {
    fn new(backing: RawDisk) -> Self {
        Self {
            backing,
            blocks: HashMap::new(),
        }
    }
}

impl Drop for EphemeralRawOverlay {
    fn drop(&mut self) {
        for block in self.blocks.values_mut() {
            block.zeroize();
        }
        self.blocks.clear();
    }
}

impl BlockDevice for EphemeralRawOverlay {
    fn size_bytes(&self) -> u64 {
        self.backing.size_bytes()
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let size = self.backing.size_bytes();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(StorageError::OutOfBounds {
                offset,
                len: buf.len(),
                size,
            })?;
        if end > size {
            return Err(StorageError::OutOfBounds {
                offset,
                len: buf.len(),
                size,
            });
        }
        let mut cur = offset;
        let mut pos = 0usize;
        let mut rem = buf.len();
        while rem > 0 {
            let blk = cur / BLOCK_SIZE as u64;
            let in_blk = (cur % BLOCK_SIZE as u64) as usize;
            let chunk = (BLOCK_SIZE - in_blk).min(rem);
            if let Some(data) = self.blocks.get(&blk) {
                buf[pos..pos + chunk].copy_from_slice(&data[in_blk..in_blk + chunk]);
            } else {
                self.backing.read_at(cur, &mut buf[pos..pos + chunk])?;
            }
            cur += chunk as u64;
            pos += chunk;
            rem -= chunk;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        let size = self.backing.size_bytes();
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(StorageError::OutOfBounds {
                offset,
                len: data.len(),
                size,
            })?;
        if end > size {
            return Err(StorageError::OutOfBounds {
                offset,
                len: data.len(),
                size,
            });
        }
        let mut cur = offset;
        let mut pos = 0usize;
        let mut rem = data.len();
        while rem > 0 {
            let blk = cur / BLOCK_SIZE as u64;
            let in_blk = (cur % BLOCK_SIZE as u64) as usize;
            let chunk = (BLOCK_SIZE - in_blk).min(rem);
            if let Some(existing) = self.blocks.get_mut(&blk) {
                existing[in_blk..in_blk + chunk].copy_from_slice(&data[pos..pos + chunk]);
            } else {
                let mut block_buf = vec![0u8; BLOCK_SIZE];
                if in_blk == 0 && chunk == BLOCK_SIZE {
                    block_buf.copy_from_slice(&data[pos..pos + chunk]);
                } else {
                    let blk_start = blk * BLOCK_SIZE as u64;
                    let valid = (size - blk_start).min(BLOCK_SIZE as u64) as usize;
                    self.backing.read_at(blk_start, &mut block_buf[..valid])?;
                    block_buf[in_blk..in_blk + chunk].copy_from_slice(&data[pos..pos + chunk]);
                }
                self.blocks.insert(blk, block_buf);
            }
            cur += chunk as u64;
            pos += chunk;
            rem -= chunk;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Native Rust RV64GC virtual machine backend (QEMU `virt`-compatible platform).
pub struct Rv64Backend {
    config: Rv64Config,
    raw_program: Option<Vec<u8>>,
    in_memory_images: Option<InMemoryImages>,
    cpu: Cpu,
    bus: SystemBus,
    dtb_addr: u64,
    total_instructions: u64,
    locked_state: Option<LockedVmState>,
    uart: Arc<Mutex<Uart16550>>,
    uart_shared: Arc<Mutex<UartShared>>,
    virtio_blk: Option<Arc<Mutex<VirtioMmio<VirtioBlk>>>>,
    disk_handle: Option<Arc<Mutex<Box<dyn BlockDevice>>>>,
    cow_disk_handle: Option<Arc<Mutex<CowDisk>>>,
    virtio_net: Arc<Mutex<VirtioMmio<VirtioNet>>>,
    user_net: Arc<Mutex<UserNet>>,
    virtio_gpu: Arc<Mutex<VirtioMmio<VirtioGpu>>>,
    gpu_fb: Arc<Mutex<GpuFramebufferState>>,
    virtio_kbd: Arc<Mutex<VirtioMmio<VirtioInput>>>,
    kbd_handle: VirtioInputHandle,
    virtio_mouse: Arc<Mutex<VirtioMmio<VirtioInput>>>,
    mouse_handle: VirtioInputHandle,
    virtio_rng: Arc<Mutex<VirtioMmio<VirtioRng>>>,
}

impl Rv64Backend {
    /// Builds and initializes a complete RV64GC virtual machine from `config`.
    pub fn new(mut config: Rv64Config) -> Result<Self, BackendError> {
        let pass = config.disk_passphrase.take();
        let disk = match &config.disk_path {
            Some(path) => Some(open_disk(
                path,
                pass.as_deref().map(|v| v.as_slice()),
                config.ephemeral,
            )?),
            None => None,
        };
        drop(pass);
        Self::build(config, None, None, disk, None)
    }

    /// Builds an RV64GC virtual machine entirely from in-memory buffers (for WebAssembly / Python).
    pub fn from_memory(
        config: Rv64Config,
        images: InMemoryImages,
        disk: Option<CowDisk>,
    ) -> Result<Self, BackendError> {
        let (block_dev, cow_handle): (Option<Box<dyn BlockDevice>>, Option<Arc<Mutex<CowDisk>>>) =
            match disk {
                Some(cow) => {
                    let shared = Arc::new(Mutex::new(cow));
                    let dev: Box<dyn BlockDevice> = Box::new(SharedCowDisk(Arc::clone(&shared)));
                    (Some(dev), Some(shared))
                }
                None => (None, None),
            };
        Self::build(config, None, Some(images), block_dev, cow_handle)
    }

    /// Convenience constructor for unit and integration tests: loads raw RV64 machine code
    /// directly at `DRAM_BASE` (`0x8000_0000`) with full Boot ROM, FDT, UART, and VirtIO peripherals.
    pub fn from_raw_program(
        ram_bytes: u64,
        program: &[u8],
        cpu_mode: CpuMode,
    ) -> Result<Self, BackendError> {
        Self::from_raw_program_with_disk(ram_bytes, program, cpu_mode, None)
    }

    /// Like [`Rv64Backend::from_raw_program`], with an optional attached [`BlockDevice`].
    pub fn from_raw_program_with_disk(
        ram_bytes: u64,
        program: &[u8],
        cpu_mode: CpuMode,
        disk: Option<Box<dyn BlockDevice>>,
    ) -> Result<Self, BackendError> {
        let config = Rv64Config {
            ram_bytes,
            cpu_mode,
            display_width: 640,
            display_height: 480,
            ..Rv64Config::default()
        };
        Self::build(config, Some(program.to_vec()), None, disk, None)
    }

    fn build(
        config: Rv64Config,
        raw_program: Option<Vec<u8>>,
        in_memory_images: Option<InMemoryImages>,
        disk: Option<Box<dyn BlockDevice>>,
        cow_disk_handle: Option<Arc<Mutex<CowDisk>>>,
    ) -> Result<Self, BackendError> {
        let dram_len = usize::try_from(config.ram_bytes).map_err(|_| {
            BackendError::Config(format!("RAM size {} overflows host usize", config.ram_bytes))
        })?;
        if dram_len < 32 * 1024 {
            return Err(BackendError::Config(format!(
                "RAM size {} bytes is too small (minimum 32 KiB)",
                config.ram_bytes
            )));
        }
        if config.display_width == 0
            || config.display_height == 0
            || config.display_width > MAX_DISPLAY_DIM
            || config.display_height > MAX_DISPLAY_DIM
        {
            return Err(BackendError::Config(format!(
                "display dimensions {}x{} out of allowed range (1..={MAX_DISPLAY_DIM})",
                config.display_width, config.display_height
            )));
        }

        let mut bus = SystemBus::new(dram_len);
        if config.lock_ram_swap {
            let _ = bus.try_lock_dram();
        }
        let disk_attached = disk.is_some();

        // Register UART0 at 0x1000_0000 (IRQ 10).
        let uart_dev = Uart16550::new();
        let uart_shared = uart_dev.shared();
        let uart = Arc::new(Mutex::new(uart_dev));
        bus.register_device(
            memmap::UART0_BASE,
            memmap::UART0_SIZE,
            Some(memmap::UART0_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&uart))),
        );

        // Slot 0: VirtIO-BLK at 0x1000_1000 (IRQ 1) if disk attached.
        let (virtio_blk, disk_handle) = if let Some(block_dev) = disk {
            let shared_disk = Arc::new(Mutex::new(block_dev));
            let blk = Arc::new(Mutex::new(VirtioMmio::new(VirtioBlk::new(Arc::clone(
                &shared_disk,
            )))));
            bus.register_device(
                memmap::VIRTIO_BLK_BASE,
                memmap::VIRTIO_SLOT_STRIDE,
                Some(memmap::VIRTIO_BLK_IRQ),
                Box::new(SharedMmio::new(Arc::clone(&blk))),
            );
            (Some(blk), Some(shared_disk))
        } else {
            (None, None)
        };

        // Slot 1: VirtIO-NET at 0x1000_2000 (IRQ 2).
        let user_net = Arc::new(Mutex::new(UserNet::new(config.net_config.clone())));
        let virtio_net = Arc::new(Mutex::new(VirtioMmio::new(VirtioNet::new(Arc::clone(
            &user_net,
        )))));
        bus.register_device(
            memmap::VIRTIO_NET_BASE,
            memmap::VIRTIO_SLOT_STRIDE,
            Some(memmap::VIRTIO_NET_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&virtio_net))),
        );

        // Slot 2: VirtIO-GPU at 0x1000_3000 (IRQ 3).
        let gpu_dev = VirtioGpu::new(config.display_width, config.display_height);
        let gpu_fb = gpu_dev.framebuffer();
        let virtio_gpu = Arc::new(Mutex::new(VirtioMmio::new(gpu_dev)));
        bus.register_device(
            memmap::VIRTIO_GPU_BASE,
            memmap::VIRTIO_SLOT_STRIDE,
            Some(memmap::VIRTIO_GPU_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&virtio_gpu))),
        );

        // Slot 3: VirtIO-Input Keyboard at 0x1000_4000 (IRQ 4).
        let kbd_dev = VirtioInput::keyboard();
        let kbd_handle = kbd_dev.handle();
        let virtio_kbd = Arc::new(Mutex::new(VirtioMmio::new(kbd_dev)));
        bus.register_device(
            memmap::VIRTIO_KBD_BASE,
            memmap::VIRTIO_SLOT_STRIDE,
            Some(memmap::VIRTIO_KBD_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&virtio_kbd))),
        );

        // Slot 4: VirtIO-Input Tablet (absolute mouse) at 0x1000_5000 (IRQ 5).
        let mouse_dev = VirtioInput::tablet();
        let mouse_handle = mouse_dev.handle();
        let virtio_mouse = Arc::new(Mutex::new(VirtioMmio::new(mouse_dev)));
        bus.register_device(
            memmap::VIRTIO_MOUSE_BASE,
            memmap::VIRTIO_SLOT_STRIDE,
            Some(memmap::VIRTIO_MOUSE_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&virtio_mouse))),
        );

        // Slot 5: VirtIO-RNG at 0x1000_6000 (IRQ 6).
        let virtio_rng = Arc::new(Mutex::new(VirtioMmio::new(VirtioRng::new())));
        bus.register_device(
            memmap::VIRTIO_RNG_BASE,
            memmap::VIRTIO_SLOT_STRIDE,
            Some(memmap::VIRTIO_RNG_IRQ),
            Box::new(SharedMmio::new(Arc::clone(&virtio_rng))),
        );

        // Load guest firmware/kernel/initrd (or raw test program), FDT, and Boot ROM.
        let dtb_addr = load_images_and_fdt(
            &mut bus,
            &config,
            raw_program.as_deref(),
            in_memory_images.as_ref(),
            disk_attached,
        )?;

        let cpu = Cpu::with_mode(memmap::BOOT_ROM_BASE, config.cpu_mode);

        Ok(Self {
            config,
            raw_program,
            in_memory_images,
            cpu,
            bus,
            dtb_addr,
            total_instructions: 0,
            locked_state: None,
            uart,
            uart_shared,
            virtio_blk,
            disk_handle,
            cow_disk_handle,
            virtio_net,
            user_net,
            virtio_gpu,
            gpu_fb,
            virtio_kbd,
            kbd_handle,
            virtio_mouse,
            mouse_handle,
            virtio_rng,
        })
    }

    /// Returns `true` if guest DRAM is currently locked against host swapping (`mlock`/`VirtualLock`).
    pub fn is_dram_mlocked(&self) -> bool {
        self.bus.is_dram_mlocked()
    }

    /// Returns `true` if the VM is running in ephemeral RAM-only mode.
    pub fn is_ephemeral(&self) -> bool {
        self.config.ephemeral
    }

    /// Returns `true` if guest RAM, CPU state, and framebuffer are currently encrypted in Lock mode.
    pub fn is_ram_locked(&self) -> bool {
        self.locked_state.is_some()
    }

    /// Encrypts guest DRAM, CPU/device state, and framebuffer in memory using AES-256-GCM + Argon2id
    /// (`ISOENC\0\0`) and immediately zeroizes all plaintext buffers (DRAM, CPU registers/CSRs/TLB,
    /// UART FIFOs, VirtIO-GPU resources and framebuffer).
    pub fn lock_ram(&mut self, passphrase: &[u8]) -> Result<(), BackendError> {
        if self.is_ram_locked() {
            return Err(BackendError::Execution(
                "VM RAM is already locked".to_string(),
            ));
        }
        if passphrase.is_empty() {
            return Err(BackendError::Config(
                "passphrase must not be empty to lock VM RAM".to_string(),
            ));
        }

        let machine = self.capture_machine_state();
        let (fb_width, fb_height, fb_pixels) = {
            let fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
            (fb.width, fb.height, fb.pixels.clone())
        };
        let mut bundle = LockedMachineBundle {
            machine,
            fb_width,
            fb_height,
            fb_pixels,
        };
        let bundle_bytes = Zeroizing::new(bincode::serialize(&bundle).map_err(|e| {
            BackendError::Snapshot(format!("failed to serialize lock state: {e}"))
        })?);
        bundle.fb_pixels.zeroize();

        let (envelope, _stats) = vm_storage::save_snapshot_encrypted_to_vec_from_slice_with_meta(
            &self.bus.dram,
            &bundle_bytes,
            None,
            current_unix_timestamp(),
            passphrase,
        )?;

        // Immediately zeroize all plaintext guest memory, CPU registers, UART FIFOs, and GPU buffers.
        self.bus.zeroize_dram();
        self.cpu.zeroize_state();
        self.uart_shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .zeroize_fifos();
        self.virtio_gpu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .device_mut()
            .zeroize_all();
        self.config.disk_passphrase = None;

        self.locked_state = Some(LockedVmState { envelope });
        Ok(())
    }

    /// Decrypts and authenticates locked VM state with `passphrase`, restoring guest DRAM, CPU,
    /// devices, and framebuffer to resume execution seamlessly.
    ///
    /// A wrong passphrase returns [`BackendError::Storage`] (`StorageError::AuthenticationFailed`)
    /// and leaves the VM safely locked with zeroed RAM.
    pub fn unlock_ram(&mut self, passphrase: &[u8]) -> Result<(), BackendError> {
        let Some(locked) = self.locked_state.as_ref() else {
            return Ok(());
        };
        if passphrase.is_empty() {
            return Err(BackendError::Storage(StorageError::PassphraseRequired));
        }

        let was_locked_swap = self.config.lock_ram_swap;
        let bundle_bytes = Zeroizing::new(
            vm_storage::load_snapshot_encrypted_from_bytes_into_ram(
                &locked.envelope,
                &mut self.bus.dram,
                passphrase,
            )?,
        );
        if was_locked_swap && !self.bus.is_dram_mlocked() {
            let _ = self.bus.try_lock_dram();
        }

        let mut bundle: LockedMachineBundle = bincode::deserialize(&bundle_bytes).map_err(|e| {
            BackendError::Snapshot(format!("failed to deserialize locked machine state: {e}"))
        })?;
        self.apply_machine_state(&bundle.machine)?;
        {
            let mut fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
            fb.width = bundle.fb_width;
            fb.height = bundle.fb_height;
            fb.pixels = std::mem::take(&mut bundle.fb_pixels);
            fb.dirty = true;
            fb.generation = fb.generation.wrapping_add(1);
        }
        bundle.fb_pixels.zeroize();

        // Drop & zeroize the encrypted lock envelope now that state is restored.
        self.locked_state = None;
        Ok(())
    }

    /// Serializes a live encrypted `ISOENC\0\0` `.isosnap` snapshot into an in-memory byte vector.
    pub fn save_snapshot_encrypted_bytes(
        &mut self,
        timestamp_unix: u64,
        passphrase: &[u8],
    ) -> Result<(Vec<u8>, SnapshotStats), BackendError> {
        if self.is_ram_locked() {
            return Err(BackendError::Snapshot(
                "cannot save snapshot while VM RAM is locked".to_string(),
            ));
        }
        if let Some(disk) = &self.disk_handle {
            disk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .flush()
                .map_err(|e| BackendError::Snapshot(format!("disk flush failed: {e}")))?;
        }
        let state = self.capture_machine_state();
        let machine_state = Zeroizing::new(bincode::serialize(&state).map_err(|e| {
            BackendError::Snapshot(format!("failed to serialize machine state: {e}"))
        })?);
        let disk_ref = self
            .config
            .disk_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        vm_storage::save_snapshot_encrypted_to_vec_from_slice_with_meta(
            &self.bus.dram,
            &machine_state,
            disk_ref.as_deref(),
            timestamp_unix,
            passphrase,
        )
        .map_err(BackendError::Storage)
    }

    /// Saves an encrypted `ISOENC\0\0` live snapshot to `path`.
    pub fn save_snapshot_encrypted(
        &mut self,
        path: &Path,
        passphrase: &[u8],
    ) -> Result<(), BackendError> {
        if self.is_ram_locked() {
            return Err(BackendError::Snapshot(
                "cannot save snapshot while VM RAM is locked".to_string(),
            ));
        }
        if let Some(disk) = &self.disk_handle {
            disk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .flush()
                .map_err(|e| BackendError::Snapshot(format!("disk flush failed: {e}")))?;
        }
        let state = self.capture_machine_state();
        let machine_state = Zeroizing::new(bincode::serialize(&state).map_err(|e| {
            BackendError::Snapshot(format!("failed to serialize machine state: {e}"))
        })?);
        let disk_ref = self
            .config
            .disk_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        vm_storage::save_snapshot_encrypted_from_slice_with_meta(
            path,
            &self.bus.dram,
            &machine_state,
            disk_ref.as_deref(),
            current_unix_timestamp(),
            passphrase,
        )?;
        Ok(())
    }

    /// Restores full live VM state from an encrypted `ISOENC\0\0` byte slice.
    pub fn load_snapshot_encrypted_bytes(
        &mut self,
        bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<(), BackendError> {
        self.locked_state = None;
        let machine_state = Zeroizing::new(
            vm_storage::load_snapshot_encrypted_from_bytes_into_ram(
                bytes,
                &mut self.bus.dram,
                passphrase,
            )?,
        );
        if self.config.lock_ram_swap && !self.bus.is_dram_mlocked() {
            let _ = self.bus.try_lock_dram();
        }
        self.apply_machine_state_bytes(&machine_state)
    }

    /// Restores full live VM state from an encrypted `ISOENC\0\0` file.
    pub fn load_snapshot_encrypted(
        &mut self,
        path: &Path,
        passphrase: &[u8],
    ) -> Result<(), BackendError> {
        self.locked_state = None;
        let machine_state = Zeroizing::new(vm_storage::load_snapshot_encrypted_into_ram(
            path,
            &mut self.bus.dram,
            passphrase,
        )?);
        if self.config.lock_ram_swap && !self.bus.is_dram_mlocked() {
            let _ = self.bus.try_lock_dram();
        }
        self.apply_machine_state_bytes(&machine_state)
    }

    /// Exports the attached in-memory CoW disk as an AES-256-GCM encrypted `.isodisk` byte vector.
    pub fn export_isodisk_encrypted_bytes(
        &mut self,
        passphrase: &[u8],
    ) -> Result<Vec<u8>, BackendError> {
        let cow = self
            .cow_disk_handle
            .as_ref()
            .ok_or_else(|| BackendError::Config("no in-memory CoW disk attached".to_string()))?;
        let bytes = cow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .to_isodisk_bytes_encrypted(passphrase)?;
        Ok(bytes)
    }

    /// Replaces the attached in-memory CoW disk contents from an encrypted `.isodisk` image.
    pub fn import_isodisk_encrypted_bytes(
        &mut self,
        bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<(), BackendError> {
        let cow = self
            .cow_disk_handle
            .as_ref()
            .ok_or_else(|| BackendError::Config("no in-memory CoW disk attached".to_string()))?;
        let new_disk = CowDisk::from_isodisk_bytes_encrypted(bytes, passphrase)?;
        *cow.lock().unwrap_or_else(|e| e.into_inner()) = new_disk;
        Ok(())
    }

    /// Mixes host entropy into VirtIO-RNG (especially useful on `wasm32`).
    pub fn reseed_rng(&mut self, seed: u64) {
        self.virtio_rng
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .device_mut()
            .reseed(seed);
    }

    /// Returns the configured framebuffer dimensions `(width, height)`.
    pub fn framebuffer_size(&self) -> (u32, u32) {
        let fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
        (fb.width, fb.height)
    }

    /// Returns the framebuffer generation counter (incremented on every VirtIO-GPU flush).
    pub fn framebuffer_generation(&self) -> u64 {
        self.gpu_fb
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }

    /// Copies the VirtIO-GPU framebuffer into RGBA8888 bytes (`width * height * 4`).
    /// When `only_if_dirty` is `true`, returns `None` if no new frame has been flushed.
    pub fn copy_framebuffer_rgba(&mut self, only_if_dirty: bool) -> Option<(u32, u32, Vec<u8>)> {
        let mut fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
        if only_if_dirty && !fb.dirty {
            return None;
        }
        fb.dirty = false;
        let mut rgba = Vec::with_capacity(fb.pixels.len() * 4);
        for &px in &fb.pixels {
            rgba.push(((px >> 16) & 0xFF) as u8);
            rgba.push(((px >> 8) & 0xFF) as u8);
            rgba.push((px & 0xFF) as u8);
            rgba.push(0xFF);
        }
        Some((fb.width, fb.height, rgba))
    }

    /// Serializes a live `.isosnap` snapshot into an in-memory byte vector without cloning DRAM.
    pub fn save_snapshot_bytes(
        &mut self,
        timestamp_unix: u64,
    ) -> Result<(Vec<u8>, SnapshotStats), BackendError> {
        if let Some(disk) = &self.disk_handle {
            disk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .flush()
                .map_err(|e| BackendError::Snapshot(format!("disk flush failed: {e}")))?;
        }
        let state = self.capture_machine_state();
        let machine_state = bincode::serialize(&state)
            .map_err(|e| BackendError::Snapshot(format!("failed to serialize machine state: {e}")))?;
        let disk_ref = self
            .config
            .disk_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        vm_storage::save_snapshot_to_vec_from_slice_with_meta(
            &self.bus.dram,
            &machine_state,
            disk_ref.as_deref(),
            timestamp_unix,
        )
        .map_err(|e| BackendError::Snapshot(format!("failed to encode snapshot: {e}")))
    }

    /// Restores full live VM state from an in-memory `.isosnap` byte slice, updating DRAM in-place.
    pub fn load_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        self.locked_state = None;
        let machine_state =
            vm_storage::load_snapshot_from_bytes_into_ram(bytes, &mut self.bus.dram)
                .map_err(|e| BackendError::Snapshot(format!("failed to decode snapshot: {e}")))?;
        if self.config.lock_ram_swap && !self.bus.is_dram_mlocked() {
            let _ = self.bus.try_lock_dram();
        }
        self.apply_machine_state_bytes(&machine_state)
    }

    /// Exports the attached in-memory CoW disk as a binary `.isodisk` image.
    pub fn export_isodisk_bytes(&mut self) -> Result<Vec<u8>, BackendError> {
        let cow = self
            .cow_disk_handle
            .as_ref()
            .ok_or_else(|| BackendError::Config("no in-memory CoW disk attached".to_string()))?;
        let bytes = cow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .to_isodisk_bytes()?;
        Ok(bytes)
    }

    /// Replaces the attached in-memory CoW disk contents from an `.isodisk` image.
    pub fn import_isodisk_bytes(&mut self, bytes: &[u8]) -> Result<(), BackendError> {
        let cow = self
            .cow_disk_handle
            .as_ref()
            .ok_or_else(|| BackendError::Config("no in-memory CoW disk attached".to_string()))?;
        let new_disk = CowDisk::from_isodisk_bytes(bytes)?;
        *cow.lock().unwrap_or_else(|e| e.into_inner()) = new_disk;
        Ok(())
    }

    /// Returns `(virtual_size_bytes, allocated_blocks)` for the attached in-memory CoW disk.
    pub fn disk_stats(&self) -> Option<(u64, u64)> {
        let cow = self.cow_disk_handle.as_ref()?;
        let guard = cow.lock().unwrap_or_else(|e| e.into_inner());
        Some((guard.size_bytes(), guard.allocated_blocks()))
    }

    fn flush_user_net(&mut self) {
        self.user_net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reset();
    }

    fn apply_machine_state_bytes(&mut self, machine_state: &[u8]) -> Result<(), BackendError> {
        let state: MachineStateSnapshot = bincode::deserialize(machine_state).map_err(|e| {
            BackendError::Snapshot(format!("failed to deserialize machine state: {e}"))
        })?;
        self.apply_machine_state(&state)
    }

    fn apply_machine_state(&mut self, state: &MachineStateSnapshot) -> Result<(), BackendError> {
        // Guest DRAM was already updated in-place (and resized if needed) by `vm_storage`.
        self.config.ram_bytes = self.bus.dram.len() as u64;
        self.bus
            .set_boot_rom(state.boot_rom.clone())
            .map_err(BackendError::Snapshot)?;

        self.cpu.restore(&state.cpu);
        self.bus.clint.restore(&state.clint);
        self.bus.plic.restore(&state.plic);
        self.uart
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore(&state.uart);

        if let (Some(blk), Some(s)) = (&self.virtio_blk, &state.virtio_blk_mmio) {
            blk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }
        if let Some(s) = &state.virtio_net_mmio {
            self.virtio_net
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }
        if let Some(s) = &state.virtio_gpu_mmio {
            self.virtio_gpu
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }
        if let Some(g) = &state.virtio_gpu_state {
            self.virtio_gpu
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .device_mut()
                .restore(g);
        }
        if let Some(s) = &state.virtio_kbd_mmio {
            self.virtio_kbd
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }
        if let Some(s) = &state.virtio_mouse_mmio {
            self.virtio_mouse
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }
        if let Some(s) = &state.virtio_rng_mmio {
            self.virtio_rng
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .restore_state(s);
        }

        self.total_instructions = state.total_instructions;
        self.flush_user_net();
        Ok(())
    }

    /// Returns a reference to the RV64 CPU core (useful for diagnostics and tests).
    pub fn cpu(&self) -> &Cpu {
        &self.cpu
    }

    /// Returns a mutable reference to the RV64 CPU core.
    pub fn cpu_mut(&mut self) -> &mut Cpu {
        &mut self.cpu
    }

    /// Returns a reference to the physical system bus (DRAM, CLINT, PLIC, devices).
    pub fn bus(&self) -> &SystemBus {
        &self.bus
    }

    /// Returns a mutable reference to the physical system bus.
    pub fn bus_mut(&mut self) -> &mut SystemBus {
        &mut self.bus
    }

    /// Returns the guest physical address where the dynamic FDT (DTB) was loaded.
    pub fn dtb_addr(&self) -> u64 {
        self.dtb_addr
    }

    /// Returns a cloned handle to the underlying user-mode network stack.
    pub fn user_net(&self) -> Arc<Mutex<UserNet>> {
        Arc::clone(&self.user_net)
    }

    /// Captures a deterministic [`MachineStateSnapshot`] of CPU and all devices.
    pub fn capture_machine_state(&self) -> MachineStateSnapshot {
        let (virtio_gpu_mmio, virtio_gpu_state) = {
            let gpu = self.virtio_gpu.lock().unwrap_or_else(|e| e.into_inner());
            (gpu.snapshot_state(), gpu.device().snapshot())
        };

        MachineStateSnapshot {
            cpu: self.cpu.snapshot(),
            clint: self.bus.clint.snapshot(),
            plic: self.bus.plic.snapshot(),
            uart: self.uart.lock().unwrap_or_else(|e| e.into_inner()).snapshot(),
            boot_rom: self.bus.boot_rom.clone(),
            total_instructions: self.total_instructions,
            virtio_blk_mmio: self
                .virtio_blk
                .as_ref()
                .map(|d| d.lock().unwrap_or_else(|e| e.into_inner()).snapshot_state()),
            virtio_net_mmio: Some(
                self.virtio_net
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_state(),
            ),
            virtio_gpu_mmio: Some(virtio_gpu_mmio),
            virtio_gpu_state: Some(virtio_gpu_state),
            virtio_kbd_mmio: Some(
                self.virtio_kbd
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_state(),
            ),
            virtio_mouse_mmio: Some(
                self.virtio_mouse
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_state(),
            ),
            virtio_rng_mmio: Some(
                self.virtio_rng
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_state(),
            ),
        }
    }
}

impl VmBackend for Rv64Backend {
    fn ram_bytes(&self) -> u64 {
        self.bus.dram.len() as u64
    }

    fn step_batch(&mut self, max_instructions: u64) -> Result<u64, BackendError> {
        if self.is_ram_locked() {
            return Ok(0);
        }
        let executed = self.cpu.run_batch(&mut self.bus, max_instructions);
        self.total_instructions = self.total_instructions.saturating_add(executed);
        Ok(executed)
    }

    fn reset(&mut self) -> Result<(), BackendError> {
        self.locked_state = None;
        let dram_len = usize::try_from(self.config.ram_bytes).map_err(|_| {
            BackendError::Config(format!(
                "RAM size {} overflows host usize",
                self.config.ram_bytes
            ))
        })?;
        self.bus.zeroize_dram();
        if self.bus.dram.len() != dram_len {
            self.bus.unlock_dram();
            self.bus.dram = vec![0u8; dram_len];
            if self.config.lock_ram_swap {
                let _ = self.bus.try_lock_dram();
            }
        }

        self.cpu.reset(memmap::BOOT_ROM_BASE);
        self.bus.clint.reset();
        self.bus.plic.reset();

        // Reset UART registers and clear RX/TX FIFOs.
        let clean_uart = Uart16550::new().snapshot();
        self.uart
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .restore(&clean_uart);

        // Reset all VirtIO-MMIO transports & devices by writing 0 to Status register.
        if let Some(blk) = &self.virtio_blk {
            blk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .write(REG_STATUS, 4, 0);
        }
        self.virtio_net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(REG_STATUS, 4, 0);
        self.flush_user_net();
        self.virtio_gpu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(REG_STATUS, 4, 0);
        {
            let mut fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
            *fb = GpuFramebufferState::new(self.config.display_width, self.config.display_height);
        }
        self.virtio_kbd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(REG_STATUS, 4, 0);
        self.virtio_mouse
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(REG_STATUS, 4, 0);
        self.virtio_rng
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write(REG_STATUS, 4, 0);

        let disk_attached = self.virtio_blk.is_some();
        self.dtb_addr = load_images_and_fdt(
            &mut self.bus,
            &self.config,
            self.raw_program.as_deref(),
            self.in_memory_images.as_ref(),
            disk_attached,
        )?;
        self.total_instructions = 0;
        Ok(())
    }

    fn save_snapshot(&mut self, path: &Path) -> Result<(), BackendError> {
        if self.is_ram_locked() {
            return Err(BackendError::Snapshot(
                "cannot save snapshot while VM RAM is locked".to_string(),
            ));
        }
        // Ensure any dirty disk writes are flushed before taking a consistent snapshot.
        if let Some(disk) = &self.disk_handle {
            disk.lock()
                .unwrap_or_else(|e| e.into_inner())
                .flush()
                .map_err(|e| BackendError::Snapshot(format!("disk flush failed: {e}")))?;
        }

        let state = self.capture_machine_state();
        let machine_state = bincode::serialize(&state)
            .map_err(|e| BackendError::Snapshot(format!("failed to serialize machine state: {e}")))?;

        let disk_ref = self
            .config
            .disk_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());

        vm_storage::save_snapshot_from_slice_with_meta(
            path,
            &self.bus.dram,
            &machine_state,
            disk_ref.as_deref(),
            current_unix_timestamp(),
        )
        .map_err(|e| BackendError::Snapshot(format!("failed to write snapshot: {e}")))?;
        Ok(())
    }

    fn load_snapshot(&mut self, path: &Path) -> Result<(), BackendError> {
        self.locked_state = None;
        let machine_state = vm_storage::load_snapshot_into_ram(path, &mut self.bus.dram)
            .map_err(|e| BackendError::Snapshot(format!("failed to read snapshot: {e}")))?;
        if self.config.lock_ram_swap && !self.bus.is_dram_mlocked() {
            let _ = self.bus.try_lock_dram();
        }
        self.apply_machine_state_bytes(&machine_state)
    }

    fn set_network_enabled(&mut self, enabled: bool) {
        self.user_net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_enabled(enabled);
    }

    fn is_network_enabled(&self) -> bool {
        self.user_net
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_enabled()
    }

    fn push_serial_input(&mut self, data: &[u8]) {
        if self.is_ram_locked() {
            return;
        }
        self.uart_shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_rx(data);
    }

    fn drain_serial_output(&mut self) -> Vec<u8> {
        if self.is_ram_locked() {
            return Vec::new();
        }
        self.uart_shared
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain_tx()
    }

    fn latest_framebuffer(&mut self) -> Option<(u32, u32, Vec<u32>)> {
        let mut fb = self.gpu_fb.lock().unwrap_or_else(|e| e.into_inner());
        if fb.dirty {
            fb.dirty = false;
            Some((fb.width, fb.height, fb.pixels.clone()))
        } else {
            None
        }
    }

    fn push_key_event(&mut self, linux_code: u16, pressed: bool) {
        if self.is_ram_locked() {
            return;
        }
        self.kbd_handle.push_key(linux_code, pressed);
    }

    fn push_mouse_abs(&mut self, x: u32, y: u32, max_x: u32, max_y: u32) {
        if self.is_ram_locked() {
            return;
        }
        self.mouse_handle.push_mouse_abs(x, y, max_x, max_y);
    }

    fn push_mouse_button(&mut self, linux_btn_code: u16, pressed: bool) {
        if self.is_ram_locked() {
            return;
        }
        self.mouse_handle.push_mouse_button(linux_btn_code, pressed);
    }

    fn total_instructions(&self) -> u64 {
        self.total_instructions
    }

    fn cpu_mode(&self) -> CpuMode {
        self.cpu.mode
    }

    fn set_cpu_mode(&mut self, mode: CpuMode) {
        self.config.cpu_mode = mode;
        self.cpu.set_mode(mode);
    }
}

/// Opens a `.isodisk` CoW image when the magic header matches, or falls back to a raw flat image.
///
/// When `ephemeral` is `true`, the backing disk is opened read-only and wrapped in a RAM-only CoW
/// overlay so no writes ever touch the host filesystem.
fn open_disk(
    path: &Path,
    passphrase: Option<&[u8]>,
    ephemeral: bool,
) -> Result<Box<dyn BlockDevice>, BackendError> {
    let mut file = std::fs::File::open(path)?;
    let mut magic = [0u8; 8];
    let is_isodisk = file.read_exact(&mut magic).is_ok() && magic == ISODISK_MAGIC;
    drop(file);

    if is_isodisk {
        let cow = CowDisk::open_with_passphrase(path, passphrase, ephemeral)?;
        if ephemeral {
            Ok(Box::new(CowDisk::ephemeral_overlay(cow)))
        } else {
            Ok(Box::new(cow))
        }
    } else if ephemeral {
        let raw = RawDisk::open_readonly(path)?;
        Ok(Box::new(EphemeralRawOverlay::new(raw)))
    } else {
        let raw = RawDisk::open(path)?;
        Ok(Box::new(raw))
    }
}

/// Loads firmware, kernel, initrd (or raw program), generates dynamic FDT, and installs Boot ROM.
fn load_images_and_fdt(
    bus: &mut SystemBus,
    config: &Rv64Config,
    raw_program: Option<&[u8]>,
    in_memory_images: Option<&InMemoryImages>,
    disk_attached: bool,
) -> Result<u64, BackendError> {
    let ram_bytes = bus.dram.len() as u64;
    let mut low_water: u64 = 0;

    let has_firmware = in_memory_images
        .and_then(|m| m.firmware.as_ref())
        .is_some()
        || config.firmware_path.is_some();
    let has_kernel = in_memory_images
        .and_then(|m| m.kernel.as_ref())
        .is_some()
        || config.kernel_path.is_some();

    if let Some(prog) = raw_program {
        if (prog.len() as u64) > ram_bytes {
            return Err(BackendError::Config(format!(
                "raw program ({} bytes) exceeds RAM size ({ram_bytes} bytes)",
                prog.len()
            )));
        }
        bus.load_dram_bytes(0, prog).map_err(BackendError::Config)?;
        low_water = low_water.max(prog.len() as u64);
    } else {
        if let Some(fw) = in_memory_images.and_then(|m| m.firmware.as_deref()) {
            if has_kernel && (fw.len() as u64) > memmap::KERNEL_OFFSET {
                return Err(BackendError::Config(format!(
                    "in-memory firmware ({} bytes) exceeds kernel load offset {:#x}",
                    fw.len(),
                    memmap::KERNEL_OFFSET
                )));
            }
            bus.load_dram_bytes(0, fw).map_err(BackendError::Config)?;
            low_water = low_water.max(fw.len() as u64);
        } else if let Some(fw_path) = &config.firmware_path {
            let fw = std::fs::read(fw_path)?;
            if has_kernel && (fw.len() as u64) > memmap::KERNEL_OFFSET {
                return Err(BackendError::Config(format!(
                    "firmware {} ({} bytes) exceeds kernel load offset {:#x}",
                    fw_path.display(),
                    fw.len(),
                    memmap::KERNEL_OFFSET
                )));
            }
            bus.load_dram_bytes(0, &fw).map_err(BackendError::Config)?;
            low_water = low_water.max(fw.len() as u64);
        }

        if let Some(kernel) = in_memory_images.and_then(|m| m.kernel.as_deref()) {
            let kernel_offset = if has_firmware {
                memmap::KERNEL_OFFSET
            } else {
                0
            };
            let kernel_end = kernel_offset
                .checked_add(kernel.len() as u64)
                .ok_or_else(|| BackendError::Config("kernel size overflow".to_string()))?;
            if kernel_end > ram_bytes {
                return Err(BackendError::Config(format!(
                    "in-memory kernel ({} bytes at +{:#x}) does not fit in {} bytes of RAM",
                    kernel.len(),
                    kernel_offset,
                    ram_bytes
                )));
            }
            bus.load_dram_bytes(kernel_offset, kernel)
                .map_err(BackendError::Config)?;
            low_water = low_water.max(kernel_end);
        } else if let Some(kernel_path) = &config.kernel_path {
            let kernel = std::fs::read(kernel_path)?;
            let kernel_offset = if has_firmware {
                memmap::KERNEL_OFFSET
            } else {
                0
            };
            let kernel_end = kernel_offset
                .checked_add(kernel.len() as u64)
                .ok_or_else(|| BackendError::Config("kernel size overflow".to_string()))?;
            if kernel_end > ram_bytes {
                return Err(BackendError::Config(format!(
                    "kernel {} ({} bytes at +{:#x}) does not fit in {} bytes of RAM",
                    kernel_path.display(),
                    kernel.len(),
                    kernel_offset,
                    ram_bytes
                )));
            }
            bus.load_dram_bytes(kernel_offset, &kernel)
                .map_err(BackendError::Config)?;
            low_water = low_water.max(kernel_end);
        }
    }

    // Reserve top of DRAM for DTB (and initrd just below the DTB region).
    let (dtb_offset, initrd_ceiling) = if ram_bytes >= 512 * 1024 {
        (
            (ram_bytes - 128 * 1024) & !0xFFF,
            (ram_bytes - 256 * 1024) & !0xFFF,
        )
    } else if ram_bytes >= 32 * 1024 {
        let dtb_off = (ram_bytes - 16 * 1024) & !0xFFF;
        (dtb_off, dtb_off)
    } else {
        return Err(BackendError::Config(format!(
            "RAM size {ram_bytes} bytes is below minimum 32 KiB"
        )));
    };

    let mut initrd_start = None;
    let mut initrd_end = None;

    let initrd_buf: Option<std::borrow::Cow<'_, [u8]>> =
        if let Some(bytes) = in_memory_images.and_then(|m| m.initrd.as_deref()) {
            Some(std::borrow::Cow::Borrowed(bytes))
        } else if let Some(initrd_path) = &config.initrd_path {
            Some(std::borrow::Cow::Owned(std::fs::read(initrd_path)?))
        } else {
            None
        };

    if let Some(initrd) = initrd_buf {
        let aligned_len = ((initrd.len() as u64).saturating_add(4095)) & !4095;
        if aligned_len > initrd_ceiling {
            return Err(BackendError::Config(format!(
                "initrd ({} bytes) does not fit in {} bytes of RAM",
                initrd.len(),
                ram_bytes
            )));
        }
        let initrd_offset = (initrd_ceiling - aligned_len) & !0xFFF;
        if initrd_offset < low_water {
            return Err(BackendError::Config(format!(
                "initrd ({} bytes at +{:#x}) overlaps loaded firmware/kernel (end +{:#x}) in {} bytes of RAM",
                initrd.len(),
                initrd_offset,
                low_water,
                ram_bytes
            )));
        }
        bus.load_dram_bytes(initrd_offset, &initrd)
            .map_err(BackendError::Config)?;
        let start = memmap::DRAM_BASE + initrd_offset;
        initrd_start = Some(start);
        initrd_end = Some(start + initrd.len() as u64);
    }

    let bootargs = if !config.bootargs.is_empty() {
        config.bootargs.clone()
    } else if initrd_start.is_some() {
        "console=ttyS0 earlycon=sbi rw root=/dev/ram0 rdinit=/init".to_string()
    } else if disk_attached {
        "console=ttyS0 earlycon=sbi rw root=/dev/vda".to_string()
    } else {
        "console=ttyS0 earlycon=sbi rw".to_string()
    };

    let fdt_cfg = FdtConfig {
        ram_base: memmap::DRAM_BASE,
        ram_size: ram_bytes,
        bootargs,
        initrd_start,
        initrd_end,
        enable_virtio_blk: disk_attached,
        enable_virtio_net: true,
        enable_virtio_gpu: true,
        enable_virtio_input: true,
        enable_virtio_rng: true,
    };
    let dtb = build_fdt(&fdt_cfg);

    if dtb_offset < low_water {
        return Err(BackendError::Config(format!(
            "DTB at +{dtb_offset:#x} overlaps firmware/kernel ending at +{low_water:#x}"
        )));
    }
    if dtb_offset.saturating_add(dtb.len() as u64) > ram_bytes {
        return Err(BackendError::Config(format!(
            "DTB ({} bytes) does not fit at +{dtb_offset:#x} in {ram_bytes} bytes of RAM",
            dtb.len()
        )));
    }

    bus.load_dram_bytes(dtb_offset, &dtb)
        .map_err(BackendError::Config)?;

    let dtb_addr = memmap::DRAM_BASE + dtb_offset;
    let boot_rom = build_boot_rom(memmap::DRAM_BASE, dtb_addr);
    bus.set_boot_rom(boot_rom).map_err(BackendError::Config)?;

    Ok(dtb_addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_path(prefix: &str, ext: &str) -> PathBuf {
        let id = TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "isovm_backend_test_{}_{}_{}.{}",
            prefix,
            std::process::id(),
            id,
            ext
        ))
    }

    // --- Minimal RV64I machine-code encoders for end-to-end backend tests ---

    fn enc_lui(rd: u8, imm20: u32) -> u32 {
        (imm20 << 12) | ((rd as u32) << 7) | 0x37
    }

    fn enc_auipc(rd: u8, imm20: u32) -> u32 {
        (imm20 << 12) | ((rd as u32) << 7) | 0x17
    }

    fn enc_addi(rd: u8, rs1: u8, imm12: i32) -> u32 {
        (((imm12 as u32) & 0xFFF) << 20)
            | ((rs1 as u32) << 15)
            | ((rd as u32) << 7)
            | 0x13
    }

    fn enc_add(rd: u8, rs1: u8, rs2: u8) -> u32 {
        ((rs2 as u32) << 20) | ((rs1 as u32) << 15) | ((rd as u32) << 7) | 0x33
    }

    fn enc_load(funct3: u32, rd: u8, rs1: u8, imm12: i32) -> u32 {
        (((imm12 as u32) & 0xFFF) << 20)
            | ((rs1 as u32) << 15)
            | (funct3 << 12)
            | ((rd as u32) << 7)
            | 0x03
    }

    fn enc_lbu(rd: u8, rs1: u8, imm12: i32) -> u32 {
        enc_load(4, rd, rs1, imm12)
    }

    fn enc_lhu(rd: u8, rs1: u8, imm12: i32) -> u32 {
        enc_load(5, rd, rs1, imm12)
    }

    fn enc_ld(rd: u8, rs1: u8, imm12: i32) -> u32 {
        enc_load(3, rd, rs1, imm12)
    }

    fn enc_store(funct3: u32, rs1: u8, rs2: u8, imm12: i32) -> u32 {
        let u = (imm12 as u32) & 0xFFF;
        ((u >> 5) << 25)
            | ((rs2 as u32) << 20)
            | ((rs1 as u32) << 15)
            | (funct3 << 12)
            | ((u & 0x1F) << 7)
            | 0x23
    }

    fn enc_sb(rs1: u8, rs2: u8, imm12: i32) -> u32 {
        enc_store(0, rs1, rs2, imm12)
    }

    fn enc_sh(rs1: u8, rs2: u8, imm12: i32) -> u32 {
        enc_store(1, rs1, rs2, imm12)
    }

    fn enc_sw(rs1: u8, rs2: u8, imm12: i32) -> u32 {
        enc_store(2, rs1, rs2, imm12)
    }

    fn enc_sd(rs1: u8, rs2: u8, imm12: i32) -> u32 {
        enc_store(3, rs1, rs2, imm12)
    }

    fn enc_beq(rs1: u8, rs2: u8, offset: i32) -> u32 {
        let u = offset as u32;
        let b12 = (u >> 12) & 1;
        let b11 = (u >> 11) & 1;
        let b10_5 = (u >> 5) & 0x3F;
        let b4_1 = (u >> 1) & 0xF;
        (b12 << 31)
            | (b10_5 << 25)
            | ((rs2 as u32) << 20)
            | ((rs1 as u32) << 15)
            | (b4_1 << 8)
            | (b11 << 7)
            | 0x63
    }

    fn enc_jal(rd: u8, offset: i32) -> u32 {
        let u = offset as u32;
        let b20 = (u >> 20) & 1;
        let b10_1 = (u >> 1) & 0x3FF;
        let b11 = (u >> 11) & 1;
        let b19_12 = (u >> 12) & 0xFF;
        (b20 << 31)
            | (b10_1 << 21)
            | (b11 << 20)
            | (b19_12 << 12)
            | ((rd as u32) << 7)
            | 0x6F
    }

    /// Builds an RV64 program loaded at `0x8000_0000` that:
    /// 1. Prints `"Hello IsoVM!\n"` over UART 16550 (`0x1000_0000`),
    /// 2. Initializes VirtIO-RNG (`0x1000_6000`) and requests 32 bytes of host entropy at `0x8000_2000`,
    /// 3. Loads the first 8 random bytes into `x9`,
    /// 4. Loops incrementing `x11` and writing it to `0x8000_3000`.
    fn build_uart_rng_counter_program() -> Vec<u8> {
        let mut insns: Vec<u32> = Vec::new();

        // x20 = 0x8000_0000 (current PC via AUIPC, avoiding RV64 LUI sign-extension)
        insns.push(enc_auipc(20, 0));
        // x5 = 0x1000_0000 (UART0_BASE)
        insns.push(enc_lui(5, 0x10000));
        // x7 = 0x1000_6000 (VIRTIO_RNG_BASE)
        insns.push(enc_lui(7, 0x10006));
        // x6 = 0x8000_0400 (message string)
        insns.push(enc_addi(6, 20, 0x400));

        // x21 = 0x8000_1000 (desc), x22 = 0x8000_1100 (avail), x23 = 0x8000_1200 (used)
        insns.push(enc_lui(21, 1));
        insns.push(enc_add(21, 20, 21));
        insns.push(enc_addi(22, 21, 0x100));
        insns.push(enc_addi(23, 21, 0x200));

        // x24 = 0x8000_2000 (RNG output buffer), x25 = 0x8000_3000 (counter address)
        insns.push(enc_lui(24, 2));
        insns.push(enc_add(24, 20, 24));
        insns.push(enc_lui(25, 3));
        insns.push(enc_add(25, 20, 25));

        // --- Print loop: write NUL-terminated string at x6 to UART THR ---
        insns.push(enc_lbu(8, 6, 0)); // +0
        insns.push(enc_beq(8, 0, 16)); // +4 -> skip to +20
        insns.push(enc_sb(5, 8, 0)); // +8
        insns.push(enc_addi(6, 6, 1)); // +12
        insns.push(enc_jal(0, -16)); // +16 -> back to +0

        // --- Initialize VirtIO-RNG (0x1000_6000) ---
        insns.push(enc_sw(7, 0, 0x070)); // STATUS = 0 (reset)
        insns.push(enc_addi(8, 0, 11)); // ACK | DRIVER | FEATURES_OK
        insns.push(enc_sw(7, 8, 0x070));
        insns.push(enc_addi(8, 0, 1)); // VIRTIO_F_VERSION_1 (bit 32 -> sel 1, val 1)
        insns.push(enc_sw(7, 8, 0x024)); // DRIVER_FEATURES_SEL = 1
        insns.push(enc_sw(7, 8, 0x020)); // DRIVER_FEATURES = 1
        insns.push(enc_sw(7, 0, 0x030)); // QUEUE_SEL = 0
        insns.push(enc_addi(8, 0, 16));
        insns.push(enc_sw(7, 8, 0x038)); // QUEUE_NUM = 16
        insns.push(enc_sw(7, 21, 0x080)); // DESC_LOW
        insns.push(enc_sw(7, 0, 0x084)); // DESC_HIGH
        insns.push(enc_sw(7, 22, 0x090)); // DRIVER_LOW
        insns.push(enc_sw(7, 0, 0x094)); // DRIVER_HIGH
        insns.push(enc_sw(7, 23, 0x0a0)); // DEVICE_LOW
        insns.push(enc_sw(7, 0, 0x0a4)); // DEVICE_HIGH
        insns.push(enc_addi(8, 0, 1));
        insns.push(enc_sw(7, 8, 0x044)); // QUEUE_READY = 1
        insns.push(enc_addi(8, 0, 15)); // ACK | DRIVER | DRIVER_OK | FEATURES_OK
        insns.push(enc_sw(7, 8, 0x070)); // STATUS = 15

        // Descriptor 0: writable 32-byte buffer at 0x8000_2000
        insns.push(enc_sd(21, 24, 0)); // desc[0].addr = 0x8000_2000
        insns.push(enc_addi(8, 0, 32));
        insns.push(enc_sw(21, 8, 8)); // desc[0].len = 32
        insns.push(enc_addi(8, 0, 2)); // VRING_DESC_F_WRITE
        insns.push(enc_sh(21, 8, 12)); // desc[0].flags = 2
        insns.push(enc_sh(21, 0, 14)); // desc[0].next = 0

        // Avail ring: ring[0] = 0, idx = 1
        insns.push(enc_sh(22, 0, 4));
        insns.push(enc_addi(8, 0, 1));
        insns.push(enc_sh(22, 8, 2));

        // Notify queue 0
        insns.push(enc_sw(7, 0, 0x050));

        // Spin until VirtIO-RNG completes DMA and bumps used.idx
        insns.push(enc_lhu(8, 23, 2)); // +0
        insns.push(enc_beq(8, 0, -4)); // +4 -> back to +0 while used.idx == 0

        // Load first 64-bit random word into x9, then enter deterministic counter loop
        insns.push(enc_ld(9, 24, 0));
        insns.push(enc_addi(11, 0, 0));
        insns.push(enc_addi(11, 11, 1)); // +0
        insns.push(enc_sd(25, 11, 0)); // +4
        insns.push(enc_jal(0, -8)); // +8 -> back to +0

        let mut image = vec![0u8; 0x500];
        for (i, word) in insns.iter().enumerate() {
            image[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let msg = b"Hello IsoVM!\n\0";
        image[0x400..0x400 + msg.len()].copy_from_slice(msg);
        image
    }

    #[test]
    fn rv64_end_to_end_uart_rng_and_deterministic_snapshot() {
        let program = build_uart_rng_counter_program();
        let mut backend =
            Rv64Backend::from_raw_program(256 * 1024, &program, CpuMode::Interpreter).unwrap();

        // Execute enough instructions to run Boot ROM, print banner, complete VirtIO-RNG DMA,
        // and advance the counter loop.
        let executed = backend.step_batch(2_000).unwrap();
        assert_eq!(executed, 2_000);
        assert_eq!(backend.total_instructions(), 2_000);

        // 1. Verify UART output.
        let serial = backend.drain_serial_output();
        assert_eq!(serial, b"Hello IsoVM!\n");

        // 2. Verify VirtIO-RNG filled the 32-byte guest buffer and CPU loaded the first u64 into x9.
        let rng_bytes = backend.bus().dram[0x2000..0x2020].to_vec();
        assert!(
            rng_bytes.iter().any(|&b| b != 0),
            "expected non-zero entropy from VirtIO-RNG"
        );
        let expected_x9 = u64::from_le_bytes(rng_bytes[0..8].try_into().unwrap());
        assert_eq!(backend.cpu().x[9], expected_x9);
        assert!(backend.cpu().x[11] > 0, "counter loop should be running");

        // 3. Save live .isosnap snapshot.
        let snap_path = temp_test_path("e2e_snap", "isosnap");
        backend.save_snapshot(&snap_path).unwrap();

        let pc_at_snap = backend.cpu().pc;
        let x11_at_snap = backend.cpu().x[11];
        let insns_at_snap = backend.total_instructions();

        // 4. Advance 900 instructions to obtain reference deterministic post-snapshot state.
        backend.step_batch(900).unwrap();
        let expected_pc_after = backend.cpu().pc;
        let expected_x11_after = backend.cpu().x[11];
        let expected_dram_counter =
            u64::from_le_bytes(backend.bus().dram[0x3000..0x3008].try_into().unwrap());
        assert!(expected_x11_after > x11_at_snap);

        // 5. Mutate DRAM and diverge execution further.
        backend.bus_mut().dram[0x2000..0x2020].fill(0xAA);
        backend.bus_mut().dram[0x3000..0x3008].fill(0xFF);
        backend.step_batch(450).unwrap();
        assert_ne!(backend.cpu().x[11], expected_x11_after);

        // 6. Restore live snapshot and verify exact state restoration.
        backend.load_snapshot(&snap_path).unwrap();
        assert_eq!(backend.cpu().pc, pc_at_snap);
        assert_eq!(backend.cpu().x[11], x11_at_snap);
        assert_eq!(backend.cpu().x[9], expected_x9);
        assert_eq!(backend.total_instructions(), insns_at_snap);
        assert_eq!(&backend.bus().dram[0x2000..0x2020], rng_bytes.as_slice());

        // 7. Resume 900 instructions and verify exact bit-for-bit determinism.
        backend.step_batch(900).unwrap();
        assert_eq!(backend.cpu().pc, expected_pc_after);
        assert_eq!(backend.cpu().x[11], expected_x11_after);
        let actual_dram_counter =
            u64::from_le_bytes(backend.bus().dram[0x3000..0x3008].try_into().unwrap());
        assert_eq!(actual_dram_counter, expected_dram_counter);

        let _ = std::fs::remove_file(&snap_path);
    }

    #[test]
    fn snapshot_restore_auto_adapts_ram_size_and_controls_work() {
        let program = build_uart_rng_counter_program();
        let mut small_vm =
            Rv64Backend::from_raw_program(128 * 1024, &program, CpuMode::Interpreter).unwrap();
        assert_eq!(small_vm.ram_bytes(), 128 * 1024);

        // Air-gap toggle and CPU mode switching.
        assert!(!small_vm.is_network_enabled());
        small_vm.set_network_enabled(true);
        assert!(small_vm.is_network_enabled());
        small_vm.set_cpu_mode(CpuMode::BlockCache);
        assert_eq!(small_vm.cpu_mode(), CpuMode::BlockCache);

        small_vm.step_batch(1_000).unwrap();
        let snap_path = temp_test_path("ram_adapt", "isosnap");
        small_vm.save_snapshot(&snap_path).unwrap();

        // Load 128 KiB snapshot into a 256 KiB backend -> RAM size must auto-adapt to 128 KiB.
        let mut big_vm =
            Rv64Backend::from_raw_program(256 * 1024, &program, CpuMode::Interpreter).unwrap();
        assert_eq!(big_vm.ram_bytes(), 256 * 1024);
        big_vm.load_snapshot(&snap_path).unwrap();
        assert_eq!(big_vm.ram_bytes(), 128 * 1024);
        assert_eq!(big_vm.cpu().pc, small_vm.cpu().pc);
        assert_eq!(big_vm.cpu().x[11], small_vm.cpu().x[11]);

        let _ = std::fs::remove_file(&snap_path);
    }

    #[test]
    fn rv64_backend_reset_replays_clean_boot() {
        let program = build_uart_rng_counter_program();
        let mut backend =
            Rv64Backend::from_raw_program(128 * 1024, &program, CpuMode::Interpreter).unwrap();

        backend.step_batch(1_500).unwrap();
        assert_eq!(backend.drain_serial_output(), b"Hello IsoVM!\n");

        backend.reset().unwrap();
        assert_eq!(backend.total_instructions(), 0);
        assert_eq!(backend.cpu().pc, memmap::BOOT_ROM_BASE);

        backend.step_batch(1_500).unwrap();
        assert_eq!(backend.drain_serial_output(), b"Hello IsoVM!\n");
    }

    /// Minimal Ethernet ARP request frame from guest (`10.0.2.15`) asking for gateway (`10.0.2.2`),
    /// which causes `UserNet::send_frame()` to enqueue an ARP reply in its RX queue.
    fn build_guest_arp_request() -> Vec<u8> {
        let mut frame = vec![0u8; 42];
        // Ethernet dst = broadcast
        frame[0..6].copy_from_slice(&[0xff; 6]);
        // Ethernet src = guest MAC
        frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        // EtherType = ARP (0x0806)
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        // HTYPE=1 (Ethernet), PTYPE=0x0800 (IPv4), HLEN=6, PLEN=4, OPER=1 (Request)
        frame[14..16].copy_from_slice(&1u16.to_be_bytes());
        frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[18] = 6;
        frame[19] = 4;
        frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        // SHA = guest MAC, SPA = 10.0.2.15
        frame[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        frame[28..32].copy_from_slice(&[10, 0, 2, 15]);
        // THA = 0, TPA = 10.0.2.2 (gateway)
        frame[38..42].copy_from_slice(&[10, 0, 2, 2]);
        frame
    }

    #[test]
    fn rv64_reset_and_snapshot_restore_flush_user_net_state() {
        let program = build_uart_rng_counter_program();
        let mut backend =
            Rv64Backend::from_raw_program(128 * 1024, &program, CpuMode::Interpreter).unwrap();

        backend.set_network_enabled(true);
        assert!(backend.is_network_enabled());

        // Inject an ARP request so `UserNet` queues an ARP reply in its RX queue.
        let arp = build_guest_arp_request();
        backend.user_net().lock().unwrap().send_frame(&arp);

        // `reset()` must flush queued RX frames while preserving the enabled flag.
        backend.reset().unwrap();
        assert!(backend.is_network_enabled());
        assert!(
            backend.user_net().lock().unwrap().recv_frame().is_none(),
            "reset() must flush stale UserNet RX frames"
        );

        // Save snapshot, then queue a stale ARP reply, then restore snapshot.
        let snap_path = temp_test_path("net_flush", "isosnap");
        backend.save_snapshot(&snap_path).unwrap();
        backend.user_net().lock().unwrap().send_frame(&arp);
        backend.load_snapshot(&snap_path).unwrap();

        assert!(backend.is_network_enabled());
        assert!(
            backend.user_net().lock().unwrap().recv_frame().is_none(),
            "load_snapshot() must flush stale UserNet RX frames"
        );

        let _ = std::fs::remove_file(&snap_path);
    }

    #[test]
    fn rv64_snapshot_restore_reuses_dram_buffer_in_place() {
        let program = build_uart_rng_counter_program();
        let mut backend =
            Rv64Backend::from_raw_program(256 * 1024, &program, CpuMode::Interpreter).unwrap();
        backend.step_batch(1_200).unwrap();

        let snap_path = temp_test_path("inplace_reuse", "isosnap");
        backend.save_snapshot(&snap_path).unwrap();
        let (snap_bytes, _) = backend.save_snapshot_bytes(1_700_000_000).unwrap();

        let dram_ptr_before = backend.bus().dram.as_ptr();
        let dram_cap_before = backend.bus().dram.capacity();
        backend.step_batch(500).unwrap();

        // Restoring a same-size snapshot from file must reuse the existing DRAM buffer in-place.
        backend.load_snapshot(&snap_path).unwrap();
        assert_eq!(backend.bus().dram.as_ptr(), dram_ptr_before);
        assert_eq!(backend.bus().dram.capacity(), dram_cap_before);

        // Restoring a same-size snapshot from bytes must also reuse the DRAM buffer in-place.
        backend.step_batch(500).unwrap();
        backend.load_snapshot_bytes(&snap_bytes).unwrap();
        assert_eq!(backend.bus().dram.as_ptr(), dram_ptr_before);
        assert_eq!(backend.bus().dram.capacity(), dram_cap_before);

        let _ = std::fs::remove_file(&snap_path);
    }

    #[test]
    fn rv64_backend_rejects_out_of_range_display_dimensions() {
        for (w, h) in [
            (0, 480),
            (640, 0),
            (MAX_DISPLAY_DIM + 1, 480),
            (640, MAX_DISPLAY_DIM + 1),
            (100_000, 100_000),
        ] {
            let cfg = Rv64Config {
                ram_bytes: 128 * 1024,
                display_width: w,
                display_height: h,
                ..Rv64Config::default()
            };
            let err = Rv64Backend::new(cfg)
                .err()
                .expect("out-of-range display dimensions should fail");
            assert!(
                matches!(err, BackendError::Config(_)),
                "unexpected error for {w}x{h}: {err}"
            );
        }

        // Exact upper bound (8192x1) is permitted.
        let ok_cfg = Rv64Config {
            ram_bytes: 128 * 1024,
            display_width: MAX_DISPLAY_DIM,
            display_height: 1,
            ..Rv64Config::default()
        };
        assert!(Rv64Backend::new(ok_cfg).is_ok());
    }

    #[test]
    fn rv64_lock_ram_zeroizes_memory_and_unlock_resumes_seamlessly() {
        let program = build_uart_rng_counter_program();
        let mut backend =
            Rv64Backend::from_raw_program(256 * 1024, &program, CpuMode::Interpreter).unwrap();

        backend.step_batch(1_500).unwrap();
        assert_eq!(backend.drain_serial_output(), b"Hello IsoVM!\n");
        let pc_before = backend.cpu().pc;
        let x9_before = backend.cpu().x[9];
        let x11_before = backend.cpu().x[11];
        assert!(x11_before > 0);
        assert!(backend.bus().dram.iter().any(|&b| b != 0));

        // Lock RAM with passphrase.
        backend.lock_ram(b"session-lock-pass").unwrap();
        assert!(backend.is_ram_locked());

        // DRAM and CPU registers must be completely zeroed while locked.
        assert!(
            backend.bus().dram.iter().all(|&b| b == 0),
            "guest DRAM must be zeroized while locked"
        );
        assert!(backend.cpu().x.iter().all(|&r| r == 0));
        assert!(backend.cpu().f.iter().all(|&r| r == 0));
        assert_eq!(backend.cpu().pc, 0);

        // step_batch does not execute instructions while locked.
        assert_eq!(backend.step_batch(500).unwrap(), 0);

        // Wrong passphrase fails and keeps VM locked with zeroed DRAM.
        assert!(matches!(
            backend.unlock_ram(b"wrong-passphrase"),
            Err(BackendError::Storage(StorageError::AuthenticationFailed))
        ));
        assert!(backend.is_ram_locked());
        assert!(backend.bus().dram.iter().all(|&b| b == 0));

        // Correct passphrase restores full VM state and resumes execution.
        backend.unlock_ram(b"session-lock-pass").unwrap();
        assert!(!backend.is_ram_locked());
        assert_eq!(backend.cpu().pc, pc_before);
        assert_eq!(backend.cpu().x[9], x9_before);
        assert_eq!(backend.cpu().x[11], x11_before);

        let ran = backend.step_batch(600).unwrap();
        assert_eq!(ran, 600);
        assert!(backend.cpu().x[11] > x11_before);
    }

    #[test]
    fn rv64_ephemeral_mode_preserves_backing_isodisk() {
        let disk_path = temp_test_path("ephem_rv64", "isodisk");
        {
            let mut d = CowDisk::create(&disk_path, 4 * BLOCK_SIZE as u64).unwrap();
            d.write_at(0, b"BASE_DISK_DATA").unwrap();
            d.flush().unwrap();
        }
        let raw_before = std::fs::read(&disk_path).unwrap();

        let cfg = Rv64Config {
            ram_bytes: 128 * 1024,
            disk_path: Some(disk_path.clone()),
            ephemeral: true,
            ..Rv64Config::default()
        };
        let backend = Rv64Backend::new(cfg).unwrap();
        assert!(backend.is_ephemeral());
        // Write through the backend's disk handle (simulating VirtIO-BLK guest write).
        {
            let handle = backend.disk_handle.as_ref().unwrap();
            let mut guard = handle.lock().unwrap();
            guard.write_at(0, b"EPHEMERAL_DIRTY").unwrap();
            guard.flush().unwrap();
            let mut readback = [0u8; 15];
            guard.read_at(0, &mut readback).unwrap();
            assert_eq!(&readback, b"EPHEMERAL_DIRTY");
        }
        drop(backend);

        // Backing disk file on host must be completely unchanged.
        let raw_after = std::fs::read(&disk_path).unwrap();
        assert_eq!(raw_before, raw_after);
        let _ = std::fs::remove_file(&disk_path);
    }
}
