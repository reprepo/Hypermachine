//! Standalone WebAssembly (C-ABI, zero-import) build of IsoVM RV64GC.
//!
//! Runs identically inside:
//! - Any modern web browser via `WebAssembly.instantiate()` (single-file `isovm.html`), and
//! - Python via `wasmtime` (`isovm.py --headless` / `--tk`).

use std::alloc::{alloc, dealloc, Layout};
use std::cell::RefCell;

use rv64_core::CpuMode;
use vm_backend::{InMemoryImages, Rv64Backend, Rv64Config, VmBackend};
use vm_net::NetConfig;
use vm_storage::CowDisk;

struct WasmVmState {
    backend: Option<Rv64Backend>,
    staged_firmware: Option<Vec<u8>>,
    staged_kernel: Option<Vec<u8>>,
    staged_initrd: Option<Vec<u8>>,
    staged_disk: Option<CowDisk>,
    serial_buf: Vec<u8>,
    fb_rgba_buf: Vec<u8>,
    snapshot_buf: Vec<u8>,
    disk_buf: Vec<u8>,
    last_error: Vec<u8>,
}

impl WasmVmState {
    const fn new() -> Self {
        Self {
            backend: None,
            staged_firmware: None,
            staged_kernel: None,
            staged_initrd: None,
            staged_disk: None,
            serial_buf: Vec::new(),
            fb_rgba_buf: Vec::new(),
            snapshot_buf: Vec::new(),
            disk_buf: Vec::new(),
            last_error: Vec::new(),
        }
    }

    fn set_error(&mut self, msg: impl AsRef<str>) {
        self.last_error.clear();
        self.last_error.extend_from_slice(msg.as_ref().as_bytes());
    }

    fn clear_error(&mut self) {
        self.last_error.clear();
    }
}

thread_local! {
    static STATE: RefCell<WasmVmState> = const { RefCell::new(WasmVmState::new()) };
}

/// Allocates `len` bytes inside linear memory for host-to-Wasm transfers.
#[no_mangle]
pub extern "C" fn isovm_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len, 8) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout.size() > 0` and alignment is a valid power of two.
    unsafe { alloc(layout) }
}

/// Frees a buffer previously allocated by [`isovm_alloc`].
///
/// # Safety
/// `ptr` must have been returned by `isovm_alloc(len)` and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn isovm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 8) {
        dealloc(ptr, layout);
    }
}

/// Pointer to the last UTF-8 error message.
#[no_mangle]
pub extern "C" fn isovm_last_error_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().last_error.as_ptr())
}

/// Byte length of the last UTF-8 error message.
#[no_mangle]
pub extern "C" fn isovm_last_error_len() -> usize {
    STATE.with(|s| s.borrow().last_error.len())
}

unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(ptr, len)
    }
}

/// Clears all staged guest images and disks.
#[no_mangle]
pub extern "C" fn isovm_clear_staged() {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.staged_firmware = None;
        st.staged_kernel = None;
        st.staged_initrd = None;
        st.staged_disk = None;
        st.clear_error();
    });
}

/// Stages firmware bytes (e.g. OpenSBI `fw_jump.bin`) for the next [`isovm_create`] call.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_firmware(ptr: *const u8, len: usize) {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.staged_firmware = if data.is_empty() {
            None
        } else {
            Some(data.to_vec())
        };
    });
}

/// Stages kernel image bytes (e.g. `linux-rv64-Image`) for the next [`isovm_create`] call.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_kernel(ptr: *const u8, len: usize) {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.staged_kernel = if data.is_empty() {
            None
        } else {
            Some(data.to_vec())
        };
    });
}

/// Stages initramfs bytes (e.g. `initramfs.cpio.gz`) for the next [`isovm_create`] call.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_initrd(ptr: *const u8, len: usize) {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.staged_initrd = if data.is_empty() {
            None
        } else {
            Some(data.to_vec())
        };
    });
}

/// Stages an existing `.isodisk` CoW image for the next [`isovm_create`] call.
/// Pass `len == 0` to clear any staged disk (a fresh sparse disk will be created on boot).
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_disk(ptr: *const u8, len: usize) -> i32 {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        if data.is_empty() {
            st.staged_disk = None;
            return 0;
        }
        match CowDisk::from_isodisk_bytes(data) {
            Ok(cow) => {
                st.staged_disk = Some(cow);
                0
            }
            Err(e) => {
                st.set_error(format!("invalid .isodisk image: {e}"));
                -1
            }
        }
    })
}

/// Instantiates and boots the RV64GC virtual machine using the staged images.
///
/// - `ram_mb`: Guest RAM in MiB (e.g. 256, 512).
/// - `disk_gb`: Sparse CoW disk capacity in GiB if no `.isodisk` was staged (0 = no disk).
/// - `width`, `height`: VirtIO-GPU 2D display resolution.
/// - `cpu_mode`: `0` = Interpreter, `1` = BlockCache.
/// - `rng_seed_lo`, `rng_seed_hi`: 64-bit host entropy seed for VirtIO-RNG.
#[no_mangle]
pub extern "C" fn isovm_create(
    ram_mb: u32,
    disk_gb: u32,
    width: u32,
    height: u32,
    cpu_mode: u32,
    rng_seed_lo: u32,
    rng_seed_hi: u32,
) -> i32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        st.backend = None;
        st.serial_buf.clear();
        st.fb_rgba_buf.clear();

        let ram_bytes = (ram_mb.max(16) as u64) * 1024 * 1024;
        let mode = match cpu_mode {
            0 => CpuMode::Interpreter,
            _ => CpuMode::BlockCache,
        };

        let images = InMemoryImages {
            firmware: st.staged_firmware.clone(),
            kernel: st.staged_kernel.clone(),
            initrd: st.staged_initrd.clone(),
        };

        let disk = if let Some(staged) = st.staged_disk.take() {
            Some(staged)
        } else if disk_gb > 0 {
            Some(CowDisk::in_memory((disk_gb as u64) * 1024 * 1024 * 1024))
        } else {
            None
        };

        let cfg = Rv64Config {
            ram_bytes,
            cpu_mode: mode,
            display_width: width.max(64),
            display_height: height.max(64),
            net_config: NetConfig {
                enabled: false,
                block_lan: true,
                upstream_dns: None,
            },
            ..Rv64Config::default()
        };

        match Rv64Backend::from_memory(cfg, images, disk) {
            Ok(mut vm) => {
                let seed = (rng_seed_lo as u64) | ((rng_seed_hi as u64) << 32);
                if seed != 0 {
                    vm.reseed_rng(seed);
                }
                st.backend = Some(vm);
                0
            }
            Err(e) => {
                st.set_error(format!("VM init failed: {e}"));
                -1
            }
        }
    })
}

/// Resets the running VM back to the Boot ROM reset vector.
#[no_mangle]
pub extern "C" fn isovm_reset() -> i32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let Some(vm) = st.backend.as_mut() else {
            st.set_error("VM not initialized");
            return -1;
        };
        match vm.reset() {
            Ok(()) => {
                st.serial_buf.clear();
                0
            }
            Err(e) => {
                st.set_error(format!("VM reset failed: {e}"));
                -1
            }
        }
    })
}

/// Destroys the active VM instance and releases guest DRAM.
#[no_mangle]
pub extern "C" fn isovm_destroy() {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.backend = None;
        st.serial_buf.clear();
        st.fb_rgba_buf.clear();
        st.snapshot_buf.clear();
        st.disk_buf.clear();
    });
}

/// Executes up to `max_instructions` RV64 instructions. Returns the number executed.
#[no_mangle]
pub extern "C" fn isovm_step(max_instructions: u32) -> u32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let Some(vm) = st.backend.as_mut() else {
            return 0;
        };
        match vm.step_batch(max_instructions as u64) {
            Ok(n) => n.min(u32::MAX as u64) as u32,
            Err(e) => {
                st.set_error(format!("step error: {e}"));
                0
            }
        }
    })
}

/// Low 32 bits of total retired RV64 instructions.
#[no_mangle]
pub extern "C" fn isovm_total_instructions_lo() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| vm.total_instructions() as u32)
            .unwrap_or(0)
    })
}

/// High 32 bits of total retired RV64 instructions.
#[no_mangle]
pub extern "C" fn isovm_total_instructions_hi() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| (vm.total_instructions() >> 32) as u32)
            .unwrap_or(0)
    })
}

/// Switches CPU mode (`0` = Interpreter, `1` = BlockCache).
#[no_mangle]
pub extern "C" fn isovm_set_cpu_mode(mode: u32) {
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.set_cpu_mode(if mode == 0 {
                CpuMode::Interpreter
            } else {
                CpuMode::BlockCache
            });
        }
    });
}

/// Enables (`1`) or disables (`0`) virtual networking (air-gap switch).
#[no_mangle]
pub extern "C" fn isovm_set_network_enabled(enabled: u32) {
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.set_network_enabled(enabled != 0);
        }
    });
}

/// Returns `1` if virtual networking is enabled, `0` otherwise.
#[no_mangle]
pub extern "C" fn isovm_is_network_enabled() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| u32::from(vm.is_network_enabled()))
            .unwrap_or(0)
    })
}

/// Pushes UTF-8/raw bytes into the guest UART 16550 RX FIFO.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_serial_write(ptr: *const u8, len: usize) {
    let data = slice_from_raw(ptr, len);
    if data.is_empty() {
        return;
    }
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.push_serial_input(data);
        }
    });
}

/// Drains pending UART 16550 TX bytes into the internal serial buffer and returns the byte count.
#[no_mangle]
pub extern "C" fn isovm_serial_read() -> usize {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.serial_buf.clear();
        if let Some(vm) = st.backend.as_mut() {
            st.serial_buf = vm.drain_serial_output();
        }
        st.serial_buf.len()
    })
}

/// Pointer to the bytes drained by the last [`isovm_serial_read`] call.
#[no_mangle]
pub extern "C" fn isovm_serial_buf_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().serial_buf.as_ptr())
}

/// Returns VirtIO-GPU framebuffer width in pixels.
#[no_mangle]
pub extern "C" fn isovm_fb_width() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| vm.framebuffer_size().0)
            .unwrap_or(0)
    })
}

/// Returns VirtIO-GPU framebuffer height in pixels.
#[no_mangle]
pub extern "C" fn isovm_fb_height() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| vm.framebuffer_size().1)
            .unwrap_or(0)
    })
}

/// Returns VirtIO-GPU flush generation counter.
#[no_mangle]
pub extern "C" fn isovm_fb_generation() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| vm.framebuffer_generation() as u32)
            .unwrap_or(0)
    })
}

/// Copies the VirtIO-GPU framebuffer into the internal RGBA8888 buffer if dirty (or `force != 0`).
/// Returns the byte length (`width * height * 4`), or `0` if unchanged.
#[no_mangle]
pub extern "C" fn isovm_fb_poll(force: u32) -> usize {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let maybe_rgba = st
            .backend
            .as_mut()
            .and_then(|vm| vm.copy_framebuffer_rgba(force == 0));
        if let Some((_, _, rgba)) = maybe_rgba {
            st.fb_rgba_buf = rgba;
            st.fb_rgba_buf.len()
        } else {
            0
        }
    })
}

/// Pointer to the RGBA8888 pixel buffer populated by [`isovm_fb_poll`].
#[no_mangle]
pub extern "C" fn isovm_fb_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().fb_rgba_buf.as_ptr())
}

/// Sends a Linux evdev key event (`KEY_*`) to the VirtIO-Input keyboard.
#[no_mangle]
pub extern "C" fn isovm_push_key(linux_code: u32, pressed: u32) {
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.push_key_event(linux_code as u16, pressed != 0);
        }
    });
}

/// Sends an absolute pointer coordinate to the VirtIO-Input tablet.
#[no_mangle]
pub extern "C" fn isovm_push_mouse_abs(x: u32, y: u32, max_x: u32, max_y: u32) {
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.push_mouse_abs(x, y, max_x, max_y);
        }
    });
}

/// Sends a Linux evdev mouse button event (`BTN_LEFT = 0x110`, `BTN_RIGHT = 0x111`, `BTN_MIDDLE = 0x112`).
#[no_mangle]
pub extern "C" fn isovm_push_mouse_button(linux_btn: u32, pressed: u32) {
    STATE.with(|s| {
        if let Some(vm) = s.borrow_mut().backend.as_mut() {
            vm.push_mouse_button(linux_btn as u16, pressed != 0);
        }
    });
}

/// Captures a Zstd-compressed `.isosnap` live snapshot into the internal snapshot buffer.
#[no_mangle]
pub extern "C" fn isovm_save_snapshot(timestamp_unix_lo: u32, timestamp_unix_hi: u32) -> i32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let ts = (timestamp_unix_lo as u64) | ((timestamp_unix_hi as u64) << 32);
        let result = match st.backend.as_mut() {
            Some(vm) => vm.save_snapshot_bytes(ts),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok((bytes, _stats)) => {
                st.snapshot_buf = bytes;
                0
            }
            Err(e) => {
                st.set_error(format!("snapshot save failed: {e}"));
                -1
            }
        }
    })
}

/// Pointer to the `.isosnap` bytes produced by [`isovm_save_snapshot`].
#[no_mangle]
pub extern "C" fn isovm_snapshot_buf_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().snapshot_buf.as_ptr())
}

/// Length of the `.isosnap` bytes produced by [`isovm_save_snapshot`].
#[no_mangle]
pub extern "C" fn isovm_snapshot_buf_len() -> usize {
    STATE.with(|s| s.borrow().snapshot_buf.len())
}

/// Restores the VM from a Zstd-compressed `.isosnap` byte buffer.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_load_snapshot(ptr: *const u8, len: usize) -> i32 {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.load_snapshot_bytes(data),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(()) => 0,
            Err(e) => {
                st.set_error(format!("snapshot restore failed: {e}"));
                -1
            }
        }
    })
}

/// Exports the attached CoW virtual disk as a binary `.isodisk` image.
#[no_mangle]
pub extern "C" fn isovm_export_disk() -> i32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.export_isodisk_bytes(),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(bytes) => {
                st.disk_buf = bytes;
                0
            }
            Err(e) => {
                st.set_error(format!("disk export failed: {e}"));
                -1
            }
        }
    })
}

/// Pointer to the `.isodisk` bytes produced by [`isovm_export_disk`].
#[no_mangle]
pub extern "C" fn isovm_disk_buf_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().disk_buf.as_ptr())
}

/// Length of the `.isodisk` bytes produced by [`isovm_export_disk`].
#[no_mangle]
pub extern "C" fn isovm_disk_buf_len() -> usize {
    STATE.with(|s| s.borrow().disk_buf.len())
}

/// Replaces the attached virtual disk with the provided `.isodisk` bytes.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_import_disk(ptr: *const u8, len: usize) -> i32 {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.import_isodisk_bytes(data),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(()) => 0,
            Err(e) => {
                st.set_error(format!("disk import failed: {e}"));
                -1
            }
        }
    })
}

/// Returns the number of allocated 64 KiB blocks on the attached CoW disk.
#[no_mangle]
pub extern "C" fn isovm_disk_allocated_blocks() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .and_then(|vm| vm.disk_stats())
            .map(|(_, blocks)| blocks as u32)
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_ffi_uart_snapshot_and_disk_roundtrip() {
        // Minimal RV64 program: write "OK\n" to UART0 (0x1000_0000), then loop forever.
        let mut prog = Vec::new();
        let insns: [u32; 8] = [
            0x1000_02b7, // lui  x5, 0x10000       (UART0_BASE)
            0x04f0_0313, // addi x6, x0, 'O'
            0x0062_8023, // sb   x6, 0(x5)
            0x04b0_0313, // addi x6, x0, 'K'
            0x0062_8023, // sb   x6, 0(x5)
            0x00a0_0313, // addi x6, x0, '\n'
            0x0062_8023, // sb   x6, 0(x5)
            0x0000_006f, // jal  x0, 0
        ];
        for w in insns {
            prog.extend_from_slice(&w.to_le_bytes());
        }

        isovm_clear_staged();
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
        }
        assert_eq!(isovm_create(16, 1, 640, 480, 1, 0x1234, 0x5678), 0);
        assert_eq!(isovm_fb_width(), 640);
        assert_eq!(isovm_fb_height(), 480);

        let ran = isovm_step(500);
        assert!(ran > 0);
        let len = isovm_serial_read();
        let out = unsafe { std::slice::from_raw_parts(isovm_serial_buf_ptr(), len) };
        assert_eq!(out, b"OK\n");

        // Live snapshot save & restore roundtrip.
        assert_eq!(isovm_save_snapshot(1_700_000_000, 0), 0);
        let snap_len = isovm_snapshot_buf_len();
        assert!(snap_len > 32);
        let snap_copy =
            unsafe { std::slice::from_raw_parts(isovm_snapshot_buf_ptr(), snap_len) }.to_vec();
        assert_eq!(
            unsafe { isovm_load_snapshot(snap_copy.as_ptr(), snap_copy.len()) },
            0
        );

        // CoW .isodisk export & import roundtrip.
        assert_eq!(isovm_export_disk(), 0);
        let disk_len = isovm_disk_buf_len();
        assert!(disk_len >= vm_storage::HEADER_SIZE);
        let disk_copy =
            unsafe { std::slice::from_raw_parts(isovm_disk_buf_ptr(), disk_len) }.to_vec();
        assert_eq!(
            unsafe { isovm_import_disk(disk_copy.as_ptr(), disk_copy.len()) },
            0
        );

        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_boots_real_opensbi_and_linux_when_images_present() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let fw_path = root.join("images/fw_jump.bin");
        let kernel_path = root.join("images/linux-rv64-Image");
        let initrd_path = root.join("images/initramfs.cpio.gz");
        if !fw_path.exists() || !kernel_path.exists() || !initrd_path.exists() {
            return;
        }

        let fw = std::fs::read(&fw_path).unwrap();
        let kernel = std::fs::read(&kernel_path).unwrap();
        let initrd = std::fs::read(&initrd_path).unwrap();

        isovm_clear_staged();
        unsafe {
            isovm_stage_firmware(fw.as_ptr(), fw.len());
            isovm_stage_kernel(kernel.as_ptr(), kernel.len());
            isovm_stage_initrd(initrd.as_ptr(), initrd.len());
        }
        assert_eq!(isovm_create(128, 1, 800, 600, 1, 0xdead_beef, 0xcafe_babe), 0);

        let mut serial_out = String::new();
        for _ in 0..80 {
            isovm_step(150_000);
            let n = isovm_serial_read();
            if n > 0 {
                let slice = unsafe { std::slice::from_raw_parts(isovm_serial_buf_ptr(), n) };
                serial_out.push_str(&String::from_utf8_lossy(slice));
            }
            if serial_out.contains("Linux version") {
                break;
            }
        }

        assert!(
            serial_out.contains("OpenSBI"),
            "expected OpenSBI banner on UART, got:\n{serial_out}"
        );
        assert!(
            serial_out.contains("Linux version"),
            "expected Linux kernel boot banner on UART, got:\n{serial_out}"
        );

        isovm_destroy();
    }
}
