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
use zeroize::Zeroize;

struct WasmVmState {
    backend: Option<Rv64Backend>,
    staged_firmware: Option<Vec<u8>>,
    staged_kernel: Option<Vec<u8>>,
    staged_initrd: Option<Vec<u8>>,
    staged_disk: Option<CowDisk>,
    ephemeral: bool,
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
            ephemeral: false,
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

/// Frees a buffer previously allocated by [`isovm_alloc`], zeroizing its contents first.
///
/// # Safety
/// `ptr` must have been returned by `isovm_alloc(len)` and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn isovm_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 8) {
        std::slice::from_raw_parts_mut(ptr, len).zeroize();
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

/// Feeds host CSPRNG entropy into IsoVM's internal AES-256-CTR DRBG.
///
/// Must be called with at least 32 bytes from a cryptographically secure host RNG
/// (`crypto.getRandomValues` in browsers, `secrets.token_bytes` in Python) before
/// calling any encryption export on `wasm32-unknown-unknown`.
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_feed_entropy(ptr: *const u8, len: usize) -> i32 {
    let data = slice_from_raw(ptr, len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        match vm_storage::feed_entropy(data) {
            Ok(()) => 0,
            Err(e) => {
                st.set_error(format!("feed_entropy failed: {e}"));
                -1
            }
        }
    })
}

/// Inspects an in-memory `.isodisk` or `.isosnap` byte buffer to determine whether it is encrypted.
///
/// Returns:
/// - `1` for an encrypted `.isodisk` image,
/// - `2` for an encrypted `.isosnap` (`ISOENC\0\0`) envelope,
/// - `0` otherwise (unencrypted or unrecognized).
///
/// # Safety
/// `ptr` must be valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_is_encrypted(ptr: *const u8, len: usize) -> i32 {
    let data = slice_from_raw(ptr, len);
    if matches!(CowDisk::is_encrypted_bytes(data), Ok(true)) {
        return 1;
    }
    if vm_storage::is_encrypted_snapshot_bytes(data) {
        return 2;
    }
    0
}

/// Enables (`enabled != 0`) or disables (`enabled == 0`) ephemeral RAM-only mode for the next
/// [`isovm_create`] call.
#[no_mangle]
pub extern "C" fn isovm_set_ephemeral(enabled: u32) {
    STATE.with(|s| {
        s.borrow_mut().ephemeral = enabled != 0;
    });
}

/// Clears all staged guest images and disks.
#[no_mangle]
pub extern "C" fn isovm_clear_staged() {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        if let Some(mut v) = st.staged_firmware.take() {
            v.zeroize();
        }
        if let Some(mut v) = st.staged_kernel.take() {
            v.zeroize();
        }
        if let Some(mut v) = st.staged_initrd.take() {
            v.zeroize();
        }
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

/// Stages an existing encrypted (or plaintext) `.isodisk` CoW image for the next [`isovm_create`]
/// call. If ephemeral mode is enabled (`isovm_set_ephemeral(1)`), the disk is wrapped in a RAM-only
/// [`CowDisk::ephemeral_overlay`].
/// Pass `len == 0` to clear any staged disk.
///
/// # Safety
/// `ptr` must be valid for `len` bytes, and `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_disk_encrypted(
    ptr: *const u8,
    len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        if data.is_empty() {
            st.staged_disk = None;
            return 0;
        }
        let decoded = if pass.is_empty() {
            CowDisk::from_isodisk_bytes(data)
        } else {
            CowDisk::from_isodisk_bytes_encrypted(data, pass)
        };
        match decoded {
            Ok(cow) => {
                let disk = if st.ephemeral && !cow.is_ephemeral() {
                    CowDisk::ephemeral_overlay(cow)
                } else {
                    cow
                };
                st.staged_disk = Some(disk);
                0
            }
            Err(e) => {
                st.set_error(format!("invalid .isodisk image: {e}"));
                -1
            }
        }
    })
}

/// Stages an existing `.isodisk` image (plaintext if `pass_len == 0`, encrypted otherwise) wrapped
/// in an ephemeral RAM-only [`CowDisk::ephemeral_overlay`] and enables ephemeral mode.
/// Pass `len == 0` to clear any staged disk while enabling ephemeral mode.
///
/// # Safety
/// `ptr` must be valid for `len` bytes, and `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_stage_disk_ephemeral(
    ptr: *const u8,
    len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        if data.is_empty() {
            st.staged_disk = None;
            st.ephemeral = true;
            return 0;
        }
        let decoded = if pass.is_empty() {
            CowDisk::from_isodisk_bytes(data)
        } else {
            CowDisk::from_isodisk_bytes_encrypted(data, pass)
        };
        match decoded {
            Ok(cow) => {
                st.staged_disk = Some(CowDisk::ephemeral_overlay(cow));
                st.ephemeral = true;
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
        st.serial_buf.zeroize();
        st.fb_rgba_buf.zeroize();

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
            if st.ephemeral && !staged.is_ephemeral() {
                Some(CowDisk::ephemeral_overlay(staged))
            } else {
                Some(staged)
            }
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
            ephemeral: st.ephemeral,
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
                st.serial_buf.zeroize();
                st.fb_rgba_buf.zeroize();
                0
            }
            Err(e) => {
                st.set_error(format!("VM reset failed: {e}"));
                -1
            }
        }
    })
}

/// Destroys the active VM instance and zeroizes guest DRAM and internal buffers.
#[no_mangle]
pub extern "C" fn isovm_destroy() {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.backend = None;
        st.serial_buf.zeroize();
        st.fb_rgba_buf.zeroize();
        st.snapshot_buf.zeroize();
        st.disk_buf.zeroize();
    });
}

/// Zeroizes and drops the VM backend, all staged images/disks, all internal buffers,
/// the last error string, and the host-fed CSPRNG entropy pool.
#[no_mangle]
pub extern "C" fn isovm_zeroize() -> i32 {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.backend = None;
        if let Some(mut v) = st.staged_firmware.take() {
            v.zeroize();
        }
        if let Some(mut v) = st.staged_kernel.take() {
            v.zeroize();
        }
        if let Some(mut v) = st.staged_initrd.take() {
            v.zeroize();
        }
        st.staged_disk = None;
        st.serial_buf.zeroize();
        st.fb_rgba_buf.zeroize();
        st.snapshot_buf.zeroize();
        st.disk_buf.zeroize();
        st.last_error.zeroize();
    });
    vm_storage::zeroize_entropy_pool();
    0
}

/// Encrypts guest RAM, CPU state, and framebuffer in memory (`ISOENC\0\0`, AES-256-GCM + Argon2id)
/// and immediately zeroizes plaintext DRAM, registers, and all Wasm I/O buffers.
///
/// # Safety
/// `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_lock_ram(pass_ptr: *const u8, pass_len: usize) -> i32 {
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.lock_ram(pass),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(()) => {
                st.serial_buf.zeroize();
                st.fb_rgba_buf.zeroize();
                st.snapshot_buf.zeroize();
                st.disk_buf.zeroize();
                0
            }
            Err(e) => {
                st.set_error(format!("lock_ram failed: {e}"));
                -1
            }
        }
    })
}

/// Decrypts and authenticates locked VM state with `pass`, restoring RAM, CPU, devices, and
/// framebuffer so execution can resume seamlessly.
///
/// # Safety
/// `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_unlock_ram(pass_ptr: *const u8, pass_len: usize) -> i32 {
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.unlock_ram(pass),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(()) => 0,
            Err(e) => {
                st.set_error(format!("unlock_ram failed: {e}"));
                -1
            }
        }
    })
}

/// Returns `1` if guest RAM is currently encrypted in Lock mode, `0` otherwise.
#[no_mangle]
pub extern "C" fn isovm_is_ram_locked() -> u32 {
    STATE.with(|s| {
        s.borrow()
            .backend
            .as_ref()
            .map(|vm| u32::from(vm.is_ram_locked()))
            .unwrap_or(0)
    })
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

/// Captures an AES-256-GCM encrypted (`ISOENC\0\0`) `.isosnap` live snapshot into the internal
/// snapshot buffer.
///
/// # Safety
/// `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_save_snapshot_encrypted(
    ts_lo: u32,
    ts_hi: u32,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let ts = (ts_lo as u64) | ((ts_hi as u64) << 32);
        let result = match st.backend.as_mut() {
            Some(vm) => vm.save_snapshot_encrypted_bytes(ts, pass),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok((bytes, _stats)) => {
                st.snapshot_buf.zeroize();
                st.snapshot_buf = bytes;
                0
            }
            Err(e) => {
                st.set_error(format!("encrypted snapshot save failed: {e}"));
                -1
            }
        }
    })
}

/// Restores the VM from an AES-256-GCM encrypted (`ISOENC\0\0`) `.isosnap` byte buffer.
///
/// # Safety
/// `ptr` must be valid for `len` bytes, and `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_load_snapshot_encrypted(
    ptr: *const u8,
    len: usize,
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let data = slice_from_raw(ptr, len);
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.load_snapshot_encrypted_bytes(data, pass),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(()) => 0,
            Err(e) => {
                st.set_error(format!("encrypted snapshot restore failed: {e}"));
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
                st.disk_buf.zeroize();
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

/// Exports the attached CoW virtual disk as an AES-256-GCM encrypted `.isodisk` image into the
/// internal disk buffer.
///
/// # Safety
/// `pass_ptr` must be valid for `pass_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn isovm_export_disk_encrypted(
    pass_ptr: *const u8,
    pass_len: usize,
) -> i32 {
    let pass = slice_from_raw(pass_ptr, pass_len);
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        st.clear_error();
        let result = match st.backend.as_mut() {
            Some(vm) => vm.export_isodisk_encrypted_bytes(pass),
            None => {
                st.set_error("VM not initialized");
                return -1;
            }
        };
        match result {
            Ok(bytes) => {
                st.disk_buf.zeroize();
                st.disk_buf = bytes;
                0
            }
            Err(e) => {
                st.set_error(format!("encrypted disk export failed: {e}"));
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
    use std::sync::Mutex;

    // Synchronizes tests that inspect the process-global entropy pool (`feed_entropy` / `zeroize_entropy_pool`).
    static ENTROPY_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn minimal_uart_program() -> Vec<u8> {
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
        prog
    }

    fn feed_test_entropy() {
        let seed = [0xA5u8; 64];
        assert_eq!(unsafe { isovm_feed_entropy(seed.as_ptr(), seed.len()) }, 0);
    }

    #[test]
    fn wasm_ffi_uart_snapshot_and_disk_roundtrip() {
        let prog = minimal_uart_program();

        isovm_clear_staged();
        isovm_set_ephemeral(0);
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
    fn wasm_ffi_feed_entropy_and_is_encrypted_detection() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        // Empty entropy must fail.
        assert_eq!(unsafe { isovm_feed_entropy(std::ptr::null(), 0) }, -1);
        assert!(isovm_last_error_len() > 0);

        // Feeding 64 bytes succeeds and seeds the pool.
        let seed = [0x42u8; 64];
        assert_eq!(unsafe { isovm_feed_entropy(seed.as_ptr(), seed.len()) }, 0);
        assert!(vm_storage::is_entropy_seeded());

        // Arbitrary/empty/short bytes report 0 (not encrypted).
        assert_eq!(unsafe { isovm_is_encrypted(std::ptr::null(), 0) }, 0);
        let garbage = b"not an isodisk or isosnap";
        assert_eq!(
            unsafe { isovm_is_encrypted(garbage.as_ptr(), garbage.len()) },
            0
        );

        // Plaintext .isodisk -> 0, encrypted .isodisk -> 1.
        let mut plain_disk = CowDisk::in_memory(1024 * 1024);
        plain_disk.write_at(0, b"hello plaintext disk").unwrap();
        let plain_disk_bytes = plain_disk.to_isodisk_bytes().unwrap();
        assert_eq!(
            unsafe { isovm_is_encrypted(plain_disk_bytes.as_ptr(), plain_disk_bytes.len()) },
            0
        );
        let enc_disk_bytes = plain_disk
            .to_isodisk_bytes_encrypted(b"disk-passphrase")
            .unwrap();
        assert_eq!(
            unsafe { isovm_is_encrypted(enc_disk_bytes.as_ptr(), enc_disk_bytes.len()) },
            1
        );

        // Plaintext .isosnap -> 0, encrypted .isosnap -> 2.
        let prog = minimal_uart_program();
        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
        }
        assert_eq!(isovm_create(16, 1, 640, 480, 1, 1, 2), 0);
        assert_eq!(isovm_save_snapshot(1_700_000_000, 0), 0);
        let plain_snap =
            unsafe { std::slice::from_raw_parts(isovm_snapshot_buf_ptr(), isovm_snapshot_buf_len()) }
                .to_vec();
        assert_eq!(
            unsafe { isovm_is_encrypted(plain_snap.as_ptr(), plain_snap.len()) },
            0
        );

        let snap_pass = b"snap-secret-pass";
        assert_eq!(
            unsafe {
                isovm_save_snapshot_encrypted(1_700_000_000, 0, snap_pass.as_ptr(), snap_pass.len())
            },
            0
        );
        let enc_snap =
            unsafe { std::slice::from_raw_parts(isovm_snapshot_buf_ptr(), isovm_snapshot_buf_len()) }
                .to_vec();
        assert_eq!(
            unsafe { isovm_is_encrypted(enc_snap.as_ptr(), enc_snap.len()) },
            2
        );

        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_encrypted_disk_export_stage_roundtrip_and_wrong_passphrase() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        feed_test_entropy();

        // Build a disk with known marker bytes so we verify contents survive encryption & staging.
        let mut src_disk = CowDisk::in_memory(4 * 1024 * 1024);
        let marker = b"ISOVM-ENCRYPTED-WASM-DISK-MARKER";
        src_disk.write_at(4096, marker).unwrap();
        let plain_bytes = src_disk.to_isodisk_bytes().unwrap();

        let prog = minimal_uart_program();
        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
            assert_eq!(isovm_stage_disk(plain_bytes.as_ptr(), plain_bytes.len()), 0);
        }
        assert_eq!(isovm_create(16, 0, 640, 480, 1, 11, 22), 0);

        // Empty passphrase must fail export.
        assert_eq!(
            unsafe { isovm_export_disk_encrypted(std::ptr::null(), 0) },
            -1
        );

        // Export encrypted .isodisk.
        let pass = b"correct-disk-horse-battery";
        assert_eq!(
            unsafe { isovm_export_disk_encrypted(pass.as_ptr(), pass.len()) },
            0
        );
        let enc_len = isovm_disk_buf_len();
        assert!(enc_len >= vm_storage::HEADER_SIZE);
        let enc_bytes =
            unsafe { std::slice::from_raw_parts(isovm_disk_buf_ptr(), enc_len) }.to_vec();
        assert_eq!(
            unsafe { isovm_is_encrypted(enc_bytes.as_ptr(), enc_bytes.len()) },
            1
        );

        // Staging with empty passphrase or wrong passphrase must fail.
        assert_eq!(
            unsafe {
                isovm_stage_disk_encrypted(enc_bytes.as_ptr(), enc_bytes.len(), std::ptr::null(), 0)
            },
            -1
        );
        let wrong = b"wrong-passphrase";
        assert_eq!(
            unsafe {
                isovm_stage_disk_encrypted(
                    enc_bytes.as_ptr(),
                    enc_bytes.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            },
            -1
        );

        // Staging with correct passphrase succeeds and preserves data.
        assert_eq!(
            unsafe {
                isovm_stage_disk_encrypted(
                    enc_bytes.as_ptr(),
                    enc_bytes.len(),
                    pass.as_ptr(),
                    pass.len(),
                )
            },
            0
        );
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            let disk = st.staged_disk.as_mut().expect("staged disk present");
            let mut readback = vec![0u8; marker.len()];
            disk.read_at(4096, &mut readback).unwrap();
            assert_eq!(&readback, marker);
        });

        // Booting with the staged decrypted disk succeeds.
        assert_eq!(isovm_create(16, 0, 640, 480, 1, 33, 44), 0);
        assert!(isovm_disk_allocated_blocks() >= 1);

        // Plaintext disk can also be staged via isovm_stage_disk_encrypted with empty pass.
        assert_eq!(
            unsafe {
                isovm_stage_disk_encrypted(
                    plain_bytes.as_ptr(),
                    plain_bytes.len(),
                    std::ptr::null(),
                    0,
                )
            },
            0
        );

        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_ephemeral_disk_staging() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        feed_test_entropy();

        let mut base = CowDisk::in_memory(2 * 1024 * 1024);
        base.write_at(0, b"BASE-DISK-DATA").unwrap();
        let plain_bytes = base.to_isodisk_bytes().unwrap();
        let pass = b"ephemeral-pass";
        let enc_bytes = base.to_isodisk_bytes_encrypted(pass).unwrap();

        let prog = minimal_uart_program();
        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
        }

        // 1) Plaintext disk staged via isovm_stage_disk_ephemeral (pass_len == 0).
        assert_eq!(
            unsafe {
                isovm_stage_disk_ephemeral(
                    plain_bytes.as_ptr(),
                    plain_bytes.len(),
                    std::ptr::null(),
                    0,
                )
            },
            0
        );
        STATE.with(|s| {
            let st = s.borrow();
            assert!(st.ephemeral);
            assert!(st.staged_disk.as_ref().unwrap().is_ephemeral());
        });
        assert_eq!(isovm_create(16, 0, 640, 480, 1, 1, 1), 0);
        STATE.with(|s| {
            assert!(s.borrow().backend.as_ref().unwrap().is_ephemeral());
        });

        // 2) Encrypted disk staged via isovm_stage_disk_ephemeral fails with empty/wrong pass, succeeds with right pass.
        isovm_set_ephemeral(0);
        assert_eq!(
            unsafe {
                isovm_stage_disk_ephemeral(
                    enc_bytes.as_ptr(),
                    enc_bytes.len(),
                    std::ptr::null(),
                    0,
                )
            },
            -1
        );
        let wrong = b"bad-pass";
        assert_eq!(
            unsafe {
                isovm_stage_disk_ephemeral(
                    enc_bytes.as_ptr(),
                    enc_bytes.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            },
            -1
        );
        assert_eq!(
            unsafe {
                isovm_stage_disk_ephemeral(
                    enc_bytes.as_ptr(),
                    enc_bytes.len(),
                    pass.as_ptr(),
                    pass.len(),
                )
            },
            0
        );
        STATE.with(|s| {
            let mut st = s.borrow_mut();
            assert!(st.ephemeral);
            let disk = st.staged_disk.as_mut().unwrap();
            assert!(disk.is_ephemeral());
            let mut buf = [0u8; 14];
            disk.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf, b"BASE-DISK-DATA");
        });
        assert_eq!(isovm_create(16, 0, 640, 480, 1, 2, 2), 0);
        STATE.with(|s| {
            assert!(s.borrow().backend.as_ref().unwrap().is_ephemeral());
        });

        // 3) Plain stage + isovm_set_ephemeral(1) -> isovm_create wraps in ephemeral overlay.
        assert_eq!(
            unsafe { isovm_stage_disk(plain_bytes.as_ptr(), plain_bytes.len()) },
            0
        );
        isovm_set_ephemeral(1);
        assert_eq!(isovm_create(16, 0, 640, 480, 1, 3, 3), 0);
        STATE.with(|s| {
            assert!(s.borrow().backend.as_ref().unwrap().is_ephemeral());
        });

        isovm_set_ephemeral(0);
        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_encrypted_snapshot_roundtrip_and_wrong_passphrase() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        feed_test_entropy();

        let prog = minimal_uart_program();
        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
        }
        assert_eq!(isovm_create(16, 1, 640, 480, 1, 7, 8), 0);
        assert!(isovm_step(500) > 0);
        let insns_at_snap = (isovm_total_instructions_lo() as u64)
            | ((isovm_total_instructions_hi() as u64) << 32);
        assert!(insns_at_snap > 0);

        // Save encrypted snapshot.
        let pass = b"snapshot-pass-123";
        assert_eq!(
            unsafe { isovm_save_snapshot_encrypted(1_700_000_123, 0, pass.as_ptr(), pass.len()) },
            0
        );
        let snap_len = isovm_snapshot_buf_len();
        assert!(snap_len > vm_storage::ISOENC_HEADER_LEN);
        let snap_copy =
            unsafe { std::slice::from_raw_parts(isovm_snapshot_buf_ptr(), snap_len) }.to_vec();
        assert_eq!(
            unsafe { isovm_is_encrypted(snap_copy.as_ptr(), snap_copy.len()) },
            2
        );

        // Advance VM further so total_instructions increases.
        assert!(isovm_step(500) > 0);
        let insns_after = (isovm_total_instructions_lo() as u64)
            | ((isovm_total_instructions_hi() as u64) << 32);
        assert!(insns_after > insns_at_snap);

        // Wrong passphrase must fail.
        let wrong = b"wrong-snapshot-pass";
        assert_eq!(
            unsafe {
                isovm_load_snapshot_encrypted(
                    snap_copy.as_ptr(),
                    snap_copy.len(),
                    wrong.as_ptr(),
                    wrong.len(),
                )
            },
            -1
        );

        // Correct passphrase restores exact instruction counter and state.
        assert_eq!(
            unsafe {
                isovm_load_snapshot_encrypted(
                    snap_copy.as_ptr(),
                    snap_copy.len(),
                    pass.as_ptr(),
                    pass.len(),
                )
            },
            0
        );
        let insns_restored = (isovm_total_instructions_lo() as u64)
            | ((isovm_total_instructions_hi() as u64) << 32);
        assert_eq!(insns_restored, insns_at_snap);

        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_lock_and_unlock_ram_lifecycle() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        feed_test_entropy();

        // Program: write 'A' to UART, loop 50 times, write 'B' to UART, loop forever.
        let mut prog = Vec::new();
        let insns: [u32; 9] = [
            0x1000_02b7, // lui  x5, 0x10000      (UART0_BASE)
            0x0410_0313, // addi x6, x0, 'A'
            0x0062_8023, // sb   x6, 0(x5)
            0x0320_0393, // addi x7, x0, 50       (counter)
            0xfff3_8393, // addi x7, x7, -1       (loop)
            0xfe03_9ee3, // bne  x7, x0, -4
            0x0420_0313, // addi x6, x0, 'B'
            0x0062_8023, // sb   x6, 0(x5)
            0x0000_006f, // jal  x0, 0
        ];
        for w in insns {
            prog.extend_from_slice(&w.to_le_bytes());
        }

        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
        }
        // Use interpreter mode so stepping a small exact number of instructions stops mid-loop.
        assert_eq!(isovm_create(16, 1, 640, 480, 0, 99, 100), 0);
        assert_eq!(isovm_is_ram_locked(), 0);

        // Run past boot ROM + 'A' print, stopping inside the delay loop before 'B'.
        assert!(isovm_step(30) > 0);
        let n1 = isovm_serial_read();
        let out1 = unsafe { std::slice::from_raw_parts(isovm_serial_buf_ptr(), n1) };
        assert_eq!(out1, b"A");

        // Populate fb, snapshot, and disk buffers before locking to verify they are zeroized on lock.
        assert!(isovm_fb_poll(1) > 0);
        assert_eq!(isovm_save_snapshot(1_700_000_000, 0), 0);
        assert_eq!(isovm_export_disk(), 0);
        assert!(isovm_snapshot_buf_len() > 0);
        assert!(isovm_disk_buf_len() > 0);

        // Lock RAM with passphrase.
        let pass = b"ram-lock-secret";
        assert_eq!(unsafe { isovm_lock_ram(pass.as_ptr(), pass.len()) }, 0);
        assert_eq!(isovm_is_ram_locked(), 1);

        // Wasm-side buffers must be zeroized/cleared immediately on lock.
        assert_eq!(isovm_snapshot_buf_len(), 0);
        assert_eq!(isovm_disk_buf_len(), 0);
        STATE.with(|s| {
            let st = s.borrow();
            assert!(st.serial_buf.is_empty());
            assert!(st.fb_rgba_buf.is_empty());
            assert!(st.snapshot_buf.is_empty());
            assert!(st.disk_buf.is_empty());
        });

        // Stepping while locked must execute 0 instructions.
        assert_eq!(isovm_step(1000), 0);

        // Unlocking with wrong passphrase must fail and keep RAM locked.
        let wrong = b"wrong-ram-pass";
        assert_eq!(unsafe { isovm_unlock_ram(wrong.as_ptr(), wrong.len()) }, -1);
        assert_eq!(isovm_is_ram_locked(), 1);
        assert_eq!(isovm_step(1000), 0);

        // Unlocking with correct passphrase restores VM and resumes to print 'B'.
        assert_eq!(unsafe { isovm_unlock_ram(pass.as_ptr(), pass.len()) }, 0);
        assert_eq!(isovm_is_ram_locked(), 0);

        assert!(isovm_step(500) > 0);
        let n2 = isovm_serial_read();
        let out2 = unsafe { std::slice::from_raw_parts(isovm_serial_buf_ptr(), n2) };
        assert_eq!(out2, b"B");

        isovm_destroy();
    }

    #[test]
    fn wasm_ffi_zeroize_wipes_all_state_and_entropy() {
        let _guard = ENTROPY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        feed_test_entropy();
        assert!(vm_storage::is_entropy_seeded());

        let prog = minimal_uart_program();
        isovm_clear_staged();
        isovm_set_ephemeral(0);
        unsafe {
            isovm_stage_firmware(prog.as_ptr(), prog.len());
            isovm_stage_kernel(b"fake-kernel".as_ptr(), 11);
            isovm_stage_initrd(b"fake-initrd".as_ptr(), 11);
        }
        assert_eq!(isovm_create(16, 1, 640, 480, 1, 5, 6), 0);
        assert!(isovm_step(500) > 0);
        assert!(isovm_serial_read() > 0);
        assert!(isovm_fb_poll(1) > 0);
        assert_eq!(isovm_save_snapshot(1_700_000_000, 0), 0);
        assert_eq!(isovm_export_disk(), 0);

        // Stage another disk and trigger an error so staged_disk and last_error are populated too.
        let mut d = CowDisk::in_memory(1024 * 1024);
        d.write_at(0, b"staged").unwrap();
        let dbytes = d.to_isodisk_bytes().unwrap();
        assert_eq!(unsafe { isovm_stage_disk(dbytes.as_ptr(), dbytes.len()) }, 0);
        assert_eq!(unsafe { isovm_feed_entropy(std::ptr::null(), 0) }, -1);
        assert!(isovm_last_error_len() > 0);

        // Now zeroize everything.
        assert_eq!(isovm_zeroize(), 0);

        assert!(!vm_storage::is_entropy_seeded());
        assert_eq!(isovm_snapshot_buf_len(), 0);
        assert_eq!(isovm_disk_buf_len(), 0);
        assert_eq!(isovm_last_error_len(), 0);
        assert_eq!(isovm_is_ram_locked(), 0);
        assert_eq!(isovm_step(100), 0);

        STATE.with(|s| {
            let st = s.borrow();
            assert!(st.backend.is_none());
            assert!(st.staged_firmware.is_none());
            assert!(st.staged_kernel.is_none());
            assert!(st.staged_initrd.is_none());
            assert!(st.staged_disk.is_none());
            assert!(st.serial_buf.is_empty());
            assert!(st.fb_rgba_buf.is_empty());
            assert!(st.snapshot_buf.is_empty());
            assert!(st.disk_buf.is_empty());
            assert!(st.last_error.is_empty());
        });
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
        isovm_set_ephemeral(0);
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
