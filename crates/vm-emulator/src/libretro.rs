//! Safe Rust wrapper around the official Libretro C ABI (header-free FFI + dynamic library loader).
//!
//! Runs portable Libretro cores (`.so` / `.dll` / `.dylib`) in-process and converts rendered video
//! frames (`0RGB1555`, `XRGB8888`, `RGB565`) directly into `0x00RRGGBB` pixel buffers.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_double, c_float, c_int, c_uint, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::audio::AudioSink;
use crate::gamepad::RetroPadState;
use crate::hw_render::{HwRenderContext, RetroHwRenderCallback, RETRO_HW_CONTEXT_OPENGL_CORE};
use crate::zip_rom;
use crate::EmulatorError;

// Libretro environment command IDs.
const RETRO_ENVIRONMENT_GET_OVERSCAN: c_uint = 2;
const RETRO_ENVIRONMENT_GET_CAN_DUPE: c_uint = 3;
const RETRO_ENVIRONMENT_SET_MESSAGE: c_uint = 6;
const RETRO_ENVIRONMENT_SHUTDOWN: c_uint = 7;
const RETRO_ENVIRONMENT_SET_PERFORMANCE_LEVEL: c_uint = 8;
const RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY: c_uint = 9;
const RETRO_ENVIRONMENT_SET_PIXEL_FORMAT: c_uint = 10;
const RETRO_ENVIRONMENT_SET_INPUT_DESCRIPTORS: c_uint = 11;
const RETRO_ENVIRONMENT_SET_HW_RENDER: c_uint = 14;
const RETRO_ENVIRONMENT_GET_VARIABLE: c_uint = 15;
const RETRO_ENVIRONMENT_SET_VARIABLES: c_uint = 16;
const RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE: c_uint = 17;
const RETRO_ENVIRONMENT_SET_SUPPORT_NO_GAME: c_uint = 18;
const RETRO_ENVIRONMENT_GET_LIBRETRO_PATH: c_uint = 19;
const RETRO_ENVIRONMENT_GET_INPUT_DEVICE_CAPABILITIES: c_uint = 24;
const RETRO_ENVIRONMENT_GET_LOG_INTERFACE: c_uint = 27;
const RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY: c_uint = 31;
const RETRO_ENVIRONMENT_SET_SYSTEM_AV_INFO: c_uint = 32;
const RETRO_ENVIRONMENT_SET_GEOMETRY: c_uint = 37;
const RETRO_ENVIRONMENT_GET_LANGUAGE: c_uint = 39;
const RETRO_ENVIRONMENT_GET_AUDIO_VIDEO_ENABLE: c_uint = 47;
const RETRO_ENVIRONMENT_GET_CORE_OPTIONS_VERSION: c_uint = 52;
const RETRO_ENVIRONMENT_SET_CORE_OPTIONS_DISPLAY: c_uint = 55;
const RETRO_ENVIRONMENT_GET_PREFERRED_HW_RENDER: c_uint = 56;

/// Sentinel framebuffer pointer passed to `video_refresh` when a hardware-rendered core drew
/// into the FBO returned by `get_current_framebuffer()` (`(void*)-1` in `libretro.h`).
const RETRO_HW_FRAME_BUFFER_VALID: *const c_void = usize::MAX as *const c_void;

// Libretro device constants.
const RETRO_DEVICE_MASK: c_uint = 0xFF;
const RETRO_DEVICE_JOYPAD: c_uint = 1;
const RETRO_DEVICE_ANALOG: c_uint = 5;
const RETRO_DEVICE_INDEX_ANALOG_LEFT: c_uint = 0;
const RETRO_DEVICE_INDEX_ANALOG_RIGHT: c_uint = 1;
const RETRO_DEVICE_ID_ANALOG_X: c_uint = 0;
const RETRO_DEVICE_ID_ANALOG_Y: c_uint = 1;
const RETRO_DEVICE_ID_JOYPAD_MASK: c_uint = 256;

/// Libretro framebuffer pixel format (`enum retro_pixel_format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PixelFormat {
    ZeroRgb1555 = 0,
    Xrgb8888 = 1,
    Rgb565 = 2,
}

impl PixelFormat {
    fn from_raw(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::ZeroRgb1555),
            1 => Some(Self::Xrgb8888),
            2 => Some(Self::Rgb565),
            _ => None,
        }
    }

    fn bytes_per_pixel(self) -> usize {
        match self {
            Self::ZeroRgb1555 | Self::Rgb565 => 2,
            Self::Xrgb8888 => 4,
        }
    }
}

/// Computes the exact minimum readable byte length of a Libretro video buffer without over-reading
/// trailing pitch padding past the final row's `width * bpp` bytes.
fn checked_video_buffer_len(
    format: PixelFormat,
    width: u32,
    height: u32,
    pitch: usize,
) -> Option<usize> {
    if width == 0 || height == 0 {
        return None;
    }
    let row_bytes = (width as usize).checked_mul(format.bytes_per_pixel())?;
    if pitch < row_bytes {
        return None;
    }
    let len = (height as usize - 1)
        .checked_mul(pitch)?
        .checked_add(row_bytes)?;
    if len > isize::MAX as usize {
        return None;
    }
    Some(len)
}

#[repr(C)]
struct RetroSystemInfo {
    library_name: *const c_char,
    library_version: *const c_char,
    valid_extensions: *const c_char,
    need_fullpath: bool,
    block_extract: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RetroGameGeometry {
    base_width: c_uint,
    base_height: c_uint,
    max_width: c_uint,
    max_height: c_uint,
    aspect_ratio: c_float,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RetroSystemTiming {
    fps: c_double,
    sample_rate: c_double,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RetroSystemAvInfo {
    geometry: RetroGameGeometry,
    timing: RetroSystemTiming,
}

#[repr(C)]
struct RetroGameInfo {
    path: *const c_char,
    data: *const c_void,
    size: usize,
    meta: *const c_char,
}

#[repr(C)]
struct RetroVariable {
    key: *const c_char,
    value: *const c_char,
}

#[repr(C)]
struct RetroLogCallback {
    // True C-variadic signature matching `retro_log_printf_t` in `libretro.h` (zero ABI UB).
    log: unsafe extern "C" fn(level: c_uint, fmt: *const c_char, ...),
}

// Callback function pointer types.
type RetroEnvironmentT = unsafe extern "C" fn(cmd: c_uint, data: *mut c_void) -> bool;
type RetroVideoRefreshT =
    unsafe extern "C" fn(data: *const c_void, width: c_uint, height: c_uint, pitch: usize);
type RetroAudioSampleT = unsafe extern "C" fn(left: i16, right: i16);
type RetroAudioSampleBatchT = unsafe extern "C" fn(data: *const i16, frames: usize) -> usize;
type RetroInputPollT = unsafe extern "C" fn();
type RetroInputStateT =
    unsafe extern "C" fn(port: c_uint, device: c_uint, index: c_uint, id: c_uint) -> i16;

// Exported Libretro core entrypoints.
type FnRetroInit = unsafe extern "C" fn();
type FnRetroDeinit = unsafe extern "C" fn();
type FnRetroApiVersion = unsafe extern "C" fn() -> c_uint;
type FnRetroGetSystemInfo = unsafe extern "C" fn(info: *mut RetroSystemInfo);
type FnRetroGetSystemAvInfo = unsafe extern "C" fn(info: *mut RetroSystemAvInfo);
type FnRetroSetEnvironment = unsafe extern "C" fn(cb: RetroEnvironmentT);
type FnRetroSetVideoRefresh = unsafe extern "C" fn(cb: RetroVideoRefreshT);
type FnRetroSetAudioSample = unsafe extern "C" fn(cb: RetroAudioSampleT);
type FnRetroSetAudioSampleBatch = unsafe extern "C" fn(cb: RetroAudioSampleBatchT);
type FnRetroSetInputPoll = unsafe extern "C" fn(cb: RetroInputPollT);
type FnRetroSetInputState = unsafe extern "C" fn(cb: RetroInputStateT);
type FnRetroReset = unsafe extern "C" fn();
type FnRetroRun = unsafe extern "C" fn();
type FnRetroSerializeSize = unsafe extern "C" fn() -> usize;
type FnRetroSerialize = unsafe extern "C" fn(data: *mut c_void, size: usize) -> bool;
type FnRetroUnserialize = unsafe extern "C" fn(data: *const c_void, size: usize) -> bool;
type FnRetroLoadGame = unsafe extern "C" fn(game: *const RetroGameInfo) -> bool;
type FnRetroUnloadGame = unsafe extern "C" fn();

/// Converts a raw Libretro pixel buffer (`0RGB1555`, `XRGB8888`, or `RGB565`) with row stride
/// `pitch` (in bytes) into a packed `0x00RRGGBB` `Vec<u32>`.
pub fn convert_frame_to_0rgb(
    format: PixelFormat,
    data: &[u8],
    width: u32,
    height: u32,
    pitch: usize,
) -> Vec<u32> {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 {
        return Vec::new();
    }
    let Some(row_bytes) = w.checked_mul(format.bytes_per_pixel()) else {
        return Vec::new();
    };
    if pitch < row_bytes {
        return Vec::new();
    }
    let Some(pixel_count) = w.checked_mul(h) else {
        return Vec::new();
    };
    let mut out = vec![0u32; pixel_count];

    match format {
        PixelFormat::ZeroRgb1555 => {
            for y in 0..h {
                let Some(row_off) = y.checked_mul(pitch) else {
                    break;
                };
                let Some(row_end) = row_off.checked_add(row_bytes) else {
                    break;
                };
                if row_end > data.len() {
                    break;
                }
                let src = &data[row_off..row_end];
                let dst = &mut out[y * w..(y + 1) * w];
                for (x, px_bytes) in src.chunks_exact(2).enumerate() {
                    let px = u16::from_ne_bytes([px_bytes[0], px_bytes[1]]) as u32;
                    let r5 = (px >> 10) & 0x1F;
                    let g5 = (px >> 5) & 0x1F;
                    let b5 = px & 0x1F;
                    let r8 = (r5 << 3) | (r5 >> 2);
                    let g8 = (g5 << 3) | (g5 >> 2);
                    let b8 = (b5 << 3) | (b5 >> 2);
                    dst[x] = (r8 << 16) | (g8 << 8) | b8;
                }
            }
        }
        PixelFormat::Rgb565 => {
            for y in 0..h {
                let Some(row_off) = y.checked_mul(pitch) else {
                    break;
                };
                let Some(row_end) = row_off.checked_add(row_bytes) else {
                    break;
                };
                if row_end > data.len() {
                    break;
                }
                let src = &data[row_off..row_end];
                let dst = &mut out[y * w..(y + 1) * w];
                for (x, px_bytes) in src.chunks_exact(2).enumerate() {
                    let px = u16::from_ne_bytes([px_bytes[0], px_bytes[1]]) as u32;
                    let r5 = (px >> 11) & 0x1F;
                    let g6 = (px >> 5) & 0x3F;
                    let b5 = px & 0x1F;
                    let r8 = (r5 << 3) | (r5 >> 2);
                    let g8 = (g6 << 2) | (g6 >> 4);
                    let b8 = (b5 << 3) | (b5 >> 2);
                    dst[x] = (r8 << 16) | (g8 << 8) | b8;
                }
            }
        }
        PixelFormat::Xrgb8888 => {
            for y in 0..h {
                let Some(row_off) = y.checked_mul(pitch) else {
                    break;
                };
                let Some(row_end) = row_off.checked_add(row_bytes) else {
                    break;
                };
                if row_end > data.len() {
                    break;
                }
                let src = &data[row_off..row_end];
                let dst = &mut out[y * w..(y + 1) * w];
                for (x, px_bytes) in src.chunks_exact(4).enumerate() {
                    let px = u32::from_ne_bytes([
                        px_bytes[0],
                        px_bytes[1],
                        px_bytes[2],
                        px_bytes[3],
                    ]);
                    dst[x] = px & 0x00FF_FFFF;
                }
            }
        }
    }

    out
}

// Dynamic library wrapper (`dlopen`/`dlsym`/`dlclose` on Unix, `LoadLibraryW`/`GetProcAddress`/`FreeLibrary` on Windows).
struct DynLib {
    handle: *mut c_void,
}

// Safety: loaded shared library handle can be sent across threads when access is exclusively owned.
unsafe impl Send for DynLib {}

impl DynLib {
    #[cfg(unix)]
    fn open(path: &Path) -> Result<Self, EmulatorError> {
        let cpath = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| EmulatorError::LibraryLoad("invalid NUL in library path".to_string()))?;
        // Safety: standard POSIX dlopen.
        let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let p = libc::dlerror();
                if p.is_null() {
                    "unknown dlopen error".to_string()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(EmulatorError::LibraryLoad(format!(
                "{}: {err}",
                path.display()
            )));
        }
        Ok(Self { handle })
    }

    #[cfg(unix)]
    unsafe fn symbol<T: Copy>(&self, name: &str) -> Result<T, EmulatorError> {
        let cname = CString::new(name)
            .map_err(|_| EmulatorError::MissingSymbol(name.to_string()))?;
        let ptr = libc::dlsym(self.handle, cname.as_ptr());
        if ptr.is_null() {
            return Err(EmulatorError::MissingSymbol(name.to_string()));
        }
        Ok(std::mem::transmute_copy(&ptr))
    }

    #[cfg(windows)]
    fn open(path: &Path) -> Result<Self, EmulatorError> {
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
        let wide: Vec<u16> = path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // Safety: loading DLL via Win32 LoadLibraryW.
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            return Err(EmulatorError::LibraryLoad(format!(
                "{}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(Self { handle })
    }

    #[cfg(windows)]
    unsafe fn symbol<T: Copy>(&self, name: &str) -> Result<T, EmulatorError> {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let cname = CString::new(name)
            .map_err(|_| EmulatorError::MissingSymbol(name.to_string()))?;
        let ptr = GetProcAddress(self.handle, cname.as_ptr().cast::<u8>());
        let Some(f) = ptr else {
            return Err(EmulatorError::MissingSymbol(name.to_string()));
        };
        let raw = f as *const c_void;
        Ok(std::mem::transmute_copy(&raw))
    }

    #[cfg(not(any(unix, windows)))]
    fn open(path: &Path) -> Result<Self, EmulatorError> {
        Err(EmulatorError::LibraryLoad(format!(
            "dynamic loading unsupported on this platform: {}",
            path.display()
        )))
    }

    #[cfg(not(any(unix, windows)))]
    unsafe fn symbol<T: Copy>(&self, name: &str) -> Result<T, EmulatorError> {
        Err(EmulatorError::MissingSymbol(name.to_string()))
    }
}

impl Drop for DynLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[cfg(unix)]
            unsafe {
                libc::dlclose(self.handle);
            }
            #[cfg(windows)]
            unsafe {
                windows_sys::Win32::Foundation::FreeLibrary(self.handle);
            }
        }
    }
}

struct CoreFns {
    init: FnRetroInit,
    deinit: FnRetroDeinit,
    api_version: FnRetroApiVersion,
    get_system_info: FnRetroGetSystemInfo,
    get_system_av_info: FnRetroGetSystemAvInfo,
    set_environment: FnRetroSetEnvironment,
    set_video_refresh: FnRetroSetVideoRefresh,
    set_audio_sample: FnRetroSetAudioSample,
    set_audio_sample_batch: FnRetroSetAudioSampleBatch,
    set_input_poll: FnRetroSetInputPoll,
    set_input_state: FnRetroSetInputState,
    reset: FnRetroReset,
    run: FnRetroRun,
    serialize_size: FnRetroSerializeSize,
    serialize: FnRetroSerialize,
    unserialize: FnRetroUnserialize,
    load_game: FnRetroLoadGame,
    unload_game: FnRetroUnloadGame,
}

struct CallbackContext {
    pixel_format: PixelFormat,
    system_dir: CString,
    save_dir: CString,
    core_path: CString,
    last_frame: Option<(u32, u32, Vec<u32>)>,
    frame_updated: bool,
    input: RetroPadState,
    audio: Option<AudioSink>,
    fps: f64,
    sample_rate: f64,
    shutdown_requested: bool,
    /// Core option key -> stable NUL-terminated value (`CString` heap buffers do not move).
    core_vars: HashMap<String, CString>,
    /// Active offscreen EGL/OpenGL HW-render context when `SET_HW_RENDER` succeeded.
    hw_render: Option<HwRenderContext>,
    /// Diagnostic reason if `SET_HW_RENDER` was requested by the core but failed to initialize.
    hw_render_error: Option<String>,
    /// Cached probe of whether offscreen EGL/OpenGL is available on this host.
    egl_available: Option<bool>,
}

impl CallbackContext {
    fn is_egl_available(&mut self) -> bool {
        if let Some(v) = self.egl_available {
            return v;
        }
        let avail = HwRenderContext::is_egl_available();
        self.egl_available = Some(avail);
        avail
    }

    /// Selects a safe default override for known core options (e.g., N64 RDP/RSP selection).
    fn choose_var_default(&mut self, key: &str, core_default: &str) -> String {
        match key {
            "mupen64plus-rdp-plugin" => {
                if let Ok(ovr) = std::env::var("ISOVM_N64_RDP") {
                    let trimmed = ovr.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
                if self.is_egl_available() {
                    "gliden64".to_string()
                } else {
                    "angrylion".to_string()
                }
            }
            "mupen64plus-rsp-plugin" => {
                let rdp = self
                    .core_vars
                    .get("mupen64plus-rdp-plugin")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| self.choose_var_default("mupen64plus-rdp-plugin", "gliden64"));
                if rdp == "angrylion" {
                    "cxd4".to_string()
                } else {
                    "hle".to_string()
                }
            }
            _ => core_default.to_string(),
        }
    }

    fn get_or_default_var_ptr(&mut self, key: &str) -> Option<*const c_char> {
        if !self.core_vars.contains_key(key) {
            let fallback = match key {
                "mupen64plus-rdp-plugin" => Some(self.choose_var_default(key, "gliden64")),
                "mupen64plus-rsp-plugin" => Some(self.choose_var_default(key, "hle")),
                _ => None,
            };
            if let Some(val) = fallback {
                if let Ok(cval) = CString::new(val) {
                    self.core_vars.insert(key.to_string(), cval);
                }
            }
        }
        self.core_vars.get(key).map(|c| c.as_ptr())
    }
}

thread_local! {
    static ACTIVE_CTX: RefCell<Option<*mut CallbackContext>> = const { RefCell::new(None) };
}

struct CtxGuard {
    prev: Option<*mut CallbackContext>,
}

impl CtxGuard {
    fn enter(ctx: &mut CallbackContext) -> Self {
        let ptr = ctx as *mut CallbackContext;
        let prev = ACTIVE_CTX.with(|cell| cell.borrow_mut().replace(ptr));
        Self { prev }
    }
}

impl Drop for CtxGuard {
    fn drop(&mut self) {
        ACTIVE_CTX.with(|cell| {
            *cell.borrow_mut() = self.prev;
        });
    }
}

fn with_active_ctx<R>(f: impl FnOnce(&mut CallbackContext) -> R) -> Option<R> {
    ACTIVE_CTX.with(|cell| {
        let ptr = *cell.borrow();
        ptr.map(|p| {
            // Safety: `CtxGuard` ensures `p` points to a live, exclusively borrowed `CallbackContext`
            // on the current thread during every FFI call into the Libretro core.
            let ctx = unsafe { &mut *p };
            f(ctx)
        })
    })
}

// Genuine C-variadic no-op logger matching `retro_log_printf_t` (`void (*)(enum, const char*, ...)`).
// Using a true variadic signature eliminates variadic ABI UB while also preventing cores such as
// `mupen64plus_next_libretro.so` from dereferencing a NULL `log_cb` when `GET_LOG_INTERFACE`
// returns `false`.
unsafe extern "C" fn retro_log_noop(_level: c_uint, _fmt: *const c_char, _args: ...) {}

unsafe extern "C" fn cb_hw_get_current_framebuffer() -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_active_ctx(|ctx| ctx.hw_render.as_ref().map(|hw| hw.fbo_id()).unwrap_or(0))
            .unwrap_or(0)
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn cb_hw_get_proc_address(sym: *const c_char) -> *const c_void {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_active_ctx(|ctx| {
            ctx.hw_render
                .as_ref()
                .map(|hw| hw.get_proc_address(sym))
                .unwrap_or(std::ptr::null())
        })
        .unwrap_or(std::ptr::null())
    }))
    .unwrap_or(std::ptr::null())
}

unsafe extern "C" fn cb_environment(cmd: c_uint, data: *mut c_void) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let base_cmd = cmd & !0x10000; // Strip RETRO_ENVIRONMENT_EXPERIMENTAL flag.
        with_active_ctx(|ctx| match base_cmd {
            RETRO_ENVIRONMENT_SET_PIXEL_FORMAT => {
                if data.is_null() {
                    return false;
                }
                let fmt_raw = *(data.cast::<u32>());
                if let Some(fmt) = PixelFormat::from_raw(fmt_raw) {
                    ctx.pixel_format = fmt;
                    true
                } else {
                    false
                }
            }
            RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<*const c_char>()) = ctx.system_dir.as_ptr();
                true
            }
            RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<*const c_char>()) = ctx.save_dir.as_ptr();
                true
            }
            RETRO_ENVIRONMENT_GET_LIBRETRO_PATH => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<*const c_char>()) = ctx.core_path.as_ptr();
                true
            }
            RETRO_ENVIRONMENT_GET_CAN_DUPE => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<bool>()) = true;
                true
            }
            RETRO_ENVIRONMENT_GET_OVERSCAN => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<bool>()) = false;
                true
            }
            RETRO_ENVIRONMENT_GET_LOG_INTERFACE => {
                if data.is_null() {
                    return false;
                }
                let cb = data.cast::<RetroLogCallback>();
                (*cb).log = retro_log_noop;
                true
            }
            RETRO_ENVIRONMENT_SET_HW_RENDER => {
                if data.is_null() {
                    return false;
                }
                let cb = &mut *(data.cast::<RetroHwRenderCallback>());
                match HwRenderContext::create(cb) {
                    Ok(hw) => {
                        cb.get_current_framebuffer = Some(cb_hw_get_current_framebuffer);
                        cb.get_proc_address = Some(cb_hw_get_proc_address);
                        ctx.hw_render = Some(hw);
                        ctx.hw_render_error = None;
                        true
                    }
                    Err(reason) => {
                        ctx.hw_render = None;
                        ctx.hw_render_error = Some(reason);
                        false
                    }
                }
            }
            RETRO_ENVIRONMENT_GET_PREFERRED_HW_RENDER => {
                if data.is_null() {
                    return false;
                }
                if ctx.is_egl_available() {
                    *(data.cast::<c_uint>()) = RETRO_HW_CONTEXT_OPENGL_CORE;
                    true
                } else {
                    false
                }
            }
            RETRO_ENVIRONMENT_SET_VARIABLES => {
                if data.is_null() {
                    return true;
                }
                let mut ptr = data.cast::<RetroVariable>();
                while !(*ptr).key.is_null() {
                    if !(*ptr).value.is_null() {
                        let key = CStr::from_ptr((*ptr).key).to_string_lossy().into_owned();
                        let desc = CStr::from_ptr((*ptr).value).to_string_lossy();
                        if let Some((_, opts)) = desc.split_once("; ") {
                            if let Some(first_opt) = opts.split('|').next() {
                                let chosen = ctx.choose_var_default(&key, first_opt.trim());
                                if !ctx.core_vars.contains_key(&key) {
                                    if let Ok(cval) = CString::new(chosen) {
                                        ctx.core_vars.insert(key, cval);
                                    }
                                }
                            }
                        }
                    }
                    ptr = ptr.add(1);
                }
                true
            }
            RETRO_ENVIRONMENT_GET_VARIABLE => {
                if data.is_null() {
                    return false;
                }
                let var = data.cast::<RetroVariable>();
                if (*var).key.is_null() {
                    (*var).value = std::ptr::null();
                    return false;
                }
                let key = CStr::from_ptr((*var).key).to_string_lossy();
                if let Some(val_ptr) = ctx.get_or_default_var_ptr(&key) {
                    (*var).value = val_ptr;
                    true
                } else {
                    (*var).value = std::ptr::null();
                    false
                }
            }
            RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<bool>()) = false;
                true
            }
            RETRO_ENVIRONMENT_SET_PERFORMANCE_LEVEL
            | RETRO_ENVIRONMENT_SET_INPUT_DESCRIPTORS
            | RETRO_ENVIRONMENT_SET_SUPPORT_NO_GAME
            | RETRO_ENVIRONMENT_SET_MESSAGE
            | RETRO_ENVIRONMENT_SET_CORE_OPTIONS_DISPLAY => true,
            RETRO_ENVIRONMENT_GET_INPUT_DEVICE_CAPABILITIES => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<u64>()) =
                    (1u64 << RETRO_DEVICE_JOYPAD) | (1u64 << RETRO_DEVICE_ANALOG);
                true
            }
            RETRO_ENVIRONMENT_GET_LANGUAGE => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<c_uint>()) = 0; // RETRO_LANGUAGE_ENGLISH
                true
            }
            RETRO_ENVIRONMENT_GET_AUDIO_VIDEO_ENABLE => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<c_int>()) = 0b11; // Video + Audio enabled
                true
            }
            RETRO_ENVIRONMENT_GET_CORE_OPTIONS_VERSION => {
                if data.is_null() {
                    return false;
                }
                *(data.cast::<c_uint>()) = 0;
                true
            }
            RETRO_ENVIRONMENT_SET_SYSTEM_AV_INFO => {
                if data.is_null() {
                    return false;
                }
                let av = *(data.cast::<RetroSystemAvInfo>());
                if av.timing.fps > 1.0 && av.timing.fps < 240.0 {
                    ctx.fps = av.timing.fps;
                }
                if av.timing.sample_rate > 4000.0 && av.timing.sample_rate < 192000.0 {
                    let old_rate = ctx.sample_rate;
                    ctx.sample_rate = av.timing.sample_rate;
                    if ctx.audio.is_some() && (ctx.sample_rate - old_rate).abs() > 1.0 {
                        let was_muted = ctx.audio.as_ref().map(|a| a.is_muted()).unwrap_or(false);
                        let new_sink = AudioSink::new(ctx.sample_rate.round() as u32);
                        if was_muted {
                            new_sink.set_muted(true);
                        }
                        ctx.audio = Some(new_sink);
                    }
                }
                true
            }
            RETRO_ENVIRONMENT_SET_GEOMETRY => true,
            RETRO_ENVIRONMENT_SHUTDOWN => {
                ctx.shutdown_requested = true;
                true
            }
            _ => false,
        })
        .unwrap_or(false)
    }))
    .unwrap_or(false)
}

unsafe extern "C" fn cb_video_refresh(
    data: *const c_void,
    width: c_uint,
    height: c_uint,
    pitch: usize,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_active_ctx(|ctx| {
            if data.is_null() {
                // Frame duplicate (allowed because GET_CAN_DUPE == true): keep previous frame.
                ctx.frame_updated = ctx.last_frame.is_some();
                return;
            }
            if data == RETRO_HW_FRAME_BUFFER_VALID {
                // Hardware-rendered frame: read back from our offscreen FBO if active, never
                // dereference the sentinel pointer `(void*)-1`.
                if let Some(hw) = ctx.hw_render.as_mut() {
                    if let Some(pixels) = hw.read_frame_0rgb(width, height) {
                        ctx.last_frame = Some((width, height, pixels));
                        ctx.frame_updated = true;
                    }
                }
                return;
            }
            let Some(valid_bytes) =
                checked_video_buffer_len(ctx.pixel_format, width, height, pitch)
            else {
                return;
            };
            // Safety: `valid_bytes` is `(height - 1) * pitch + row_bytes <= isize::MAX`,
            // guaranteeing we never read trailing pitch padding past the final row.
            let slice = std::slice::from_raw_parts(data.cast::<u8>(), valid_bytes);
            let pixels = convert_frame_to_0rgb(ctx.pixel_format, slice, width, height, pitch);
            ctx.last_frame = Some((width, height, pixels));
            ctx.frame_updated = true;
        });
    }));
}

unsafe extern "C" fn cb_audio_sample(left: i16, right: i16) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_active_ctx(|ctx| {
            if let Some(sink) = &ctx.audio {
                sink.push_samples(&[left, right]);
            }
        });
    }));
}

unsafe extern "C" fn cb_audio_sample_batch(data: *const i16, frames: usize) -> usize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        with_active_ctx(|ctx| {
            if !data.is_null() && frames > 0 {
                if let Some(sink) = &ctx.audio {
                    if let Some(sample_count) = frames.checked_mul(2) {
                        if sample_count <= (isize::MAX as usize) / std::mem::size_of::<i16>() {
                            let slice = std::slice::from_raw_parts(data, sample_count);
                            sink.push_samples(slice);
                        }
                    }
                }
            }
            frames
        })
        .unwrap_or(frames)
    }))
    .unwrap_or(frames)
}

unsafe extern "C" fn cb_input_poll() {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {}));
}

unsafe extern "C" fn cb_input_state(
    port: c_uint,
    device: c_uint,
    index: c_uint,
    id: c_uint,
) -> i16 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if port != 0 {
            return 0;
        }
        with_active_ctx(|ctx| match device & RETRO_DEVICE_MASK {
            RETRO_DEVICE_JOYPAD => {
                if id == RETRO_DEVICE_ID_JOYPAD_MASK {
                    ctx.input.buttons as i16
                } else if ctx.input.is_pressed(id) {
                    1
                } else {
                    0
                }
            }
            RETRO_DEVICE_ANALOG => match (index, id) {
                (RETRO_DEVICE_INDEX_ANALOG_LEFT, RETRO_DEVICE_ID_ANALOG_X) => ctx.input.left_x,
                (RETRO_DEVICE_INDEX_ANALOG_LEFT, RETRO_DEVICE_ID_ANALOG_Y) => ctx.input.left_y,
                (RETRO_DEVICE_INDEX_ANALOG_RIGHT, RETRO_DEVICE_ID_ANALOG_X) => ctx.input.right_x,
                (RETRO_DEVICE_INDEX_ANALOG_RIGHT, RETRO_DEVICE_ID_ANALOG_Y) => ctx.input.right_y,
                _ => 0,
            },
            _ => 0,
        })
        .unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// RAII drop guard ensuring `retro_deinit()` (and `retro_unload_game()` if loaded) always runs
/// before `DynLib` drops on any early `?` error path during `LibretroSession::load`.
struct CoreInitGuard {
    deinit: FnRetroDeinit,
    unload_game: FnRetroUnloadGame,
    game_loaded: bool,
    armed: bool,
}

impl Drop for CoreInitGuard {
    fn drop(&mut self) {
        if self.armed {
            unsafe {
                if self.game_loaded {
                    (self.unload_game)();
                }
                (self.deinit)();
            }
        }
    }
}

/// RAII guard for a temporary extracted ROM file during `LibretroSession::load`.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn take(&mut self) -> Option<PathBuf> {
        self.path.take()
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

static TEMP_ROM_COUNTER: AtomicU64 = AtomicU64::new(1);

fn write_private_temp_rom(filename: &str, bytes: &[u8]) -> Result<PathBuf, EmulatorError> {
    use std::io::Write;
    let pid = std::process::id();
    let seq = TEMP_ROM_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("isovm-rom-{pid}-{seq}-{filename}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(bytes)?;
    Ok(path)
}

fn parse_valid_extensions(valid_extensions: *const c_char) -> Vec<String> {
    if valid_extensions.is_null() {
        return Vec::new();
    }
    let raw = unsafe { CStr::from_ptr(valid_extensions) }.to_string_lossy();
    raw.split('|')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "zip")
        .collect()
}

/// Active in-process Libretro emulation session.
pub struct LibretroSession {
    // Drop order: unload/deinit/hw_destroy run in `Drop::drop` before `_lib` closes!
    fns: CoreFns,
    ctx: Box<CallbackContext>,
    core_name: String,
    game_loaded: bool,
    temp_rom_file: Option<PathBuf>,
    _lib: DynLib,
}

impl LibretroSession {
    /// Loads a Libretro core dynamic library and boots `rom_path` (transparently extracting
    /// `.zip` ROM archives when supported by the core).
    pub fn load(
        core_path: &Path,
        rom_path: &Path,
        system_dir: &Path,
        save_dir: &Path,
    ) -> Result<Self, EmulatorError> {
        if !rom_path.is_file() {
            return Err(EmulatorError::RomNotFound(rom_path.to_path_buf()));
        }
        let _ = std::fs::create_dir_all(system_dir);
        let _ = std::fs::create_dir_all(save_dir);

        let lib = DynLib::open(core_path)?;
        let fns = unsafe {
            CoreFns {
                init: lib.symbol("retro_init")?,
                deinit: lib.symbol("retro_deinit")?,
                api_version: lib.symbol("retro_api_version")?,
                get_system_info: lib.symbol("retro_get_system_info")?,
                get_system_av_info: lib.symbol("retro_get_system_av_info")?,
                set_environment: lib.symbol("retro_set_environment")?,
                set_video_refresh: lib.symbol("retro_set_video_refresh")?,
                set_audio_sample: lib.symbol("retro_set_audio_sample")?,
                set_audio_sample_batch: lib.symbol("retro_set_audio_sample_batch")?,
                set_input_poll: lib.symbol("retro_set_input_poll")?,
                set_input_state: lib.symbol("retro_set_input_state")?,
                reset: lib.symbol("retro_reset")?,
                run: lib.symbol("retro_run")?,
                serialize_size: lib.symbol("retro_serialize_size")?,
                serialize: lib.symbol("retro_serialize")?,
                unserialize: lib.symbol("retro_unserialize")?,
                load_game: lib.symbol("retro_load_game")?,
                unload_game: lib.symbol("retro_unload_game")?,
            }
        };

        let api_ver = unsafe { (fns.api_version)() };
        if api_ver != 1 {
            return Err(EmulatorError::CoreError(format!(
                "unsupported libretro API version {api_ver} (expected 1)"
            )));
        }

        let sys_dir_c = CString::new(system_dir.to_string_lossy().as_bytes())
            .unwrap_or_else(|_| CString::new(".").unwrap());
        let save_dir_c = CString::new(save_dir.to_string_lossy().as_bytes())
            .unwrap_or_else(|_| CString::new(".").unwrap());
        let core_path_c = CString::new(core_path.to_string_lossy().as_bytes())
            .unwrap_or_else(|_| CString::new("").unwrap());

        let mut ctx = Box::new(CallbackContext {
            pixel_format: PixelFormat::ZeroRgb1555,
            system_dir: sys_dir_c,
            save_dir: save_dir_c,
            core_path: core_path_c,
            last_frame: None,
            frame_updated: false,
            input: RetroPadState::default(),
            audio: None,
            fps: 60.0,
            sample_rate: 44_100.0,
            shutdown_requested: false,
            core_vars: HashMap::new(),
            hw_render: None,
            hw_render_error: None,
            egl_available: None,
        });

        let mut temp_rom_guard = TempFileGuard { path: None };

        let core_name = {
            let _guard = CtxGuard::enter(&mut ctx);
            unsafe {
                (fns.set_environment)(cb_environment);
                (fns.set_video_refresh)(cb_video_refresh);
                (fns.set_audio_sample)(cb_audio_sample);
                (fns.set_audio_sample_batch)(cb_audio_sample_batch);
                (fns.set_input_poll)(cb_input_poll);
                (fns.set_input_state)(cb_input_state);
                (fns.init)();
            }
            // RAII guard ensures `retro_deinit()` always runs on any `?` error path before `_lib` drops.
            let mut init_guard = CoreInitGuard {
                deinit: fns.deinit,
                unload_game: fns.unload_game,
                game_loaded: false,
                armed: true,
            };

            let mut sys_info = RetroSystemInfo {
                library_name: std::ptr::null(),
                library_version: std::ptr::null(),
                valid_extensions: std::ptr::null(),
                need_fullpath: false,
                block_extract: false,
            };
            unsafe { (fns.get_system_info)(&mut sys_info) };

            let lib_name = if !sys_info.library_name.is_null() {
                unsafe { CStr::from_ptr(sys_info.library_name) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                "libretro".to_string()
            };

            let is_zip = rom_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"));

            let (effective_path, rom_bytes): (PathBuf, Option<Vec<u8>>) =
                if is_zip && !sys_info.block_extract {
                    let valid_exts = parse_valid_extensions(sys_info.valid_extensions);
                    let extracted = zip_rom::extract_rom_from_zip(rom_path, &valid_exts)?;
                    if sys_info.need_fullpath {
                        let tmp = write_private_temp_rom(&extracted.filename, &extracted.bytes)?;
                        temp_rom_guard.path = Some(tmp.clone());
                        (tmp, None)
                    } else {
                        let virtual_path = rom_path.with_file_name(&extracted.filename);
                        (virtual_path, Some(extracted.bytes))
                    }
                } else if sys_info.need_fullpath {
                    (rom_path.to_path_buf(), None)
                } else {
                    (rom_path.to_path_buf(), Some(std::fs::read(rom_path)?))
                };

            let rom_cpath = CString::new(effective_path.to_string_lossy().as_bytes())
                .map_err(|_| EmulatorError::CoreError("NUL byte in ROM path".to_string()))?;

            let game_info = RetroGameInfo {
                path: rom_cpath.as_ptr(),
                data: rom_bytes
                    .as_ref()
                    .map(|b| b.as_ptr().cast::<c_void>())
                    .unwrap_or(std::ptr::null()),
                size: rom_bytes.as_ref().map(|b| b.len()).unwrap_or(0),
                meta: std::ptr::null(),
            };

            let loaded = unsafe { (fns.load_game)(&game_info) };
            if !loaded {
                let hw_detail = ctx
                    .hw_render_error
                    .as_deref()
                    .map(|r| format!(" (hardware rendering unavailable: {r})"))
                    .unwrap_or_default();
                return Err(EmulatorError::CoreError(format!(
                    "{lib_name} failed to load ROM '{}'{}",
                    rom_path.display(),
                    hw_detail
                )));
            }
            init_guard.game_loaded = true;

            let mut av_info = RetroSystemAvInfo {
                geometry: RetroGameGeometry {
                    base_width: 320,
                    base_height: 240,
                    max_width: 320,
                    max_height: 240,
                    aspect_ratio: 4.0 / 3.0,
                },
                timing: RetroSystemTiming {
                    fps: 60.0,
                    sample_rate: 44_100.0,
                },
            };
            unsafe { (fns.get_system_av_info)(&mut av_info) };
            if av_info.timing.fps > 1.0 && av_info.timing.fps < 240.0 {
                ctx.fps = av_info.timing.fps;
            }
            if av_info.timing.sample_rate > 4000.0 && av_info.timing.sample_rate < 192000.0 {
                ctx.sample_rate = av_info.timing.sample_rate;
            }

            // If hardware rendering was negotiated, resize FBO to max geometry and notify core.
            if let Some(hw) = ctx.hw_render.as_mut() {
                let fbo_w = av_info.geometry.max_width.max(av_info.geometry.base_width);
                let fbo_h = av_info.geometry.max_height.max(av_info.geometry.base_height);
                hw.ensure_fbo(fbo_w, fbo_h);
                hw.make_current();
                if let Some(reset_fn) = hw.context_reset {
                    unsafe { reset_fn() };
                }
            }

            // Ownership transfers to `LibretroSession::drop`.
            init_guard.armed = false;
            lib_name
        };

        ctx.audio = Some(AudioSink::new(ctx.sample_rate.round() as u32));

        Ok(Self {
            fns,
            ctx,
            core_name,
            game_loaded: true,
            temp_rom_file: temp_rom_guard.take(),
            _lib: lib,
        })
    }

    /// Returns the loaded Libretro core's reported name.
    pub fn core_name(&self) -> &str {
        &self.core_name
    }

    /// Returns the target frames per second reported by the core.
    pub fn target_fps(&self) -> f64 {
        self.ctx.fps
    }

    /// Returns `true` if the core requested shutdown via `RETRO_ENVIRONMENT_SHUTDOWN`.
    pub fn shutdown_requested(&self) -> bool {
        self.ctx.shutdown_requested
    }

    /// Toggles audio muting on the session's audio sink.
    pub fn set_muted(&mut self, muted: bool) {
        if let Some(sink) = &self.ctx.audio {
            sink.set_muted(muted);
        }
    }

    /// Runs a single emulation frame with `input`, plays audio, and returns the rendered
    /// `(width, height, 0x00RRGGBB pixels)` framebuffer if updated.
    pub fn step_frame(&mut self, input: &RetroPadState) -> Option<(u32, u32, Vec<u32>)> {
        self.ctx.input = *input;
        self.ctx.frame_updated = false;
        if let Some(hw) = &self.ctx.hw_render {
            hw.make_current();
        }
        {
            let _guard = CtxGuard::enter(&mut self.ctx);
            unsafe {
                (self.fns.run)();
            }
        }
        if self.ctx.frame_updated {
            self.ctx.last_frame.clone()
        } else {
            None
        }
    }

    /// Saves the full core emulation state to `path` (`F5`).
    pub fn save_state(&mut self, path: &Path) -> Result<(), EmulatorError> {
        let _guard = CtxGuard::enter(&mut self.ctx);
        let size = unsafe { (self.fns.serialize_size)() };
        if size == 0 {
            return Err(EmulatorError::SerializeUnsupported);
        }
        let mut buf = vec![0u8; size];
        let ok = unsafe { (self.fns.serialize)(buf.as_mut_ptr().cast::<c_void>(), size) };
        if !ok {
            return Err(EmulatorError::CoreError(
                "retro_serialize returned false".to_string(),
            ));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, buf)?;
        Ok(())
    }

    /// Restores the full core emulation state from `path` (`F6`).
    pub fn load_state(&mut self, path: &Path) -> Result<(), EmulatorError> {
        let data = std::fs::read(path)?;
        let _guard = CtxGuard::enter(&mut self.ctx);
        let expected = unsafe { (self.fns.serialize_size)() };
        if expected == 0 {
            return Err(EmulatorError::SerializeUnsupported);
        }
        if data.len() > expected.saturating_mul(2) {
            return Err(EmulatorError::StateSizeMismatch {
                expected,
                actual: data.len(),
            });
        }
        let ok = unsafe { (self.fns.unserialize)(data.as_ptr().cast::<c_void>(), data.len()) };
        if !ok {
            return Err(EmulatorError::CoreError(
                "retro_unserialize returned false".to_string(),
            ));
        }
        Ok(())
    }

    /// Resets the emulated console (`F8`).
    pub fn reset(&mut self) {
        let _guard = CtxGuard::enter(&mut self.ctx);
        unsafe {
            (self.fns.reset)();
        }
    }
}

impl Drop for LibretroSession {
    fn drop(&mut self) {
        self.ctx.audio = None;
        {
            let _guard = CtxGuard::enter(&mut self.ctx);
            if let Some(hw) = &self.ctx.hw_render {
                hw.make_current();
                if let Some(destroy_fn) = hw.context_destroy {
                    unsafe { destroy_fn() };
                }
            }
            unsafe {
                if self.game_loaded {
                    (self.fns.unload_game)();
                    self.game_loaded = false;
                }
                (self.fns.deinit)();
            }
        }
        // Destroy EGL/GL resources before `_lib` is closed.
        self.ctx.hw_render = None;
        if let Some(tmp) = self.temp_rom_file.take() {
            let _ = std::fs::remove_file(tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_conversion_0rgb1555_with_pitch() {
        // Pure red (r5=31), pure green (g5=31), pure blue (b5=31), white (all 31).
        let red: u16 = 31 << 10;
        let green: u16 = 31 << 5;
        let blue: u16 = 31;
        let white: u16 = (31 << 10) | (31 << 5) | 31;

        // 2x2 image with pitch = 6 bytes (4 bytes pixel data + 2 bytes padding per row).
        let mut raw = Vec::new();
        raw.extend_from_slice(&red.to_ne_bytes());
        raw.extend_from_slice(&green.to_ne_bytes());
        raw.extend_from_slice(&[0xAA, 0xBB]); // padding
        raw.extend_from_slice(&blue.to_ne_bytes());
        raw.extend_from_slice(&white.to_ne_bytes());
        raw.extend_from_slice(&[0xCC, 0xDD]); // padding

        let out = convert_frame_to_0rgb(PixelFormat::ZeroRgb1555, &raw, 2, 2, 6);
        assert_eq!(out, vec![0x00FF_0000, 0x0000_FF00, 0x0000_00FF, 0x00FF_FFFF]);
    }

    #[test]
    fn pixel_conversion_rgb565_with_pitch() {
        let red: u16 = 31 << 11;
        let green: u16 = 63 << 5;
        let blue: u16 = 31;
        let mid: u16 = (16 << 11) | (32 << 5) | 16;

        let mut raw = Vec::new();
        raw.extend_from_slice(&red.to_ne_bytes());
        raw.extend_from_slice(&green.to_ne_bytes());
        raw.extend_from_slice(&blue.to_ne_bytes());
        raw.extend_from_slice(&mid.to_ne_bytes());

        let out = convert_frame_to_0rgb(PixelFormat::Rgb565, &raw, 2, 2, 4);
        assert_eq!(out[0], 0x00FF_0000);
        assert_eq!(out[1], 0x0000_FF00);
        assert_eq!(out[2], 0x0000_00FF);
        // r5=16 -> 0x84, g6=32 -> 0x82, b5=16 -> 0x84
        assert_eq!(out[3], 0x0084_8284);
    }

    #[test]
    fn pixel_conversion_xrgb8888_strips_alpha() {
        let p0: u32 = 0xFF12_3456;
        let p1: u32 = 0xAB78_9ABC;
        let mut raw = Vec::new();
        raw.extend_from_slice(&p0.to_ne_bytes());
        raw.extend_from_slice(&p1.to_ne_bytes());

        let out = convert_frame_to_0rgb(PixelFormat::Xrgb8888, &raw, 2, 1, 8);
        assert_eq!(out, vec![0x0012_3456, 0x0078_9ABC]);
    }

    fn make_test_ctx() -> Box<CallbackContext> {
        Box::new(CallbackContext {
            pixel_format: PixelFormat::Rgb565,
            system_dir: CString::new("/tmp").unwrap(),
            save_dir: CString::new("/tmp").unwrap(),
            core_path: CString::new("/tmp/mock_core.so").unwrap(),
            last_frame: None,
            frame_updated: false,
            input: RetroPadState::default(),
            audio: Some(AudioSink::silent()),
            fps: 60.0,
            sample_rate: 44_100.0,
            shutdown_requested: false,
            core_vars: HashMap::new(),
            hw_render: None,
            hw_render_error: None,
            egl_available: None,
        })
    }

    #[test]
    fn video_buffer_len_checks_bounds_and_avoids_final_row_overread() {
        // 2x2 RGB565 (row_bytes = 4) with pitch = 8:
        // Valid buffer without trailing padding on last row is (2 - 1) * 8 + 4 = 12 bytes (NOT 16!).
        assert_eq!(
            checked_video_buffer_len(PixelFormat::Rgb565, 2, 2, 8),
            Some(12)
        );
        assert_eq!(checked_video_buffer_len(PixelFormat::Rgb565, 0, 2, 8), None);
        assert_eq!(checked_video_buffer_len(PixelFormat::Rgb565, 2, 0, 8), None);
        // pitch < row_bytes must be rejected.
        assert_eq!(checked_video_buffer_len(PixelFormat::Rgb565, 2, 2, 2), None);
        assert_eq!(
            checked_video_buffer_len(PixelFormat::Xrgb8888, 2, 2, 4),
            None
        );
        // Overflow / > isize::MAX must be rejected.
        assert_eq!(
            checked_video_buffer_len(PixelFormat::Xrgb8888, 100, 100, usize::MAX),
            None
        );

        // Passing an exact 12-byte buffer (no trailing padding past last row) into cb_video_refresh.
        let mut ctx = make_test_ctx();
        let red: u16 = 31 << 11;
        let blue: u16 = 31;
        let mut tight_buf = Vec::with_capacity(12);
        tight_buf.extend_from_slice(&red.to_ne_bytes());
        tight_buf.extend_from_slice(&blue.to_ne_bytes());
        tight_buf.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // row 0 pitch padding
        tight_buf.extend_from_slice(&blue.to_ne_bytes());
        tight_buf.extend_from_slice(&red.to_ne_bytes());
        assert_eq!(tight_buf.len(), 12);

        {
            let _guard = CtxGuard::enter(&mut ctx);
            unsafe {
                cb_video_refresh(tight_buf.as_ptr().cast::<c_void>(), 2, 2, 8);
            }
        }
        let (w, h, px) = ctx.last_frame.expect("frame should be captured");
        assert_eq!((w, h), (2, 2));
        assert_eq!(px, vec![0x00FF_0000, 0x0000_00FF, 0x0000_00FF, 0x00FF_0000]);
    }

    #[test]
    fn cb_video_refresh_ignores_hw_frame_buffer_valid_without_hw_context() {
        let mut ctx = make_test_ctx();
        {
            let _guard = CtxGuard::enter(&mut ctx);
            // Must NOT dereference `usize::MAX as *const c_void`!
            unsafe {
                cb_video_refresh(RETRO_HW_FRAME_BUFFER_VALID, 320, 240, 0);
            }
        }
        assert!(ctx.last_frame.is_none());
        assert!(!ctx.frame_updated);
    }

    #[test]
    fn core_init_guard_calls_deinit_on_early_return() {
        use std::sync::atomic::AtomicUsize;

        static DEINIT_CALLS: AtomicUsize = AtomicUsize::new(0);
        static UNLOAD_CALLS: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn mock_deinit() {
            DEINIT_CALLS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn mock_unload() {
            UNLOAD_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        DEINIT_CALLS.store(0, Ordering::SeqCst);
        UNLOAD_CALLS.store(0, Ordering::SeqCst);

        // Armed guard dropped on error before load_game -> calls deinit only.
        {
            let _guard = CoreInitGuard {
                deinit: mock_deinit,
                unload_game: mock_unload,
                game_loaded: false,
                armed: true,
            };
        }
        assert_eq!(DEINIT_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(UNLOAD_CALLS.load(Ordering::SeqCst), 0);

        // Armed guard dropped after load_game -> calls unload_game and deinit.
        {
            let _guard = CoreInitGuard {
                deinit: mock_deinit,
                unload_game: mock_unload,
                game_loaded: true,
                armed: true,
            };
        }
        assert_eq!(DEINIT_CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(UNLOAD_CALLS.load(Ordering::SeqCst), 1);

        // Disarmed guard -> calls neither.
        {
            let mut guard = CoreInitGuard {
                deinit: mock_deinit,
                unload_game: mock_unload,
                game_loaded: true,
                armed: true,
            };
            guard.armed = false;
        }
        assert_eq!(DEINIT_CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(UNLOAD_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn set_system_av_info_recreates_audio_sink_on_sample_rate_change() {
        let mut ctx = make_test_ctx();
        ctx.audio.as_ref().unwrap().set_muted(true);
        assert_eq!(ctx.audio.as_ref().unwrap().sample_rate(), 44_100);

        let mut av = RetroSystemAvInfo {
            geometry: RetroGameGeometry {
                base_width: 320,
                base_height: 240,
                max_width: 320,
                max_height: 240,
                aspect_ratio: 4.0 / 3.0,
            },
            timing: RetroSystemTiming {
                fps: 50.0,
                sample_rate: 48_000.0,
            },
        };

        let ok = {
            let _guard = CtxGuard::enter(&mut ctx);
            unsafe {
                cb_environment(
                    RETRO_ENVIRONMENT_SET_SYSTEM_AV_INFO,
                    (&mut av as *mut RetroSystemAvInfo).cast::<c_void>(),
                )
            }
        };
        assert!(ok);
        assert_eq!(ctx.fps, 50.0);
        assert_eq!(ctx.sample_rate, 48_000.0);
        assert_eq!(ctx.audio.as_ref().unwrap().sample_rate(), 48_000);
        // Preserves muted state across recreation.
        assert!(ctx.audio.as_ref().unwrap().is_muted());
    }

    #[test]
    fn core_variables_and_variadic_log_interface_work_safely() {
        let mut ctx = make_test_ctx();
        let k1 = CString::new("test_opt_a").unwrap();
        let v1 = CString::new("Option A; enabled|disabled").unwrap();
        let k_missing = CString::new("unknown_opt").unwrap();
        let vars = [
            RetroVariable {
                key: k1.as_ptr(),
                value: v1.as_ptr(),
            },
            RetroVariable {
                key: std::ptr::null(),
                value: std::ptr::null(),
            },
        ];

        {
            let _guard = CtxGuard::enter(&mut ctx);
            unsafe {
                assert!(cb_environment(
                    RETRO_ENVIRONMENT_SET_VARIABLES,
                    vars.as_ptr().cast_mut().cast::<c_void>(),
                ));

                let mut q = RetroVariable {
                    key: k1.as_ptr(),
                    value: std::ptr::null(),
                };
                assert!(cb_environment(
                    RETRO_ENVIRONMENT_GET_VARIABLE,
                    (&mut q as *mut RetroVariable).cast::<c_void>(),
                ));
                assert!(!q.value.is_null());
                assert_eq!(CStr::from_ptr(q.value).to_str().unwrap(), "enabled");

                let mut q2 = RetroVariable {
                    key: k_missing.as_ptr(),
                    value: std::ptr::null(),
                };
                assert!(!cb_environment(
                    RETRO_ENVIRONMENT_GET_VARIABLE,
                    (&mut q2 as *mut RetroVariable).cast::<c_void>(),
                ));
                assert!(q2.value.is_null());

                let mut updated = true;
                assert!(cb_environment(
                    RETRO_ENVIRONMENT_GET_VARIABLE_UPDATE,
                    (&mut updated as *mut bool).cast::<c_void>(),
                ));
                assert!(!updated);

                // Variadic log callback must accept arbitrary printf-style varargs cleanly.
                let mut log_cb = RetroLogCallback {
                    log: retro_log_noop,
                };
                assert!(cb_environment(
                    RETRO_ENVIRONMENT_GET_LOG_INTERFACE,
                    (&mut log_cb as *mut RetroLogCallback).cast::<c_void>(),
                ));
                let fmt = CString::new("test %d %s\n").unwrap();
                let arg = CString::new("ok").unwrap();
                (log_cb.log)(1, fmt.as_ptr(), 42 as c_int, arg.as_ptr());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hw_render_egl_fbo_readback_works_when_egl_present() {
        if !HwRenderContext::is_egl_available() {
            return;
        }
        let mut ctx = make_test_ctx();
        let mut hw_cb = RetroHwRenderCallback {
            context_type: RETRO_HW_CONTEXT_OPENGL_CORE,
            context_reset: None,
            get_current_framebuffer: None,
            get_proc_address: None,
            depth: true,
            stencil: false,
            bottom_left_origin: true,
            version_major: 3,
            version_minor: 3,
            cache_context: false,
            context_destroy: None,
            debug_context: false,
        };

        let ok = {
            let _guard = CtxGuard::enter(&mut ctx);
            unsafe {
                cb_environment(
                    RETRO_ENVIRONMENT_SET_HW_RENDER,
                    (&mut hw_cb as *mut RetroHwRenderCallback).cast::<c_void>(),
                )
            }
        };
        assert!(ok, "SET_HW_RENDER should succeed when EGL is available");
        assert!(hw_cb.get_current_framebuffer.is_some());
        assert!(hw_cb.get_proc_address.is_some());

        {
            let _guard = CtxGuard::enter(&mut ctx);
            let fbo = unsafe { (hw_cb.get_current_framebuffer.unwrap())() };
            assert_ne!(fbo, 0);

            // Clear FBO to pure green (0, 255, 0) via OpenGL and trigger cb_video_refresh(HW_VALID).
            let get_proc = hw_cb.get_proc_address.unwrap();
            let p_clear_color =
                unsafe { get_proc(CString::new("glClearColor").unwrap().as_ptr()) };
            let p_clear = unsafe { get_proc(CString::new("glClear").unwrap().as_ptr()) };
            assert!(!p_clear_color.is_null() && !p_clear.is_null());
            let gl_clear_color: unsafe extern "C" fn(f32, f32, f32, f32) =
                unsafe { std::mem::transmute(p_clear_color) };
            let gl_clear: unsafe extern "C" fn(c_uint) = unsafe { std::mem::transmute(p_clear) };
            unsafe {
                gl_clear_color(0.0, 1.0, 0.0, 1.0);
                gl_clear(0x0000_4000); // GL_COLOR_BUFFER_BIT
                cb_video_refresh(RETRO_HW_FRAME_BUFFER_VALID, 64, 64, 0);
            }
        }

        let (w, h, pixels) = ctx
            .last_frame
            .expect("HW render readback should produce a frame");
        assert_eq!((w, h), (64, 64));
        assert_eq!(pixels.len(), 64 * 64);
        assert_eq!(pixels[0], 0x0000_FF00);
    }

    #[test]
    fn zip_nes_rom_loads_into_fceumm_and_cleans_up_temp_file() {
        let paths = crate::catalog::EmulatorPaths::detect();
        let Some(core_path) = paths.find_libretro_core(crate::catalog::ConsoleId::Nes) else {
            return;
        };

        // Construct a minimal valid iNES 1.0 ROM (16B header + 16KB PRG + 8KB CHR) with an
        // infinite `JMP $8000` loop at the 6502 reset vector.
        let mut nes_rom = vec![0u8; 16 + 16_384 + 8_192];
        nes_rom[0..4].copy_from_slice(b"NES\x1a");
        nes_rom[4] = 1; // 1x 16KB PRG-ROM
        nes_rom[5] = 1; // 1x 8KB CHR-ROM
        // PRG offset 0 ($8000): JMP $8000 (0x4C, 0x00, 0x80)
        nes_rom[16] = 0x4C;
        nes_rom[17] = 0x00;
        nes_rom[18] = 0x80;
        // Reset vector at PRG $3FFC..$3FFE -> $8000
        nes_rom[16 + 0x3FFC] = 0x00;
        nes_rom[16 + 0x3FFD] = 0x80;

        let zip_bytes = zip_rom::test_helpers::build_zip(&[
            ("readme.txt", 0, b"ignore me", b"ignore me"),
            ("homebrew.nes", 0, &nes_rom, &nes_rom),
        ]);

        let tmp_dir = std::env::temp_dir().join(format!(
            "hypermachine-zip-nes-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let zip_path = tmp_dir.join("homebrew.zip");
        std::fs::write(&zip_path, &zip_bytes).unwrap();

        let temp_file_path: Option<PathBuf>;
        {
            let mut session = LibretroSession::load(
                &core_path,
                &zip_path,
                &tmp_dir.join("sys"),
                &tmp_dir.join("save"),
            )
            .expect("zipped NES ROM should load cleanly into Libretro core");
            temp_file_path = session.temp_rom_file.clone();
            let frame = session.step_frame(&RetroPadState::default());
            assert!(frame.is_some(), "NES core should render a frame from zipped ROM");
        }

        // If the core used need_fullpath (e.g. fceumm), verify temp extracted ROM was deleted on Drop.
        if let Some(p) = temp_file_path {
            assert!(
                !p.exists(),
                "extracted temp ROM {} should be cleaned up on Drop",
                p.display()
            );
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn n64_mupen64plus_loads_steps_frames_and_unloads_cleanly() {
        let paths = crate::catalog::EmulatorPaths::detect();
        let Some(core_path) = paths.find_libretro_core(crate::catalog::ConsoleId::N64) else {
            return;
        };

        // Build a minimal valid N64 `.z64` ROM whose IPL3 (ROM offset 0x40 -> SP DMEM 0xA4000040)
        // configures VI registers for NTSC 320x240 and loops so VI vertical blank interrupts fire.
        let mut n64_rom = vec![0u8; 1024 * 1024];
        n64_rom[0..4].copy_from_slice(&[0x80, 0x37, 0x12, 0x40]);
        n64_rom[0x08..0x0C].copy_from_slice(&0x8000_0400u32.to_be_bytes());
        n64_rom[0x3E] = b'E';
        let insns: [u32; 25] = [
            0x3C08_A440, // lui $t0, 0xA440 (VI base)
            0x3409_3002, // ori $t1, $zero, 0x3002 (VI_CONTROL)
            0xAD09_0000, // sw  $t1, 0x00($t0)
            0x3C09_0010, // lui $t1, 0x0010 (VI_ORIGIN)
            0xAD09_0004, // sw  $t1, 0x04($t0)
            0x3409_0140, // ori $t1, $zero, 320 (VI_WIDTH)
            0xAD09_0008, // sw  $t1, 0x08($t0)
            0x3409_0002, // ori $t1, $zero, 2 (VI_V_INTR)
            0xAD09_000C, // sw  $t1, 0x0C($t0)
            0x3409_020D, // ori $t1, $zero, 0x20D (VI_V_SYNC)
            0xAD09_0018, // sw  $t1, 0x18($t0)
            0x3409_0C15, // ori $t1, $zero, 0xC15 (VI_H_SYNC)
            0xAD09_001C, // sw  $t1, 0x1C($t0)
            0x3C09_006C, // lui $t1, 0x006C
            0x3529_02EC, // ori $t1, $t1, 0x02EC (VI_H_START)
            0xAD09_0024, // sw  $t1, 0x24($t0)
            0x3C09_0025, // lui $t1, 0x0025
            0x3529_01FF, // ori $t1, $t1, 0x01FF (VI_V_START)
            0xAD09_0028, // sw  $t1, 0x28($t0)
            0x3409_0200, // ori $t1, $zero, 0x200 (VI_X_SCALE)
            0xAD09_0030, // sw  $t1, 0x30($t0)
            0x3409_0400, // ori $t1, $zero, 0x400 (VI_Y_SCALE)
            0xAD09_0034, // sw  $t1, 0x34($t0)
            0x1000_FFFF, // beq $zero, $zero, -1 (self-loop)
            0x0000_0000, // nop
        ];
        for (i, ins) in insns.iter().enumerate() {
            let off = 0x40 + i * 4;
            n64_rom[off..off + 4].copy_from_slice(&ins.to_be_bytes());
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "hypermachine-n64-real-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let rom_path = tmp_dir.join("mini_n64.z64");
        std::fs::write(&rom_path, &n64_rom).unwrap();

        {
            let mut session = LibretroSession::load(
                &core_path,
                &rom_path,
                &tmp_dir.join("sys"),
                &tmp_dir.join("save"),
            )
            .expect("mupen64plus_next_libretro should load N64 ROM cleanly");

            let mut got_frame = false;
            for _ in 0..3 {
                if let Some((w, h, pixels)) = session.step_frame(&RetroPadState::default()) {
                    assert!(w > 0 && h > 0);
                    assert_eq!(pixels.len(), (w as usize) * (h as usize));
                    got_frame = true;
                    break;
                }
            }
            assert!(got_frame, "N64 core should produce a video frame");
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
