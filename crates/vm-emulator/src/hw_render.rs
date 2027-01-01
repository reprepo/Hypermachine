//! Optional offscreen EGL/OpenGL hardware-render backend for Libretro cores that request
//! `RETRO_ENVIRONMENT_SET_HW_RENDER` (such as `mupen64plus_next_libretro.so` with GLideN64).
//!
//! On Linux, dynamically loads `libEGL.so.1` and `libGL.so.1` via `dlopen` (zero compile-time
//! crate dependencies), creates an offscreen EGL context (pbuffer or surfaceless Mesa fallback),
//! binds an RGBA8 + Depth/Stencil FBO, and reads rendered frames back via `glReadPixels` into
//! `0x00RRGGBB` pixel buffers.

use std::ffi::{c_char, c_uint, c_void};

// Libretro HW context type constants (`enum retro_hw_context_type`).
pub const RETRO_HW_CONTEXT_OPENGL: c_uint = 1;
pub const RETRO_HW_CONTEXT_OPENGLES2: c_uint = 2;
pub const RETRO_HW_CONTEXT_OPENGL_CORE: c_uint = 3;
pub const RETRO_HW_CONTEXT_OPENGLES3: c_uint = 4;
pub const RETRO_HW_CONTEXT_OPENGLES_VERSION: c_uint = 5;

/// Libretro `struct retro_hw_render_callback` ABI layout.
#[repr(C)]
pub struct RetroHwRenderCallback {
    pub context_type: c_uint,
    pub context_reset: Option<unsafe extern "C" fn()>,
    pub get_current_framebuffer: Option<unsafe extern "C" fn() -> usize>,
    pub get_proc_address: Option<unsafe extern "C" fn(*const c_char) -> *const c_void>,
    pub depth: bool,
    pub stencil: bool,
    pub bottom_left_origin: bool,
    pub version_major: c_uint,
    pub version_minor: c_uint,
    pub cache_context: bool,
    pub context_destroy: Option<unsafe extern "C" fn()>,
    pub debug_context: bool,
}

/// Active offscreen hardware-render context owned by a `LibretroSession`.
pub struct HwRenderContext {
    pub context_reset: Option<unsafe extern "C" fn()>,
    pub context_destroy: Option<unsafe extern "C" fn()>,
    pub bottom_left_origin: bool,
    pub depth: bool,
    pub stencil: bool,
    inner: platform::EglContext,
}

impl HwRenderContext {
    /// Attempts to create an offscreen OpenGL/GLES context for a `SET_HW_RENDER` request.
    pub fn create(cb: &RetroHwRenderCallback) -> Result<Self, String> {
        let supported = matches!(
            cb.context_type,
            RETRO_HW_CONTEXT_OPENGL
                | RETRO_HW_CONTEXT_OPENGL_CORE
                | RETRO_HW_CONTEXT_OPENGLES2
                | RETRO_HW_CONTEXT_OPENGLES3
                | RETRO_HW_CONTEXT_OPENGLES_VERSION
        );
        if !supported {
            return Err(format!(
                "unsupported Libretro HW context type {} (only OpenGL / OpenGL Core / GLES supported)",
                cb.context_type
            ));
        }

        let inner = platform::EglContext::new(
            cb.context_type,
            cb.version_major,
            cb.version_minor,
            cb.depth,
            cb.stencil,
        )?;
        Ok(Self {
            context_reset: cb.context_reset,
            context_destroy: cb.context_destroy,
            bottom_left_origin: cb.bottom_left_origin,
            depth: cb.depth,
            stencil: cb.stencil,
            inner,
        })
    }

    /// Returns `true` if offscreen EGL/OpenGL rendering is available on this host.
    pub fn is_egl_available() -> bool {
        platform::is_egl_available()
    }

    /// Makes the offscreen OpenGL context current on the calling thread.
    pub fn make_current(&self) -> bool {
        self.inner.make_current()
    }

    /// Ensures the offscreen FBO is at least `width x height` and binds it.
    pub fn ensure_fbo(&mut self, width: u32, height: u32) {
        self.inner.ensure_fbo(width, height, self.depth, self.stencil);
    }

    /// Returns the GL framebuffer object ID passed to the core via `get_current_framebuffer`.
    pub fn fbo_id(&self) -> usize {
        self.inner.fbo_id()
    }

    /// Resolves an OpenGL/EGL extension function pointer for the core's `get_proc_address`.
    pub fn get_proc_address(&self, name: *const c_char) -> *const c_void {
        self.inner.get_proc_address(name)
    }

    /// Reads the rendered `(width, height)` region from the offscreen FBO into packed `0x00RRGGBB`.
    pub fn read_frame_0rgb(&mut self, width: u32, height: u32) -> Option<Vec<u32>> {
        self.inner
            .read_frame_0rgb(width, height, self.bottom_left_origin, self.depth, self.stencil)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{c_int, CString};

    const EGL_SUCCESS: c_int = 0x3000;
    const EGL_SURFACE_TYPE: c_int = 0x3033;
    const EGL_PBUFFER_BIT: c_int = 0x0001;
    const EGL_RENDERABLE_TYPE: c_int = 0x3040;
    const EGL_OPENGL_ES2_BIT: c_int = 0x0004;
    const EGL_OPENGL_BIT: c_int = 0x0008;
    const EGL_OPENGL_ES3_BIT: c_int = 0x0040;
    const EGL_RED_SIZE: c_int = 0x3024;
    const EGL_GREEN_SIZE: c_int = 0x3023;
    const EGL_BLUE_SIZE: c_int = 0x3022;
    const EGL_ALPHA_SIZE: c_int = 0x3021;
    const EGL_DEPTH_SIZE: c_int = 0x3025;
    const EGL_STENCIL_SIZE: c_int = 0x3026;
    const EGL_WIDTH: c_int = 0x3057;
    const EGL_HEIGHT: c_int = 0x3056;
    const EGL_NONE: c_int = 0x3038;
    const EGL_OPENGL_ES_API: c_uint = 0x30A0;
    const EGL_OPENGL_API: c_uint = 0x30A2;
    const EGL_CONTEXT_MAJOR_VERSION: c_int = 0x3098;
    const EGL_CONTEXT_MINOR_VERSION: c_int = 0x30FB;
    const EGL_CONTEXT_OPENGL_PROFILE_MASK: c_int = 0x30FD;
    const EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT: c_int = 0x0001;
    const EGL_PLATFORM_SURFACELESS_MESA: c_uint = 0x31DD;

    // GL constants.
    const GL_TEXTURE_2D: c_uint = 0x0DE1;
    const GL_RGBA: c_uint = 0x1908;
    const GL_RGBA8: c_int = 0x8058;
    const GL_UNSIGNED_BYTE: c_uint = 0x1401;
    const GL_TEXTURE_MIN_FILTER: c_uint = 0x2801;
    const GL_TEXTURE_MAG_FILTER: c_uint = 0x2800;
    const GL_NEAREST: c_int = 0x2600;
    const GL_FRAMEBUFFER: c_uint = 0x8D40;
    const GL_READ_FRAMEBUFFER: c_uint = 0x8CA8;
    const GL_RENDERBUFFER: c_uint = 0x8D41;
    const GL_COLOR_ATTACHMENT0: c_uint = 0x8CE0;
    const GL_DEPTH_ATTACHMENT: c_uint = 0x8D00;
    const GL_DEPTH_STENCIL_ATTACHMENT: c_uint = 0x821A;
    const GL_DEPTH_COMPONENT24: c_uint = 0x81A6;
    const GL_DEPTH24_STENCIL8: c_uint = 0x88F0;
    const GL_PACK_ALIGNMENT: c_uint = 0x0D05;
    const GL_PACK_ROW_LENGTH: c_uint = 0x0D02;

    type EglDisplay = *mut c_void;
    type EglConfig = *mut c_void;
    type EglSurface = *mut c_void;
    type EglContextPtr = *mut c_void;

    type FnEglGetDisplay = unsafe extern "C" fn(*mut c_void) -> EglDisplay;
    type FnEglGetPlatformDisplayExt =
        unsafe extern "C" fn(c_uint, *mut c_void, *const c_int) -> EglDisplay;
    type FnEglInitialize = unsafe extern "C" fn(EglDisplay, *mut c_int, *mut c_int) -> c_uint;
    type FnEglTerminate = unsafe extern "C" fn(EglDisplay) -> c_uint;
    type FnEglBindApi = unsafe extern "C" fn(c_uint) -> c_uint;
    type FnEglChooseConfig =
        unsafe extern "C" fn(EglDisplay, *const c_int, *mut EglConfig, c_int, *mut c_int) -> c_uint;
    type FnEglCreatePbufferSurface =
        unsafe extern "C" fn(EglDisplay, EglConfig, *const c_int) -> EglSurface;
    type FnEglDestroySurface = unsafe extern "C" fn(EglDisplay, EglSurface) -> c_uint;
    type FnEglCreateContext =
        unsafe extern "C" fn(EglDisplay, EglConfig, EglContextPtr, *const c_int) -> EglContextPtr;
    type FnEglDestroyContext = unsafe extern "C" fn(EglDisplay, EglContextPtr) -> c_uint;
    type FnEglMakeCurrent =
        unsafe extern "C" fn(EglDisplay, EglSurface, EglSurface, EglContextPtr) -> c_uint;
    type FnEglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *const c_void;
    type FnEglGetError = unsafe extern "C" fn() -> c_int;

    type FnGlGenIds = unsafe extern "C" fn(c_int, *mut c_uint);
    type FnGlDeleteIds = unsafe extern "C" fn(c_int, *const c_uint);
    type FnGlBindTarget = unsafe extern "C" fn(c_uint, c_uint);
    type FnGlTexImage2D = unsafe extern "C" fn(
        c_uint,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        c_uint,
        c_uint,
        *const c_void,
    );
    type FnGlTexParameteri = unsafe extern "C" fn(c_uint, c_uint, c_int);
    type FnGlFramebufferTexture2D =
        unsafe extern "C" fn(c_uint, c_uint, c_uint, c_uint, c_int);
    type FnGlRenderbufferStorage = unsafe extern "C" fn(c_uint, c_uint, c_int, c_int);
    type FnGlFramebufferRenderbuffer =
        unsafe extern "C" fn(c_uint, c_uint, c_uint, c_uint);
    type FnGlReadPixels =
        unsafe extern "C" fn(c_int, c_int, c_int, c_int, c_uint, c_uint, *mut c_void);
    type FnGlPixelStorei = unsafe extern "C" fn(c_uint, c_int);

    unsafe fn dlsym_opt<T: Copy>(lib: *mut c_void, name: &str) -> Option<T> {
        let cs = CString::new(name).ok()?;
        let p = libc::dlsym(lib, cs.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    unsafe fn gl_proc_opt<T: Copy>(
        get_proc: FnEglGetProcAddress,
        gl_lib: *mut c_void,
        name: &str,
    ) -> Option<T> {
        let cs = CString::new(name).ok()?;
        let p = get_proc(cs.as_ptr());
        if !p.is_null() {
            return Some(std::mem::transmute_copy(&p));
        }
        if !gl_lib.is_null() {
            let p2 = libc::dlsym(gl_lib, cs.as_ptr());
            if !p2.is_null() {
                return Some(std::mem::transmute_copy(&p2));
            }
        }
        None
    }

    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static EGL_DISPLAY_REFS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
    static EGL_AVAILABLE_CACHE: OnceLock<bool> = OnceLock::new();

    fn egl_refs_lock() -> std::sync::MutexGuard<'static, HashMap<usize, usize>> {
        EGL_DISPLAY_REFS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    unsafe fn release_egl_display(display: EglDisplay, egl_terminate: FnEglTerminate) {
        if display.is_null() {
            return;
        }
        let mut refs = egl_refs_lock();
        let key = display as usize;
        let should_terminate = match refs.get_mut(&key) {
            Some(count) if *count > 1 => {
                *count -= 1;
                false
            }
            Some(_) => {
                refs.remove(&key);
                true
            }
            None => false,
        };
        if should_terminate {
            let _ = egl_terminate(display);
        }
    }

    pub fn is_egl_available() -> bool {
        *EGL_AVAILABLE_CACHE.get_or_init(|| {
            EglContext::new(RETRO_HW_CONTEXT_OPENGL_CORE, 3, 3, true, false).is_ok()
        })
    }

    pub struct EglContext {
        egl_lib: *mut c_void,
        gl_lib: *mut c_void,
        display: EglDisplay,
        surface: EglSurface,
        context: EglContextPtr,
        egl_make_current: FnEglMakeCurrent,
        egl_destroy_context: FnEglDestroyContext,
        egl_destroy_surface: FnEglDestroySurface,
        egl_terminate: FnEglTerminate,
        egl_get_proc_address: FnEglGetProcAddress,
        gl_gen_framebuffers: Option<FnGlGenIds>,
        gl_delete_framebuffers: Option<FnGlDeleteIds>,
        gl_bind_framebuffer: Option<FnGlBindTarget>,
        gl_gen_textures: Option<FnGlGenIds>,
        gl_delete_textures: Option<FnGlDeleteIds>,
        gl_bind_texture: Option<FnGlBindTarget>,
        gl_tex_image_2d: Option<FnGlTexImage2D>,
        gl_tex_parameteri: Option<FnGlTexParameteri>,
        gl_framebuffer_texture_2d: Option<FnGlFramebufferTexture2D>,
        gl_gen_renderbuffers: Option<FnGlGenIds>,
        gl_delete_renderbuffers: Option<FnGlDeleteIds>,
        gl_bind_renderbuffer: Option<FnGlBindTarget>,
        gl_renderbuffer_storage: Option<FnGlRenderbufferStorage>,
        gl_framebuffer_renderbuffer: Option<FnGlFramebufferRenderbuffer>,
        gl_read_pixels: Option<FnGlReadPixels>,
        gl_pixel_storei: Option<FnGlPixelStorei>,
        fbo: c_uint,
        color_tex: c_uint,
        depth_rb: c_uint,
        fbo_w: u32,
        fbo_h: u32,
        readback_buf: Vec<u8>,
    }

    // Safety: exclusively owned by a single `LibretroSession`.
    unsafe impl Send for EglContext {}

    impl EglContext {
        pub fn new(
            context_type: c_uint,
            version_major: c_uint,
            version_minor: c_uint,
            depth: bool,
            stencil: bool,
        ) -> Result<Self, String> {
            let egl_name = CString::new("libEGL.so.1").unwrap();
            let egl_lib =
                unsafe { libc::dlopen(egl_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if egl_lib.is_null() {
                return Err("libEGL.so.1 not found on host".to_string());
            }

            let is_gles = matches!(
                context_type,
                RETRO_HW_CONTEXT_OPENGLES2
                    | RETRO_HW_CONTEXT_OPENGLES3
                    | RETRO_HW_CONTEXT_OPENGLES_VERSION
            );
            let gl_lib_name = if is_gles { "libGLESv2.so.2" } else { "libGL.so.1" };
            let gl_cname = CString::new(gl_lib_name).unwrap();
            let gl_lib =
                unsafe { libc::dlopen(gl_cname.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };

            let init_res = unsafe {
                Self::init_egl(
                    egl_lib,
                    gl_lib,
                    context_type,
                    is_gles,
                    version_major,
                    version_minor,
                    depth,
                    stencil,
                )
            };
            if init_res.is_err() {
                unsafe {
                    if !gl_lib.is_null() {
                        libc::dlclose(gl_lib);
                    }
                    libc::dlclose(egl_lib);
                }
            }
            init_res
        }

        #[allow(clippy::too_many_arguments)]
        unsafe fn init_egl(
            egl_lib: *mut c_void,
            gl_lib: *mut c_void,
            context_type: c_uint,
            is_gles: bool,
            version_major: c_uint,
            version_minor: c_uint,
            depth: bool,
            stencil: bool,
        ) -> Result<Self, String> {
            let egl_get_display: FnEglGetDisplay =
                dlsym_opt(egl_lib, "eglGetDisplay").ok_or("missing eglGetDisplay")?;
            let egl_initialize: FnEglInitialize =
                dlsym_opt(egl_lib, "eglInitialize").ok_or("missing eglInitialize")?;
            let egl_terminate: FnEglTerminate =
                dlsym_opt(egl_lib, "eglTerminate").ok_or("missing eglTerminate")?;
            let egl_bind_api: FnEglBindApi =
                dlsym_opt(egl_lib, "eglBindAPI").ok_or("missing eglBindAPI")?;
            let egl_choose_config: FnEglChooseConfig =
                dlsym_opt(egl_lib, "eglChooseConfig").ok_or("missing eglChooseConfig")?;
            let egl_create_pbuffer: FnEglCreatePbufferSurface =
                dlsym_opt(egl_lib, "eglCreatePbufferSurface")
                    .ok_or("missing eglCreatePbufferSurface")?;
            let egl_destroy_surface: FnEglDestroySurface =
                dlsym_opt(egl_lib, "eglDestroySurface").ok_or("missing eglDestroySurface")?;
            let egl_create_context: FnEglCreateContext =
                dlsym_opt(egl_lib, "eglCreateContext").ok_or("missing eglCreateContext")?;
            let egl_destroy_context: FnEglDestroyContext =
                dlsym_opt(egl_lib, "eglDestroyContext").ok_or("missing eglDestroyContext")?;
            let egl_make_current: FnEglMakeCurrent =
                dlsym_opt(egl_lib, "eglMakeCurrent").ok_or("missing eglMakeCurrent")?;
            let egl_get_proc_address: FnEglGetProcAddress =
                dlsym_opt(egl_lib, "eglGetProcAddress").ok_or("missing eglGetProcAddress")?;
            let egl_get_error: Option<FnEglGetError> = dlsym_opt(egl_lib, "eglGetError");

            // Prefer Mesa surfaceless display for offscreen FBO rendering (avoids X11 DRI3
            // conflicts and stays isolated from any GUI display), falling back to default display.
            // Guard EGL display init/terminate with a process-wide refcount because EGLDisplay
            // handles are process singletons and eglTerminate is NOT reference-counted.
            let display = {
                let mut refs = egl_refs_lock();
                let mut maj: c_int = 0;
                let mut min: c_int = 0;
                let mut chosen: EglDisplay = std::ptr::null_mut();

                let ext_name = CString::new("eglGetPlatformDisplayEXT").unwrap();
                let ext_ptr = egl_get_proc_address(ext_name.as_ptr());
                if !ext_ptr.is_null() {
                    let get_plat: FnEglGetPlatformDisplayExt = std::mem::transmute_copy(&ext_ptr);
                    let d = get_plat(
                        EGL_PLATFORM_SURFACELESS_MESA,
                        std::ptr::null_mut(),
                        std::ptr::null(),
                    );
                    if !d.is_null() && egl_initialize(d, &mut maj, &mut min) != 0 {
                        chosen = d;
                    }
                }

                if chosen.is_null() {
                    let d = egl_get_display(std::ptr::null_mut());
                    if !d.is_null() && egl_initialize(d, &mut maj, &mut min) != 0 {
                        chosen = d;
                    }
                }

                if chosen.is_null() {
                    let err = egl_get_error.map(|f| f()).unwrap_or(EGL_SUCCESS);
                    return Err(format!("eglInitialize failed (EGL error 0x{err:x})"));
                }

                *refs.entry(chosen as usize).or_insert(0) += 1;
                chosen
            };

            let api = if is_gles {
                EGL_OPENGL_ES_API
            } else {
                EGL_OPENGL_API
            };
            if egl_bind_api(api) == 0 {
                release_egl_display(display, egl_terminate);
                return Err("eglBindAPI failed".to_string());
            }

            let renderable = match context_type {
                RETRO_HW_CONTEXT_OPENGLES2 => EGL_OPENGL_ES2_BIT,
                RETRO_HW_CONTEXT_OPENGLES3 | RETRO_HW_CONTEXT_OPENGLES_VERSION => {
                    EGL_OPENGL_ES3_BIT
                }
                _ => EGL_OPENGL_BIT,
            };
            let cfg_attrs = [
                EGL_SURFACE_TYPE,
                EGL_PBUFFER_BIT,
                EGL_RENDERABLE_TYPE,
                renderable,
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_DEPTH_SIZE,
                if depth { 24 } else { 0 },
                EGL_STENCIL_SIZE,
                if stencil { 8 } else { 0 },
                EGL_NONE,
            ];
            let mut config: EglConfig = std::ptr::null_mut();
            let mut num_cfg: c_int = 0;
            if egl_choose_config(display, cfg_attrs.as_ptr(), &mut config, 1, &mut num_cfg) == 0
                || num_cfg == 0
            {
                release_egl_display(display, egl_terminate);
                return Err("eglChooseConfig found no compatible OpenGL config".to_string());
            }

            let pb_attrs = [EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE];
            let surface = egl_create_pbuffer(display, config, pb_attrs.as_ptr());

            let ctx_attrs: Vec<c_int> = if context_type == RETRO_HW_CONTEXT_OPENGL_CORE
                && version_major > 0
            {
                vec![
                    EGL_CONTEXT_MAJOR_VERSION,
                    version_major as c_int,
                    EGL_CONTEXT_MINOR_VERSION,
                    version_minor as c_int,
                    EGL_CONTEXT_OPENGL_PROFILE_MASK,
                    EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT,
                    EGL_NONE,
                ]
            } else if is_gles {
                let major = if version_major > 0 {
                    version_major as c_int
                } else if context_type == RETRO_HW_CONTEXT_OPENGLES3 {
                    3
                } else {
                    2
                };
                vec![
                    EGL_CONTEXT_MAJOR_VERSION,
                    major,
                    EGL_CONTEXT_MINOR_VERSION,
                    version_minor as c_int,
                    EGL_NONE,
                ]
            } else if version_major > 0 {
                vec![
                    EGL_CONTEXT_MAJOR_VERSION,
                    version_major as c_int,
                    EGL_CONTEXT_MINOR_VERSION,
                    version_minor as c_int,
                    EGL_NONE,
                ]
            } else {
                vec![EGL_NONE]
            };

            let mut context =
                egl_create_context(display, config, std::ptr::null_mut(), ctx_attrs.as_ptr());
            if context.is_null() {
                // Retry without explicit version/profile attributes.
                let fallback = [EGL_NONE];
                context =
                    egl_create_context(display, config, std::ptr::null_mut(), fallback.as_ptr());
            }
            if context.is_null() {
                if !surface.is_null() {
                    egl_destroy_surface(display, surface);
                }
                release_egl_display(display, egl_terminate);
                return Err("eglCreateContext failed".to_string());
            }

            if egl_make_current(display, surface, surface, context) == 0 {
                egl_destroy_context(display, context);
                if !surface.is_null() {
                    egl_destroy_surface(display, surface);
                }
                release_egl_display(display, egl_terminate);
                return Err("eglMakeCurrent failed".to_string());
            }

            let mut inst = Self {
                egl_lib,
                gl_lib,
                display,
                surface,
                context,
                egl_make_current,
                egl_destroy_context,
                egl_destroy_surface,
                egl_terminate,
                egl_get_proc_address,
                gl_gen_framebuffers: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glGenFramebuffers",
                ),
                gl_delete_framebuffers: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glDeleteFramebuffers",
                ),
                gl_bind_framebuffer: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glBindFramebuffer",
                ),
                gl_gen_textures: gl_proc_opt(egl_get_proc_address, gl_lib, "glGenTextures"),
                gl_delete_textures: gl_proc_opt(egl_get_proc_address, gl_lib, "glDeleteTextures"),
                gl_bind_texture: gl_proc_opt(egl_get_proc_address, gl_lib, "glBindTexture"),
                gl_tex_image_2d: gl_proc_opt(egl_get_proc_address, gl_lib, "glTexImage2D"),
                gl_tex_parameteri: gl_proc_opt(egl_get_proc_address, gl_lib, "glTexParameteri"),
                gl_framebuffer_texture_2d: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glFramebufferTexture2D",
                ),
                gl_gen_renderbuffers: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glGenRenderbuffers",
                ),
                gl_delete_renderbuffers: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glDeleteRenderbuffers",
                ),
                gl_bind_renderbuffer: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glBindRenderbuffer",
                ),
                gl_renderbuffer_storage: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glRenderbufferStorage",
                ),
                gl_framebuffer_renderbuffer: gl_proc_opt(
                    egl_get_proc_address,
                    gl_lib,
                    "glFramebufferRenderbuffer",
                ),
                gl_read_pixels: gl_proc_opt(egl_get_proc_address, gl_lib, "glReadPixels"),
                gl_pixel_storei: gl_proc_opt(egl_get_proc_address, gl_lib, "glPixelStorei"),
                fbo: 0,
                color_tex: 0,
                depth_rb: 0,
                fbo_w: 0,
                fbo_h: 0,
                readback_buf: Vec::new(),
            };
            inst.ensure_fbo(640, 480, depth, stencil);
            Ok(inst)
        }

        pub fn make_current(&self) -> bool {
            unsafe { (self.egl_make_current)(self.display, self.surface, self.surface, self.context) != 0 }
        }

        pub fn fbo_id(&self) -> usize {
            self.fbo as usize
        }

        pub fn get_proc_address(&self, name: *const c_char) -> *const c_void {
            if name.is_null() {
                return std::ptr::null();
            }
            unsafe {
                let p = (self.egl_get_proc_address)(name);
                if !p.is_null() {
                    return p;
                }
                if !self.gl_lib.is_null() {
                    return libc::dlsym(self.gl_lib, name).cast::<c_void>();
                }
                std::ptr::null()
            }
        }

        pub fn ensure_fbo(&mut self, width: u32, height: u32, depth: bool, stencil: bool) {
            let w = width.clamp(64, 2048);
            let h = height.clamp(64, 2048);
            if self.fbo != 0 && self.fbo_w >= w && self.fbo_h >= h {
                return;
            }
            if !self.make_current() {
                return;
            }
            let (
                Some(gen_fb),
                Some(bind_fb),
                Some(gen_tex),
                Some(bind_tex),
                Some(tex_img),
                Some(tex_param),
                Some(fb_tex),
            ) = (
                self.gl_gen_framebuffers,
                self.gl_bind_framebuffer,
                self.gl_gen_textures,
                self.gl_bind_texture,
                self.gl_tex_image_2d,
                self.gl_tex_parameteri,
                self.gl_framebuffer_texture_2d,
            )
            else {
                return;
            };

            unsafe {
                if self.fbo == 0 {
                    gen_fb(1, &mut self.fbo);
                }
                if self.color_tex == 0 {
                    gen_tex(1, &mut self.color_tex);
                }

                bind_tex(GL_TEXTURE_2D, self.color_tex);
                tex_img(
                    GL_TEXTURE_2D,
                    0,
                    GL_RGBA8,
                    w as c_int,
                    h as c_int,
                    0,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    std::ptr::null(),
                );
                tex_param(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
                tex_param(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);

                bind_fb(GL_FRAMEBUFFER, self.fbo);
                fb_tex(
                    GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0,
                    GL_TEXTURE_2D,
                    self.color_tex,
                    0,
                );

                if depth || stencil {
                    if let (Some(gen_rb), Some(bind_rb), Some(rb_storage), Some(fb_rb)) = (
                        self.gl_gen_renderbuffers,
                        self.gl_bind_renderbuffer,
                        self.gl_renderbuffer_storage,
                        self.gl_framebuffer_renderbuffer,
                    ) {
                        if self.depth_rb == 0 {
                            gen_rb(1, &mut self.depth_rb);
                        }
                        bind_rb(GL_RENDERBUFFER, self.depth_rb);
                        let (fmt, attach) = if stencil {
                            (GL_DEPTH24_STENCIL8, GL_DEPTH_STENCIL_ATTACHMENT)
                        } else {
                            (GL_DEPTH_COMPONENT24, GL_DEPTH_ATTACHMENT)
                        };
                        rb_storage(GL_RENDERBUFFER, fmt, w as c_int, h as c_int);
                        fb_rb(GL_FRAMEBUFFER, attach, GL_RENDERBUFFER, self.depth_rb);
                    }
                }

                self.fbo_w = w;
                self.fbo_h = h;
            }
        }

        pub fn read_frame_0rgb(
            &mut self,
            width: u32,
            height: u32,
            bottom_left_origin: bool,
            depth: bool,
            stencil: bool,
        ) -> Option<Vec<u32>> {
            if width == 0 || height == 0 || self.fbo == 0 {
                return None;
            }
            if !self.make_current() {
                return None;
            }
            let (Some(bind_fb), Some(read_pixels)) =
                (self.gl_bind_framebuffer, self.gl_read_pixels)
            else {
                return None;
            };

            let read_w = width.min(self.fbo_w);
            let read_h = height.min(self.fbo_h);
            let needed = (read_w as usize)
                .checked_mul(read_h as usize)
                .and_then(|v| v.checked_mul(4))?;
            if self.readback_buf.len() < needed {
                self.readback_buf.resize(needed, 0);
            }

            unsafe {
                bind_fb(GL_READ_FRAMEBUFFER, self.fbo);
                if let Some(ps) = self.gl_pixel_storei {
                    ps(GL_PACK_ALIGNMENT, 4);
                    ps(GL_PACK_ROW_LENGTH, 0);
                }
                read_pixels(
                    0,
                    0,
                    read_w as c_int,
                    read_h as c_int,
                    GL_RGBA,
                    GL_UNSIGNED_BYTE,
                    self.readback_buf.as_mut_ptr().cast::<c_void>(),
                );
            }

            let rw = read_w as usize;
            let rh = read_h as usize;
            let out_w = width as usize;
            let out_h = height as usize;
            let mut out = vec![0u32; out_w.checked_mul(out_h)?];

            for y in 0..rh {
                let src_y = if bottom_left_origin { rh - 1 - y } else { y };
                let src_row = &self.readback_buf[src_y * rw * 4..(src_y + 1) * rw * 4];
                let dst_row = &mut out[y * out_w..y * out_w + rw];
                for (x, px) in src_row.chunks_exact(4).enumerate() {
                    let r = px[0] as u32;
                    let g = px[1] as u32;
                    let b = px[2] as u32;
                    dst_row[x] = (r << 16) | (g << 8) | b;
                }
            }

            // If core rendered larger than our current FBO, grow FBO for the next frame.
            if width > self.fbo_w || height > self.fbo_h {
                self.ensure_fbo(width, height, depth, stencil);
            }

            Some(out)
        }
    }

    impl Drop for EglContext {
        fn drop(&mut self) {
            unsafe {
                if self.make_current() {
                    if self.depth_rb != 0 {
                        if let Some(del) = self.gl_delete_renderbuffers {
                            del(1, &self.depth_rb);
                        }
                    }
                    if self.color_tex != 0 {
                        if let Some(del) = self.gl_delete_textures {
                            del(1, &self.color_tex);
                        }
                    }
                    if self.fbo != 0 {
                        if let Some(del) = self.gl_delete_framebuffers {
                            del(1, &self.fbo);
                        }
                    }
                }
                let _ = (self.egl_make_current)(
                    self.display,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                if !self.context.is_null() {
                    let _ = (self.egl_destroy_context)(self.display, self.context);
                }
                if !self.surface.is_null() {
                    let _ = (self.egl_destroy_surface)(self.display, self.surface);
                }
                if !self.display.is_null() {
                    release_egl_display(self.display, self.egl_terminate);
                }
                if !self.gl_lib.is_null() {
                    libc::dlclose(self.gl_lib);
                }
                if !self.egl_lib.is_null() {
                    libc::dlclose(self.egl_lib);
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    pub fn is_egl_available() -> bool {
        false
    }

    pub struct EglContext;

    impl EglContext {
        pub fn new(
            _context_type: c_uint,
            _version_major: c_uint,
            _version_minor: c_uint,
            _depth: bool,
            _stencil: bool,
        ) -> Result<Self, String> {
            Err("offscreen EGL hardware rendering is only implemented on Linux".to_string())
        }

        pub fn make_current(&self) -> bool {
            false
        }

        pub fn fbo_id(&self) -> usize {
            0
        }

        pub fn get_proc_address(&self, _name: *const c_char) -> *const c_void {
            std::ptr::null()
        }

        pub fn ensure_fbo(&mut self, _width: u32, _height: u32, _depth: bool, _stencil: bool) {}

        pub fn read_frame_0rgb(
            &mut self,
            _width: u32,
            _height: u32,
            _bottom_left_origin: bool,
            _depth: bool,
            _stencil: bool,
        ) -> Option<Vec<u32>> {
            None
        }
    }
}
