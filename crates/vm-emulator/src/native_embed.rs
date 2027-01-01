//! Portable 3D emulator launcher (Dolphin, PCSX2, RPCS3) with zero-extra-window embedding.
//!
//! Launches each portable emulator in headless/batch game mode (`-b -e`, `-batch -nogui`, `--no-gui`)
//! and reparents its render window directly inside Hypermachine's host `winit` window below the
//! 28px toolbar using runtime-loaded X11 `XReparentWindow` (Linux) or Win32 `SetParent` (Windows).

use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
#[cfg(unix)]
use std::time::{Duration, Instant};

use crate::catalog::{ConsoleId, EmulatorPaths};
use crate::EmulatorError;

#[cfg(unix)]
use std::os::unix::process::CommandExt;

/// Native parent window handle obtained from `winit::window::Window::window_handle()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ParentWindowHandle {
    X11(u64),
    Win32(isize),
    #[default]
    None,
}

#[derive(Debug, Clone, Copy)]
struct EmbedGeometry {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    generation: u64,
}

/// Running portable 3D emulator subprocess embedded inside the Hypermachine host window.
pub struct EmbeddedEmulatorProcess {
    console: ConsoleId,
    child: Child,
    geometry: Arc<Mutex<EmbedGeometry>>,
    stop_flag: Arc<AtomicBool>,
    embed_thread: Option<JoinHandle<()>>,
}

impl EmbeddedEmulatorProcess {
    fn build_emulator_command(
        console: ConsoleId,
        engine_path: &Path,
        rom_path: &Path,
        paths: &EmulatorPaths,
    ) -> Result<Command, EmulatorError> {
        let mut cmd = Command::new(engine_path);

        match console {
            ConsoleId::GameCube => {
                let user_dir = paths.saves_dir(ConsoleId::GameCube).join("user");
                let _ = std::fs::create_dir_all(&user_dir);
                cmd.env("DOLPHIN_EMU_USERPATH", &user_dir);
                if let Some(bin_dir) = engine_path.parent() {
                    let portable_marker = bin_dir.join("portable.txt");
                    if !portable_marker.exists() {
                        let _ = std::fs::write(&portable_marker, b"");
                    }
                }
                cmd.arg("-b").arg("-e").arg(rom_path);
            }
            ConsoleId::Ps2 => {
                let cfg_dir = paths.saves_dir(ConsoleId::Ps2);
                let bios_dir = paths.bios_dir_for_console(ConsoleId::Ps2);
                let _ = std::fs::create_dir_all(&cfg_dir);
                let _ = std::fs::create_dir_all(&bios_dir);
                // Ensure PCSX2 actually reads both our managed config dir and discovered BIOS dir.
                cmd.env("PCSX2_USER_DIR", &cfg_dir);
                cmd.env("XDG_CONFIG_HOME", &cfg_dir);
                let ini_dir = cfg_dir.join("PCSX2").join("inis");
                let ini_path = ini_dir.join("PCSX2.ini");
                if !ini_path.exists() {
                    let _ = std::fs::create_dir_all(&ini_dir);
                    let ini_contents = format!("[Folders]\nBios = {}\n", bios_dir.display());
                    let _ = std::fs::write(&ini_path, ini_contents);
                }
                cmd.arg("-batch").arg("-nogui").arg(rom_path);
            }
            ConsoleId::Ps3 => {
                let cfg_dir = paths.saves_dir(ConsoleId::Ps3).join("config");
                let _ = std::fs::create_dir_all(&cfg_dir);
                cmd.env("RPCS3_CONFIG_DIR", &cfg_dir);
                cmd.arg("--no-gui").arg(rom_path);
            }
            other => {
                return Err(EmulatorError::UnsupportedConsole(format!(
                    "{} uses Libretro, not native embedding",
                    other.display_name()
                )));
            }
        }

        // On Linux, automatically fall back to AppImage extract-and-run if `/dev/fuse` is missing
        // or inaccessible (common in containers/sandboxes).
        #[cfg(target_os = "linux")]
        {
            let lower = engine_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if lower.ends_with(".appimage") && !is_fuse_accessible() {
                cmd.env("APPIMAGE_EXTRACT_AND_RUN", "1");
            }
        }

        // On Unix, put the emulator in its own process group so `stop()` can terminate AppImage
        // wrapper children and prevent orphaned processes.
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        Ok(cmd)
    }

    /// Spawns Dolphin (`GameCube`), PCSX2 (`Ps2`), or RPCS3 (`Ps3`) in portable batch mode and
    /// reparents its window inside `parent` at `rect = (x, y, width, height)`.
    pub fn spawn(
        console: ConsoleId,
        engine_path: &Path,
        rom_path: &Path,
        paths: &EmulatorPaths,
        parent: ParentWindowHandle,
        rect: (i32, i32, u32, u32),
    ) -> Result<Self, EmulatorError> {
        if !rom_path.is_file() {
            return Err(EmulatorError::RomNotFound(rom_path.to_path_buf()));
        }

        let mut cmd = Self::build_emulator_command(console, engine_path, rom_path, paths)?;

        let child = cmd.spawn().map_err(|e| {
            EmulatorError::ProcessError(format!(
                "failed to launch {} ({}): {e}",
                console.display_name(),
                engine_path.display()
            ))
        })?;

        let child_pid = child.id();
        let geometry = Arc::new(Mutex::new(EmbedGeometry {
            x: rect.0,
            y: rect.1,
            width: rect.2,
            height: rect.3,
            generation: 1,
        }));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let embed_thread = match parent {
            ParentWindowHandle::None => None,
            handle => {
                let geom_bg = Arc::clone(&geometry);
                let stop_bg = Arc::clone(&stop_flag);
                thread::Builder::new()
                    .name("isovm-emu-embed".to_string())
                    .spawn(move || {
                        platform::embed_loop(child_pid, handle, geom_bg, stop_bg);
                    })
                    .ok()
            }
        };

        Ok(Self {
            console,
            child,
            geometry,
            stop_flag,
            embed_thread,
        })
    }

    /// Returns the console being emulated by this embedded process.
    pub fn console(&self) -> ConsoleId {
        self.console
    }

    /// Updates the embedded window bounds (e.g., on host window resize or F11 fullscreen toggle).
    /// Passing `width == 0 || height == 0` temporarily hides the embedded child (e.g., when opening
    /// the in-window Emulators menu overlay).
    pub fn resize(&self, x: i32, y: i32, width: u32, height: u32) {
        if let Ok(mut g) = self.geometry.lock() {
            g.x = x;
            g.y = y;
            g.width = width;
            g.height = height;
            g.generation = g.generation.wrapping_add(1);
        }
    }

    /// Returns `true` if the emulator subprocess is still alive.
    pub fn is_running(&mut self) -> bool {
        match self.child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => false,
        }
    }

    /// Cleanly terminates the embedded emulator process (and its entire process group on Unix)
    /// and stops the reparenting watcher thread.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);

        #[cfg(unix)]
        {
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                // Gracefully terminate the entire process group first so AppImage wrappers and
                // emulator children flush saves cleanly.
                unsafe {
                    libc::kill(-pid, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_millis(150);
                while Instant::now() < deadline {
                    match self.child.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) => thread::sleep(Duration::from_millis(15)),
                    }
                }
                // Force-kill any remaining descendants in the process group to prevent orphans.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
        }

        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.embed_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EmbeddedEmulatorProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "linux")]
fn is_fuse_accessible() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .is_ok()
}

/// Minimum embedded render window dimension (filters out hidden 1x1 Qt/GTK helper windows).
const MIN_EMBED_WINDOW_DIM: i32 = 64;

/// Picks the best (largest viewable `>= 64x64`) window candidate from `(id, is_viewable, width, height)`.
#[cfg(any(target_os = "linux", windows, test))]
fn pick_best_window_candidate<T: Copy>(candidates: impl IntoIterator<Item = (T, bool, i32, i32)>) -> Option<T> {
    let mut best: Option<(T, u64)> = None;
    for (id, viewable, w, h) in candidates {
        if !viewable || w < MIN_EMBED_WINDOW_DIM || h < MIN_EMBED_WINDOW_DIM {
            continue;
        }
        let area = (w as u64).saturating_mul(h as u64);
        if best.is_none_or(|(_, best_area)| area > best_area) {
            best = Some((id, area));
        }
    }
    best.map(|(id, _)| id)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void, CString};
    use std::time::{Duration, Instant};

    type Display = c_void;
    type Window = c_ulong;
    type Atom = c_ulong;
    type XErrorHandler = Option<unsafe extern "C" fn(*mut Display, *mut c_void) -> c_int>;

    const IS_VIEWABLE: c_int = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XWindowAttributes {
        x: c_int,
        y: c_int,
        width: c_int,
        height: c_int,
        border_width: c_int,
        depth: c_int,
        visual: *mut c_void,
        root: Window,
        class: c_int,
        bit_gravity: c_int,
        win_gravity: c_int,
        backing_store: c_int,
        backing_planes: c_ulong,
        backing_pixel: c_ulong,
        save_under: c_int,
        colormap: c_ulong,
        map_installed: c_int,
        map_state: c_int,
        all_event_masks: c_long,
        your_event_mask: c_long,
        do_not_propagate_mask: c_long,
        override_redirect: c_int,
        screen: *mut c_void,
    }

    type FnXOpenDisplay = unsafe extern "C" fn(*const c_char) -> *mut Display;
    type FnXCloseDisplay = unsafe extern "C" fn(*mut Display) -> c_int;
    type FnXDefaultRootWindow = unsafe extern "C" fn(*mut Display) -> Window;
    type FnXInternAtom = unsafe extern "C" fn(*mut Display, *const c_char, c_int) -> Atom;
    type FnXQueryTree = unsafe extern "C" fn(
        *mut Display,
        Window,
        *mut Window,
        *mut Window,
        *mut *mut Window,
        *mut c_uint,
    ) -> c_int;
    type FnXGetWindowProperty = unsafe extern "C" fn(
        *mut Display,
        Window,
        Atom,
        c_long,
        c_long,
        c_int,
        Atom,
        *mut Atom,
        *mut c_int,
        *mut c_ulong,
        *mut c_ulong,
        *mut *mut c_uchar,
    ) -> c_int;
    type FnXGetWindowAttributes =
        unsafe extern "C" fn(*mut Display, Window, *mut XWindowAttributes) -> c_int;
    type FnXFree = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnXReparentWindow =
        unsafe extern "C" fn(*mut Display, Window, Window, c_int, c_int) -> c_int;
    type FnXMoveResizeWindow =
        unsafe extern "C" fn(*mut Display, Window, c_int, c_int, c_uint, c_uint) -> c_int;
    type FnXMapWindow = unsafe extern "C" fn(*mut Display, Window) -> c_int;
    type FnXUnmapWindow = unsafe extern "C" fn(*mut Display, Window) -> c_int;
    type FnXSync = unsafe extern "C" fn(*mut Display, c_int) -> c_int;
    type FnXSetErrorHandler = unsafe extern "C" fn(XErrorHandler) -> XErrorHandler;

    unsafe extern "C" fn x11_ignore_error(_dpy: *mut Display, _err: *mut c_void) -> c_int {
        0
    }

    struct XErrorHandlerGuard {
        set_error_handler: FnXSetErrorHandler,
        prev: XErrorHandler,
    }

    impl Drop for XErrorHandlerGuard {
        fn drop(&mut self) {
            unsafe {
                (self.set_error_handler)(self.prev);
            }
        }
    }

    struct X11Api {
        lib: *mut c_void,
        open_display: FnXOpenDisplay,
        close_display: FnXCloseDisplay,
        default_root_window: FnXDefaultRootWindow,
        intern_atom: FnXInternAtom,
        query_tree: FnXQueryTree,
        get_window_property: FnXGetWindowProperty,
        get_window_attributes: FnXGetWindowAttributes,
        free: FnXFree,
        reparent_window: FnXReparentWindow,
        move_resize_window: FnXMoveResizeWindow,
        map_window: FnXMapWindow,
        unmap_window: FnXUnmapWindow,
        sync: FnXSync,
        set_error_handler: FnXSetErrorHandler,
    }

    impl X11Api {
        fn load() -> Option<Self> {
            let name = CString::new("libX11.so.6").ok()?;
            let lib = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if lib.is_null() {
                return None;
            }
            unsafe fn sym<T: Copy>(lib: *mut c_void, s: &str) -> Option<T> {
                let cs = CString::new(s).ok()?;
                let p = libc::dlsym(lib, cs.as_ptr());
                if p.is_null() {
                    None
                } else {
                    Some(std::mem::transmute_copy(&p))
                }
            }
            unsafe {
                let api = Self {
                    lib,
                    open_display: sym(lib, "XOpenDisplay")?,
                    close_display: sym(lib, "XCloseDisplay")?,
                    default_root_window: sym(lib, "XDefaultRootWindow")?,
                    intern_atom: sym(lib, "XInternAtom")?,
                    query_tree: sym(lib, "XQueryTree")?,
                    get_window_property: sym(lib, "XGetWindowProperty")?,
                    get_window_attributes: sym(lib, "XGetWindowAttributes")?,
                    free: sym(lib, "XFree")?,
                    reparent_window: sym(lib, "XReparentWindow")?,
                    move_resize_window: sym(lib, "XMoveResizeWindow")?,
                    map_window: sym(lib, "XMapWindow")?,
                    unmap_window: sym(lib, "XUnmapWindow")?,
                    sync: sym(lib, "XSync")?,
                    set_error_handler: sym(lib, "XSetErrorHandler")?,
                };
                Some(api)
            }
        }
    }

    impl Drop for X11Api {
        fn drop(&mut self) {
            if !self.lib.is_null() {
                unsafe { libc::dlclose(self.lib) };
            }
        }
    }

    /// Checks whether `pid` equals `root_pid` or is a descendant of `root_pid` via `/proc/<pid>/stat`.
    fn is_pid_in_tree(mut pid: u32, root_pid: u32) -> bool {
        for _ in 0..8 {
            if pid == root_pid {
                return true;
            }
            if pid <= 1 {
                return false;
            }
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                return false;
            };
            let Some(rparen) = stat.rfind(')') else {
                return false;
            };
            // Fields after `)`: state(0), ppid(1), ...
            let mut parts = stat[rparen + 1..].split_whitespace();
            let _state = parts.next();
            let Some(ppid_str) = parts.next() else {
                return false;
            };
            let Ok(ppid) = ppid_str.parse::<u32>() else {
                return false;
            };
            if ppid == pid {
                return false;
            }
            pid = ppid;
        }
        false
    }

    unsafe fn window_net_wm_pid(
        api: &X11Api,
        dpy: *mut Display,
        win: Window,
        pid_atom: Atom,
    ) -> Option<u32> {
        let mut actual_type: Atom = 0;
        let mut actual_format: c_int = 0;
        let mut nitems: c_ulong = 0;
        let mut bytes_after: c_ulong = 0;
        let mut prop: *mut c_uchar = std::ptr::null_mut();

        let status = (api.get_window_property)(
            dpy,
            win,
            pid_atom,
            0,
            1,
            0,
            6, // XA_CARDINAL
            &mut actual_type,
            &mut actual_format,
            &mut nitems,
            &mut bytes_after,
            &mut prop,
        );
        if status == 0 && !prop.is_null() && nitems >= 1 && actual_format == 32 {
            let pid = *(prop.cast::<c_ulong>()) as u32;
            (api.free)(prop.cast::<c_void>());
            return Some(pid);
        }
        if !prop.is_null() {
            (api.free)(prop.cast::<c_void>());
        }
        None
    }

    unsafe fn collect_matching_windows_recursive(
        api: &X11Api,
        dpy: *mut Display,
        win: Window,
        parent_xid: Window,
        pid_atom: Atom,
        root_pid: u32,
        depth: u32,
        out: &mut Vec<(Window, bool, i32, i32)>,
    ) {
        if win == parent_xid || depth == 0 {
            return;
        }
        if let Some(wpid) = window_net_wm_pid(api, dpy, win, pid_atom) {
            if is_pid_in_tree(wpid, root_pid) {
                let mut attrs: XWindowAttributes = std::mem::zeroed();
                if (api.get_window_attributes)(dpy, win, &mut attrs) != 0 {
                    out.push((win, attrs.map_state == IS_VIEWABLE, attrs.width, attrs.height));
                }
            }
        }
        let mut root_ret: Window = 0;
        let mut parent_ret: Window = 0;
        let mut children: *mut Window = std::ptr::null_mut();
        let mut nchildren: c_uint = 0;
        if (api.query_tree)(
            dpy,
            win,
            &mut root_ret,
            &mut parent_ret,
            &mut children,
            &mut nchildren,
        ) == 0
        {
            return;
        }
        if !children.is_null() && nchildren > 0 {
            let slice = std::slice::from_raw_parts(children, nchildren as usize);
            for &child in slice.iter().rev() {
                collect_matching_windows_recursive(
                    api,
                    dpy,
                    child,
                    parent_xid,
                    pid_atom,
                    root_pid,
                    depth - 1,
                    out,
                );
            }
            (api.free)(children.cast::<c_void>());
        }
    }

    unsafe fn find_child_window_recursive(
        api: &X11Api,
        dpy: *mut Display,
        win: Window,
        parent_xid: Window,
        pid_atom: Atom,
        root_pid: u32,
        depth: u32,
    ) -> Option<Window> {
        let mut candidates = Vec::new();
        collect_matching_windows_recursive(
            api,
            dpy,
            win,
            parent_xid,
            pid_atom,
            root_pid,
            depth,
            &mut candidates,
        );
        pick_best_window_candidate(candidates)
    }

    pub fn embed_loop(
        child_pid: u32,
        parent: ParentWindowHandle,
        geometry: Arc<Mutex<EmbedGeometry>>,
        stop_flag: Arc<AtomicBool>,
    ) {
        let ParentWindowHandle::X11(parent_xid_u64) = parent else {
            return;
        };
        let parent_xid = parent_xid_u64 as Window;

        let Some(api) = X11Api::load() else {
            return;
        };
        unsafe {
            let prev_handler = (api.set_error_handler)(Some(x11_ignore_error));
            let _err_guard = XErrorHandlerGuard {
                set_error_handler: api.set_error_handler,
                prev: prev_handler,
            };

            let dpy = (api.open_display)(std::ptr::null());
            if dpy.is_null() {
                return;
            }
            let root = (api.default_root_window)(dpy);
            let atom_name = CString::new("_NET_WM_PID").unwrap();
            // Pass `only_if_exists = 0` (False) so fresh X displays create the atom instead of failing.
            let pid_atom = (api.intern_atom)(dpy, atom_name.as_ptr(), 0);
            if pid_atom == 0 {
                (api.close_display)(dpy);
                return;
            }

            // Wait up to 30 seconds for the emulator process to create its X11 window.
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut child_win = None;
            while !stop_flag.load(Ordering::Acquire) && Instant::now() < deadline {
                if let Some(w) = find_child_window_recursive(
                    &api, dpy, root, parent_xid, pid_atom, child_pid, 4,
                ) {
                    child_win = Some(w);
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }

            let Some(child_win) = child_win else {
                (api.close_display)(dpy);
                return;
            };

            let mut applied_gen = 0u64;
            let mut reparented = false;

            while !stop_flag.load(Ordering::Acquire) {
                let geom = geometry.lock().map(|g| *g).ok();
                if let Some(g) = geom {
                    if !reparented {
                        (api.reparent_window)(dpy, child_win, parent_xid, g.x, g.y);
                        reparented = true;
                    }
                    if g.generation != applied_gen {
                        if g.width == 0 || g.height == 0 {
                            (api.unmap_window)(dpy, child_win);
                        } else {
                            (api.move_resize_window)(
                                dpy,
                                child_win,
                                g.x,
                                g.y,
                                g.width.max(1),
                                g.height.max(1),
                            );
                            (api.map_window)(dpy, child_win);
                        }
                        (api.sync)(dpy, 0);
                        applied_gen = g.generation;
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }

            (api.close_display)(dpy);
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const GWL_STYLE: i32 = -16;
    const WS_CAPTION: u32 = 0x00C0_0000;
    const WS_THICKFRAME: u32 = 0x0004_0000;
    const WS_MINIMIZEBOX: u32 = 0x0002_0000;
    const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
    const WS_SYSMENU: u32 = 0x0008_0000;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    type EnumWindowsProc = unsafe extern "system" fn(isize, isize) -> i32;
    type FnEnumWindows = unsafe extern "system" fn(EnumWindowsProc, isize) -> i32;
    type FnGetWindowThreadProcessId = unsafe extern "system" fn(isize, *mut u32) -> u32;
    type FnIsWindowVisible = unsafe extern "system" fn(isize) -> i32;
    type FnGetWindowRect = unsafe extern "system" fn(isize, *mut Rect) -> i32;
    type FnSetParent = unsafe extern "system" fn(isize, isize) -> isize;
    type FnGetWindowLongPtrW = unsafe extern "system" fn(isize, i32) -> isize;
    type FnSetWindowLongPtrW = unsafe extern "system" fn(isize, i32, isize) -> isize;
    type FnMoveWindow = unsafe extern "system" fn(isize, i32, i32, i32, i32, i32) -> i32;
    type FnShowWindow = unsafe extern "system" fn(isize, i32) -> i32;
    type FnCreateToolhelp32Snapshot = unsafe extern "system" fn(u32, u32) -> *mut c_void;
    type FnProcess32W = unsafe extern "system" fn(*mut c_void, *mut ProcessEntry32W) -> i32;

    /// Collects `root_pid` and all currently running descendant PIDs via Toolhelp32 snapshot.
    unsafe fn collect_pid_tree(root_pid: u32) -> HashSet<u32> {
        let mut tree = HashSet::new();
        tree.insert(root_pid);

        let k32_wide: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let k32 = LoadLibraryW(k32_wide.as_ptr());
        if k32.is_null() {
            return tree;
        }
        let load = |name: &[u8]| -> Option<*const c_void> {
            GetProcAddress(k32, name.as_ptr()).map(|f| f as *const c_void)
        };
        let (Some(p_snap), Some(p_first), Some(p_next)) = (
            load(b"CreateToolhelp32Snapshot\0"),
            load(b"Process32FirstW\0"),
            load(b"Process32NextW\0"),
        ) else {
            FreeLibrary(k32);
            return tree;
        };

        let create_snap: FnCreateToolhelp32Snapshot = std::mem::transmute(p_snap);
        let proc_first: FnProcess32W = std::mem::transmute(p_first);
        let proc_next: FnProcess32W = std::mem::transmute(p_next);

        let snap = create_snap(TH32CS_SNAPPROCESS, 0);
        if !snap.is_null() && snap != INVALID_HANDLE_VALUE {
            let mut edges: Vec<(u32, u32)> = Vec::new();
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if proc_first(snap, &mut entry) != 0 {
                loop {
                    edges.push((entry.th32_process_id, entry.th32_parent_process_id));
                    if proc_next(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);

            let mut changed = true;
            while changed {
                changed = false;
                for &(pid, ppid) in &edges {
                    if tree.contains(&ppid) && tree.insert(pid) {
                        changed = true;
                    }
                }
            }
        }
        FreeLibrary(k32);
        tree
    }

    struct EnumCtx {
        target_pids: HashSet<u32>,
        parent_hwnd: isize,
        get_pid: FnGetWindowThreadProcessId,
        is_visible: FnIsWindowVisible,
        get_rect: Option<FnGetWindowRect>,
        candidates: Vec<(isize, bool, i32, i32)>,
    }

    unsafe extern "system" fn enum_cb(hwnd: isize, lparam: isize) -> i32 {
        let ctx = &mut *(lparam as *mut EnumCtx);
        if hwnd == ctx.parent_hwnd {
            return 1;
        }
        let mut pid: u32 = 0;
        (ctx.get_pid)(hwnd, &mut pid);
        if ctx.target_pids.contains(&pid) && (ctx.is_visible)(hwnd) != 0 {
            let (w, h) = if let Some(get_rect) = ctx.get_rect {
                let mut r = Rect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                if get_rect(hwnd, &mut r) != 0 {
                    (r.right - r.left, r.bottom - r.top)
                } else {
                    (0, 0)
                }
            } else {
                (MIN_EMBED_WINDOW_DIM, MIN_EMBED_WINDOW_DIM)
            };
            ctx.candidates.push((hwnd, true, w, h));
        }
        1
    }

    pub fn embed_loop(
        child_pid: u32,
        parent: ParentWindowHandle,
        geometry: Arc<Mutex<EmbedGeometry>>,
        stop_flag: Arc<AtomicBool>,
    ) {
        let ParentWindowHandle::Win32(parent_hwnd) = parent else {
            return;
        };
        let wide: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            return;
        }

        let load = |name: &[u8]| -> Option<*const c_void> {
            unsafe { GetProcAddress(module, name.as_ptr()).map(|f| f as *const c_void) }
        };

        let (
            Some(p_enum),
            Some(p_pid),
            Some(p_vis),
            Some(p_set_parent),
            Some(p_get_long),
            Some(p_set_long),
            Some(p_move),
            Some(p_show),
        ) = (
            load(b"EnumWindows\0"),
            load(b"GetWindowThreadProcessId\0"),
            load(b"IsWindowVisible\0"),
            load(b"SetParent\0"),
            load(b"GetWindowLongPtrW\0"),
            load(b"SetWindowLongPtrW\0"),
            load(b"MoveWindow\0"),
            load(b"ShowWindow\0"),
        )
        else {
            unsafe { FreeLibrary(module) };
            return;
        };
        let p_rect = load(b"GetWindowRect\0");

        unsafe {
            let enum_windows: FnEnumWindows = std::mem::transmute(p_enum);
            let get_pid: FnGetWindowThreadProcessId = std::mem::transmute(p_pid);
            let is_visible: FnIsWindowVisible = std::mem::transmute(p_vis);
            let get_rect: Option<FnGetWindowRect> = p_rect.map(|p| std::mem::transmute(p));
            let set_parent: FnSetParent = std::mem::transmute(p_set_parent);
            let get_long: FnGetWindowLongPtrW = std::mem::transmute(p_get_long);
            let set_long: FnSetWindowLongPtrW = std::mem::transmute(p_set_long);
            let move_window: FnMoveWindow = std::mem::transmute(p_move);
            let show_window: FnShowWindow = std::mem::transmute(p_show);

            let deadline = Instant::now() + Duration::from_secs(30);
            let mut child_hwnd: isize = 0;
            while !stop_flag.load(Ordering::Acquire) && Instant::now() < deadline {
                let mut ctx = EnumCtx {
                    target_pids: collect_pid_tree(child_pid),
                    parent_hwnd,
                    get_pid,
                    is_visible,
                    get_rect,
                    candidates: Vec::new(),
                };
                enum_windows(enum_cb, (&mut ctx as *mut EnumCtx) as isize);
                if let Some(best) = pick_best_window_candidate(ctx.candidates) {
                    child_hwnd = best;
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }

            if child_hwnd == 0 {
                FreeLibrary(module);
                return;
            }

            let style = get_long(child_hwnd, GWL_STYLE);
            let strip_mask = (WS_CAPTION
                | WS_THICKFRAME
                | WS_MINIMIZEBOX
                | WS_MAXIMIZEBOX
                | WS_SYSMENU
                | WS_POPUP) as u32;
            let stripped = (((style as u32) & !strip_mask) | WS_CHILD) as isize;
            set_long(child_hwnd, GWL_STYLE, stripped);
            set_parent(child_hwnd, parent_hwnd);

            let mut applied_gen = 0u64;
            while !stop_flag.load(Ordering::Acquire) {
                let geom = geometry.lock().map(|g| *g).ok();
                if let Some(g) = geom {
                    if g.generation != applied_gen {
                        if g.width == 0 || g.height == 0 {
                            show_window(child_hwnd, SW_HIDE);
                        } else {
                            move_window(
                                child_hwnd,
                                g.x,
                                g.y,
                                g.width.max(1) as i32,
                                g.height.max(1) as i32,
                                1,
                            );
                            show_window(child_hwnd, SW_SHOW);
                        }
                        applied_gen = g.generation;
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }

            FreeLibrary(module);
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub fn embed_loop(
        _child_pid: u32,
        _parent: ParentWindowHandle,
        _geometry: Arc<Mutex<EmbedGeometry>>,
        _stop_flag: Arc<AtomicBool>,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_best_window_candidate_skips_hidden_and_tiny_windows() {
        let candidates = vec![
            (101u64, false, 1280, 720), // hidden/unmapped -> skip
            (102u64, true, 1, 1),       // 1x1 Qt client-leader -> skip
            (103u64, true, 32, 32),     // below 64x64 -> skip
            (104u64, true, 640, 480),   // valid
            (105u64, true, 1280, 720),  // largest valid -> winner
            (106u64, true, 800, 600),   // smaller than 105
        ];
        assert_eq!(pick_best_window_candidate(candidates), Some(105));
        assert_eq!(
            pick_best_window_candidate(vec![(1u64, true, 1, 1), (2u64, false, 800, 600)]),
            None
        );
    }

    #[test]
    fn pcsx2_command_wires_config_and_bios_dirs() {
        let root = std::env::temp_dir().join(format!(
            "hypermachine-emu-pcsx2-cmd-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bios/ps2")).unwrap();
        std::fs::write(root.join("bios/ps2/scph39001.bin"), b"bios").unwrap();
        let rom = root.join("game.iso");
        std::fs::write(&rom, b"iso").unwrap();

        let paths = EmulatorPaths::from_root(root.clone());
        let cmd = EmbeddedEmulatorProcess::build_emulator_command(
            ConsoleId::Ps2,
            Path::new("/usr/bin/pcsx2-qt"),
            &rom,
            &paths,
        )
        .unwrap();

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();

        let expected_cfg = paths.saves_dir(ConsoleId::Ps2).to_string_lossy().into_owned();
        assert!(envs.contains(&("PCSX2_USER_DIR".to_string(), Some(expected_cfg.clone()))));
        assert!(envs.contains(&("XDG_CONFIG_HOME".to_string(), Some(expected_cfg))));

        let ini_path = paths.saves_dir(ConsoleId::Ps2).join("PCSX2/inis/PCSX2.ini");
        let ini = std::fs::read_to_string(&ini_path).unwrap();
        assert!(ini.contains(&root.join("bios/ps2").to_string_lossy().into_owned()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn stop_kills_entire_process_group_without_orphaning_children() {
        let root = std::env::temp_dir().join(format!(
            "hypermachine-emu-pgroup-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let pid_file = root.join("grandchild.pid");
        let wrapper = root.join("fake_emu.sh");
        let script = format!(
            "#!/bin/sh\nsleep 30 &\necho $! > \"{}\"\nwait\n",
            pid_file.display()
        );
        std::fs::write(&wrapper, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&wrapper).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&wrapper, perms).unwrap();
        }
        let dummy_rom = root.join("game.iso");
        std::fs::write(&dummy_rom, b"iso").unwrap();

        let paths = EmulatorPaths::from_root(root.clone());
        let mut proc = EmbeddedEmulatorProcess::spawn(
            ConsoleId::Ps2,
            &wrapper,
            &dummy_rom,
            &paths,
            ParentWindowHandle::None,
            (0, 0, 640, 480),
        )
        .unwrap();

        // Wait up to 2s for wrapper to spawn its grandchild and record PID.
        let mut grandchild_pid: Option<i32> = None;
        for _ in 0..40 {
            if let Ok(text) = std::fs::read_to_string(&pid_file) {
                if let Ok(p) = text.trim().parse::<i32>() {
                    grandchild_pid = Some(p);
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        let gpid = grandchild_pid.expect("wrapper script should have written grandchild pid");

        // Stop the embedded process -> must kill the entire process group including grandchild!
        proc.stop();
        assert!(!proc.is_running());

        // Verify grandchild is terminated (either reaped so kill(gpid, 0) fails, or a dead zombie 'Z').
        let mut dead = false;
        for _ in 0..20 {
            let rc = unsafe { libc::kill(gpid, 0) };
            if rc != 0 {
                dead = true;
                break;
            }
            if let Ok(stat) = std::fs::read_to_string(format!("/proc/{gpid}/stat")) {
                if let Some(rparen) = stat.rfind(')') {
                    if stat[rparen + 1..].trim_start().starts_with('Z') {
                        dead = true;
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(dead, "grandchild process {gpid} was orphaned after stop()");

        let _ = std::fs::remove_dir_all(&root);
    }
}
