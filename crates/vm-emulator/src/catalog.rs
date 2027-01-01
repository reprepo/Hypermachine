//! Portable emulator catalog, path discovery, ROM scanner, and installer hook.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::EmulatorError;

/// All 9 supported portable game consoles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsoleId {
    Nes,
    Snes,
    Gb,
    Gba,
    N64,
    Ps1,
    GameCube,
    Ps2,
    Ps3,
}

impl ConsoleId {
    /// Returns all 9 consoles in display order.
    pub fn all() -> &'static [ConsoleId] {
        &[
            ConsoleId::Nes,
            ConsoleId::Snes,
            ConsoleId::Gb,
            ConsoleId::Gba,
            ConsoleId::N64,
            ConsoleId::Ps1,
            ConsoleId::GameCube,
            ConsoleId::Ps2,
            ConsoleId::Ps3,
        ]
    }

    /// Canonical lowercase identifier used on CLI and directory names.
    pub fn as_str(self) -> &'static str {
        match self {
            ConsoleId::Nes => "nes",
            ConsoleId::Snes => "snes",
            ConsoleId::Gb => "gb",
            ConsoleId::Gba => "gba",
            ConsoleId::N64 => "n64",
            ConsoleId::Ps1 => "ps1",
            ConsoleId::GameCube => "gamecube",
            ConsoleId::Ps2 => "ps2",
            ConsoleId::Ps3 => "ps3",
        }
    }

    /// Human-readable display name.
    pub fn display_name(self) -> &'static str {
        match self {
            ConsoleId::Nes => "NES",
            ConsoleId::Snes => "SNES",
            ConsoleId::Gb => "Game Boy",
            ConsoleId::Gba => "GBA",
            ConsoleId::N64 => "N64",
            ConsoleId::Ps1 => "PS1",
            ConsoleId::GameCube => "GameCube",
            ConsoleId::Ps2 => "PS2",
            ConsoleId::Ps3 => "PS3",
        }
    }

    /// Parses a console identifier or common alias (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "nes" | "famicom" | "fc" | "fceumm" => Some(ConsoleId::Nes),
            "snes" | "sfc" | "supernintendo" | "snes9x" => Some(ConsoleId::Snes),
            "gb" | "gbc" | "gameboy" | "game_boy" | "gambatte" => Some(ConsoleId::Gb),
            "gba" | "gameboyadvance" | "mgba" => Some(ConsoleId::Gba),
            "n64" | "nintendo64" | "mupen64plus" => Some(ConsoleId::N64),
            "ps1" | "psx" | "playstation" | "pcsx" => Some(ConsoleId::Ps1),
            "gamecube" | "gc" | "ngc" | "wii" | "dolphin" => Some(ConsoleId::GameCube),
            "ps2" | "playstation2" | "pcsx2" => Some(ConsoleId::Ps2),
            "ps3" | "playstation3" | "rpcs3" => Some(ConsoleId::Ps3),
            _ => None,
        }
    }

    /// Lowercase ROM/disc file extensions recognized for this console (without leading dot).
    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            ConsoleId::Nes => &["nes", "unf", "unif", "fds"],
            ConsoleId::Snes => &["sfc", "smc", "fig", "swc"],
            ConsoleId::Gb => &["gb", "gbc", "sgb"],
            ConsoleId::Gba => &["gba"],
            ConsoleId::N64 => &["z64", "n64", "v64"],
            ConsoleId::Ps1 => &["cue", "chd", "pbp", "m3u", "bin", "iso"],
            ConsoleId::GameCube => &["rvz", "gcz", "gcm", "ciso", "wbfs", "iso", "dol", "elf"],
            ConsoleId::Ps2 => &["iso", "chd", "cso", "bin", "mdf", "nrg"],
            ConsoleId::Ps3 => &["iso", "pkg", "bin", "sfb"],
        }
    }

    /// Extensions safe to match when scanning generic shared directories like `~/Downloads`.
    fn shared_dir_extensions(self) -> &'static [&'static str] {
        match self {
            ConsoleId::Nes => &["nes", "unf", "unif", "fds"],
            ConsoleId::Snes => &["sfc", "smc", "fig", "swc"],
            ConsoleId::Gb => &["gb", "gbc", "sgb"],
            ConsoleId::Gba => &["gba"],
            ConsoleId::N64 => &["z64", "n64", "v64"],
            ConsoleId::Ps1 => &["cue", "chd", "pbp", "m3u"],
            ConsoleId::GameCube => &["rvz", "gcz", "gcm", "ciso", "wbfs"],
            ConsoleId::Ps2 => &["chd", "cso"],
            ConsoleId::Ps3 => &["pkg", "sfb"],
        }
    }

    /// Returns `true` if this console runs in-process via a portable Libretro core.
    pub fn is_libretro(self) -> bool {
        matches!(
            self,
            ConsoleId::Nes
                | ConsoleId::Snes
                | ConsoleId::Gb
                | ConsoleId::Gba
                | ConsoleId::N64
                | ConsoleId::Ps1
        )
    }

    /// Short description of the engine integration mode.
    pub fn engine_label(self) -> &'static str {
        match self {
            ConsoleId::Nes
            | ConsoleId::Snes
            | ConsoleId::Gb
            | ConsoleId::Gba
            | ConsoleId::N64
            | ConsoleId::Ps1 => "Libretro In-Window",
            ConsoleId::GameCube => "Dolphin (Embedded)",
            ConsoleId::Ps2 => "PCSX2 (Embedded)",
            ConsoleId::Ps3 => "RPCS3 (Embedded)",
        }
    }

    /// Primary portable Libretro core stem name (without `.so` / `.dll` / `.dylib`).
    pub fn libretro_core_name(self) -> Option<&'static str> {
        match self {
            ConsoleId::Nes => Some("fceumm_libretro"),
            ConsoleId::Snes => Some("snes9x_libretro"),
            ConsoleId::Gb => Some("gambatte_libretro"),
            ConsoleId::Gba => Some("mgba_libretro"),
            ConsoleId::N64 => Some("mupen64plus_next_libretro"),
            ConsoleId::Ps1 => Some("pcsx_rearmed_libretro"),
            ConsoleId::GameCube | ConsoleId::Ps2 | ConsoleId::Ps3 => None,
        }
    }

    /// All accepted Libretro core stems for this console in preference order.
    pub fn libretro_core_candidates(self) -> &'static [&'static str] {
        match self {
            ConsoleId::Nes => &[
                "fceumm_libretro",
                "nestopia_libretro",
                "mesen_libretro",
                "quicknes_libretro",
            ],
            ConsoleId::Snes => &[
                "snes9x_libretro",
                "bsnes_libretro",
                "snes9x2010_libretro",
            ],
            ConsoleId::Gb => &[
                "gambatte_libretro",
                "sameboy_libretro",
                "mgba_libretro",
            ],
            ConsoleId::Gba => &["mgba_libretro", "vbam_libretro", "gpsp_libretro"],
            ConsoleId::N64 => &["mupen64plus_next_libretro", "parallel_n64_libretro"],
            ConsoleId::Ps1 => &[
                "pcsx_rearmed_libretro",
                "swanstation_libretro",
                "mednafen_psx_hw_libretro",
                "mednafen_psx_libretro",
            ],
            ConsoleId::GameCube | ConsoleId::Ps2 | ConsoleId::Ps3 => &[],
        }
    }

    /// Returns `true` if BIOS / firmware files are generally required to boot commercial games.
    ///
    /// Note: PS1 (`pcsx_rearmed`) ships with a built-in HLE BIOS, so external BIOS files are
    /// optional (matching the Python/Web/setup-emulators catalog).
    pub fn bios_required(self) -> bool {
        matches!(self, ConsoleId::Ps2 | ConsoleId::Ps3)
    }

    /// Helpful BIOS placement hint for the user.
    pub fn bios_hint(self) -> &'static str {
        match self {
            ConsoleId::Ps1 => "Optional (built-in HLE): place scph5501.bin / scph1001.bin in emulators/bios/ps1/",
            ConsoleId::Ps2 => "Place PS2 BIOS (.bin) in emulators/bios/ps2/",
            ConsoleId::Ps3 => "Place PS3UPDAT.PUP in emulators/bios/ps3/",
            ConsoleId::Gba => "Optional: gba_bios.bin in emulators/bios/gba/",
            ConsoleId::Gb => "Optional: gb_bios.bin / gbc_bios.bin in emulators/bios/gb/",
            _ => "No BIOS required",
        }
    }

    /// Setup script target name for this console.
    pub fn setup_target(self) -> &'static str {
        match self {
            ConsoleId::GameCube => "dolphin",
            ConsoleId::Ps2 => "pcsx2",
            ConsoleId::Ps3 => "rpcs3",
            other => other.as_str(),
        }
    }

    /// Native emulator folder name for the 3D consoles.
    pub fn native_engine_dir_name(self) -> Option<&'static str> {
        match self {
            ConsoleId::GameCube => Some("dolphin"),
            ConsoleId::Ps2 => Some("pcsx2"),
            ConsoleId::Ps3 => Some("rpcs3"),
            _ => None,
        }
    }
}

/// Discovered ROM or disc image entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RomEntry {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// Installation and ROM probe status for a single console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleStatus {
    pub id: ConsoleId,
    pub name: String,
    pub installed: bool,
    pub engine_path: Option<PathBuf>,
    pub roms: Vec<RomEntry>,
    pub bios_files: Vec<PathBuf>,
    pub bios_required: bool,
}

/// Resolved portable directory layout for emulators, cores, BIOS, ROMs, and saves.
#[derive(Debug, Clone)]
pub struct EmulatorPaths {
    /// Primary portable `emulators/` root directory (used for writes/saves/new installs).
    pub primary_root: PathBuf,
    /// Ordered search roots checked when discovering cores, native binaries, BIOS, and ROMs.
    pub search_roots: Vec<PathBuf>,
}

impl EmulatorPaths {
    /// Detects portable `emulators/` paths across `ISOVM_EMULATORS_DIR`, `<exe_dir>/emulators`,
    /// `<cwd>/emulators`, and `<data_dir>/emulators` (`~/.local/share/isovm/emulators` on Linux,
    /// `%LOCALAPPDATA%/IsoVM/emulators` on Windows).
    pub fn detect() -> Self {
        let env_dir = std::env::var("ISOVM_EMULATORS_DIR").ok();
        Self::detect_with_env(env_dir.as_deref())
    }

    fn detect_with_env(env_dir: Option<&str>) -> Self {
        let mut candidates: Vec<PathBuf> = Vec::new();
        let explicit_override = env_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        if let Some(ref override_dir) = explicit_override {
            candidates.push(override_dir.clone());
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                candidates.push(exe_dir.join("emulators"));
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("emulators"));
        }

        if let Some(data_dir) = default_data_dir() {
            candidates.push(data_dir.join("emulators"));
        }

        // Deduplicate while preserving priority order.
        let mut search_roots = Vec::new();
        for c in candidates {
            if !search_roots.contains(&c) {
                search_roots.push(c);
            }
        }

        // When `ISOVM_EMULATORS_DIR` is explicitly set, always honor it as `primary_root` even if
        // the directory does not exist yet. Otherwise prefer the first existing directory, then
        // `<data_dir>/emulators`, then `./emulators`.
        let primary_root = if let Some(override_dir) = explicit_override {
            override_dir
        } else {
            search_roots
                .iter()
                .find(|p| p.is_dir())
                .cloned()
                .or_else(|| default_data_dir().map(|d| d.join("emulators")))
                .unwrap_or_else(|| PathBuf::from("emulators"))
        };

        if !search_roots.contains(&primary_root) {
            search_roots.insert(0, primary_root.clone());
        }

        Self {
            primary_root,
            search_roots,
        }
    }

    /// Creates an `EmulatorPaths` rooted at a single explicit directory (useful for tests).
    pub fn from_root(root: PathBuf) -> Self {
        Self {
            primary_root: root.clone(),
            search_roots: vec![root],
        }
    }

    pub fn cores_dir(&self) -> PathBuf {
        self.primary_root.join("cores")
    }

    pub fn roms_dir(&self, console: ConsoleId) -> PathBuf {
        self.primary_root.join("roms").join(console.as_str())
    }

    pub fn bios_dir(&self, console: ConsoleId) -> PathBuf {
        self.primary_root.join("bios").join(console.as_str())
    }

    /// Returns the directory where discovered BIOS files for `console` actually reside:
    /// checks `bios/<console>/` across `search_roots`, then shared `bios/` across `search_roots`
    /// (for console-matching BIOS filenames), falling back to `primary_root/bios/<console>/`.
    pub fn bios_dir_for_console(&self, console: ConsoleId) -> PathBuf {
        for root in &self.search_roots {
            let dir = root.join("bios").join(console.as_str());
            if dir_has_any_file(&dir) {
                return dir;
            }
        }
        for root in &self.search_roots {
            let dir = root.join("bios");
            if let Ok(entries) = std::fs::read_dir(&dir) {
                if entries.flatten().any(|e| {
                    let p = e.path();
                    p.is_file() && matches_shared_bios_filename(console, &p)
                }) {
                    return dir;
                }
            }
        }
        self.bios_dir(console)
    }

    pub fn saves_dir(&self, console: ConsoleId) -> PathBuf {
        self.primary_root.join("saves").join(console.as_str())
    }

    pub fn states_dir(&self, console: ConsoleId) -> PathBuf {
        self.primary_root.join("states").join(console.as_str())
    }

    /// Finds the dynamic library path (`.so` / `.dll` / `.dylib`) for a Libretro console.
    pub fn find_libretro_core(&self, console: ConsoleId) -> Option<PathBuf> {
        let candidates = console.libretro_core_candidates();
        if candidates.is_empty() {
            return None;
        }
        let ext = shared_lib_ext();

        let mut core_dirs: Vec<PathBuf> = Vec::new();
        for root in &self.search_roots {
            core_dirs.push(root.join("libretro-cores"));
            core_dirs.push(root.join("cores"));
            core_dirs.push(root.join("cores").join(console.as_str()));
            core_dirs.push(root.join(console.as_str()));
        }

        // System / RetroArch fallback directories on Linux & Windows.
        #[cfg(target_os = "linux")]
        {
            if let Some(home) = home_dir() {
                core_dirs.push(home.join(".config/retroarch/cores"));
                core_dirs.push(home.join(".local/share/retroarch/cores"));
            }
            core_dirs.push(PathBuf::from("/usr/lib/libretro"));
            core_dirs.push(PathBuf::from("/usr/lib/x86_64-linux-gnu/libretro"));
            core_dirs.push(PathBuf::from("/usr/lib64/libretro"));
        }

        for dir in &core_dirs {
            if !dir.is_dir() {
                continue;
            }
            for stem in candidates {
                let exact = dir.join(format!("{stem}.{ext}"));
                if exact.is_file() {
                    return Some(exact);
                }
            }
        }
        None
    }

    /// Finds the portable (or system fallback) binary for Dolphin, PCSX2, or RPCS3.
    pub fn find_native_binary(&self, console: ConsoleId) -> Option<PathBuf> {
        let dir_name = console.native_engine_dir_name()?;

        let exact_names: &[&str] = match console {
            ConsoleId::GameCube => {
                if cfg!(windows) {
                    &["Dolphin.exe", "dolphin-emu.exe"]
                } else {
                    &[
                        "dolphin-emu",
                        "Dolphin.AppImage",
                        "dolphin.AppImage",
                        "dolphin-emu-nogui",
                    ]
                }
            }
            ConsoleId::Ps2 => {
                if cfg!(windows) {
                    &["pcsx2-qt.exe", "pcsx2-qtx64.exe", "pcsx2.exe"]
                } else {
                    &["pcsx2-qt", "pcsx2", "PCSX2.AppImage", "pcsx2.AppImage"]
                }
            }
            ConsoleId::Ps3 => {
                if cfg!(windows) {
                    &["rpcs3.exe"]
                } else {
                    &["rpcs3", "RPCS3.AppImage", "rpcs3.AppImage"]
                }
            }
            _ => &[],
        };

        let prefix_match = match console {
            ConsoleId::GameCube => "dolphin",
            ConsoleId::Ps2 => "pcsx2",
            ConsoleId::Ps3 => "rpcs3",
            _ => return None,
        };

        // 1. Check portable directories under all search roots.
        for root in &self.search_roots {
            let candidate_dirs = [
                root.join("native").join(dir_name),
                root.join(dir_name),
                root.join("bin"),
                root.join("native"),
            ];
            for dir in &candidate_dirs {
                if let Some(found) = find_binary_in_dir(dir, exact_names, prefix_match, 2) {
                    return Some(found);
                }
            }
        }

        // 2. Fallback to host PATH.
        let path_names: &[&str] = match console {
            ConsoleId::GameCube => {
                if cfg!(windows) {
                    &["Dolphin.exe"]
                } else {
                    &["dolphin-emu", "dolphin-emu-nogui"]
                }
            }
            ConsoleId::Ps2 => {
                if cfg!(windows) {
                    &["pcsx2-qt.exe", "pcsx2.exe"]
                } else {
                    &["pcsx2-qt", "pcsx2"]
                }
            }
            ConsoleId::Ps3 => {
                if cfg!(windows) {
                    &["rpcs3.exe"]
                } else {
                    &["rpcs3"]
                }
            }
            _ => &[],
        };
        for bin in path_names {
            if let Some(found) = find_in_path(bin) {
                return Some(found);
            }
        }

        None
    }

    /// Finds the engine path (either Libretro core or native binary) for any console.
    pub fn find_engine(&self, console: ConsoleId) -> Option<PathBuf> {
        if console.is_libretro() {
            self.find_libretro_core(console)
        } else {
            self.find_native_binary(console)
        }
    }

    /// Scans BIOS files placed under `bios/<console>/` across search roots.
    pub fn scan_bios_files(&self, console: ConsoleId) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut seen = HashSet::new();
        for root in &self.search_roots {
            let dirs = [root.join("bios").join(console.as_str()), root.join("bios")];
            for (idx, dir) in dirs.iter().enumerate() {
                if !dir.is_dir() {
                    continue;
                }
                let Ok(entries) = std::fs::read_dir(dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    // For shared `bios/` root, only match console-obvious BIOS files.
                    if idx == 1 && !matches_shared_bios_filename(console, &p) {
                        continue;
                    }
                    let key = p.to_string_lossy().to_string();
                    if seen.insert(key) {
                        files.push(p);
                    }
                }
            }
        }
        files.sort();
        files
    }
}

fn dir_has_any_file(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| e.path().is_file())
}

fn matches_shared_bios_filename(console: ConsoleId, path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match console {
        ConsoleId::Ps1 => name.starts_with("scph") && name.ends_with(".bin"),
        ConsoleId::Ps2 => name.contains("ps2") || (name.starts_with("scph") && name.ends_with(".bin")),
        ConsoleId::Ps3 => name.contains("ps3updat") && name.ends_with(".pup"),
        ConsoleId::Gba => name == "gba_bios.bin",
        ConsoleId::Gb => name == "gb_bios.bin" || name == "gbc_bios.bin",
        _ => false,
    }
}

fn shared_lib_ext() -> &'static str {
    if cfg!(windows) {
        "dll"
    } else if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    }
}

fn default_data_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("IsoVM"))
    } else if cfg!(target_os = "macos") {
        home_dir().map(|h| h.join("Library/Application Support/IsoVM"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home_dir().map(|h| h.join(".local/share")))
            .map(|d| d.join("isovm"))
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_binary_in_dir(
    dir: &Path,
    exact_names: &[&str],
    prefix_match: &str,
    depth: usize,
) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }

    // First check exact names in this directory.
    for name in exact_names {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // Check AppImage or versioned binary matching prefix (e.g. `pcsx2-v2.2.0-linux-appimage-x64-Qt.AppImage`).
    let Ok(entries) = std::fs::read_dir(dir) else {
        return None;
    };
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let fname = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_appimage = fname.ends_with(".appimage");
            let is_win_exe = cfg!(windows) && fname.ends_with(".exe");
            if fname.contains(prefix_match) && (is_appimage || is_win_exe) {
                return Some(p);
            }
        } else if depth > 0 && p.is_dir() {
            subdirs.push(p);
        }
    }

    if depth > 0 {
        for sub in subdirs {
            if let Some(found) = find_binary_in_dir(&sub, exact_names, prefix_match, depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

/// Checks whether a file path matches a console's supported ROM extensions.
pub fn matches_rom_extension(console: ConsoleId, path: &Path, allow_zip: bool) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    if allow_zip && console.is_libretro() && lower == "zip" {
        return true;
    }
    console.extensions().iter().any(|&e| e == lower)
}

/// Scans ROMs for a console from `emulators/roms/<id>` plus `~/ROMs`, `~/Games`, and `~/Downloads`
/// (up to depth 2).
pub fn scan_roms(paths: &EmulatorPaths, console: ConsoleId) -> Vec<RomEntry> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    // 1. Dedicated console ROM directories inside search roots.
    for root in &paths.search_roots {
        let console_rom_dir = root.join("roms").join(console.as_str());
        scan_dir_recursive(
            &console_rom_dir,
            console,
            console.extensions(),
            true,
            2,
            &mut seen,
            &mut results,
        );
    }

    // 2. Shared user directories (`~/ROMs`, `~/Games`, `~/Downloads`) up to depth 2.
    if let Some(home) = home_dir() {
        let shared_dirs = [
            home.join("ROMs").join(console.as_str()),
            home.join("ROMs"),
            home.join("Games").join(console.as_str()),
            home.join("Games"),
            home.join("Downloads"),
        ];
        for (idx, dir) in shared_dirs.iter().enumerate() {
            let is_console_specific = idx == 0 || idx == 2;
            let exts = if is_console_specific {
                console.extensions()
            } else {
                console.shared_dir_extensions()
            };
            scan_dir_recursive(
                dir,
                console,
                exts,
                is_console_specific,
                2,
                &mut seen,
                &mut results,
            );
        }
    }

    results.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    results
}

fn scan_dir_recursive(
    dir: &Path,
    console: ConsoleId,
    allowed_exts: &[&str],
    allow_zip: bool,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<RomEntry>,
) {
    if !dir.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            let lower = ext.to_ascii_lowercase();
            let matched = allowed_exts.iter().any(|&e| e == lower)
                || (allow_zip && console.is_libretro() && lower == "zip");
            if !matched {
                continue;
            }
            let dedup_key = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !seen.insert(dedup_key) {
                continue;
            }
            let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown")
                .to_string();
            out.push(RomEntry {
                name,
                path,
                size_bytes,
            });
        } else if depth > 0 && path.is_dir() {
            // Special case: PS3 folder game containing `PS3_GAME/USRDIR/EBOOT.BIN`.
            if console == ConsoleId::Ps3 {
                let eboot = path.join("PS3_GAME").join("USRDIR").join("EBOOT.BIN");
                if eboot.is_file() {
                    let dedup_key = std::fs::canonicalize(&eboot).unwrap_or_else(|_| eboot.clone());
                    if seen.insert(dedup_key) {
                        let size_bytes = std::fs::metadata(&eboot).map(|m| m.len()).unwrap_or(0);
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("PS3 Game")
                            .to_string();
                        out.push(RomEntry {
                            name: format!("{name} (EBOOT)"),
                            path: eboot,
                            size_bytes,
                        });
                    }
                    continue;
                }
            }
            scan_dir_recursive(
                &path,
                console,
                allowed_exts,
                allow_zip,
                depth - 1,
                seen,
                out,
            );
        }
    }
}

/// Probes a single console's engine installation, BIOS files, and ROMs.
pub fn probe_console(paths: &EmulatorPaths, console: ConsoleId) -> ConsoleStatus {
    let engine_path = paths.find_engine(console);
    let installed = engine_path.is_some();
    let roms = scan_roms(paths, console);
    let bios_files = paths.scan_bios_files(console);
    ConsoleStatus {
        id: console,
        name: console.display_name().to_string(),
        installed,
        engine_path,
        roms,
        bios_files,
        bios_required: console.bios_required(),
    }
}

/// Probes all 9 consoles for installation status, BIOS files, and ROMs.
pub fn probe_all_consoles(paths: &EmulatorPaths) -> Vec<ConsoleStatus> {
    ConsoleId::all()
        .iter()
        .map(|&id| probe_console(paths, id))
        .collect()
}

/// Locates `scripts/setup-emulators.py` across cwd, executable parents, and data dir.
pub fn find_setup_script() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("scripts").join("setup-emulators.py"));
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..5 {
            if let Some(dir) = cur {
                candidates.push(dir.join("scripts").join("setup-emulators.py"));
                candidates.push(dir.join("setup-emulators.py"));
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    if let Some(data) = default_data_dir() {
        candidates.push(data.join("scripts").join("setup-emulators.py"));
        candidates.push(data.join("setup-emulators.py"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn build_setup_command(py: &str, script: &Path, target: &str, primary_root: &Path) -> Command {
    let mut cmd = Command::new(py);
    if py == "py" {
        cmd.arg("-3");
    }
    cmd.arg(script)
        .arg("--dir")
        .arg(primary_root)
        .arg("--target")
        .arg(target);
    cmd
}

/// Runs `python3 scripts/setup-emulators.py --dir <primary_root> --target <target>` to install
/// portable emulators into the detected primary root.
pub fn run_setup_installer(target: &str) -> Result<String, EmulatorError> {
    let paths = EmulatorPaths::detect();
    let script = find_setup_script().ok_or_else(|| {
        EmulatorError::SetupError(format!(
            "scripts/setup-emulators.py not found; run it from the Hypermachine repo root or place portable cores in {}",
            paths.cores_dir().display()
        ))
    })?;

    let python_bins: &[&str] = if cfg!(windows) {
        &["python", "py", "python3"]
    } else {
        &["python3", "python"]
    };

    let mut last_err = None;
    for py in python_bins {
        let mut cmd = build_setup_command(py, &script, target, &paths.primary_root);
        match cmd.output() {
            Ok(out) => {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                if out.status.success() {
                    return Ok(if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("Installed portable emulators for target '{target}'")
                    });
                }
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(EmulatorError::SetupError(format!(
                    "setup-emulators.py exited with {}: {detail}",
                    out.status
                )));
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    Err(EmulatorError::SetupError(format!(
        "Python 3 interpreter not found ({}). Run manually: python3 {} --dir {} --target {target}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unavailable".to_string()),
        script.display(),
        paths.primary_root.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_id_roundtrip_and_aliases() {
        assert_eq!(ConsoleId::all().len(), 9);
        for &id in ConsoleId::all() {
            assert_eq!(ConsoleId::parse(id.as_str()), Some(id));
            assert!(!id.display_name().is_empty());
            assert!(!id.extensions().is_empty());
        }
        assert_eq!(ConsoleId::parse("famicom"), Some(ConsoleId::Nes));
        assert_eq!(ConsoleId::parse("psx"), Some(ConsoleId::Ps1));
        assert_eq!(ConsoleId::parse("dolphin"), Some(ConsoleId::GameCube));
        assert_eq!(ConsoleId::parse("pcsx2"), Some(ConsoleId::Ps2));
        assert_eq!(ConsoleId::parse("rpcs3"), Some(ConsoleId::Ps3));
        assert_eq!(ConsoleId::parse("unknown"), None);

        assert!(ConsoleId::Nes.is_libretro());
        assert!(ConsoleId::Ps1.is_libretro());
        assert!(!ConsoleId::GameCube.is_libretro());
        assert!(!ConsoleId::Ps2.is_libretro());
        assert!(!ConsoleId::Ps3.is_libretro());

        assert!(ConsoleId::Nes.libretro_core_name().is_some());
        assert!(ConsoleId::GameCube.libretro_core_name().is_none());
        // PS1 uses pcsx_rearmed HLE BIOS; only PS2/PS3 strictly require external BIOS/firmware.
        assert!(!ConsoleId::Ps1.bios_required());
        assert!(ConsoleId::Ps2.bios_required());
        assert!(ConsoleId::Ps3.bios_required());
        assert!(!ConsoleId::Nes.bios_required());
    }

    #[test]
    fn rom_extension_matching() {
        assert!(matches_rom_extension(
            ConsoleId::Nes,
            Path::new("mario.nes"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::Nes,
            Path::new("MARIO.NES"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::Nes,
            Path::new("mario.zip"),
            true
        ));
        assert!(!matches_rom_extension(
            ConsoleId::Nes,
            Path::new("mario.zip"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::Snes,
            Path::new("zelda.sfc"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::Gba,
            Path::new("metroid.gba"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::N64,
            Path::new("ocarina.z64"),
            false
        ));
        assert!(matches_rom_extension(
            ConsoleId::GameCube,
            Path::new("melee.rvz"),
            false
        ));
        assert!(!matches_rom_extension(
            ConsoleId::GameCube,
            Path::new("melee.zip"),
            true
        ));
    }

    #[test]
    fn probe_temp_portable_layout() {
        let root = std::env::temp_dir().join(format!(
            "hypermachine-emu-catalog-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("cores")).unwrap();
        std::fs::create_dir_all(root.join("roms/nes")).unwrap();
        std::fs::create_dir_all(root.join("bios/ps1")).unwrap();

        let core_file = root
            .join("cores")
            .join(format!("fceumm_libretro.{}", shared_lib_ext()));
        std::fs::write(&core_file, b"fake-core").unwrap();
        std::fs::write(root.join("roms/nes/demo.nes"), b"NES\x1a").unwrap();
        std::fs::write(root.join("bios/ps1/scph5501.bin"), b"bios").unwrap();

        let paths = EmulatorPaths::from_root(root.clone());
        let nes = probe_console(&paths, ConsoleId::Nes);
        assert!(nes.installed);
        assert_eq!(nes.engine_path.as_deref(), Some(core_file.as_path()));
        assert!(nes.roms.iter().any(|r| r.name == "demo.nes"));

        let ps1 = probe_console(&paths, ConsoleId::Ps1);
        assert!(!ps1.bios_required);
        assert_eq!(ps1.bios_files.len(), 1);
        assert_eq!(
            paths.bios_dir_for_console(ConsoleId::Ps1),
            root.join("bios/ps1")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn detect_honors_explicit_nonexistent_env_dir_as_primary_root() {
        let missing = std::env::temp_dir().join(format!(
            "hypermachine-emu-nonexistent-root-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing);
        assert!(!missing.exists());

        let paths = EmulatorPaths::detect_with_env(Some(missing.to_str().unwrap()));
        assert_eq!(paths.primary_root, missing);
        assert_eq!(paths.search_roots.first(), Some(&missing));
    }

    #[test]
    fn bios_dir_for_console_checks_console_then_shared_then_fallback() {
        let base = std::env::temp_dir().join(format!(
            "hypermachine-emu-bios-dir-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let root1 = base.join("r1");
        let root2 = base.join("r2");
        std::fs::create_dir_all(root2.join("bios")).unwrap();
        std::fs::write(root2.join("bios/scph5501.bin"), b"shared-ps1-bios").unwrap();

        let paths = EmulatorPaths {
            primary_root: root1.clone(),
            search_roots: vec![root1.clone(), root2.clone()],
        };

        // Shared bios/ in root2 should be discovered when root1/bios/ps1 is absent.
        assert_eq!(
            paths.bios_dir_for_console(ConsoleId::Ps1),
            root2.join("bios")
        );

        // No GBA BIOS anywhere -> falls back to primary_root/bios/gba.
        assert_eq!(
            paths.bios_dir_for_console(ConsoleId::Gba),
            root1.join("bios/gba")
        );

        // Adding dedicated bios/ps1 in root1 takes precedence over shared root2/bios.
        std::fs::create_dir_all(root1.join("bios/ps1")).unwrap();
        std::fs::write(root1.join("bios/ps1/scph1001.bin"), b"dedicated").unwrap();
        assert_eq!(
            paths.bios_dir_for_console(ConsoleId::Ps1),
            root1.join("bios/ps1")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn setup_command_passes_dir_and_target() {
        let root = PathBuf::from("/tmp/custom-emu-root");
        let script = PathBuf::from("/tmp/setup-emulators.py");
        let cmd = build_setup_command("python3", &script, "nes", &root);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec![
                "/tmp/setup-emulators.py",
                "--dir",
                "/tmp/custom-emu-root",
                "--target",
                "nes",
            ]
        );
    }
}
