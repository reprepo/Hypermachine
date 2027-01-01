//! Native Rust portable emulator engine for Hypermachine.
//!
//! Supports two zero-extra-window execution paths:
//! - In-process **Libretro** cores (`.so` / `.dll`) for 6 classic consoles
//!   (NES, SNES, Game Boy, GBA, N64, PS1), rendering directly into `0x00RRGGBB` frames.
//! - Embedded portable native binaries (**Dolphin**, **PCSX2**, **RPCS3**) for 3D consoles
//!   (GameCube, PS2, PS3), reparented directly inside the host window via X11 / Win32.

pub mod audio;
pub mod catalog;
pub mod gamepad;
mod hw_render;
pub mod libretro;
pub mod native_embed;
mod zip_rom;

use std::path::PathBuf;

use thiserror::Error;

pub use audio::AudioSink;
pub use catalog::{
    probe_all_consoles, probe_console, run_setup_installer, scan_roms, ConsoleId, ConsoleStatus,
    EmulatorPaths, RomEntry,
};
pub use gamepad::{GamepadReader, RetroPadState};
pub use libretro::{convert_frame_to_0rgb, LibretroSession, PixelFormat};
pub use native_embed::{EmbeddedEmulatorProcess, ParentWindowHandle};

/// Errors produced by the portable emulator subsystem.
#[derive(Debug, Error)]
pub enum EmulatorError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsupported console '{0}'")]
    UnsupportedConsole(String),
    #[error("emulator engine for {console} is not installed ({hint})")]
    CoreNotInstalled { console: String, hint: String },
    #[error("ROM file not found: {0}")]
    RomNotFound(PathBuf),
    #[error("failed to load dynamic library: {0}")]
    LibraryLoad(String),
    #[error("missing symbol '{0}' in core library")]
    MissingSymbol(String),
    #[error("libretro core error: {0}")]
    CoreError(String),
    #[error("save states are not supported by this core")]
    SerializeUnsupported,
    #[error("save state size mismatch (expected {expected} bytes, got {actual})")]
    StateSizeMismatch { expected: usize, actual: usize },
    #[error("embedded emulator process error: {0}")]
    ProcessError(String),
    #[error("emulator setup error: {0}")]
    SetupError(String),
}
