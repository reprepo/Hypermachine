mod config;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use config::{
    default_host_half_ram_mb, parse_ram_mb, VmConfigFile, MAX_CPUS, MIN_CPUS, MIN_DISPLAY_DIM,
};
use vm_backend::{
    create_x86_disk, find_ovmf_pair_for_profile, is_legacy_pc_machine, probe_x86_host,
    resolve_accel, validate_vnc_addr, CpuMode, DiskBus, FirmwareMode, GuestOs, NetConfig, NicModel,
    QemuAccel, QemuConfig, QemuTcgBackend, Rv64Backend, Rv64Config, VmBackend, WindowsProfile,
    MAX_DISPLAY_DIM,
};
use vm_emulator::{
    probe_all_consoles, run_setup_installer, ConsoleId, EmbeddedEmulatorProcess, EmulatorPaths,
    GamepadReader, LibretroSession, ParentWindowHandle, RetroPadState,
};
use vm_sandbox::SandboxConfig;
use vm_storage::{CowDisk, RawDisk, ISODISK_MAGIC};
use vm_ui::{
    ControlAction, EmulatorAction, EmulatorConsoleItem, EmulatorMenuData, EmulatorRomItem,
    Framebuffer, InputEvent, MouseButton, ScaleMode, SerialEscapeDecoder, UiStatus, WindowConfig,
};

const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
fn install_shutdown_signal_handlers() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

#[cfg(not(unix))]
fn install_shutdown_signal_handlers() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
}

#[derive(Debug, Parser)]
#[command(
    name = "isovm",
    version,
    about = "IsoVM — Portable, zero-admin user-space RISC-V & x86_64 virtual machine"
)]
struct Cli {
    /// Path to vm.toml configuration file
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Override guest RAM size (e.g. auto, 256M, 512M, 1G, 4GiB, 16G; default: half of host RAM)
    #[arg(long, global = true)]
    ram: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print resolved VM configuration (RAM, FDT, sandbox limits, backend, CPU mode)
    Info,
    /// Initialize a new portable VM directory with vm.toml, snapshots/, and optional sparse disk
    Init {
        /// Target VM directory (e.g. vms/default)
        #[arg(default_value = "vms/default")]
        dir: PathBuf,
        /// Initial sparse CoW disk size in GiB (0 to skip creating disk.isodisk)
        #[arg(long, default_value_t = 16)]
        disk_size_gb: u64,
        /// Overwrite existing vm.toml and disk.isodisk if they already exist
        #[arg(long)]
        force: bool,
    },
    /// Check x86_64 host support or initialize Windows 10/11/Legacy VM profiles
    Windows {
        #[command(subcommand)]
        action: WindowsCommands,
    },
    /// Create, branch (CoW delta), or inspect virtual disk images (.isodisk / raw)
    Disk {
        #[command(subcommand)]
        action: DiskCommands,
    },
    /// Inspect saved live VM snapshots (.isosnap)
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCommands,
    },
    /// Manage and run portable game console emulators (NES/SNES/GB/GBA/N64/PS1/GC/PS2/PS3)
    Emulators {
        #[command(subcommand)]
        action: EmulatorsCommands,
    },
    /// Boot and run the virtual machine
    Run(RunArgs),
    /// Internal sandboxed VM worker subprocess (invoked automatically in 2-process mode)
    #[command(hide = true)]
    Worker(WorkerArgs),
}

#[derive(Debug, Subcommand)]
enum WindowsCommands {
    /// Probe host for qemu-system-x86_64, qemu-img, KVM/WHPX/HVF, OVMF UEFI, and swtpm
    Check,
    /// Initialize a new portable Windows 10/11/Legacy x86_64 VM directory
    Init {
        /// Target VM directory (e.g. vms/win11)
        #[arg(default_value = "vms/win11")]
        dir: PathBuf,
        /// Windows hardware profile: win11, win10, or legacy
        #[arg(long, default_value = "win11")]
        profile: String,
        /// Optional Windows installation ISO path
        #[arg(long)]
        iso: Option<PathBuf>,
        /// Optional VirtIO Windows drivers ISO path (e.g. virtio-win.iso)
        #[arg(long)]
        drivers_iso: Option<PathBuf>,
        /// Override number of virtual CPUs
        #[arg(long)]
        cpus: Option<u32>,
        /// Override virtual disk size in GiB (0 skips creating disk)
        #[arg(long)]
        disk_gb: Option<u64>,
        /// Override primary disk controller bus: sata, virtio, or ide
        #[arg(long)]
        disk_bus: Option<String>,
        /// Override virtual NIC model: e1000e or virtio
        #[arg(long)]
        nic: Option<String>,
        /// Enable user-mode NAT networking by default
        #[arg(long)]
        net: bool,
        /// Configure VNC display address (e.g. 127.0.0.1:0)
        #[arg(long)]
        vnc: Option<String>,
        /// Explicitly enable software TPM 2.0 (Unix hosts with swtpm)
        #[arg(long)]
        tpm: bool,
        /// Disable software TPM 2.0 even on the win11 profile
        #[arg(long)]
        no_tpm: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DiskCommands {
    /// Create a new sparse Copy-on-Write .isodisk image
    Create {
        /// Output .isodisk file path
        path: PathBuf,
        /// Virtual capacity in GiB
        #[arg(long)]
        size_gb: u64,
    },
    /// Create a CoW delta .isodisk backed by an existing base .isodisk image
    Delta {
        /// Output delta .isodisk file path
        delta_path: PathBuf,
        /// Read-only backing .isodisk file path
        #[arg(long)]
        backing: PathBuf,
    },
    /// Print metadata for a .isodisk or raw disk image
    Info {
        /// Disk image path
        path: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotCommands {
    /// Inspect .isosnap header metadata without decompressing guest RAM
    Inspect {
        /// Snapshot file path (.isosnap)
        path: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum EmulatorsCommands {
    /// List all 9 portable consoles, installation status, engine paths, ROM counts, and BIOS status
    List,
    /// Download and install portable emulator cores and binaries via scripts/setup-emulators.py
    Setup {
        /// Target to install (all, nes, snes, gb, gba, n64, ps1, dolphin/gamecube, pcsx2/ps2, rpcs3/ps3)
        #[arg(long, default_value = "all")]
        target: String,
    },
    /// Launch a console ROM directly inside the Hypermachine GUI window (no VM boot required)
    Run {
        /// Console ID (nes, snes, gb, gba, n64, ps1, gamecube, ps2, ps3)
        console: String,
        /// Path to the ROM or disc image file
        rom: PathBuf,
        /// Start in fullscreen mode
        #[arg(long)]
        fullscreen: bool,
        /// Display scaling mode: fit, fill, or native (1:1)
        #[arg(long)]
        scale: Option<String>,
        /// Show live performance HUD overlay
        #[arg(long)]
        hud: bool,
    },
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Firmware binary (e.g. OpenSBI fw_jump.bin) loaded at 0x8000_0000
    #[arg(long)]
    firmware: Option<PathBuf>,
    /// Linux kernel Image loaded at 0x8020_0000 (or 0x8000_0000 without firmware)
    #[arg(long)]
    kernel: Option<PathBuf>,
    /// Optional initramfs archive
    #[arg(long)]
    initrd: Option<PathBuf>,
    /// Virtual disk image (.isodisk or raw .img)
    #[arg(long)]
    disk: Option<PathBuf>,
    /// Override kernel command-line arguments (bootargs)
    #[arg(long)]
    bootargs: Option<String>,
    /// Run headless on serial console without GUI window
    #[arg(long)]
    headless: bool,
    /// Enable user-mode NAT networking
    #[arg(long)]
    net: bool,
    /// Execution mode: interpreter, blockcache, or jit
    #[arg(long)]
    cpu_mode: Option<String>,
    /// Execution backend: rv64 (default) or qemu-tcg
    #[arg(long)]
    backend: Option<String>,
    /// Restore live state from an .isosnap snapshot file on startup
    #[arg(long)]
    snapshot: Option<PathBuf>,
    /// Disable user-space sandbox (for debugging)
    #[arg(long)]
    no_sandbox: bool,
    /// Run in a single process instead of spawning a separate sandboxed worker
    #[arg(long)]
    single_process: bool,
    /// Override 2D framebuffer window width in pixels
    #[arg(long)]
    width: Option<u32>,
    /// Override 2D framebuffer window height in pixels
    #[arg(long)]
    height: Option<u32>,
    /// Start the virtual machine display in fullscreen mode
    #[arg(long)]
    fullscreen: bool,
    /// Display scaling mode for native 2D window: fit, fill, or native (1:1)
    #[arg(long)]
    scale: Option<String>,
    /// Show live performance HUD overlay (FPS / MIPS / resolution)
    #[arg(long)]
    hud: bool,
    /// Enable virtual Intel HD Audio for graphical QEMU guests
    #[arg(long)]
    audio: bool,
    /// Disable virtual audio even if enabled in vm.toml
    #[arg(long)]
    no_audio: bool,
    /// Primary installation ISO attached as a virtual CD-ROM
    #[arg(long)]
    iso: Option<PathBuf>,
    /// Secondary drivers ISO attached as a second CD-ROM (e.g. virtio-win.iso)
    #[arg(long)]
    drivers_iso: Option<PathBuf>,
    /// Number of virtual CPUs (for QEMU backend)
    #[arg(long)]
    cpus: Option<u32>,
    /// CPU accelerator for QEMU backend: auto, kvm, whpx, hvf, or tcg
    #[arg(long)]
    accel: Option<String>,
    /// Force UEFI (OVMF) firmware mode for x86_64 guests
    #[arg(long)]
    uefi: bool,
    /// Force SeaBIOS (legacy BIOS) firmware mode for x86_64 guests
    #[arg(long)]
    bios: bool,
    /// Enable software TPM 2.0 (swtpm) for Windows 11
    #[arg(long)]
    tpm: bool,
    /// Disable software TPM 2.0
    #[arg(long)]
    no_tpm: bool,
    /// Expose QEMU display over VNC (e.g. 127.0.0.1:0)
    #[arg(long)]
    vnc: Option<String>,
    /// Primary disk controller bus: sata, virtio, or ide
    #[arg(long)]
    disk_bus: Option<String>,
}

#[derive(Debug, Args)]
struct WorkerArgs {
    #[arg(long, default_value = "default")]
    name: String,
    #[arg(long)]
    ram_mb: u64,
    #[arg(long)]
    firmware: Option<PathBuf>,
    #[arg(long)]
    kernel: Option<PathBuf>,
    #[arg(long)]
    initrd: Option<PathBuf>,
    #[arg(long)]
    disk: Option<PathBuf>,
    #[arg(long)]
    bootargs: Option<String>,
    #[arg(long)]
    net: bool,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    block_lan: bool,
    #[arg(long, default_value = "interpreter")]
    cpu_mode: String,
    #[arg(long, default_value = "rv64")]
    backend: String,
    #[arg(long)]
    qemu_binary: Option<PathBuf>,
    #[arg(long)]
    qemu_arch: Option<String>,
    #[arg(long)]
    snapshot: Option<PathBuf>,
    #[arg(long, default_value = "snapshots")]
    snapshot_dir: PathBuf,
    #[arg(long, default_value_t = 1024)]
    width: u32,
    #[arg(long, default_value_t = 768)]
    height: u32,
    #[arg(long)]
    no_sandbox: bool,
}

struct ResolvedRun {
    name: String,
    ram_mb: u64,
    ram_bytes: u64,
    cpu_mode: CpuMode,
    cpu_mode_str: String,
    backend: String,
    firmware_path: Option<PathBuf>,
    kernel_path: Option<PathBuf>,
    initrd_path: Option<PathBuf>,
    disk_path: Option<PathBuf>,
    bootargs: String,
    net_enabled: bool,
    block_lan: bool,
    headless: bool,
    width: u32,
    height: u32,
    fullscreen: bool,
    scale_mode: ScaleMode,
    show_hud: bool,
    audio: bool,
    restore_snapshot: Option<PathBuf>,
    snapshot_dir: PathBuf,
    no_sandbox: bool,
    single_process: bool,
    sandbox_enabled: bool,
    sandbox_two_process: bool,
    qemu_binary: Option<PathBuf>,
    qemu_arch: String,
    guest_os: GuestOs,
    cpus: u32,
    accel: QemuAccel,
    firmware_mode: FirmwareMode,
    ovmf_code_path: Option<PathBuf>,
    ovmf_vars_path: Option<PathBuf>,
    iso_path: Option<PathBuf>,
    drivers_iso_path: Option<PathBuf>,
    disk_bus: DiskBus,
    nic_model: NicModel,
    tpm_enabled: bool,
    tpm_state_dir: Option<PathBuf>,
    vnc: Option<String>,
}

impl ResolvedRun {
    fn sandbox_config(&self) -> SandboxConfig {
        SandboxConfig {
            guest_ram_bytes: self.ram_bytes,
            allow_jit: self.cpu_mode == CpuMode::Jit,
            two_process_isolation: self.sandbox_enabled
                && self.sandbox_two_process
                && !self.single_process,
            restrict_ui: self.headless,
            low_integrity: false,
        }
    }
}

fn parse_cpu_mode(s: &str) -> Result<CpuMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "interpreter" | "interp" => Ok(CpuMode::Interpreter),
        "blockcache" | "block-cache" | "block_cache" => Ok(CpuMode::BlockCache),
        "jit" => Ok(CpuMode::Jit),
        other => Err(format!(
            "invalid cpu_mode '{other}' (expected 'interpreter', 'blockcache', or 'jit')"
        )),
    }
}

fn cpu_mode_label(mode: CpuMode) -> &'static str {
    match mode {
        CpuMode::Interpreter => "interpreter",
        CpuMode::BlockCache => "blockcache",
        CpuMode::Jit => "jit",
    }
}

fn resolve_config(cli: &Cli) -> Result<VmConfigFile, String> {
    let mut cfg = VmConfigFile::load_or_default(cli.config.as_deref()).map_err(|e| e.to_string())?;
    if let Some(ram_str) = &cli.ram {
        cfg.vm.ram_mb = parse_ram_mb(ram_str).map_err(|e| e.to_string())?;
    }
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn resolve_config_path(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        return p;
    }
    if let Some(dir) = base_dir {
        let candidate = dir.join(&p);
        if candidate.exists() || !p.exists() {
            return candidate;
        }
    }
    p
}

fn resolve_run(
    cfg: &VmConfigFile,
    config_path: Option<&Path>,
    args: &RunArgs,
) -> Result<ResolvedRun, String> {
    let base_dir = config_path
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty());

    let cpu_mode_str = args
        .cpu_mode
        .clone()
        .unwrap_or_else(|| cfg.vm.cpu_mode.clone());
    let cpu_mode = parse_cpu_mode(&cpu_mode_str)?;

    let backend = args
        .backend
        .clone()
        .unwrap_or_else(|| cfg.vm.backend.clone());

    let firmware_path = args.firmware.clone().or_else(|| {
        cfg.vm
            .firmware
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });
    let kernel_path = args.kernel.clone().or_else(|| {
        cfg.vm
            .kernel
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });
    let initrd_path = args.initrd.clone().or_else(|| {
        cfg.vm
            .initrd
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });
    let disk_path = args.disk.clone().or_else(|| {
        cfg.vm
            .disk
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });

    let bootargs = args
        .bootargs
        .clone()
        .or_else(|| cfg.vm.bootargs.clone())
        .unwrap_or_default();

    let width = args.width.unwrap_or(cfg.display.width);
    let height = args.height.unwrap_or(cfg.display.height);
    if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&width)
        || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&height)
    {
        return Err(format!(
            "display dimensions {width}x{height} out of allowed range ({MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM})"
        ));
    }

    let scale_str = args.scale.as_deref().unwrap_or(&cfg.display.scale_mode);
    let scale_mode = ScaleMode::parse(scale_str).ok_or_else(|| {
        format!("invalid scale mode '{scale_str}' (expected 'fit', 'fill', or 'native')")
    })?;

    if args.audio && args.no_audio {
        return Err("cannot specify both --audio and --no-audio".to_string());
    }
    let audio = if args.no_audio {
        false
    } else if args.audio {
        true
    } else {
        cfg.display.audio
    };

    let snapshot_dir = base_dir
        .map(|d| d.join("snapshots"))
        .unwrap_or_else(|| PathBuf::from("snapshots"));

    let qemu_binary = cfg
        .vm
        .qemu_binary
        .as_deref()
        .map(|s| resolve_config_path(base_dir, s));

    let guest_os = GuestOs::parse(&cfg.vm.os).ok_or_else(|| {
        format!(
            "invalid vm.os '{}' (expected 'linux' or 'windows')",
            cfg.vm.os
        )
    })?;

    let qemu_arch = cfg.vm.qemu_arch.clone().unwrap_or_else(|| {
        if guest_os == GuestOs::Windows {
            "x86_64".to_string()
        } else {
            "riscv64".to_string()
        }
    });

    let cpus = args.cpus.unwrap_or(cfg.vm.cpus);
    if !(MIN_CPUS..=MAX_CPUS).contains(&cpus) {
        return Err(format!(
            "cpus {cpus} out of allowed range ({MIN_CPUS}..={MAX_CPUS})"
        ));
    }

    let accel_str = args.accel.as_deref().unwrap_or(&cfg.vm.accel);
    let accel = QemuAccel::parse(accel_str).ok_or_else(|| {
        format!("invalid accel '{accel_str}' (expected 'auto', 'kvm', 'whpx', 'hvf', or 'tcg')")
    })?;

    if args.uefi && args.bios {
        return Err("cannot specify both --uefi and --bios".to_string());
    }
    let firmware_mode = if args.uefi {
        FirmwareMode::Uefi
    } else if args.bios {
        FirmwareMode::Bios
    } else {
        FirmwareMode::parse(&cfg.vm.firmware_mode).ok_or_else(|| {
            format!(
                "invalid firmware_mode '{}' (expected 'auto', 'uefi', or 'bios')",
                cfg.vm.firmware_mode
            )
        })?
    };

    let ovmf_code_path = cfg
        .vm
        .ovmf_code
        .as_deref()
        .map(|s| resolve_config_path(base_dir, s));
    let ovmf_vars_path = cfg
        .vm
        .ovmf_vars
        .as_deref()
        .map(|s| resolve_config_path(base_dir, s));

    let iso_path = args.iso.clone().or_else(|| {
        cfg.vm
            .iso
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });
    let drivers_iso_path = args.drivers_iso.clone().or_else(|| {
        cfg.vm
            .drivers_iso
            .as_deref()
            .map(|s| resolve_config_path(base_dir, s))
    });

    let default_bus = if guest_os == GuestOs::Windows {
        DiskBus::Sata
    } else {
        DiskBus::Virtio
    };
    let disk_bus = match args.disk_bus.as_deref().or(cfg.vm.disk_bus.as_deref()) {
        Some(s) => DiskBus::parse(s).ok_or_else(|| {
            format!("invalid disk_bus '{s}' (expected 'sata', 'virtio', or 'ide')")
        })?,
        None => default_bus,
    };

    let default_nic = if guest_os == GuestOs::Windows {
        NicModel::E1000e
    } else {
        NicModel::Virtio
    };
    let nic_model = match cfg.vm.nic_model.as_deref() {
        Some(s) => NicModel::parse(s)
            .ok_or_else(|| format!("invalid nic_model '{s}' (expected 'e1000e' or 'virtio')"))?,
        None => default_nic,
    };

    if args.tpm && args.no_tpm {
        return Err("cannot specify both --tpm and --no-tpm".to_string());
    }
    let tpm_enabled = if args.no_tpm {
        false
    } else if args.tpm {
        true
    } else {
        cfg.vm.tpm
    };
    let tpm_state_dir = if tpm_enabled {
        Some(
            base_dir
                .map(|d| d.join("tpm"))
                .unwrap_or_else(|| PathBuf::from("tpm")),
        )
    } else {
        None
    };

    let vnc = args.vnc.clone().or_else(|| cfg.display.vnc.clone());

    Ok(ResolvedRun {
        name: cfg.vm.name.clone(),
        ram_mb: cfg.vm.ram_mb,
        ram_bytes: cfg.ram_bytes(),
        cpu_mode,
        cpu_mode_str: cpu_mode_label(cpu_mode).to_string(),
        backend,
        firmware_path,
        kernel_path,
        initrd_path,
        disk_path,
        bootargs,
        net_enabled: args.net || cfg.network.enabled,
        block_lan: cfg.network.block_lan,
        headless: args.headless || cfg.display.headless,
        width,
        height,
        fullscreen: args.fullscreen || cfg.display.fullscreen,
        scale_mode,
        show_hud: args.hud || cfg.display.show_hud,
        audio,
        restore_snapshot: args.snapshot.clone(),
        snapshot_dir,
        no_sandbox: args.no_sandbox,
        single_process: args.single_process,
        sandbox_enabled: cfg.sandbox.enabled,
        sandbox_two_process: cfg.sandbox.two_process,
        qemu_binary,
        qemu_arch,
        guest_os,
        cpus,
        accel,
        firmware_mode,
        ovmf_code_path,
        ovmf_vars_path,
        iso_path,
        drivers_iso_path,
        disk_bus,
        nic_model,
        tpm_enabled,
        tpm_state_dir,
        vnc,
    })
}

fn is_qemu_backend(backend: &str) -> bool {
    backend.eq_ignore_ascii_case("qemu-tcg") || backend.eq_ignore_ascii_case("qemu")
}

fn build_qemu_config(run: &ResolvedRun) -> QemuConfig {
    let mut ovmf_code_path = run.ovmf_code_path.clone();
    let ovmf_vars_path = run.ovmf_vars_path.clone();

    let wants_uefi = run.qemu_arch.eq_ignore_ascii_case("x86_64")
        && (run.firmware_mode == FirmwareMode::Uefi
            || (run.firmware_mode == FirmwareMode::Auto && run.guest_os == GuestOs::Windows));

    if wants_uefi && ovmf_code_path.is_none() {
        let secure_boot = run.guest_os == GuestOs::Windows && run.tpm_enabled;
        let (code, _vars_template) =
            find_ovmf_pair_for_profile(run.qemu_binary.as_deref(), secure_boot);
        ovmf_code_path = code;
    }

    QemuConfig {
        qemu_binary: run.qemu_binary.clone(),
        arch: run.qemu_arch.clone(),
        ram_bytes: run.ram_bytes,
        firmware_path: run.firmware_path.clone(),
        kernel_path: run.kernel_path.clone(),
        initrd_path: run.initrd_path.clone(),
        disk_path: run.disk_path.clone(),
        bootargs: run.bootargs.clone(),
        net_enabled: run.net_enabled,
        headless: run.headless,
        extra_args: Vec::new(),
        guest_os: run.guest_os,
        cpus: run.cpus,
        accel: run.accel,
        firmware_mode: run.firmware_mode,
        ovmf_code_path,
        ovmf_vars_path,
        iso_path: run.iso_path.clone(),
        drivers_iso_path: run.drivers_iso_path.clone(),
        disk_bus: run.disk_bus,
        nic_model: run.nic_model,
        tpm_enabled: run.tpm_enabled,
        tpm_state_dir: run.tpm_state_dir.clone(),
        vnc: run.vnc.clone(),
        block_lan: run.block_lan,
        qemu_sandbox: run.sandbox_enabled && !run.no_sandbox,
        vnc_allow_remote: false,
        net_socket_port: None,
        fullscreen: run.fullscreen,
        audio: run.audio,
    }
}

fn build_worker_cli_args(run: &ResolvedRun) -> Vec<String> {
    let mut out = vec![
        "worker".to_string(),
        "--name".to_string(),
        run.name.clone(),
        "--ram-mb".to_string(),
        run.ram_mb.to_string(),
        "--cpu-mode".to_string(),
        run.cpu_mode_str.clone(),
        "--backend".to_string(),
        run.backend.clone(),
        "--width".to_string(),
        run.width.to_string(),
        "--height".to_string(),
        run.height.to_string(),
        "--block-lan".to_string(),
        run.block_lan.to_string(),
        "--snapshot-dir".to_string(),
        run.snapshot_dir.to_string_lossy().into_owned(),
    ];

    if let Some(p) = &run.firmware_path {
        out.push("--firmware".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if let Some(p) = &run.kernel_path {
        out.push("--kernel".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if let Some(p) = &run.initrd_path {
        out.push("--initrd".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if let Some(p) = &run.disk_path {
        out.push("--disk".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if !run.bootargs.is_empty() {
        out.push("--bootargs".to_string());
        out.push(run.bootargs.clone());
    }
    if run.net_enabled {
        out.push("--net".to_string());
    }
    if let Some(p) = &run.qemu_binary {
        out.push("--qemu-binary".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if !run.qemu_arch.is_empty() {
        out.push("--qemu-arch".to_string());
        out.push(run.qemu_arch.clone());
    }
    if let Some(p) = &run.restore_snapshot {
        out.push("--snapshot".to_string());
        out.push(p.to_string_lossy().into_owned());
    }
    if run.no_sandbox {
        out.push("--no-sandbox".to_string());
    }

    out
}

fn apply_sandbox_if_enabled(run: &ResolvedRun) -> Result<(), String> {
    if run.no_sandbox || !run.sandbox_enabled {
        return Ok(());
    }

    // Plan B (qemu-tcg) runs guest code inside an external QEMU subprocess; apply child-process
    // sandboxing (QEMU -sandbox, vm-sandbox env/FD/PDEATHSIG/Job Object, and QemuNetBridge LAN
    // firewall) directly to the QEMU subprocess instead of restricting the launcher process.
    if is_qemu_backend(&run.backend) {
        let net_note = if run.net_enabled && run.block_lan {
            ", QemuNetBridge LAN firewall"
        } else {
            ""
        };
        eprintln!(
            "[sandbox] child-process sandboxing active for qemu-tcg (QEMU -sandbox, vm-sandbox env/FD/PDEATHSIG/Job Object{net_note})"
        );
        return Ok(());
    }

    let sb_cfg = run.sandbox_config();
    match vm_sandbox::apply_self_sandbox(&sb_cfg) {
        Ok(status) => {
            eprintln!(
                "[sandbox] active on {} (mem_limit={} MiB, limit={}, privs={}, filter={}, no_dyn_code={})",
                status.platform,
                status.memory_limit_bytes / (1024 * 1024),
                status.job_or_rlimit_applied,
                status.restricted_token_or_no_new_privs,
                status.mitigations_or_seccomp_applied,
                status.dynamic_code_prohibited
            );
            for note in &status.notes {
                eprintln!("[sandbox] note: {note}");
            }
            Ok(())
        }
        Err(e) => Err(format!(
            "sandbox enforcement failed: {e} (use --no-sandbox only if you explicitly want to run without isolation)"
        )),
    }
}

fn build_backend(run: &ResolvedRun) -> Result<Box<dyn VmBackend>, String> {
    let mut backend: Box<dyn VmBackend> = match run.backend.trim().to_ascii_lowercase().as_str() {
        "rv64" => {
            let rv_cfg = Rv64Config {
                ram_bytes: run.ram_bytes,
                cpu_mode: run.cpu_mode,
                firmware_path: run.firmware_path.clone(),
                kernel_path: run.kernel_path.clone(),
                initrd_path: run.initrd_path.clone(),
                disk_path: run.disk_path.clone(),
                bootargs: run.bootargs.clone(),
                net_config: NetConfig {
                    enabled: run.net_enabled,
                    block_lan: run.block_lan,
                    ..NetConfig::default()
                },
                display_width: run.width,
                display_height: run.height,
            };
            let be = Rv64Backend::new(rv_cfg).map_err(|e| e.to_string())?;
            Box::new(be)
        }
        "qemu-tcg" | "qemu" => {
            let qemu_cfg = build_qemu_config(run);
            let be = QemuTcgBackend::spawn(qemu_cfg).map_err(|e| e.to_string())?;
            Box::new(be)
        }
        other => {
            return Err(format!(
                "unsupported backend '{other}' (expected 'rv64' or 'qemu-tcg')"
            ));
        }
    };

    if let Some(snap_path) = &run.restore_snapshot {
        eprintln!("[isovm] Restoring snapshot {}...", snap_path.display());
        backend
            .load_snapshot(snap_path)
            .map_err(|e| format!("failed to restore snapshot {}: {e}", snap_path.display()))?;
    }

    Ok(backend)
}

fn run_headless(mut backend: Box<dyn VmBackend>, snapshot_dir: &Path) -> Result<(), String> {
    let raw_guard = match vm_ui::serial::RawTerminalGuard::enter() {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("warning: raw terminal mode unavailable ({e}); continuing in line mode");
            None
        }
    };
    let is_raw = raw_guard.as_ref().map_or(false, |g| g.is_raw());
    let eol = if is_raw { "\r\n" } else { "\n" };

    let _ = write!(
        io::stderr(),
        "[isovm] {}{eol}",
        vm_ui::serial::escape_help_text()
    );
    let _ = io::stderr().flush();

    let (stdin_tx, stdin_rx) = mpsc::channel::<Vec<u8>>();
    let _stdin_thread = thread::Builder::new()
        .name("isovm-stdin".to_string())
        .spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 256];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stdin_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

    let mut decoder = SerialEscapeDecoder::new();
    let live_snap_path = snapshot_dir.join("live.isosnap");
    let mut stdout = io::stdout();

    loop {
        let mut quit = false;
        while let Ok(chunk) = stdin_rx.try_recv() {
            let (guest_bytes, actions) = decoder.feed_slice(&chunk);
            if !guest_bytes.is_empty() {
                backend.push_serial_input(&guest_bytes);
            }
            for action in actions {
                match action {
                    ControlAction::Quit => {
                        let _ = write!(io::stderr(), "{eol}[isovm] Shutting down...{eol}");
                        let _ = io::stderr().flush();
                        quit = true;
                        break;
                    }
                    ControlAction::SaveSnapshot => {
                        if let Err(e) = std::fs::create_dir_all(snapshot_dir) {
                            let _ = write!(
                                io::stderr(),
                                "{eol}[isovm] Failed to create snapshot dir: {e}{eol}"
                            );
                        } else {
                            match backend.save_snapshot(&live_snap_path) {
                                Ok(()) => {
                                    let _ = write!(
                                        io::stderr(),
                                        "{eol}[isovm] Snapshot saved to {}{eol}",
                                        live_snap_path.display()
                                    );
                                }
                                Err(e) => {
                                    let _ = write!(
                                        io::stderr(),
                                        "{eol}[isovm] Snapshot save failed: {e}{eol}"
                                    );
                                }
                            }
                        }
                        let _ = io::stderr().flush();
                    }
                    ControlAction::LoadSnapshot => {
                        match backend.load_snapshot(&live_snap_path) {
                            Ok(()) => {
                                let _ = write!(
                                    io::stderr(),
                                    "{eol}[isovm] Snapshot restored from {}{eol}",
                                    live_snap_path.display()
                                );
                            }
                            Err(e) => {
                                let _ = write!(
                                    io::stderr(),
                                    "{eol}[isovm] Snapshot restore failed: {e}{eol}"
                                );
                            }
                        }
                        let _ = io::stderr().flush();
                    }
                    ControlAction::ToggleNetwork => {
                        let next = !backend.is_network_enabled();
                        backend.set_network_enabled(next);
                        let label = if next {
                            "ENABLED"
                        } else {
                            "OFFLINE (air-gapped)"
                        };
                        let _ = write!(io::stderr(), "{eol}[isovm] Network: {label}{eol}");
                        let _ = io::stderr().flush();
                    }
                    ControlAction::Reset => {
                        match backend.reset() {
                            Ok(()) => {
                                let _ = write!(io::stderr(), "{eol}[isovm] VM reset{eol}");
                            }
                            Err(e) => {
                                let _ = write!(
                                    io::stderr(),
                                    "{eol}[isovm] VM reset failed: {e}{eol}"
                                );
                            }
                        }
                        let _ = io::stderr().flush();
                    }
                    ControlAction::RefreshEmulators
                    | ControlAction::StopEmulator
                    | ControlAction::ToggleMute
                    | ControlAction::WindowGeometry { .. } => {}
                }
            }
            if quit {
                break;
            }
        }
        if quit {
            break;
        }

        match backend.step_batch(50_000) {
            Ok(executed) => {
                let out = backend.drain_serial_output();
                if !out.is_empty() {
                    let _ = stdout.write_all(&out);
                    let _ = stdout.flush();
                }
                if executed == 0 {
                    thread::sleep(Duration::from_millis(2));
                }
            }
            Err(e) => {
                let out = backend.drain_serial_output();
                if !out.is_empty() {
                    let _ = stdout.write_all(&out);
                    let _ = stdout.flush();
                }
                drop(raw_guard);
                return Err(format!("VM execution halted: {e}"));
            }
        }
    }

    drop(raw_guard);
    Ok(())
}

enum ActiveEmulator {
    Libretro {
        console: ConsoleId,
        rom_path: PathBuf,
        session: LibretroSession,
        kb_pad: RetroPadState,
        gamepad: GamepadReader,
        next_frame_at: Instant,
    },
    Embedded {
        console: ConsoleId,
        rom_path: PathBuf,
        process: EmbeddedEmulatorProcess,
    },
}

impl ActiveEmulator {
    fn console(&self) -> ConsoleId {
        match self {
            ActiveEmulator::Libretro { console, .. } => *console,
            ActiveEmulator::Embedded { console, .. } => *console,
        }
    }

    fn rom_name(&self) -> String {
        let p = match self {
            ActiveEmulator::Libretro { rom_path, .. } => rom_path,
            ActiveEmulator::Embedded { rom_path, .. } => rom_path,
        };
        p.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ROM")
            .to_string()
    }

    fn state_file_path(&self, paths: &EmulatorPaths) -> PathBuf {
        let p = match self {
            ActiveEmulator::Libretro { rom_path, .. } => rom_path,
            ActiveEmulator::Embedded { rom_path, .. } => rom_path,
        };
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("quick");
        paths
            .states_dir(self.console())
            .join(format!("{stem}.state"))
    }
}

#[derive(Debug, Clone, Copy)]
struct HostWindowGeom {
    parent: ParentWindowHandle,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    received: bool,
}

impl Default for HostWindowGeom {
    fn default() -> Self {
        Self {
            parent: ParentWindowHandle::None,
            x: 0,
            y: vm_ui::TOOLBAR_HEIGHT as i32,
            width: 1024,
            height: 768,
            received: false,
        }
    }
}

fn build_emulator_menu_data(
    paths: &EmulatorPaths,
    active: Option<&ActiveEmulator>,
    installing: bool,
    muted: bool,
    banner: String,
) -> EmulatorMenuData {
    let statuses = probe_all_consoles(paths);
    let consoles = statuses
        .into_iter()
        .map(|st| EmulatorConsoleItem {
            id: st.id.as_str().to_string(),
            name: st.name,
            engine_label: st.id.engine_label().to_string(),
            installed: st.installed,
            engine_path: st.engine_path.map(|p| p.display().to_string()),
            bios_required: st.bios_required,
            bios_found: !st.bios_files.is_empty(),
            bios_hint: st.id.bios_hint().to_string(),
            roms: st
                .roms
                .into_iter()
                .map(|r| EmulatorRomItem {
                    name: r.name,
                    path: r.path.display().to_string(),
                    size_bytes: r.size_bytes,
                })
                .collect(),
        })
        .collect();

    EmulatorMenuData {
        consoles,
        active_console: active.map(|a| a.console().display_name().to_string()),
        active_rom: active.map(|a| a.rom_name()),
        status_banner: banner,
        installing,
        muted,
    }
}

fn launch_emulator_session(
    paths: &EmulatorPaths,
    console: ConsoleId,
    rom_path: &Path,
    geom: HostWindowGeom,
    muted: bool,
) -> Result<ActiveEmulator, String> {
    let engine_path = paths.find_engine(console).ok_or_else(|| {
        format!(
            "{} engine not installed (run `isovm emulators setup --target {}` or click Install in the Emulators menu)",
            console.display_name(),
            console.setup_target()
        )
    })?;

    if console.is_libretro() {
        let sys_dir = paths.bios_dir_for_console(console);
        let save_dir = paths.saves_dir(console);
        let mut session = LibretroSession::load(&engine_path, rom_path, &sys_dir, &save_dir)
            .map_err(|e| format!("failed to start {}: {e}", console.display_name()))?;
        session.set_muted(muted);
        Ok(ActiveEmulator::Libretro {
            console,
            rom_path: rom_path.to_path_buf(),
            session,
            kb_pad: RetroPadState::default(),
            gamepad: GamepadReader::new(),
            next_frame_at: Instant::now(),
        })
    } else {
        let rect = (geom.x, geom.y, geom.width.max(320), geom.height.max(200));
        let process = EmbeddedEmulatorProcess::spawn(
            console,
            &engine_path,
            rom_path,
            paths,
            geom.parent,
            rect,
        )
        .map_err(|e| format!("failed to start {}: {e}", console.display_name()))?;
        Ok(ActiveEmulator::Embedded {
            console,
            rom_path: rom_path.to_path_buf(),
            process,
        })
    }
}

fn run_gui(
    mut backend: Box<dyn VmBackend>,
    vm_name: String,
    width: u32,
    height: u32,
    fullscreen: bool,
    scale_mode: ScaleMode,
    show_hud: bool,
    snapshot_dir: PathBuf,
) -> Result<(), String> {
    let (ui_host, ui_vm) = vm_ui::create_ui_channels();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop_flag);

    ui_vm.update_status(UiStatus {
        vm_name: vm_name.clone(),
        ram_mb: backend.ram_bytes() / (1024 * 1024),
        cpu_mode: cpu_mode_label(backend.cpu_mode()).to_string(),
        net_enabled: backend.is_network_enabled(),
        mips: 0.0,
        last_message: "Running".to_string(),
    });

    let emu_paths = EmulatorPaths::detect();
    ui_vm.update_emulator_menu(build_emulator_menu_data(
        &emu_paths,
        None,
        false,
        false,
        "Ready".to_string(),
    ));

    let live_snap_path = snapshot_dir.join("live.isosnap");

    let vm_thread = thread::Builder::new()
        .name("isovm-cpu".to_string())
        .spawn(move || {
            let mut stdout = io::stdout();
            let mut last_mips_instant = Instant::now();
            let mut last_insns = backend.total_instructions();
            let mut active_emu: Option<ActiveEmulator> = None;
            let mut win_geom = HostWindowGeom {
                width,
                height,
                ..HostWindowGeom::default()
            };
            let mut emu_muted = false;
            let mut emu_installing = false;
            let mut install_rx: Option<mpsc::Receiver<Result<String, String>>> = None;

            while !stop_worker.load(Ordering::Acquire) {
                // Check if background portable emulator installer finished.
                if let Some(rx) = &install_rx {
                    if let Ok(res) = rx.try_recv() {
                        emu_installing = false;
                        install_rx = None;
                        let banner = match res {
                            Ok(msg) => {
                                let first_line = msg.lines().last().unwrap_or("Installed").to_string();
                                ui_vm.modify_status(|s| s.last_message = first_line.clone());
                                first_line
                            }
                            Err(err) => {
                                ui_vm.modify_status(|s| s.last_message = format!("Install err: {err}"));
                                format!("Install failed: {err}")
                            }
                        };
                        ui_vm.update_emulator_menu(build_emulator_menu_data(
                            &emu_paths,
                            active_emu.as_ref(),
                            emu_installing,
                            emu_muted,
                            banner,
                        ));
                    }
                }

                let mut should_quit = false;
                for action in ui_vm.drain_controls() {
                    match action {
                        ControlAction::SaveSnapshot => {
                            if let Some(emu) = active_emu.as_mut() {
                                let state_path = emu.state_file_path(&emu_paths);
                                let msg = match emu {
                                    ActiveEmulator::Libretro { session, .. } => {
                                        match session.save_state(&state_path) {
                                            Ok(()) => "Emu state saved".to_string(),
                                            Err(e) => format!("Emu save err: {e}"),
                                        }
                                    }
                                    ActiveEmulator::Embedded { .. } => {
                                        "Use emulator hotkey for 3D save state".to_string()
                                    }
                                };
                                ui_vm.modify_status(|s| s.last_message = msg);
                            } else {
                                let msg = if let Err(e) = std::fs::create_dir_all(&snapshot_dir) {
                                    format!("Snapshot dir error: {e}")
                                } else {
                                    match backend.save_snapshot(&live_snap_path) {
                                        Ok(()) => "Snapshot saved".to_string(),
                                        Err(e) => format!("Save failed: {e}"),
                                    }
                                };
                                ui_vm.modify_status(|s| s.last_message = msg);
                            }
                        }
                        ControlAction::LoadSnapshot => {
                            if let Some(emu) = active_emu.as_mut() {
                                let state_path = emu.state_file_path(&emu_paths);
                                let msg = match emu {
                                    ActiveEmulator::Libretro { session, .. } => {
                                        match session.load_state(&state_path) {
                                            Ok(()) => "Emu state loaded".to_string(),
                                            Err(e) => format!("Emu load err: {e}"),
                                        }
                                    }
                                    ActiveEmulator::Embedded { .. } => {
                                        "Use emulator hotkey for 3D load state".to_string()
                                    }
                                };
                                ui_vm.modify_status(|s| s.last_message = msg);
                            } else {
                                let msg = match backend.load_snapshot(&live_snap_path) {
                                    Ok(()) => {
                                        last_insns = backend.total_instructions();
                                        last_mips_instant = Instant::now();
                                        "Snapshot restored".to_string()
                                    }
                                    Err(e) => format!("Restore failed: {e}"),
                                };
                                let ram_mb = backend.ram_bytes() / (1024 * 1024);
                                ui_vm.modify_status(|s| {
                                    s.ram_mb = ram_mb;
                                    s.last_message = msg;
                                });
                            }
                        }
                        ControlAction::ToggleNetwork => {
                            let next = !backend.is_network_enabled();
                            backend.set_network_enabled(next);
                            ui_vm.modify_status(|s| {
                                s.net_enabled = next;
                                s.last_message = if next {
                                    "Network ON".to_string()
                                } else {
                                    "Network OFF".to_string()
                                };
                            });
                        }
                        ControlAction::Reset => {
                            if let Some(emu) = active_emu.as_mut() {
                                let msg = match emu {
                                    ActiveEmulator::Libretro { session, .. } => {
                                        session.reset();
                                        "Emulator reset".to_string()
                                    }
                                    ActiveEmulator::Embedded { .. } => {
                                        "3D emulator running (Stop & relaunch to reset)".to_string()
                                    }
                                };
                                ui_vm.modify_status(|s| s.last_message = msg);
                            } else {
                                let msg = match backend.reset() {
                                    Ok(()) => {
                                        last_insns = 0;
                                        last_mips_instant = Instant::now();
                                        "VM reset".to_string()
                                    }
                                    Err(e) => format!("Reset failed: {e}"),
                                };
                                ui_vm.modify_status(|s| s.last_message = msg);
                            }
                        }
                        ControlAction::RefreshEmulators => {
                            ui_vm.update_emulator_menu(build_emulator_menu_data(
                                &emu_paths,
                                active_emu.as_ref(),
                                emu_installing,
                                emu_muted,
                                "Refreshed".to_string(),
                            ));
                        }
                        ControlAction::StopEmulator => {
                            if active_emu.take().is_some() {
                                ui_vm.modify_status(|s| {
                                    s.last_message = "Emulator stopped — VM resumed".to_string();
                                });
                                ui_vm.update_emulator_menu(build_emulator_menu_data(
                                    &emu_paths,
                                    None,
                                    emu_installing,
                                    emu_muted,
                                    "Returned to VM".to_string(),
                                ));
                            }
                        }
                        ControlAction::ToggleMute => {
                            emu_muted = !emu_muted;
                            if let Some(ActiveEmulator::Libretro { session, .. }) =
                                active_emu.as_mut()
                            {
                                session.set_muted(emu_muted);
                            }
                            ui_vm.modify_emulator_menu(|m| m.muted = emu_muted);
                            ui_vm.modify_status(|s| {
                                s.last_message = if emu_muted {
                                    "Audio Muted".to_string()
                                } else {
                                    "Audio Unmuted".to_string()
                                };
                            });
                        }
                        ControlAction::WindowGeometry {
                            parent_x11_window,
                            parent_win32_hwnd,
                            x,
                            y,
                            width: gw,
                            height: gh,
                        } => {
                            let parent = if let Some(xid) = parent_x11_window {
                                ParentWindowHandle::X11(xid)
                            } else if let Some(hwnd) = parent_win32_hwnd {
                                ParentWindowHandle::Win32(hwnd)
                            } else {
                                win_geom.parent
                            };
                            win_geom = HostWindowGeom {
                                parent,
                                x: x as i32,
                                y: y as i32,
                                width: gw,
                                height: gh,
                                received: true,
                            };
                            if let Some(ActiveEmulator::Embedded { process, .. }) = &active_emu {
                                process.resize(x as i32, y as i32, gw, gh);
                            }
                        }
                        ControlAction::Quit => {
                            should_quit = true;
                            break;
                        }
                    }
                }
                if should_quit {
                    break;
                }

                for emu_act in ui_vm.drain_emulator_actions() {
                    match emu_act {
                        EmulatorAction::LaunchEmulator {
                            console_id,
                            rom_path,
                        } => {
                            active_emu = None;
                            match ConsoleId::parse(&console_id) {
                                Some(cid) => {
                                    match launch_emulator_session(
                                        &emu_paths,
                                        cid,
                                        Path::new(&rom_path),
                                        win_geom,
                                        emu_muted,
                                    ) {
                                        Ok(started) => {
                                            let label = format!(
                                                "{}: {}",
                                                cid.display_name(),
                                                started.rom_name()
                                            );
                                            active_emu = Some(started);
                                            ui_vm.modify_status(|s| {
                                                s.last_message = label.clone();
                                            });
                                            ui_vm.update_emulator_menu(build_emulator_menu_data(
                                                &emu_paths,
                                                active_emu.as_ref(),
                                                emu_installing,
                                                emu_muted,
                                                format!("Playing {label}"),
                                            ));
                                        }
                                        Err(err) => {
                                            ui_vm.modify_status(|s| s.last_message = err.clone());
                                            ui_vm.modify_emulator_menu(|m| {
                                                m.status_banner = err;
                                            });
                                        }
                                    }
                                }
                                None => {
                                    ui_vm.modify_status(|s| {
                                        s.last_message = format!("Unknown console '{console_id}'")
                                    });
                                }
                            }
                        }
                        EmulatorAction::InstallEmulators { target } => {
                            if !emu_installing {
                                emu_installing = true;
                                ui_vm.modify_emulator_menu(|m| {
                                    m.installing = true;
                                    m.status_banner = format!("Installing {target}...");
                                });
                                let (tx, rx) = mpsc::channel();
                                install_rx = Some(rx);
                                let tgt = target.clone();
                                let _ = thread::Builder::new()
                                    .name("isovm-emu-install".to_string())
                                    .spawn(move || {
                                        let res = run_setup_installer(&tgt)
                                            .map_err(|e| e.to_string());
                                        let _ = tx.send(res);
                                    });
                            }
                        }
                    }
                }

                // If a portable emulator is active, pause RV64 VM stepping and drive the emulator!
                if let Some(emu) = active_emu.as_mut() {
                    let inputs = ui_vm.drain_inputs();
                    match emu {
                        ActiveEmulator::Libretro {
                            session,
                            kb_pad,
                            gamepad,
                            next_frame_at,
                            ..
                        } => {
                            for ev in inputs {
                                if let InputEvent::Key {
                                    linux_code,
                                    pressed,
                                } = ev
                                {
                                    kb_pad.apply_linux_key(linux_code, pressed);
                                }
                            }
                            let now = Instant::now();
                            if now >= *next_frame_at {
                                let hw_pad = gamepad.poll();
                                let merged = kb_pad.merge(&hw_pad);
                                if let Some((fw, fh, pixels)) = session.step_frame(&merged) {
                                    ui_vm.publish_framebuffer(Framebuffer {
                                        width: fw,
                                        height: fh,
                                        pixels,
                                    });
                                }
                                let fps = session.target_fps().clamp(15.0, 120.0);
                                let frame_dur = Duration::from_secs_f64(1.0 / fps);
                                *next_frame_at = (*next_frame_at + frame_dur).max(now);
                                if session.shutdown_requested() {
                                    active_emu = None;
                                    ui_vm.modify_status(|s| {
                                        s.last_message = "Emulator exited — VM resumed".to_string()
                                    });
                                    ui_vm.update_emulator_menu(build_emulator_menu_data(
                                        &emu_paths,
                                        None,
                                        emu_installing,
                                        emu_muted,
                                        "Ready".to_string(),
                                    ));
                                }
                            } else {
                                let wait = (*next_frame_at - now).min(Duration::from_millis(4));
                                thread::sleep(wait);
                            }
                        }
                        ActiveEmulator::Embedded { process, .. } => {
                            if !process.is_running() {
                                active_emu = None;
                                ui_vm.modify_status(|s| {
                                    s.last_message = "3D emulator closed — VM resumed".to_string()
                                });
                                ui_vm.update_emulator_menu(build_emulator_menu_data(
                                    &emu_paths,
                                    None,
                                    emu_installing,
                                    emu_muted,
                                    "Ready".to_string(),
                                ));
                            } else {
                                thread::sleep(Duration::from_millis(16));
                            }
                        }
                    }
                    continue;
                }

                for ev in ui_vm.drain_inputs() {
                    match ev {
                        InputEvent::Key {
                            linux_code,
                            pressed,
                        } => backend.push_key_event(linux_code, pressed),
                        InputEvent::MouseMoveAbs {
                            x,
                            y,
                            max_x,
                            max_y,
                        } => backend.push_mouse_abs(x, y, max_x, max_y),
                        InputEvent::MouseButton { button, pressed } => {
                            let code = match button {
                                MouseButton::Left => BTN_LEFT,
                                MouseButton::Right => BTN_RIGHT,
                                MouseButton::Middle => BTN_MIDDLE,
                            };
                            backend.push_mouse_button(code, pressed);
                        }
                        InputEvent::MouseWheel { .. } => {}
                    }
                }

                match backend.step_batch(50_000) {
                    Ok(executed) => {
                        let serial = backend.drain_serial_output();
                        if !serial.is_empty() {
                            let _ = stdout.write_all(&serial);
                            let _ = stdout.flush();
                        }

                        if let Some((fb_w, fb_h, pixels)) = backend.latest_framebuffer() {
                            ui_vm.publish_framebuffer(Framebuffer {
                                width: fb_w,
                                height: fb_h,
                                pixels,
                            });
                        }

                        let elapsed = last_mips_instant.elapsed();
                        if elapsed >= Duration::from_millis(500) {
                            let now_insns = backend.total_instructions();
                            let delta = now_insns.saturating_sub(last_insns);
                            let secs = elapsed.as_secs_f64();
                            let mips = if secs > 0.0 {
                                (delta as f64) / secs / 1_000_000.0
                            } else {
                                0.0
                            };
                            last_insns = now_insns;
                            last_mips_instant = Instant::now();
                            let ram_mb = backend.ram_bytes() / (1024 * 1024);
                            let net_enabled = backend.is_network_enabled();
                            let cpu_mode = cpu_mode_label(backend.cpu_mode()).to_string();
                            ui_vm.modify_status(|s| {
                                s.mips = mips;
                                s.ram_mb = ram_mb;
                                s.net_enabled = net_enabled;
                                s.cpu_mode = cpu_mode;
                            });
                        }

                        if executed == 0 {
                            thread::sleep(Duration::from_millis(2));
                        }
                    }
                    Err(e) => {
                        ui_vm.modify_status(|s| s.last_message = format!("Stopped: {e}"));
                        break;
                    }
                }
            }

            drop(active_emu);
            ui_vm.notify_shutdown();
        })
        .map_err(|e| format!("failed to spawn VM execution thread: {e}"))?;

    let win_cfg = WindowConfig {
        title: format!("Hypermachine (IsoVM) — {vm_name}"),
        width,
        height,
        fullscreen,
        scale_mode,
        show_hud,
    };
    let ui_result = vm_ui::run_window(win_cfg, ui_host);

    stop_flag.store(true, Ordering::Release);
    let _ = vm_thread.join();

    ui_result.map_err(|e| format!("GUI window error: {e}"))
}

fn run_emulator_gui(
    initial_console: ConsoleId,
    initial_rom: PathBuf,
    fullscreen: bool,
    scale_mode: ScaleMode,
    show_hud: bool,
) -> Result<(), String> {
    if !initial_rom.is_file() {
        return Err(format!("ROM file not found: {}", initial_rom.display()));
    }
    let paths = EmulatorPaths::detect();
    if paths.find_engine(initial_console).is_none() {
        return Err(format!(
            "{} emulator engine is not installed. Run `isovm emulators setup --target {}` first.",
            initial_console.display_name(),
            initial_console.setup_target()
        ));
    }

    let (ui_host, ui_vm) = vm_ui::create_ui_channels();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop_flag);

    let rom_title = initial_rom
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ROM")
        .to_string();

    ui_vm.update_status(UiStatus {
        vm_name: format!("{} Emulator", initial_console.display_name()),
        ram_mb: 0,
        cpu_mode: initial_console.engine_label().to_string(),
        net_enabled: false,
        mips: 0.0,
        last_message: format!("Starting {}...", rom_title),
    });
    ui_vm.update_emulator_menu(build_emulator_menu_data(
        &paths,
        None,
        false,
        false,
        format!("Loading {rom_title}..."),
    ));

    let emu_thread = thread::Builder::new()
        .name("isovm-emulator".to_string())
        .spawn(move || {
            let mut active_emu: Option<ActiveEmulator> = None;
            let mut win_geom = HostWindowGeom::default();
            let mut emu_muted = false;
            let mut emu_installing = false;
            let mut install_rx: Option<mpsc::Receiver<Result<String, String>>> = None;
            let mut pending_initial: Option<(ConsoleId, PathBuf)> =
                Some((initial_console, initial_rom));
            let launch_deadline = Instant::now() + Duration::from_millis(800);

            while !stop_worker.load(Ordering::Acquire) {
                // Check background installer completion.
                if let Some(rx) = &install_rx {
                    if let Ok(res) = rx.try_recv() {
                        emu_installing = false;
                        install_rx = None;
                        let banner = match res {
                            Ok(msg) => msg.lines().last().unwrap_or("Installed").to_string(),
                            Err(err) => format!("Install failed: {err}"),
                        };
                        ui_vm.modify_status(|s| s.last_message = banner.clone());
                        ui_vm.update_emulator_menu(build_emulator_menu_data(
                            &paths,
                            active_emu.as_ref(),
                            emu_installing,
                            emu_muted,
                            banner,
                        ));
                    }
                }

                let mut should_quit = false;
                for action in ui_vm.drain_controls() {
                    match action {
                        ControlAction::SaveSnapshot => {
                            if let Some(emu) = active_emu.as_mut() {
                                let state_path = emu.state_file_path(&paths);
                                if let ActiveEmulator::Libretro { session, .. } = emu {
                                    let msg = match session.save_state(&state_path) {
                                        Ok(()) => "State saved".to_string(),
                                        Err(e) => format!("Save err: {e}"),
                                    };
                                    ui_vm.modify_status(|s| s.last_message = msg);
                                }
                            }
                        }
                        ControlAction::LoadSnapshot => {
                            if let Some(emu) = active_emu.as_mut() {
                                let state_path = emu.state_file_path(&paths);
                                if let ActiveEmulator::Libretro { session, .. } = emu {
                                    let msg = match session.load_state(&state_path) {
                                        Ok(()) => "State loaded".to_string(),
                                        Err(e) => format!("Load err: {e}"),
                                    };
                                    ui_vm.modify_status(|s| s.last_message = msg);
                                }
                            }
                        }
                        ControlAction::Reset => {
                            if let Some(ActiveEmulator::Libretro { session, .. }) =
                                active_emu.as_mut()
                            {
                                session.reset();
                                ui_vm.modify_status(|s| s.last_message = "Reset".to_string());
                            }
                        }
                        ControlAction::RefreshEmulators => {
                            ui_vm.update_emulator_menu(build_emulator_menu_data(
                                &paths,
                                active_emu.as_ref(),
                                emu_installing,
                                emu_muted,
                                "Refreshed".to_string(),
                            ));
                        }
                        ControlAction::StopEmulator => {
                            active_emu = None;
                            ui_vm.modify_status(|s| s.last_message = "Stopped".to_string());
                            ui_vm.update_emulator_menu(build_emulator_menu_data(
                                &paths,
                                None,
                                emu_installing,
                                emu_muted,
                                "Stopped".to_string(),
                            ));
                        }
                        ControlAction::ToggleMute => {
                            emu_muted = !emu_muted;
                            if let Some(ActiveEmulator::Libretro { session, .. }) =
                                active_emu.as_mut()
                            {
                                session.set_muted(emu_muted);
                            }
                            ui_vm.modify_emulator_menu(|m| m.muted = emu_muted);
                        }
                        ControlAction::WindowGeometry {
                            parent_x11_window,
                            parent_win32_hwnd,
                            x,
                            y,
                            width: gw,
                            height: gh,
                        } => {
                            let parent = if let Some(xid) = parent_x11_window {
                                ParentWindowHandle::X11(xid)
                            } else if let Some(hwnd) = parent_win32_hwnd {
                                ParentWindowHandle::Win32(hwnd)
                            } else {
                                win_geom.parent
                            };
                            win_geom = HostWindowGeom {
                                parent,
                                x: x as i32,
                                y: y as i32,
                                width: gw,
                                height: gh,
                                received: true,
                            };
                            if let Some(ActiveEmulator::Embedded { process, .. }) = &active_emu {
                                process.resize(x as i32, y as i32, gw, gh);
                            }
                        }
                        ControlAction::Quit => {
                            should_quit = true;
                            break;
                        }
                        ControlAction::ToggleNetwork => {}
                    }
                }
                if should_quit {
                    break;
                }

                // Launch initial ROM once window geometry arrives (or immediately for Libretro).
                if let Some((cid, rom)) = pending_initial.clone() {
                    if cid.is_libretro() || win_geom.received || Instant::now() >= launch_deadline {
                        pending_initial = None;
                        match launch_emulator_session(&paths, cid, &rom, win_geom, emu_muted) {
                            Ok(started) => {
                                let label = format!("{}: {}", cid.display_name(), started.rom_name());
                                active_emu = Some(started);
                                ui_vm.modify_status(|s| s.last_message = label.clone());
                                ui_vm.update_emulator_menu(build_emulator_menu_data(
                                    &paths,
                                    active_emu.as_ref(),
                                    emu_installing,
                                    emu_muted,
                                    format!("Playing {label}"),
                                ));
                            }
                            Err(err) => {
                                ui_vm.modify_status(|s| s.last_message = err.clone());
                                ui_vm.modify_emulator_menu(|m| m.status_banner = err);
                            }
                        }
                    }
                }

                for emu_act in ui_vm.drain_emulator_actions() {
                    match emu_act {
                        EmulatorAction::LaunchEmulator {
                            console_id,
                            rom_path,
                        } => {
                            active_emu = None;
                            if let Some(cid) = ConsoleId::parse(&console_id) {
                                match launch_emulator_session(
                                    &paths,
                                    cid,
                                    Path::new(&rom_path),
                                    win_geom,
                                    emu_muted,
                                ) {
                                    Ok(started) => {
                                        let label = format!(
                                            "{}: {}",
                                            cid.display_name(),
                                            started.rom_name()
                                        );
                                        active_emu = Some(started);
                                        ui_vm.modify_status(|s| s.last_message = label.clone());
                                        ui_vm.update_emulator_menu(build_emulator_menu_data(
                                            &paths,
                                            active_emu.as_ref(),
                                            emu_installing,
                                            emu_muted,
                                            format!("Playing {label}"),
                                        ));
                                    }
                                    Err(err) => {
                                        ui_vm.modify_status(|s| s.last_message = err.clone());
                                        ui_vm.modify_emulator_menu(|m| m.status_banner = err);
                                    }
                                }
                            }
                        }
                        EmulatorAction::InstallEmulators { target } => {
                            if !emu_installing {
                                emu_installing = true;
                                ui_vm.modify_emulator_menu(|m| {
                                    m.installing = true;
                                    m.status_banner = format!("Installing {target}...");
                                });
                                let (tx, rx) = mpsc::channel();
                                install_rx = Some(rx);
                                let tgt = target.clone();
                                let _ = thread::Builder::new()
                                    .name("isovm-emu-install".to_string())
                                    .spawn(move || {
                                        let res = run_setup_installer(&tgt)
                                            .map_err(|e| e.to_string());
                                        let _ = tx.send(res);
                                    });
                            }
                        }
                    }
                }

                if let Some(emu) = active_emu.as_mut() {
                    let inputs = ui_vm.drain_inputs();
                    match emu {
                        ActiveEmulator::Libretro {
                            session,
                            kb_pad,
                            gamepad,
                            next_frame_at,
                            ..
                        } => {
                            for ev in inputs {
                                if let InputEvent::Key {
                                    linux_code,
                                    pressed,
                                } = ev
                                {
                                    kb_pad.apply_linux_key(linux_code, pressed);
                                }
                            }
                            let now = Instant::now();
                            if now >= *next_frame_at {
                                let hw_pad = gamepad.poll();
                                let merged = kb_pad.merge(&hw_pad);
                                if let Some((fw, fh, pixels)) = session.step_frame(&merged) {
                                    ui_vm.publish_framebuffer(Framebuffer {
                                        width: fw,
                                        height: fh,
                                        pixels,
                                    });
                                }
                                let fps = session.target_fps().clamp(15.0, 120.0);
                                let frame_dur = Duration::from_secs_f64(1.0 / fps);
                                *next_frame_at = (*next_frame_at + frame_dur).max(now);
                                if session.shutdown_requested() {
                                    break;
                                }
                            } else {
                                let wait = (*next_frame_at - now).min(Duration::from_millis(4));
                                thread::sleep(wait);
                            }
                        }
                        ActiveEmulator::Embedded { process, .. } => {
                            if !process.is_running() {
                                break;
                            }
                            thread::sleep(Duration::from_millis(16));
                        }
                    }
                } else {
                    let _ = ui_vm.drain_inputs();
                    thread::sleep(Duration::from_millis(16));
                }
            }

            drop(active_emu);
            ui_vm.notify_shutdown();
        })
        .map_err(|e| format!("failed to spawn emulator thread: {e}"))?;

    let win_cfg = WindowConfig {
        title: format!(
            "Hypermachine Emulator — {} ({})",
            initial_console.display_name(),
            rom_title
        ),
        width: 1024,
        height: 768,
        fullscreen,
        scale_mode,
        show_hud,
    };
    let ui_result = vm_ui::run_window(win_cfg, ui_host);

    stop_flag.store(true, Ordering::Release);
    let _ = emu_thread.join();

    ui_result.map_err(|e| format!("GUI window error: {e}"))
}

fn handle_emulators_command(action: EmulatorsCommands) -> Result<(), String> {
    match action {
        EmulatorsCommands::List => {
            let paths = EmulatorPaths::detect();
            let statuses = probe_all_consoles(&paths);
            println!("Hypermachine Portable Emulators");
            println!("  Root: {}", paths.primary_root.display());
            println!();
            println!(
                "  {:<10} {:<10} {:<20} {:<9} {:<5} {:<10} {}",
                "CONSOLE", "ID", "ENGINE", "STATUS", "ROMS", "BIOS", "ENGINE PATH"
            );
            println!("  {}", "-".repeat(92));
            for st in statuses {
                let status_str = if st.installed { "READY" } else { "MISSING" };
                let bios_str = if st.bios_required {
                    if st.bios_files.is_empty() {
                        "REQUIRED"
                    } else {
                        "OK"
                    }
                } else if st.bios_files.is_empty() {
                    "-"
                } else {
                    "OPTIONAL"
                };
                let engine_path_str = st
                    .engine_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not installed)".to_string());
                println!(
                    "  {:<10} {:<10} {:<20} {:<9} {:<5} {:<10} {}",
                    st.name,
                    st.id.as_str(),
                    st.id.engine_label(),
                    status_str,
                    st.roms.len(),
                    bios_str,
                    engine_path_str
                );
            }
            println!();
            println!("Install missing engines: isovm emulators setup --target all");
            println!("Launch a game directly:  isovm emulators run <console> <rom> [--fullscreen]");
            Ok(())
        }
        EmulatorsCommands::Setup { target } => {
            println!("Installing portable emulators (target: {target})...");
            let output = run_setup_installer(&target).map_err(|e| e.to_string())?;
            println!("{output}");
            Ok(())
        }
        EmulatorsCommands::Run {
            console,
            rom,
            fullscreen,
            scale,
            hud,
        } => {
            let cid = ConsoleId::parse(&console).ok_or_else(|| {
                format!(
                    "unsupported console '{console}' (expected one of: nes, snes, gb, gba, n64, ps1, gamecube, ps2, ps3)"
                )
            })?;
            let scale_mode = match scale.as_deref() {
                Some(s) => ScaleMode::parse(s).ok_or_else(|| {
                    format!("invalid scale mode '{s}' (expected 'fit', 'fill', or 'native')")
                })?,
                None => ScaleMode::Fit,
            };
            run_emulator_gui(cid, rom, fullscreen, scale_mode, hud)
        }
    }
}

fn handle_disk_command(action: DiskCommands) -> Result<(), String> {
    match action {
        DiskCommands::Create { path, size_gb } => {
            if size_gb == 0 {
                return Err("--size-gb must be greater than zero".to_string());
            }
            let size_bytes = size_gb
                .checked_mul(1024 * 1024 * 1024)
                .ok_or_else(|| "disk size overflow".to_string())?;
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
            }
            CowDisk::create(&path, size_bytes)
                .map_err(|e| format!("failed to create disk {}: {e}", path.display()))?;
            println!(
                "Created sparse CoW disk {} ({} GiB virtual)",
                path.display(),
                size_gb
            );
            Ok(())
        }
        DiskCommands::Delta {
            delta_path,
            backing,
        } => {
            if let Some(parent) = delta_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
            }
            let delta = CowDisk::create_delta(&delta_path, &backing).map_err(|e| {
                format!(
                    "failed to create delta {} backed by {}: {e}",
                    delta_path.display(),
                    backing.display()
                )
            })?;
            println!(
                "Created CoW delta {} ({} MiB virtual, backing: {})",
                delta_path.display(),
                delta.size_bytes() / (1024 * 1024),
                backing.display()
            );
            Ok(())
        }
        DiskCommands::Info { path } => {
            let meta = std::fs::metadata(&path)
                .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
            let physical_bytes = meta.len();

            let mut file = std::fs::File::open(&path)
                .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
            let mut magic = [0u8; 8];
            let is_isodisk = file.read_exact(&mut magic).is_ok() && magic == ISODISK_MAGIC;
            drop(file);

            if is_isodisk {
                let cow = CowDisk::open_readonly(&path)
                    .map_err(|e| format!("failed to read .isodisk {}: {e}", path.display()))?;
                println!("Disk Image:       {}", path.display());
                println!("  Format:         isodisk (sparse CoW)");
                println!(
                    "  Virtual Size:   {} MiB ({} bytes)",
                    cow.size_bytes() / (1024 * 1024),
                    cow.size_bytes()
                );
                println!("  Physical Size:  {} bytes", physical_bytes);
                println!(
                    "  Allocated:      {} blocks ({} KiB)",
                    cow.allocated_blocks(),
                    cow.allocated_blocks() * 64
                );
                if let Some(bp) = cow.backing_path() {
                    println!("  Backing Image:  {}", bp.display());
                } else {
                    println!("  Backing Image:  (none)");
                }
            } else {
                let raw = RawDisk::open_readonly(&path)
                    .map_err(|e| format!("failed to open raw disk {}: {e}", path.display()))?;
                println!("Disk Image:       {}", path.display());
                println!("  Format:         raw");
                println!(
                    "  Size:           {} MiB ({} bytes)",
                    raw.size_bytes() / (1024 * 1024),
                    raw.size_bytes()
                );
            }
            Ok(())
        }
    }
}

fn handle_snapshot_command(action: SnapshotCommands) -> Result<(), String> {
    match action {
        SnapshotCommands::Inspect { path } => {
            let hdr = vm_storage::inspect_snapshot(&path)
                .map_err(|e| format!("failed to inspect snapshot {}: {e}", path.display()))?;
            let total_pages = hdr.ram_bytes.div_ceil(vm_storage::PAGE_SIZE as u64);
            println!("Snapshot:         {}", path.display());
            println!("  Format Version: {}", hdr.version);
            println!(
                "  Guest RAM:      {} MiB ({} bytes)",
                hdr.ram_bytes / (1024 * 1024),
                hdr.ram_bytes
            );
            println!(
                "  RAM Pages:      {} non-zero / {} total (4 KiB pages)",
                hdr.ram_nonzero_pages, total_pages
            );
            println!("  Machine State:  {} bytes", hdr.state_len);
            println!("  Timestamp:      {} (Unix seconds)", hdr.timestamp_unix);
            println!(
                "  Disk Ref:       {}",
                hdr.disk_ref.as_deref().unwrap_or("(none)")
            );
            println!("  Payload CRC32:  0x{:08x}", hdr.payload_crc32);
            Ok(())
        }
    }
}

fn resolve_windows_init_tpm(
    default_tpm: bool,
    explicit_tpm: bool,
    explicit_no_tpm: bool,
    is_windows_host: bool,
) -> Result<(bool, bool), String> {
    if explicit_tpm && explicit_no_tpm {
        return Err("cannot specify both --tpm and --no-tpm".to_string());
    }
    if explicit_no_tpm {
        Ok((false, false))
    } else if explicit_tpm {
        Ok((true, false))
    } else if default_tpm && is_windows_host {
        Ok((false, true))
    } else {
        Ok((default_tpm, false))
    }
}

fn handle_init_command(
    cfg: &VmConfigFile,
    dir: &Path,
    disk_size_gb: u64,
    force: bool,
) -> Result<(), String> {
    let toml_path = dir.join("vm.toml");
    let disk_path = dir.join("disk.isodisk");

    if !force {
        if toml_path.exists() {
            return Err(format!(
                "refusing to overwrite existing {} (pass --force to overwrite)",
                toml_path.display()
            ));
        }
        if disk_size_gb > 0 && disk_path.exists() {
            return Err(format!(
                "refusing to overwrite existing {} (pass --force to overwrite)",
                disk_path.display()
            ));
        }
    }

    std::fs::create_dir_all(dir.join("snapshots"))
        .map_err(|e| format!("error creating directory {}: {e}", dir.display()))?;

    let mut init_cfg = cfg.clone();
    if disk_size_gb > 0 {
        let size_bytes = disk_size_gb
            .checked_mul(1024 * 1024 * 1024)
            .ok_or_else(|| "disk size overflow".to_string())?;
        CowDisk::create(&disk_path, size_bytes)
            .map_err(|e| format!("error creating disk {}: {e}", disk_path.display()))?;
        init_cfg.vm.disk = Some("disk.isodisk".to_string());
        println!(
            "Created sparse CoW disk {} ({} GiB virtual)",
            disk_path.display(),
            disk_size_gb
        );
    }

    let content = toml::to_string_pretty(&init_cfg)
        .map_err(|e| format!("failed to serialize vm.toml: {e}"))?;
    std::fs::write(&toml_path, content)
        .map_err(|e| format!("error writing {}: {e}", toml_path.display()))?;
    println!("Initialized IsoVM profile at {}", toml_path.display());
    Ok(())
}

fn handle_windows_command(
    action: WindowsCommands,
    ram_override: Option<&str>,
) -> Result<(), String> {
    match action {
        WindowsCommands::Check => {
            let caps = probe_x86_host();
            println!("IsoVM x86_64 / Windows Host Check");
            println!(
                "  qemu-system-x86_64: {}",
                caps.qemu_x86_64
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not found)".to_string())
            );
            println!(
                "  qemu-img:           {}",
                caps.qemu_img
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not found — will use sparse raw disks)".to_string())
            );
            let accel_summary = if caps.kvm_available {
                format!("available (recommended: {})", caps.recommended_accel)
            } else if caps.recommended_accel != "tcg" {
                format!("available (recommended: {})", caps.recommended_accel)
            } else {
                format!("fallback TCG (recommended: {})", caps.recommended_accel)
            };
            println!("  KVM/Hardware Accel: {accel_summary}");
            println!(
                "  OVMF UEFI Code:     {}",
                caps.ovmf_code
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not found — SeaBIOS fallback)".to_string())
            );
            println!(
                "  OVMF UEFI Vars:     {}",
                caps.ovmf_vars_template
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not found)".to_string())
            );
            println!(
                "  swtpm (TPM 2.0):    {}",
                caps.swtpm
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(not found — needed for Windows 11 TPM)".to_string())
            );
            if caps.qemu_x86_64.is_none() {
                println!();
                if cfg!(windows) {
                    println!(
                        "Setup hint: run scripts/setup-x86.ps1 to install portable QEMU x86_64 + OVMF."
                    );
                } else {
                    println!(
                        "Setup hint: run scripts/setup-x86.sh to install qemu-system-x86_64, OVMF, and swtpm."
                    );
                }
            }
            Ok(())
        }
        WindowsCommands::Init {
            dir,
            profile,
            iso,
            drivers_iso,
            cpus,
            disk_gb,
            disk_bus,
            nic,
            net,
            vnc,
            tpm,
            no_tpm,
        } => {
            if let Some(ref vnc_addr) = vnc {
                validate_vnc_addr(vnc_addr, false).map_err(|e| e.to_string())?;
            }

            let win_profile = WindowsProfile::parse(&profile).ok_or_else(|| {
                format!(
                    "invalid Windows profile '{profile}' (expected 'win11', 'win10', or 'legacy')"
                )
            })?;
            let (
                _profile_default_ram_mb,
                default_cpus,
                default_fw_mode,
                default_disk_bus,
                default_nic,
                default_tpm,
                default_disk_gb,
            ) = win_profile.defaults();

            let ram_mb = match ram_override {
                Some(ram_str) => parse_ram_mb(ram_str).map_err(|e| e.to_string())?,
                None => default_host_half_ram_mb(),
            };
            let cpus = cpus.unwrap_or(default_cpus);
            if !(MIN_CPUS..=MAX_CPUS).contains(&cpus) {
                return Err(format!(
                    "--cpus {cpus} out of allowed range ({MIN_CPUS}..={MAX_CPUS})"
                ));
            }
            let disk_gb = disk_gb.unwrap_or(default_disk_gb);
            let disk_bus = match disk_bus {
                Some(s) => DiskBus::parse(&s).ok_or_else(|| {
                    format!("invalid --disk-bus '{s}' (expected 'sata', 'virtio', or 'ide')")
                })?,
                None => default_disk_bus,
            };
            let nic_model = match nic {
                Some(s) => NicModel::parse(&s).ok_or_else(|| {
                    format!("invalid --nic '{s}' (expected 'e1000e' or 'virtio')")
                })?,
                None => default_nic,
            };
            let (tpm_enabled, tpm_disabled_for_windows_host) =
                resolve_windows_init_tpm(default_tpm, tpm, no_tpm, cfg!(windows))?;

            let caps = probe_x86_host();

            std::fs::create_dir_all(dir.join("snapshots")).map_err(|e| {
                format!(
                    "failed to create directory {}: {e}",
                    dir.join("snapshots").display()
                )
            })?;
            if tpm_enabled {
                std::fs::create_dir_all(dir.join("tpm")).map_err(|e| {
                    format!(
                        "failed to create TPM directory {}: {e}",
                        dir.join("tpm").display()
                    )
                })?;
            }

            let disk_filename = if disk_gb > 0 {
                let prefer_qcow2 = caps.qemu_img.is_some();
                let filename = if prefer_qcow2 {
                    "disk.qcow2"
                } else {
                    "disk.img"
                };
                let disk_path = dir.join(filename);
                let fmt = create_x86_disk(&disk_path, disk_gb, prefer_qcow2)
                    .map_err(|e| format!("failed to create disk {}: {e}", disk_path.display()))?;
                println!(
                    "Created sparse {} disk {} ({} GiB virtual)",
                    fmt,
                    disk_path.display(),
                    disk_gb
                );
                Some(filename.to_string())
            } else {
                None
            };

            let mut ovmf_code: Option<String> = None;
            let mut ovmf_vars: Option<String> = None;
            if default_fw_mode == FirmwareMode::Uefi {
                let secure_boot = win_profile == WindowsProfile::Win11 && tpm_enabled;
                let (discovered_code, discovered_vars) =
                    find_ovmf_pair_for_profile(caps.qemu_x86_64.as_deref(), secure_boot);
                if let Some(code_path) = discovered_code.as_ref().or(caps.ovmf_code.as_ref()) {
                    ovmf_code = Some(code_path.to_string_lossy().into_owned());
                }
                if let Some(vars_tpl) = discovered_vars.as_ref().or(caps.ovmf_vars_template.as_ref())
                {
                    let vars_dest = dir.join("ovmf_vars.fd");
                    std::fs::copy(vars_tpl, &vars_dest).map_err(|e| {
                        format!(
                            "failed to copy OVMF vars {} -> {}: {e}",
                            vars_tpl.display(),
                            vars_dest.display()
                        )
                    })?;
                    ovmf_vars = Some("ovmf_vars.fd".to_string());
                    println!("Copied per-VM UEFI NVRAM to {}", vars_dest.display());
                }
            }

            let vm_name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| win_profile.as_str().to_string());

            let mut vm_cfg = VmConfigFile::default();
            vm_cfg.vm.name = vm_name;
            vm_cfg.vm.ram_mb = ram_mb;
            vm_cfg.vm.backend = "qemu-tcg".to_string();
            vm_cfg.vm.qemu_arch = Some("x86_64".to_string());
            vm_cfg.vm.os = "windows".to_string();
            vm_cfg.vm.cpus = cpus;
            vm_cfg.vm.accel = "auto".to_string();
            vm_cfg.vm.firmware_mode = default_fw_mode.as_str().to_string();
            vm_cfg.vm.ovmf_code = ovmf_code;
            vm_cfg.vm.ovmf_vars = ovmf_vars;
            vm_cfg.vm.disk = disk_filename;
            vm_cfg.vm.iso = iso.as_ref().map(|p| p.to_string_lossy().into_owned());
            vm_cfg.vm.drivers_iso = drivers_iso
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned());
            vm_cfg.vm.disk_bus = Some(disk_bus.as_str().to_string());
            vm_cfg.vm.nic_model = Some(nic_model.as_str().to_string());
            vm_cfg.vm.tpm = tpm_enabled;
            vm_cfg.network.enabled = net;
            vm_cfg.display.headless = false;
            vm_cfg.display.vnc = vnc;

            vm_cfg.validate().map_err(|e| e.to_string())?;

            let toml_path = dir.join("vm.toml");
            let content = toml::to_string_pretty(&vm_cfg)
                .map_err(|e| format!("failed to serialize vm.toml: {e}"))?;
            std::fs::write(&toml_path, content)
                .map_err(|e| format!("failed to write {}: {e}", toml_path.display()))?;

            println!(
                "Initialized Windows ({}) VM profile at {}",
                win_profile.as_str(),
                toml_path.display()
            );
            println!(
                "  RAM: {} MiB | CPUs: {} | Firmware: {} | Disk bus: {} | NIC: {} | TPM 2.0: {}",
                ram_mb,
                cpus,
                default_fw_mode.as_str(),
                disk_bus.as_str(),
                nic_model.as_str(),
                if tpm_enabled { "on" } else { "off" }
            );
            if tpm_disabled_for_windows_host {
                println!(
                    "  Note: swtpm (software TPM 2.0) is currently Unix-only; defaulting TPM 2.0 to off on Windows hosts (Windows hosts use --no-tpm)"
                );
            } else if tpm_enabled && caps.swtpm.is_none() {
                println!(
                    "  Warning: swtpm not found on host; install swtpm or launch with --no-tpm"
                );
            }
            if default_fw_mode == FirmwareMode::Uefi && vm_cfg.vm.ovmf_code.is_none() {
                println!(
                    "  Warning: OVMF UEFI firmware not found; QEMU will fall back to SeaBIOS unless OVMF is installed"
                );
            }
            println!();
            println!("Launch with:");
            if iso.is_some() {
                println!("  isovm run --config {}", toml_path.display());
            } else {
                println!(
                    "  isovm run --config {} --iso /path/to/Windows.iso",
                    toml_path.display()
                );
            }
            Ok(())
        }
    }
}

fn qemu_machine_log_label(qemu_cfg: &QemuConfig) -> &'static str {
    if qemu_cfg.arch.eq_ignore_ascii_case("x86_64") {
        if is_legacy_pc_machine(qemu_cfg) {
            "pc (x86_64)"
        } else {
            "q35 (x86_64)"
        }
    } else {
        "virt (riscv64)"
    }
}

fn run_vm(run: ResolvedRun) -> Result<(), String> {
    // When running QEMU in native display or VNC mode, spawn QEMU directly without opening
    // IsoVM's winit window on top of QEMU's own display.
    if is_qemu_backend(&run.backend) && (!run.headless || run.vnc.is_some()) {
        apply_sandbox_if_enabled(&run)?;
        let qemu_cfg = build_qemu_config(&run);
        let machine = qemu_machine_log_label(&qemu_cfg);
        let resolved_accel = resolve_accel(qemu_cfg.accel, &qemu_cfg.arch);
        let fw_desc = match qemu_cfg.firmware_mode {
            FirmwareMode::Bios => "SeaBIOS (BIOS)",
            FirmwareMode::Uefi => {
                if qemu_cfg.ovmf_code_path.is_some() {
                    "UEFI (OVMF)"
                } else {
                    "UEFI requested (OVMF not found — SeaBIOS fallback)"
                }
            }
            FirmwareMode::Auto => {
                if qemu_cfg.ovmf_code_path.is_some() {
                    "auto -> UEFI (OVMF)"
                } else {
                    "auto -> SeaBIOS"
                }
            }
        };

        eprintln!(
            "[isovm] Starting QEMU VM '{}' — machine: {}, OS: {}, RAM: {} MiB, CPUs: {}, accel: {} ({}), firmware: {}, TPM: {}",
            run.name,
            machine,
            qemu_cfg.guest_os.as_str(),
            run.ram_mb,
            qemu_cfg.cpus,
            qemu_cfg.accel.as_str(),
            resolved_accel.as_str(),
            fw_desc,
            if qemu_cfg.tpm_enabled { "on" } else { "off" }
        );
        if let Some(iso) = &qemu_cfg.iso_path {
            eprintln!("[isovm]   ISO:         {}", iso.display());
        }
        if let Some(drivers) = &qemu_cfg.drivers_iso_path {
            eprintln!("[isovm]   Drivers ISO: {}", drivers.display());
        }
        if let Some(disk) = &qemu_cfg.disk_path {
            eprintln!(
                "[isovm]   Disk:        {} (bus: {})",
                disk.display(),
                qemu_cfg.disk_bus.as_str()
            );
        }

        let vnc_addr = qemu_cfg.vnc.clone();
        let mut be = QemuTcgBackend::spawn(qemu_cfg).map_err(|e| e.to_string())?;
        if let Some(snap_path) = &run.restore_snapshot {
            be.load_snapshot(snap_path)
                .map_err(|e| format!("failed to restore snapshot {}: {e}", snap_path.display()))?;
        }

        install_shutdown_signal_handlers();

        if let Some(addr) = vnc_addr {
            eprintln!("[isovm] VNC listening on {addr} — press Ctrl+C to stop");
        } else {
            eprintln!("[isovm] Native QEMU window opened — close window or press Ctrl+C to stop");
        }

        let exit_code = loop {
            if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                eprintln!("\n[isovm] Interrupt received — shutting down QEMU cleanly...");
                be.terminate_process();
                return Ok(());
            }
            match be.try_wait() {
                Ok(Some(code)) => break code,
                Ok(None) => thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(format!("QEMU execution error: {e}")),
            }
        };
        if exit_code != 0 {
            return Err(format!("QEMU exited with status code {exit_code}"));
        }
        return Ok(());
    }

    // 2-process sandboxed headless launch: Launcher spawns isolated `isovm worker ...`.
    // Skipped for qemu-tcg since QEMU is already a separate subprocess and seccomp blocks execve.
    let use_two_process = run.sandbox_enabled
        && run.sandbox_two_process
        && !run.no_sandbox
        && !run.single_process
        && run.headless
        && run.backend.eq_ignore_ascii_case("rv64");

    if use_two_process {
        let exe = std::env::current_exe()
            .map_err(|e| format!("failed to resolve current executable: {e}"))?;
        let worker_args = build_worker_cli_args(&run);
        let sb_cfg = run.sandbox_config();

        match vm_sandbox::spawn_sandboxed_worker(&exe, &worker_args, &sb_cfg) {
            Ok(mut child) => {
                let code = child
                    .wait()
                    .map_err(|e| format!("failed waiting for sandboxed worker: {e}"))?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            Err(e) => {
                return Err(format!(
                    "failed to spawn 2-process sandboxed worker: {e} (use --single-process or --no-sandbox to opt out)"
                ));
            }
        }
    }

    apply_sandbox_if_enabled(&run)?;
    let backend = build_backend(&run)?;

    if run.headless {
        run_headless(backend, &run.snapshot_dir)
    } else {
        run_gui(
            backend,
            run.name,
            run.width,
            run.height,
            run.fullscreen,
            run.scale_mode,
            run.show_hud,
            run.snapshot_dir,
        )
    }
}

fn run_worker(args: WorkerArgs) -> Result<(), String> {
    let cpu_mode = parse_cpu_mode(&args.cpu_mode)?;
    if !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&args.width)
        || !(MIN_DISPLAY_DIM..=MAX_DISPLAY_DIM).contains(&args.height)
    {
        return Err(format!(
            "worker display dimensions {}x{} out of allowed range ({MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM})",
            args.width, args.height
        ));
    }
    let ram_bytes = args
        .ram_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| "worker RAM size overflow".to_string())?;

    let run = ResolvedRun {
        name: args.name,
        ram_mb: args.ram_mb,
        ram_bytes,
        cpu_mode,
        cpu_mode_str: cpu_mode_label(cpu_mode).to_string(),
        backend: args.backend,
        firmware_path: args.firmware,
        kernel_path: args.kernel,
        initrd_path: args.initrd,
        disk_path: args.disk,
        bootargs: args.bootargs.unwrap_or_default(),
        net_enabled: args.net,
        block_lan: args.block_lan,
        headless: true,
        width: args.width,
        height: args.height,
        fullscreen: false,
        scale_mode: ScaleMode::Fit,
        show_hud: false,
        audio: false,
        restore_snapshot: args.snapshot,
        snapshot_dir: args.snapshot_dir,
        no_sandbox: args.no_sandbox,
        single_process: true,
        sandbox_enabled: !args.no_sandbox,
        sandbox_two_process: false,
        qemu_binary: args.qemu_binary,
        qemu_arch: args.qemu_arch.unwrap_or_else(|| "riscv64".to_string()),
        guest_os: GuestOs::Linux,
        cpus: 1,
        accel: QemuAccel::Auto,
        firmware_mode: FirmwareMode::Auto,
        ovmf_code_path: None,
        ovmf_vars_path: None,
        iso_path: None,
        drivers_iso_path: None,
        disk_bus: DiskBus::Virtio,
        nic_model: NicModel::Virtio,
        tpm_enabled: false,
        tpm_state_dir: None,
        vnc: None,
    };

    // Immediately enforce self-sandbox before loading guest images or executing guest code.
    apply_sandbox_if_enabled(&run)?;
    let backend = build_backend(&run)?;
    run_headless(backend, &run.snapshot_dir)
}

fn main() {
    let cli = Cli::parse();

    // `worker` receives all resolved parameters via CLI flags directly.
    if let Commands::Worker(args) = cli.command {
        if let Err(e) = run_worker(args) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let cfg = match resolve_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let result = match cli.command {
        Commands::Info => {
            let sb = cfg.sandbox_config();
            let ram_bytes = cfg.ram_bytes();
            let is_x86 = cfg
                .vm
                .qemu_arch
                .as_deref()
                .map_or(false, |a| a.eq_ignore_ascii_case("x86_64"));
            let is_windows = cfg.vm.os.eq_ignore_ascii_case("windows");

            println!("IsoVM v{}", env!("CARGO_PKG_VERSION"));
            println!("  VM Name:          {}", cfg.vm.name);
            println!("  Backend:          {}", cfg.vm.backend);
            if let Some(arch) = &cfg.vm.qemu_arch {
                println!("  Arch:             {arch}");
            }
            println!("  OS:               {}", cfg.vm.os);
            println!("  CPUs:             {}", cfg.vm.cpus);
            if is_qemu_backend(&cfg.vm.backend) || is_x86 || is_windows {
                println!("  Accel:            {}", cfg.vm.accel);
                println!("  Firmware Mode:    {}", cfg.vm.firmware_mode);
            }
            println!("  CPU Mode:         {}", cfg.vm.cpu_mode);
            println!("  Guest RAM:        {} MiB ({} bytes)", cfg.vm.ram_mb, ram_bytes);
            if !is_x86 {
                println!(
                    "  FDT Memory Node:  /memory@80000000 (0x80000000..0x{:x})",
                    0x8000_0000u64.saturating_add(ram_bytes)
                );
            }
            let is_qemu = is_qemu_backend(&cfg.vm.backend);
            if is_qemu {
                let qemu_mem_limit = if cfg!(windows) {
                    ram_bytes.saturating_add(1024 * 1024 * 1024)
                } else {
                    ram_bytes.saturating_add(2 * 1024 * 1024 * 1024)
                };
                if cfg.sandbox.enabled {
                    println!(
                        "  Sandbox:          enabled=true, mode=qemu-child (QEMU -sandbox + vm-sandbox env/FD/PDEATHSIG/Job Object), two_process=false (external QEMU subprocess; configured={}), limit={} MiB ({} bytes)",
                        cfg.sandbox.two_process,
                        qemu_mem_limit / (1024 * 1024),
                        qemu_mem_limit
                    );
                } else {
                    println!(
                        "  Sandbox:          enabled=false, mode=qemu-child (disabled), two_process=false"
                    );
                }
            } else {
                let effective_two_process = cfg.sandbox.enabled
                    && cfg.sandbox.two_process
                    && cfg.display.headless
                    && cfg.vm.backend.eq_ignore_ascii_case("rv64");
                println!(
                    "  Sandbox:          enabled={}, two_process={} (configured={}), allow_jit={}, limit={} MiB ({} bytes)",
                    cfg.sandbox.enabled,
                    effective_two_process,
                    cfg.sandbox.two_process,
                    sb.allow_jit,
                    sb.memory_limit_bytes() / (1024 * 1024),
                    sb.memory_limit_bytes()
                );
            }
            let net_isolation = if !cfg.network.enabled {
                if is_qemu {
                    "air-gapped (-nic none)"
                } else {
                    "air-gapped"
                }
            } else if cfg.network.block_lan {
                if is_qemu {
                    "QemuNetBridge (UserNet LAN firewall)"
                } else {
                    "UserNet (LAN firewall)"
                }
            } else if is_qemu {
                "QEMU SLIRP (unrestricted)"
            } else {
                "UserNet (LAN allowed)"
            };
            println!(
                "  Network:          {} (block_lan={}, isolation={}{})",
                if cfg.network.enabled {
                    "enabled"
                } else {
                    "offline"
                },
                cfg.network.block_lan,
                net_isolation,
                cfg.vm
                    .nic_model
                    .as_deref()
                    .map(|m| format!(", nic={m}"))
                    .unwrap_or_default()
            );
            println!(
                "  Display:          {} ({}x{}, fullscreen={}, scale={}, hud={}, audio={})",
                if let Some(vnc) = &cfg.display.vnc {
                    format!("vnc ({vnc})")
                } else if cfg.display.headless {
                    "headless".to_string()
                } else {
                    "window".to_string()
                },
                cfg.display.width,
                cfg.display.height,
                cfg.display.fullscreen,
                cfg.display.scale_mode,
                cfg.display.show_hud,
                cfg.display.audio
            );
            if let Some(vnc) = &cfg.display.vnc {
                println!("  VNC:              {vnc}");
            }
            if let Some(fw) = &cfg.vm.firmware {
                println!("  Firmware:         {fw}");
            }
            if let Some(code) = &cfg.vm.ovmf_code {
                println!("  OVMF Code:        {code}");
            }
            if let Some(vars) = &cfg.vm.ovmf_vars {
                println!("  OVMF Vars:        {vars}");
            }
            if let Some(k) = &cfg.vm.kernel {
                println!("  Kernel:           {k}");
            }
            if let Some(i) = &cfg.vm.initrd {
                println!("  Initrd:           {i}");
            }
            if let Some(d) = &cfg.vm.disk {
                if let Some(bus) = &cfg.vm.disk_bus {
                    println!("  Disk:             {d} (bus={bus})");
                } else {
                    println!("  Disk:             {d}");
                }
            }
            if let Some(iso) = &cfg.vm.iso {
                println!("  ISO:              {iso}");
            }
            if let Some(drivers_iso) = &cfg.vm.drivers_iso {
                println!("  Drivers ISO:      {drivers_iso}");
            }
            if cfg.vm.tpm || is_windows {
                println!(
                    "  TPM 2.0:          {}",
                    if cfg.vm.tpm { "enabled" } else { "disabled" }
                );
            }
            if let Some(b) = &cfg.vm.bootargs {
                println!("  Bootargs:         {b}");
            }
            Ok(())
        }
        Commands::Init {
            dir,
            disk_size_gb,
            force,
        } => handle_init_command(&cfg, &dir, disk_size_gb, force),
        Commands::Windows { action } => handle_windows_command(action, cli.ram.as_deref()),
        Commands::Disk { action } => handle_disk_command(action),
        Commands::Snapshot { action } => handle_snapshot_command(action),
        Commands::Emulators { action } => handle_emulators_command(action),
        Commands::Run(args) => match resolve_run(&cfg, cli.config.as_deref(), &args) {
            Ok(run) => run_vm(run),
            Err(e) => Err(e),
        },
        Commands::Worker(_) => unreachable!(),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_emulators_commands() {
        let cli = Cli::try_parse_from(["isovm", "emulators", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Emulators {
                action: EmulatorsCommands::List
            }
        ));

        let cli = Cli::try_parse_from(["isovm", "emulators", "setup", "--target", "nes"]).unwrap();
        match cli.command {
            Commands::Emulators {
                action: EmulatorsCommands::Setup { target },
            } => assert_eq!(target, "nes"),
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "isovm",
            "emulators",
            "run",
            "snes",
            "/roms/zelda.sfc",
            "--fullscreen",
            "--scale",
            "native",
            "--hud",
        ])
        .unwrap();
        match cli.command {
            Commands::Emulators {
                action:
                    EmulatorsCommands::Run {
                        console,
                        rom,
                        fullscreen,
                        scale,
                        hud,
                    },
            } => {
                assert_eq!(console, "snes");
                assert_eq!(rom, PathBuf::from("/roms/zelda.sfc"));
                assert!(fullscreen);
                assert_eq!(scale.as_deref(), Some("native"));
                assert!(hud);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn test_cli_parse_windows_check_and_init() {
        let cli = Cli::try_parse_from(["isovm", "windows", "check"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Windows {
                action: WindowsCommands::Check
            }
        ));

        let cli = Cli::try_parse_from([
            "isovm",
            "--ram",
            "8G",
            "windows",
            "init",
            "vms/win11",
            "--profile",
            "win11",
            "--iso",
            "/isos/win11.iso",
            "--drivers-iso",
            "/isos/virtio-win.iso",
            "--cpus",
            "6",
            "--disk-gb",
            "80",
            "--disk-bus",
            "virtio",
            "--nic",
            "virtio",
            "--net",
            "--vnc",
            "127.0.0.1:0",
            "--no-tpm",
        ])
        .unwrap();
        assert_eq!(cli.ram.as_deref(), Some("8G"));
        match cli.command {
            Commands::Windows {
                action:
                    WindowsCommands::Init {
                        dir,
                        profile,
                        iso,
                        drivers_iso,
                        cpus,
                        disk_gb,
                        disk_bus,
                        nic,
                        net,
                        vnc,
                        tpm,
                        no_tpm,
                    },
            } => {
                assert_eq!(dir, PathBuf::from("vms/win11"));
                assert_eq!(profile, "win11");
                assert_eq!(iso, Some(PathBuf::from("/isos/win11.iso")));
                assert_eq!(drivers_iso, Some(PathBuf::from("/isos/virtio-win.iso")));
                assert_eq!(cpus, Some(6));
                assert_eq!(disk_gb, Some(80));
                assert_eq!(disk_bus.as_deref(), Some("virtio"));
                assert_eq!(nic.as_deref(), Some("virtio"));
                assert!(net);
                assert_eq!(vnc.as_deref(), Some("127.0.0.1:0"));
                assert!(!tpm);
                assert!(no_tpm);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn test_resolve_run_and_build_qemu_config_windows() {
        let toml_str = r#"
[vm]
name = "win11-test"
ram_mb = 4096
backend = "qemu-tcg"
qemu_arch = "x86_64"
os = "windows"
cpus = 4
accel = "auto"
firmware_mode = "uefi"
ovmf_code = "/fake/OVMF_CODE.fd"
ovmf_vars = "ovmf_vars.fd"
disk = "disk.qcow2"
iso = "/isos/win11.iso"
drivers_iso = "/isos/virtio.iso"
disk_bus = "sata"
nic_model = "e1000e"
tpm = true

[network]
enabled = true
block_lan = true

[display]
headless = false
"#;
        let cfg: VmConfigFile = toml::from_str(toml_str).unwrap();
        let cli = Cli::try_parse_from([
            "isovm",
            "run",
            "--cpus",
            "6",
            "--accel",
            "tcg",
            "--vnc",
            "127.0.0.1:2",
            "--disk-bus",
            "virtio",
            "--no-tpm",
        ])
        .unwrap();
        let Commands::Run(args) = cli.command else {
            unreachable!();
        };

        let run = resolve_run(&cfg, Some(Path::new("vms/win11/vm.toml")), &args).unwrap();
        assert_eq!(run.guest_os, GuestOs::Windows);
        assert_eq!(run.cpus, 6);
        assert_eq!(run.accel, QemuAccel::Tcg);
        assert_eq!(run.firmware_mode, FirmwareMode::Uefi);
        assert_eq!(run.disk_bus, DiskBus::Virtio);
        assert_eq!(run.nic_model, NicModel::E1000e);
        assert!(!run.tpm_enabled);
        assert!(run.tpm_state_dir.is_none());
        assert_eq!(run.vnc.as_deref(), Some("127.0.0.1:2"));

        let qcfg = build_qemu_config(&run);
        assert_eq!(qcfg.arch, "x86_64");
        assert_eq!(qcfg.guest_os, GuestOs::Windows);
        assert_eq!(qcfg.cpus, 6);
        assert_eq!(qcfg.accel, QemuAccel::Tcg);
        assert_eq!(qcfg.firmware_mode, FirmwareMode::Uefi);
        assert_eq!(qcfg.ovmf_code_path, Some(PathBuf::from("/fake/OVMF_CODE.fd")));
        assert_eq!(
            qcfg.ovmf_vars_path,
            Some(PathBuf::from("vms/win11/ovmf_vars.fd"))
        );
        assert_eq!(qcfg.iso_path, Some(PathBuf::from("/isos/win11.iso")));
        assert_eq!(
            qcfg.drivers_iso_path,
            Some(PathBuf::from("/isos/virtio.iso"))
        );
        assert_eq!(qcfg.disk_bus, DiskBus::Virtio);
        assert_eq!(qcfg.nic_model, NicModel::E1000e);
        assert!(!qcfg.tpm_enabled);
        assert_eq!(qcfg.vnc.as_deref(), Some("127.0.0.1:2"));
        assert!(qcfg.block_lan);
        assert!(qcfg.qemu_sandbox);
        assert!(!qcfg.vnc_allow_remote);
        assert!(qcfg.net_socket_port.is_none());

        // --no-sandbox disables qemu_sandbox
        let cli_nosb = Cli::try_parse_from(["isovm", "run", "--no-sandbox"]).unwrap();
        let Commands::Run(args_nosb) = cli_nosb.command else {
            unreachable!();
        };
        let run_nosb = resolve_run(&cfg, Some(Path::new("vms/win11/vm.toml")), &args_nosb).unwrap();
        let qcfg_nosb = build_qemu_config(&run_nosb);
        assert!(!qcfg_nosb.qemu_sandbox);
    }

    #[test]
    fn test_conflicting_run_flags_rejected() {
        let cfg = VmConfigFile::default();

        let cli = Cli::try_parse_from(["isovm", "run", "--uefi", "--bios"]).unwrap();
        let Commands::Run(args) = cli.command else {
            unreachable!();
        };
        assert!(resolve_run(&cfg, None, &args).is_err());

        let cli = Cli::try_parse_from(["isovm", "run", "--tpm", "--no-tpm"]).unwrap();
        let Commands::Run(args) = cli.command else {
            unreachable!();
        };
        assert!(resolve_run(&cfg, None, &args).is_err());

        let cli = Cli::try_parse_from(["isovm", "run", "--audio", "--no-audio"]).unwrap();
        let Commands::Run(args) = cli.command else {
            unreachable!();
        };
        assert!(resolve_run(&cfg, None, &args).is_err());
    }

    #[test]
    fn test_fullscreen_scale_hud_and_audio_flags() {
        let cfg = VmConfigFile::default();
        let cli = Cli::try_parse_from([
            "isovm",
            "run",
            "--fullscreen",
            "--scale",
            "native",
            "--hud",
            "--audio",
        ])
        .unwrap();
        let Commands::Run(args) = cli.command else {
            unreachable!();
        };
        let run = resolve_run(&cfg, None, &args).unwrap();
        assert!(run.fullscreen);
        assert_eq!(run.scale_mode, ScaleMode::Native);
        assert!(run.show_hud);
        assert!(run.audio);

        let qcfg = build_qemu_config(&run);
        assert!(qcfg.fullscreen);
        assert!(qcfg.audio);
    }

    #[test]
    fn test_windows_init_generates_valid_profile() {
        let dir = std::env::temp_dir().join(format!(
            "isovm-win-init-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let action = WindowsCommands::Init {
            dir: dir.clone(),
            profile: "win11".to_string(),
            iso: Some(PathBuf::from("/isos/Win11.iso")),
            drivers_iso: None,
            cpus: None,
            disk_gb: Some(0),
            disk_bus: None,
            nic: None,
            net: true,
            vnc: Some("127.0.0.1:0".to_string()),
            tpm: false,
            no_tpm: false,
        };
        handle_windows_command(action, Some("8G")).unwrap();

        assert!(dir.join("snapshots").is_dir());
        if cfg!(windows) {
            assert!(!dir.join("tpm").exists());
        } else {
            assert!(dir.join("tpm").is_dir());
        }
        let toml_path = dir.join("vm.toml");
        let loaded = VmConfigFile::load_or_default(Some(&toml_path)).unwrap();
        assert_eq!(loaded.vm.ram_mb, 8192);
        assert_eq!(loaded.vm.backend, "qemu-tcg");
        assert_eq!(loaded.vm.qemu_arch.as_deref(), Some("x86_64"));
        assert_eq!(loaded.vm.os, "windows");
        assert_eq!(loaded.vm.cpus, 4);
        assert_eq!(loaded.vm.firmware_mode, "uefi");
        assert_eq!(loaded.vm.disk_bus.as_deref(), Some("sata"));
        assert_eq!(loaded.vm.nic_model.as_deref(), Some("e1000e"));
        assert_eq!(loaded.vm.tpm, !cfg!(windows));
        assert_eq!(loaded.vm.iso.as_deref(), Some("/isos/Win11.iso"));
        assert!(loaded.network.enabled);
        assert_eq!(loaded.display.vnc.as_deref(), Some("127.0.0.1:0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_resolved_run_sandbox_config_restrict_ui_and_low_integrity() {
        let cfg = VmConfigFile::default();

        // GUI mode: restrict_ui MUST be false (so Windows GUI windows are not broken),
        // and low_integrity MUST be false (so VM disk/snapshot RW works).
        let cli_gui = Cli::try_parse_from(["isovm", "run"]).unwrap();
        let Commands::Run(gui_args) = cli_gui.command else {
            unreachable!();
        };
        let run_gui = resolve_run(&cfg, None, &gui_args).unwrap();
        let sb_gui = run_gui.sandbox_config();
        assert!(!sb_gui.restrict_ui);
        assert!(!sb_gui.low_integrity);

        // Headless mode: restrict_ui MUST be true, low_integrity MUST be false.
        let cli_headless = Cli::try_parse_from(["isovm", "run", "--headless"]).unwrap();
        let Commands::Run(headless_args) = cli_headless.command else {
            unreachable!();
        };
        let run_headless = resolve_run(&cfg, None, &headless_args).unwrap();
        let sb_headless = run_headless.sandbox_config();
        assert!(sb_headless.restrict_ui);
        assert!(!sb_headless.low_integrity);
    }

    #[test]
    fn test_resolve_run_and_worker_enforce_display_and_cpu_bounds() {
        let cfg = VmConfigFile::default();

        for bad_args in [
            vec!["isovm", "run", "--width", "0"],
            vec!["isovm", "run", "--height", "0"],
            vec!["isovm", "run", "--width", "8193"],
            vec!["isovm", "run", "--height", "100000"],
            vec!["isovm", "run", "--cpus", "0"],
            vec!["isovm", "run", "--cpus", "65"],
        ] {
            let cli = Cli::try_parse_from(bad_args.clone()).unwrap();
            let Commands::Run(args) = cli.command else {
                unreachable!();
            };
            assert!(
                resolve_run(&cfg, None, &args).is_err(),
                "expected resolve_run to reject {bad_args:?}"
            );
        }

        // Exact upper bounds (8192x8192, 64 cpus) are accepted.
        let cli_ok = Cli::try_parse_from([
            "isovm", "run", "--width", "8192", "--height", "8192", "--cpus", "64",
        ])
        .unwrap();
        let Commands::Run(ok_args) = cli_ok.command else {
            unreachable!();
        };
        let run_ok = resolve_run(&cfg, None, &ok_args).unwrap();
        assert_eq!(run_ok.width, 8192);
        assert_eq!(run_ok.height, 8192);
        assert_eq!(run_ok.cpus, 64);

        // Worker rejects out-of-range display dimensions before booting.
        let bad_worker = WorkerArgs {
            name: "w".to_string(),
            ram_mb: 64,
            firmware: None,
            kernel: None,
            initrd: None,
            disk: None,
            bootargs: None,
            net: false,
            block_lan: true,
            cpu_mode: "interpreter".to_string(),
            backend: "rv64".to_string(),
            qemu_binary: None,
            qemu_arch: None,
            snapshot: None,
            snapshot_dir: PathBuf::from("snapshots"),
            width: MAX_DISPLAY_DIM + 1,
            height: 768,
            no_sandbox: true,
        };
        let err = run_worker(bad_worker).unwrap_err();
        assert!(err.contains("display dimensions"), "unexpected error: {err}");
    }

    #[test]
    fn test_init_no_clobber_without_force_and_overwrites_with_force() {
        let dir = std::env::temp_dir().join(format!(
            "isovm-init-noclobber-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Verify `--force` flag parses on `isovm init`.
        let cli = Cli::try_parse_from(["isovm", "init", "vms/a", "--force"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Init { force: true, .. }
        ));

        let cfg = VmConfigFile::default();
        handle_init_command(&cfg, &dir, 1, false).unwrap();

        let toml_path = dir.join("vm.toml");
        let disk_path = dir.join("disk.isodisk");
        std::fs::write(&toml_path, "# sentinel vm.toml\n").unwrap();
        std::fs::write(&disk_path, b"SENTINEL_DISK").unwrap();

        // Without --force: refuses to overwrite and preserves both vm.toml and disk.isodisk.
        let err = handle_init_command(&cfg, &dir, 1, false).unwrap_err();
        assert!(err.contains("--force"), "unexpected error: {err}");
        assert_eq!(std::fs::read_to_string(&toml_path).unwrap(), "# sentinel vm.toml\n");
        assert_eq!(std::fs::read(&disk_path).unwrap(), b"SENTINEL_DISK");

        // Even when only disk.isodisk exists, refuses to clobber it without --force.
        std::fs::remove_file(&toml_path).unwrap();
        let err2 = handle_init_command(&cfg, &dir, 1, false).unwrap_err();
        assert!(err2.contains("--force"), "unexpected error: {err2}");
        assert!(!toml_path.exists());
        assert_eq!(std::fs::read(&disk_path).unwrap(), b"SENTINEL_DISK");

        // With --force: overwrites cleanly.
        handle_init_command(&cfg, &dir, 1, true).unwrap();
        assert!(toml_path.is_file());
        assert_ne!(std::fs::read(&disk_path).unwrap(), b"SENTINEL_DISK");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_windows_init_validates_vnc_and_handles_host_tpm_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "isovm-win-vnc-reject-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Non-loopback VNC must be rejected before creating any files/directories.
        let action = WindowsCommands::Init {
            dir: dir.clone(),
            profile: "win11".to_string(),
            iso: None,
            drivers_iso: None,
            cpus: None,
            disk_gb: Some(0),
            disk_bus: None,
            nic: None,
            net: false,
            vnc: Some("0.0.0.0:0".to_string()),
            tpm: false,
            no_tpm: false,
        };
        let err = handle_windows_command(action, Some("4G")).unwrap_err();
        assert!(err.contains("non-loopback VNC"), "unexpected error: {err}");
        assert!(
            !dir.exists(),
            "directory should not be created when --vnc validation fails"
        );

        // TPM default resolution: on Windows hosts, win11 defaults to false + note unless --tpm is passed.
        assert_eq!(
            resolve_windows_init_tpm(true, false, false, true).unwrap(),
            (false, true)
        );
        assert_eq!(
            resolve_windows_init_tpm(true, true, false, true).unwrap(),
            (true, false)
        );
        assert_eq!(
            resolve_windows_init_tpm(true, false, true, true).unwrap(),
            (false, false)
        );
        assert_eq!(
            resolve_windows_init_tpm(true, false, false, false).unwrap(),
            (true, false)
        );
        assert!(resolve_windows_init_tpm(true, true, true, false).is_err());
    }

    #[test]
    fn test_qemu_machine_log_label_matches_legacy_pc_vs_q35() {
        let legacy = QemuConfig::for_windows_profile(WindowsProfile::Legacy);
        assert_eq!(qemu_machine_log_label(&legacy), "pc (x86_64)");

        let win11 = QemuConfig::for_windows_profile(WindowsProfile::Win11);
        assert_eq!(qemu_machine_log_label(&win11), "q35 (x86_64)");

        let rv64 = QemuConfig::default();
        assert_eq!(qemu_machine_log_label(&rv64), "virt (riscv64)");
    }

    #[cfg(unix)]
    #[test]
    fn test_signal_shutdown_terminates_qemu_and_cleans_qmp() {
        let Some(sleep_bin) = ["/bin/sleep", "/usr/bin/sleep"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        else {
            return;
        };

        let cfg = QemuConfig {
            qemu_binary: Some(sleep_bin),
            arch: "riscv64".to_string(),
            ram_bytes: 64 * 1024 * 1024,
            headless: true,
            qemu_sandbox: false,
            ..QemuConfig::default()
        };
        // Passing a script that sleeps so extra QEMU args are ignored.
        let script = std::env::temp_dir().join(format!(
            "isovm-test-sig-sleep-{}.sh",
            std::process::id()
        ));
        std::fs::write(&script, "#!/bin/sh\nexec sleep 30\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut cfg = cfg;
        cfg.qemu_binary = Some(script.clone());

        let mut be = QemuTcgBackend::spawn(cfg).expect("spawn sleeping mock QEMU");
        let qmp_sock = be.qmp_socket_path().expect("qmp socket path").to_path_buf();
        let qmp_dir = qmp_sock.parent().unwrap().to_path_buf();
        assert!(qmp_dir.is_dir());
        assert!(be.try_wait().unwrap().is_none());

        // Simulate SIGTERM/SIGINT handler setting SHUTDOWN_REQUESTED and running cleanup.
        handle_shutdown_signal(libc::SIGTERM);
        assert!(SHUTDOWN_REQUESTED.load(Ordering::Acquire));
        be.terminate_process();
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);

        assert!(!be.is_running());
        assert!(!qmp_sock.exists(), "QMP socket must be cleaned up on signal");
        assert!(!qmp_dir.exists(), "QMP temp dir must be cleaned up on signal");

        let _ = std::fs::remove_file(&script);
    }
}
