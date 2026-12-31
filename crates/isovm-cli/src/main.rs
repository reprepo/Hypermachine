mod config;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use config::{parse_ram_mb, VmConfigFile};
use vm_backend::{CpuMode, NetConfig, QemuConfig, QemuTcgBackend, Rv64Backend, Rv64Config, VmBackend};
use vm_sandbox::SandboxConfig;
use vm_storage::{CowDisk, RawDisk, ISODISK_MAGIC};
use vm_ui::{
    ControlAction, Framebuffer, InputEvent, MouseButton, SerialEscapeDecoder, UiStatus,
    WindowConfig,
};

const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;

#[derive(Debug, Parser)]
#[command(
    name = "isovm",
    version,
    about = "IsoVM — Portable, zero-admin user-space 64-bit RISC-V virtual machine"
)]
struct Cli {
    /// Path to vm.toml configuration file
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Override guest RAM size (e.g. 256M, 512M, 1G, 4GiB; range 64 MiB – 8 GiB)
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
    /// Boot and run the virtual machine
    Run(RunArgs),
    /// Internal sandboxed VM worker subprocess (invoked automatically in 2-process mode)
    #[command(hide = true)]
    Worker(WorkerArgs),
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
    restore_snapshot: Option<PathBuf>,
    snapshot_dir: PathBuf,
    no_sandbox: bool,
    single_process: bool,
    sandbox_enabled: bool,
    sandbox_two_process: bool,
    qemu_binary: Option<PathBuf>,
    qemu_arch: String,
}

impl ResolvedRun {
    fn sandbox_config(&self) -> SandboxConfig {
        SandboxConfig {
            guest_ram_bytes: self.ram_bytes,
            allow_jit: self.cpu_mode == CpuMode::Jit,
            two_process_isolation: self.sandbox_enabled
                && self.sandbox_two_process
                && !self.single_process,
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
    if width == 0 || height == 0 {
        return Err("display width and height must be greater than zero".to_string());
    }

    let snapshot_dir = base_dir
        .map(|d| d.join("snapshots"))
        .unwrap_or_else(|| PathBuf::from("snapshots"));

    let qemu_binary = cfg
        .vm
        .qemu_binary
        .as_deref()
        .map(|s| resolve_config_path(base_dir, s));
    let qemu_arch = cfg
        .vm
        .qemu_arch
        .clone()
        .unwrap_or_else(|| "riscv64".to_string());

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
        restore_snapshot: args.snapshot.clone(),
        snapshot_dir,
        no_sandbox: args.no_sandbox,
        single_process: args.single_process,
        sandbox_enabled: cfg.sandbox.enabled,
        sandbox_two_process: cfg.sandbox.two_process,
        qemu_binary,
        qemu_arch,
    })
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

fn apply_sandbox_if_enabled(run: &ResolvedRun) {
    if run.no_sandbox || !run.sandbox_enabled {
        return;
    }

    // Plan B (qemu-tcg) must spawn an external qemu-system-* child process, which
    // self-sandbox child-process/execve restrictions would block.
    if run.backend.eq_ignore_ascii_case("qemu-tcg") || run.backend.eq_ignore_ascii_case("qemu") {
        eprintln!(
            "[sandbox] skipping self-sandbox for external qemu-tcg backend (requires child process exec)"
        );
        return;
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
        }
        Err(e) => {
            eprintln!("warning: sandbox restrictions could not be fully applied: {e}");
        }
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
            let qemu_cfg = QemuConfig {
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
            };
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

fn run_gui(
    mut backend: Box<dyn VmBackend>,
    vm_name: String,
    width: u32,
    height: u32,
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

    let live_snap_path = snapshot_dir.join("live.isosnap");

    let vm_thread = thread::Builder::new()
        .name("isovm-cpu".to_string())
        .spawn(move || {
            let mut stdout = io::stdout();
            let mut last_mips_instant = Instant::now();
            let mut last_insns = backend.total_instructions();

            while !stop_worker.load(Ordering::Acquire) {
                let mut should_quit = false;
                for action in ui_vm.drain_controls() {
                    match action {
                        ControlAction::SaveSnapshot => {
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
                        ControlAction::LoadSnapshot => {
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
                        ControlAction::Quit => {
                            should_quit = true;
                            break;
                        }
                    }
                }
                if should_quit {
                    break;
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

            ui_vm.notify_shutdown();
        })
        .map_err(|e| format!("failed to spawn VM execution thread: {e}"))?;

    let win_cfg = WindowConfig {
        title: format!("IsoVM — {vm_name}"),
        width,
        height,
    };
    let ui_result = vm_ui::run_window(win_cfg, ui_host);

    stop_flag.store(true, Ordering::Release);
    let _ = vm_thread.join();

    ui_result.map_err(|e| format!("GUI window error: {e}"))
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

fn run_vm(run: ResolvedRun) -> Result<(), String> {
    // 2-process sandboxed headless launch: Launcher spawns isolated `isovm worker ...`.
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
                eprintln!(
                    "warning: failed to spawn 2-process sandboxed worker ({e}); falling back to in-process sandbox"
                );
            }
        }
    }

    apply_sandbox_if_enabled(&run);
    let backend = build_backend(&run)?;

    if run.headless {
        run_headless(backend, &run.snapshot_dir)
    } else {
        run_gui(backend, run.name, run.width, run.height, run.snapshot_dir)
    }
}

fn run_worker(args: WorkerArgs) -> Result<(), String> {
    let cpu_mode = parse_cpu_mode(&args.cpu_mode)?;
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
        restore_snapshot: args.snapshot,
        snapshot_dir: args.snapshot_dir,
        no_sandbox: args.no_sandbox,
        single_process: true,
        sandbox_enabled: !args.no_sandbox,
        sandbox_two_process: false,
        qemu_binary: args.qemu_binary,
        qemu_arch: args.qemu_arch.unwrap_or_else(|| "riscv64".to_string()),
    };

    // Immediately enforce self-sandbox before loading guest images or executing guest code.
    apply_sandbox_if_enabled(&run);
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
            println!("IsoVM v{}", env!("CARGO_PKG_VERSION"));
            println!("  VM Name:          {}", cfg.vm.name);
            println!("  Backend:          {}", cfg.vm.backend);
            println!("  CPU Mode:         {}", cfg.vm.cpu_mode);
            println!("  Guest RAM:        {} MiB ({} bytes)", cfg.vm.ram_mb, ram_bytes);
            println!(
                "  FDT Memory Node:  /memory@80000000 (0x80000000..0x{:x})",
                0x8000_0000u64.saturating_add(ram_bytes)
            );
            println!(
                "  Sandbox:          enabled={}, two_process={}, allow_jit={}, limit={} MiB ({} bytes)",
                cfg.sandbox.enabled,
                cfg.sandbox.two_process,
                sb.allow_jit,
                sb.memory_limit_bytes() / (1024 * 1024),
                sb.memory_limit_bytes()
            );
            println!(
                "  Network:          {} (block_lan={})",
                if cfg.network.enabled {
                    "enabled"
                } else {
                    "offline"
                },
                cfg.network.block_lan
            );
            println!(
                "  Display:          {} ({}x{})",
                if cfg.display.headless {
                    "headless"
                } else {
                    "window"
                },
                cfg.display.width,
                cfg.display.height
            );
            if let Some(fw) = &cfg.vm.firmware {
                println!("  Firmware:         {fw}");
            }
            if let Some(k) = &cfg.vm.kernel {
                println!("  Kernel:           {k}");
            }
            if let Some(i) = &cfg.vm.initrd {
                println!("  Initrd:           {i}");
            }
            if let Some(d) = &cfg.vm.disk {
                println!("  Disk:             {d}");
            }
            if let Some(b) = &cfg.vm.bootargs {
                println!("  Bootargs:         {b}");
            }
            Ok(())
        }
        Commands::Init { dir, disk_size_gb } => {
            if let Err(e) = std::fs::create_dir_all(dir.join("snapshots")) {
                Err(format!("error creating directory {}: {e}", dir.display()))
            } else {
                let mut init_cfg = cfg.clone();
                if disk_size_gb > 0 {
                    let disk_path = dir.join("disk.isodisk");
                    match disk_size_gb.checked_mul(1024 * 1024 * 1024) {
                        Some(size_bytes) => {
                            if let Err(e) = CowDisk::create(&disk_path, size_bytes) {
                                eprintln!("error creating disk {}: {e}", disk_path.display());
                                std::process::exit(1);
                            }
                            init_cfg.vm.disk = Some("disk.isodisk".to_string());
                            println!(
                                "Created sparse CoW disk {} ({} GiB virtual)",
                                disk_path.display(),
                                disk_size_gb
                            );
                        }
                        None => {
                            eprintln!("error: disk size overflow");
                            std::process::exit(1);
                        }
                    }
                }
                let toml_path = dir.join("vm.toml");
                let content =
                    toml::to_string_pretty(&init_cfg).expect("serialize default config");
                if let Err(e) = std::fs::write(&toml_path, content) {
                    Err(format!("error writing {}: {e}", toml_path.display()))
                } else {
                    println!("Initialized IsoVM profile at {}", toml_path.display());
                    Ok(())
                }
            }
        }
        Commands::Disk { action } => handle_disk_command(action),
        Commands::Snapshot { action } => handle_snapshot_command(action),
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
