mod config;

use clap::{Parser, Subcommand};
use config::{parse_ram_mb, VmConfigFile};
use std::path::PathBuf;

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
    /// Print resolved VM configuration (RAM, FDT size, sandbox limits)
    Info,
    /// Initialize a new portable VM directory with a default vm.toml
    Init {
        /// Target VM directory (e.g. vms/default)
        #[arg(default_value = "vms/default")]
        dir: PathBuf,
    },
    /// Boot and run the virtual machine
    Run {
        /// Firmware binary (e.g. OpenSBI fw_jump.bin) loaded at 0x8000_0000
        #[arg(long)]
        firmware: Option<PathBuf>,
        /// Linux kernel Image loaded at 0x8020_0000
        #[arg(long)]
        kernel: Option<PathBuf>,
        /// Optional initramfs archive
        #[arg(long)]
        initrd: Option<PathBuf>,
        /// Virtual CoW disk image (.isodisk)
        #[arg(long)]
        disk: Option<PathBuf>,
        /// Run headless on serial console without GUI window
        #[arg(long)]
        headless: bool,
        /// Enable user-mode NAT networking
        #[arg(long)]
        net: bool,
        /// Execution mode: interpreter, blockcache, or jit
        #[arg(long)]
        cpu_mode: Option<String>,
        /// Disable user-space sandbox (for debugging)
        #[arg(long)]
        no_sandbox: bool,
    },
}

fn resolve_config(cli: &Cli) -> Result<VmConfigFile, String> {
    let mut cfg = VmConfigFile::load_or_default(cli.config.as_deref()).map_err(|e| e.to_string())?;
    if let Some(ram_str) = &cli.ram {
        cfg.vm.ram_mb = parse_ram_mb(ram_str).map_err(|e| e.to_string())?;
    }
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    let cfg = match resolve_config(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    match cli.command {
        Commands::Info => {
            let sb = cfg.sandbox_config();
            println!("IsoVM v{}", env!("CARGO_PKG_VERSION"));
            println!("  VM Name:          {}", cfg.vm.name);
            println!("  Backend:          {}", cfg.vm.backend);
            println!("  CPU Mode:         {}", cfg.vm.cpu_mode);
            println!(
                "  Guest RAM:        {} MiB ({} bytes)",
                cfg.vm.ram_mb,
                cfg.ram_bytes()
            );
            println!(
                "  Sandbox Limit:    {} MiB ({} bytes)",
                sb.memory_limit_bytes() / (1024 * 1024),
                sb.memory_limit_bytes()
            );
            println!(
                "  Network:          {} (block_lan={})",
                if cfg.network.enabled { "enabled" } else { "offline" },
                cfg.network.block_lan
            );
            println!(
                "  Display:          {} ({}x{})",
                if cfg.display.headless { "headless" } else { "window" },
                cfg.display.width,
                cfg.display.height
            );
        }
        Commands::Init { dir } => {
            if let Err(e) = std::fs::create_dir_all(dir.join("snapshots")) {
                eprintln!("error creating directory {}: {e}", dir.display());
                std::process::exit(1);
            }
            let toml_path = dir.join("vm.toml");
            let content = toml::to_string_pretty(&cfg).expect("serialize default config");
            if let Err(e) = std::fs::write(&toml_path, content) {
                eprintln!("error writing {}: {e}", toml_path.display());
                std::process::exit(1);
            }
            println!("Initialized IsoVM profile at {}", toml_path.display());
        }
        Commands::Run { .. } => {
            println!(
                "IsoVM runtime ready (RAM: {} MiB, mode: {}). Boot engine will be wired in Phase 1.",
                cfg.vm.ram_mb, cfg.vm.cpu_mode
            );
        }
    }
}
