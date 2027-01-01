use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use vm_backend::{DiskBus, FirmwareMode, GuestOs, NicModel, QemuAccel, MAX_DISPLAY_DIM};
use vm_sandbox::SandboxConfig;
use vm_ui::ScaleMode;

pub const MIN_RAM_MB: u64 = 64;
pub const MAX_RAM_MB: u64 = 32768;
pub const MIN_CPUS: u32 = 1;
pub const MAX_CPUS: u32 = 64;
pub const MIN_DISPLAY_DIM: u32 = 1;
/// Fallback guest RAM (in MiB) when host physical memory cannot be detected.
pub const DEFAULT_RAM_MB: u64 = 512;

/// Detects total physical host RAM in MiB, returning `None` if unavailable.
pub fn detect_host_ram_mb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb_str) = rest.split_whitespace().next() {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            let mb = kb / 1024;
                            if mb > 0 {
                                return Some(mb);
                            }
                        }
                    }
                }
            }
        }
        unsafe {
            let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
            let page_size = libc::sysconf(libc::_SC_PAGESIZE);
            if pages > 0 && page_size > 0 {
                let bytes = (pages as u128).saturating_mul(page_size as u128);
                let mb = (bytes / (1024 * 1024)) as u64;
                if mb > 0 {
                    return Some(mb);
                }
            }
        }
        None
    }

    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }

        let mut st = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
            let mb = st.ull_total_phys / (1024 * 1024);
            if mb > 0 {
                return Some(mb);
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let mut memsize: u64 = 0;
        let mut size = std::mem::size_of::<u64>();
        let name = b"hw.memsize\0";
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr() as *const libc::c_char,
                (&mut memsize as *mut u64) as *mut libc::c_void,
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            let mb = memsize / (1024 * 1024);
            if mb > 0 {
                return Some(mb);
            }
        }
        None
    }

    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        unsafe {
            let pages = libc::sysconf(libc::_SC_PHYS_PAGES);
            let page_size = libc::sysconf(libc::_SC_PAGESIZE);
            if pages > 0 && page_size > 0 {
                let bytes = (pages as u128).saturating_mul(page_size as u128);
                let mb = (bytes / (1024 * 1024)) as u64;
                if mb > 0 {
                    return Some(mb);
                }
            }
        }
        None
    }

    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Returns half of the host machine's physical RAM in MiB, clamped to `MIN_RAM_MB..=MAX_RAM_MB`.
/// Falls back to [`DEFAULT_RAM_MB`] if host memory cannot be detected.
pub fn default_host_half_ram_mb() -> u64 {
    match detect_host_ram_mb() {
        Some(total_mb) if total_mb > 0 => (total_mb / 2).clamp(MIN_RAM_MB, MAX_RAM_MB),
        _ => DEFAULT_RAM_MB,
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Failed to read config file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("Failed to parse vm.toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("Invalid RAM specification '{0}': {1}")]
    InvalidRam(String, String),
    #[error("RAM size {0} MiB is outside allowed range ({MIN_RAM_MB}..={MAX_RAM_MB} MiB)")]
    RamOutOfRange(u64),
    #[error("CPU count {0} is outside allowed range ({MIN_CPUS}..={MAX_CPUS})")]
    CpusOutOfRange(u32),
    #[error(
        "Display dimensions {0}x{1} are outside allowed range ({MIN_DISPLAY_DIM}..={MAX_DISPLAY_DIM})"
    )]
    DisplayDimOutOfRange(u32, u32),
    #[error("Invalid configuration field '{0}': {1}")]
    InvalidField(&'static str, String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmConfigFile {
    #[serde(default)]
    pub vm: VmSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub display: DisplaySection,
    #[serde(default)]
    pub sandbox: SandboxSection,
    #[serde(default)]
    pub security: SecuritySection,
}

impl Default for VmConfigFile {
    fn default() -> Self {
        Self {
            vm: VmSection::default(),
            network: NetworkSection::default(),
            display: DisplaySection::default(),
            sandbox: SandboxSection::default(),
            security: SecuritySection::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmSection {
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_ram_mb", deserialize_with = "deserialize_ram_mb")]
    pub ram_mb: u64,
    #[serde(default = "default_cpu_mode")]
    pub cpu_mode: String,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default)]
    pub firmware: Option<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub initrd: Option<String>,
    #[serde(default)]
    pub disk: Option<String>,
    #[serde(default)]
    pub bootargs: Option<String>,
    #[serde(default)]
    pub qemu_binary: Option<String>,
    #[serde(default)]
    pub qemu_arch: Option<String>,
    #[serde(default = "default_os")]
    pub os: String,
    #[serde(default = "default_cpus")]
    pub cpus: u32,
    #[serde(default = "default_accel")]
    pub accel: String,
    #[serde(default = "default_firmware_mode")]
    pub firmware_mode: String,
    #[serde(default)]
    pub ovmf_code: Option<String>,
    #[serde(default)]
    pub ovmf_vars: Option<String>,
    #[serde(default)]
    pub iso: Option<String>,
    #[serde(default)]
    pub drivers_iso: Option<String>,
    #[serde(default)]
    pub disk_bus: Option<String>,
    #[serde(default)]
    pub nic_model: Option<String>,
    #[serde(default)]
    pub tpm: bool,
}

impl Default for VmSection {
    fn default() -> Self {
        Self {
            name: default_name(),
            ram_mb: default_ram_mb(),
            cpu_mode: default_cpu_mode(),
            backend: default_backend(),
            firmware: None,
            kernel: None,
            initrd: None,
            disk: None,
            bootargs: None,
            qemu_binary: None,
            qemu_arch: None,
            os: default_os(),
            cpus: default_cpus(),
            accel: default_accel(),
            firmware_mode: default_firmware_mode(),
            ovmf_code: None,
            ovmf_vars: None,
            iso: None,
            drivers_iso: None,
            disk_bus: None,
            nic_model: None,
            tpm: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub block_lan: bool,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            enabled: false,
            block_lan: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplaySection {
    #[serde(default)]
    pub headless: bool,
    #[serde(default = "default_width")]
    pub width: u32,
    #[serde(default = "default_height")]
    pub height: u32,
    #[serde(default)]
    pub fullscreen: bool,
    #[serde(default = "default_scale_mode")]
    pub scale_mode: String,
    #[serde(default)]
    pub show_hud: bool,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub vnc: Option<String>,
}

impl Default for DisplaySection {
    fn default() -> Self {
        Self {
            headless: false,
            width: default_width(),
            height: default_height(),
            fullscreen: false,
            scale_mode: default_scale_mode(),
            show_hud: false,
            audio: false,
            vnc: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub two_process: bool,
}

impl Default for SandboxSection {
    fn default() -> Self {
        Self {
            enabled: true,
            two_process: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecuritySection {
    #[serde(default)]
    pub encrypt: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default = "default_true")]
    pub lock_memory: bool,
    #[serde(default = "default_true")]
    pub zeroize_on_exit: bool,
    /// Exclude native Win32 GUI window from screen-capture APIs (`WDA_EXCLUDEFROMCAPTURE`).
    #[serde(default)]
    pub protect_screen: bool,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            encrypt: false,
            ephemeral: false,
            lock_memory: true,
            zeroize_on_exit: true,
            protect_screen: false,
        }
    }
}

fn default_name() -> String {
    "default".to_string()
}
fn default_ram_mb() -> u64 {
    default_host_half_ram_mb()
}

fn deserialize_ram_mb<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct RamMbVisitor;

    impl<'de> serde::de::Visitor<'de> for RamMbVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a RAM size in MiB (integer) or string such as \"auto\", \"2G\", \"1024M\"")
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
            if v < 0 {
                return Err(E::custom(format!("negative ram_mb value: {v}")));
            }
            Ok(v as u64)
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            parse_ram_mb(v).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(RamMbVisitor)
}
fn default_cpu_mode() -> String {
    "interpreter".to_string()
}
fn default_backend() -> String {
    "rv64".to_string()
}
fn default_os() -> String {
    "linux".to_string()
}
fn default_cpus() -> u32 {
    1
}
fn default_accel() -> String {
    "auto".to_string()
}
fn default_firmware_mode() -> String {
    "auto".to_string()
}
fn default_true() -> bool {
    true
}
fn default_width() -> u32 {
    1024
}
fn default_height() -> u32 {
    768
}
fn default_scale_mode() -> String {
    "fit".to_string()
}

impl VmConfigFile {
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, ConfigError> {
        let cfg = match path {
            Some(p) if p.exists() => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| ConfigError::Io(p.display().to_string(), e))?;
                toml::from_str(&text)?
            }
            Some(p) => {
                return Err(ConfigError::Io(
                    p.display().to_string(),
                    std::io::Error::new(std::io::ErrorKind::NotFound, "config file not found"),
                ));
            }
            None => Self::default(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.vm.ram_mb < MIN_RAM_MB || self.vm.ram_mb > MAX_RAM_MB {
            return Err(ConfigError::RamOutOfRange(self.vm.ram_mb));
        }
        if self.vm.cpus < MIN_CPUS || self.vm.cpus > MAX_CPUS {
            return Err(ConfigError::CpusOutOfRange(self.vm.cpus));
        }
        if self.display.width < MIN_DISPLAY_DIM
            || self.display.width > MAX_DISPLAY_DIM
            || self.display.height < MIN_DISPLAY_DIM
            || self.display.height > MAX_DISPLAY_DIM
        {
            return Err(ConfigError::DisplayDimOutOfRange(
                self.display.width,
                self.display.height,
            ));
        }
        match self.vm.cpu_mode.trim().to_ascii_lowercase().as_str() {
            "interpreter" | "interp" | "blockcache" | "block-cache" | "block_cache" | "jit" => {}
            other => {
                return Err(ConfigError::InvalidField(
                    "vm.cpu_mode",
                    format!(
                        "invalid cpu_mode '{other}' (expected 'interpreter', 'blockcache', or 'jit')"
                    ),
                ));
            }
        }
        match self.vm.backend.trim().to_ascii_lowercase().as_str() {
            "rv64" | "qemu-tcg" | "qemu" => {}
            other => {
                return Err(ConfigError::InvalidField(
                    "vm.backend",
                    format!("unsupported backend '{other}' (expected 'rv64' or 'qemu-tcg')"),
                ));
            }
        }
        if GuestOs::parse(&self.vm.os).is_none() {
            return Err(ConfigError::InvalidField(
                "vm.os",
                format!(
                    "invalid vm.os '{}' (expected 'linux' or 'windows')",
                    self.vm.os
                ),
            ));
        }
        if QemuAccel::parse(&self.vm.accel).is_none() {
            return Err(ConfigError::InvalidField(
                "vm.accel",
                format!(
                    "invalid accel '{}' (expected 'auto', 'kvm', 'whpx', 'hvf', or 'tcg')",
                    self.vm.accel
                ),
            ));
        }
        if FirmwareMode::parse(&self.vm.firmware_mode).is_none() {
            return Err(ConfigError::InvalidField(
                "vm.firmware_mode",
                format!(
                    "invalid firmware_mode '{}' (expected 'auto', 'uefi', or 'bios')",
                    self.vm.firmware_mode
                ),
            ));
        }
        if let Some(bus) = &self.vm.disk_bus {
            if DiskBus::parse(bus).is_none() {
                return Err(ConfigError::InvalidField(
                    "vm.disk_bus",
                    format!("invalid disk_bus '{bus}' (expected 'sata', 'virtio', or 'ide')"),
                ));
            }
        }
        if let Some(nic) = &self.vm.nic_model {
            if NicModel::parse(nic).is_none() {
                return Err(ConfigError::InvalidField(
                    "vm.nic_model",
                    format!("invalid nic_model '{nic}' (expected 'e1000e' or 'virtio')"),
                ));
            }
        }
        if ScaleMode::parse(&self.display.scale_mode).is_none() {
            return Err(ConfigError::InvalidField(
                "display.scale_mode",
                format!(
                    "invalid scale_mode '{}' (expected 'fit', 'fill', or 'native')",
                    self.display.scale_mode
                ),
            ));
        }
        if let Some(vnc) = &self.display.vnc {
            if vnc.trim().is_empty() {
                return Err(ConfigError::InvalidField(
                    "display.vnc",
                    "VNC listen address must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Guest RAM in bytes aligned to 4 KiB page boundary.
    pub fn ram_bytes(&self) -> u64 {
        let raw = self.vm.ram_mb * 1024 * 1024;
        (raw + 4095) & !4095
    }

    pub fn sandbox_config(&self) -> SandboxConfig {
        SandboxConfig {
            guest_ram_bytes: self.ram_bytes(),
            allow_jit: self.vm.cpu_mode.eq_ignore_ascii_case("jit"),
            two_process_isolation: self.sandbox.enabled && self.sandbox.two_process,
            restrict_ui: self.display.headless,
            low_integrity: false,
        }
    }
}

/// Parse RAM string such as `"auto"`, `"512M"`, `"512MiB"`, `"1G"`, `"2GiB"`, or plain megabytes `"512"`.
pub fn parse_ram_mb(input: &str) -> Result<u64, ConfigError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidRam(
            input.to_string(),
            "empty value".to_string(),
        ));
    }

    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(default_host_half_ram_mb());
    }

    let upper = trimmed.to_ascii_uppercase();
    let (num_str, multiplier_mb) = if let Some(s) = upper.strip_suffix("GIB") {
        (s, 1024u64)
    } else if let Some(s) = upper.strip_suffix("GB") {
        (s, 1024u64)
    } else if let Some(s) = upper.strip_suffix('G') {
        (s, 1024u64)
    } else if let Some(s) = upper.strip_suffix("MIB") {
        (s, 1u64)
    } else if let Some(s) = upper.strip_suffix("MB") {
        (s, 1u64)
    } else if let Some(s) = upper.strip_suffix('M') {
        (s, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };

    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| ConfigError::InvalidRam(input.to_string(), "expected integer".to_string()))?;

    let mb = val
        .checked_mul(multiplier_mb)
        .ok_or_else(|| ConfigError::InvalidRam(input.to_string(), "overflow".to_string()))?;

    if !(MIN_RAM_MB..=MAX_RAM_MB).contains(&mb) {
        return Err(ConfigError::RamOutOfRange(mb));
    }
    Ok(mb)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ram_mb() {
        assert_eq!(parse_ram_mb("512M").unwrap(), 512);
        assert_eq!(parse_ram_mb("256MiB").unwrap(), 256);
        assert_eq!(parse_ram_mb("1G").unwrap(), 1024);
        assert_eq!(parse_ram_mb("4GiB").unwrap(), 4096);
        assert_eq!(parse_ram_mb("64").unwrap(), 64);
        assert_eq!(parse_ram_mb("8G").unwrap(), 8192);
        assert_eq!(parse_ram_mb("16G").unwrap(), 16384);
        assert_eq!(parse_ram_mb("32G").unwrap(), 32768);
        assert_eq!(parse_ram_mb("auto").unwrap(), default_host_half_ram_mb());
        assert_eq!(parse_ram_mb("AUTO").unwrap(), default_host_half_ram_mb());
        assert!(parse_ram_mb("32M").is_err());
        assert!(parse_ram_mb("64G").is_err());
        assert!(parse_ram_mb("abc").is_err());
    }

    #[test]
    fn test_auto_and_default_ram_uses_half_host_memory() {
        let expected = default_host_half_ram_mb();
        assert!((MIN_RAM_MB..=MAX_RAM_MB).contains(&expected));
        if let Some(total) = detect_host_ram_mb() {
            assert_eq!(expected, (total / 2).clamp(MIN_RAM_MB, MAX_RAM_MB));
        }

        let cfg_auto: VmConfigFile = toml::from_str(
            r#"
[vm]
name = "auto-test"
ram_mb = "auto"
"#,
        )
        .unwrap();
        cfg_auto.validate().unwrap();
        assert_eq!(cfg_auto.vm.ram_mb, expected);

        let cfg_omitted: VmConfigFile = toml::from_str(
            r#"
[vm]
name = "omitted-test"
"#,
        )
        .unwrap();
        cfg_omitted.validate().unwrap();
        assert_eq!(cfg_omitted.vm.ram_mb, expected);
    }

    #[test]
    fn test_toml_parsing_and_sandbox_sync() {
        let toml_str = r#"
[vm]
name = "alpine-test"
ram_mb = 1024
cpu_mode = "interpreter"

[network]
enabled = false
block_lan = true

[display]
headless = true
width = 800
height = 600
"#;
        let cfg: VmConfigFile = toml::from_str(toml_str).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.ram_bytes(), 1024 * 1024 * 1024);
        assert_eq!(cfg.vm.os, "linux");
        assert_eq!(cfg.vm.cpus, 1);
        assert_eq!(cfg.vm.accel, "auto");
        assert_eq!(cfg.vm.firmware_mode, "auto");
        assert!(!cfg.vm.tpm);
        assert!(cfg.display.vnc.is_none());
        let sb = cfg.sandbox_config();
        assert_eq!(sb.memory_limit_bytes(), (1024 + 128) * 1024 * 1024);
        assert!(!sb.allow_jit);
        assert!(sb.restrict_ui);
        assert!(!sb.low_integrity);

        let mut gui_cfg = cfg.clone();
        gui_cfg.display.headless = false;
        let gui_sb = gui_cfg.sandbox_config();
        assert!(!gui_sb.restrict_ui);
        assert!(!gui_sb.low_integrity);
    }

    #[test]
    fn test_validate_rejects_invalid_fields() {
        let mut cfg = VmConfigFile::default();
        cfg.vm.cpus = 0;
        assert!(matches!(cfg.validate(), Err(ConfigError::CpusOutOfRange(0))));

        let mut cfg = VmConfigFile::default();
        cfg.vm.cpus = 65;
        assert!(matches!(cfg.validate(), Err(ConfigError::CpusOutOfRange(65))));

        let mut cfg = VmConfigFile::default();
        cfg.display.width = 0;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::DisplayDimOutOfRange(0, _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.display.height = MAX_DISPLAY_DIM + 1;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::DisplayDimOutOfRange(_, 8193))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.cpu_mode = "bogus".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.cpu_mode", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.backend = "virtualbox".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.backend", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.display.scale_mode = "invalid-scale".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("display.scale_mode", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.os = "plan9".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.os", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.accel = "nitro".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.accel", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.firmware_mode = "coreboot".to_string();
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.firmware_mode", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.disk_bus = Some("scsi".to_string());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.disk_bus", _))
        ));

        let mut cfg = VmConfigFile::default();
        cfg.vm.nic_model = Some("rtl8139".to_string());
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InvalidField("vm.nic_model", _))
        ));
    }

    #[test]
    fn test_windows11_toml_profile() {
        let toml_str = r#"
[vm]
name = "win11-workstation"
ram_mb = 8192
backend = "qemu-tcg"
qemu_arch = "x86_64"
os = "windows"
cpus = 4
accel = "auto"
firmware_mode = "uefi"
ovmf_code = "/usr/share/OVMF/OVMF_CODE_4M.fd"
ovmf_vars = "ovmf_vars.fd"
disk = "disk.qcow2"
iso = "/isos/Win11_24H2_English_x64.iso"
drivers_iso = "/isos/virtio-win.iso"
disk_bus = "sata"
nic_model = "e1000e"
tpm = true

[network]
enabled = true
block_lan = true

[display]
headless = false
width = 1280
height = 800
vnc = "127.0.0.1:0"
"#;
        let cfg: VmConfigFile = toml::from_str(toml_str).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.vm.name, "win11-workstation");
        assert_eq!(cfg.vm.ram_mb, 8192);
        assert_eq!(cfg.vm.backend, "qemu-tcg");
        assert_eq!(cfg.vm.qemu_arch.as_deref(), Some("x86_64"));
        assert_eq!(cfg.vm.os, "windows");
        assert_eq!(cfg.vm.cpus, 4);
        assert_eq!(cfg.vm.accel, "auto");
        assert_eq!(cfg.vm.firmware_mode, "uefi");
        assert_eq!(
            cfg.vm.ovmf_code.as_deref(),
            Some("/usr/share/OVMF/OVMF_CODE_4M.fd")
        );
        assert_eq!(cfg.vm.ovmf_vars.as_deref(), Some("ovmf_vars.fd"));
        assert_eq!(cfg.vm.disk.as_deref(), Some("disk.qcow2"));
        assert_eq!(
            cfg.vm.iso.as_deref(),
            Some("/isos/Win11_24H2_English_x64.iso")
        );
        assert_eq!(
            cfg.vm.drivers_iso.as_deref(),
            Some("/isos/virtio-win.iso")
        );
        assert_eq!(cfg.vm.disk_bus.as_deref(), Some("sata"));
        assert_eq!(cfg.vm.nic_model.as_deref(), Some("e1000e"));
        assert!(cfg.vm.tpm);
        assert!(cfg.network.enabled);
        assert!(cfg.network.block_lan);
        assert!(!cfg.display.headless);
        assert_eq!(cfg.display.vnc.as_deref(), Some("127.0.0.1:0"));
    }

    #[test]
    fn test_security_section_defaults_and_parsing() {
        // Omitting [security] yields safe opt-in defaults.
        let default_cfg: VmConfigFile = toml::from_str("[vm]\nname = \"plain\"\n").unwrap();
        default_cfg.validate().unwrap();
        assert!(!default_cfg.security.encrypt);
        assert!(!default_cfg.security.ephemeral);
        assert!(default_cfg.security.lock_memory);
        assert!(default_cfg.security.zeroize_on_exit);

        // Explicit [security] values override defaults.
        let sec_cfg: VmConfigFile = toml::from_str(
            r#"
[vm]
name = "vault"

[security]
encrypt = true
ephemeral = true
lock_memory = false
zeroize_on_exit = true
"#,
        )
        .unwrap();
        sec_cfg.validate().unwrap();
        assert!(sec_cfg.security.encrypt);
        assert!(sec_cfg.security.ephemeral);
        assert!(!sec_cfg.security.lock_memory);
        assert!(sec_cfg.security.zeroize_on_exit);

        // Partial [security] fills unspecified fields with defaults.
        let partial_cfg: VmConfigFile = toml::from_str(
            r#"
[security]
encrypt = true
"#,
        )
        .unwrap();
        partial_cfg.validate().unwrap();
        assert!(partial_cfg.security.encrypt);
        assert!(!partial_cfg.security.ephemeral);
        assert!(partial_cfg.security.lock_memory);
        assert!(partial_cfg.security.zeroize_on_exit);
    }
}
