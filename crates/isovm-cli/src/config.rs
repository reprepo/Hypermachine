use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use vm_sandbox::SandboxConfig;

pub const MIN_RAM_MB: u64 = 64;
pub const MAX_RAM_MB: u64 = 8192;
pub const DEFAULT_RAM_MB: u64 = 512;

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
}

impl Default for VmConfigFile {
    fn default() -> Self {
        Self {
            vm: VmSection::default(),
            network: NetworkSection::default(),
            display: DisplaySection::default(),
            sandbox: SandboxSection::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmSection {
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_ram_mb")]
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
}

impl Default for DisplaySection {
    fn default() -> Self {
        Self {
            headless: false,
            width: default_width(),
            height: default_height(),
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

fn default_name() -> String {
    "default".to_string()
}
fn default_ram_mb() -> u64 {
    DEFAULT_RAM_MB
}
fn default_cpu_mode() -> String {
    "interpreter".to_string()
}
fn default_backend() -> String {
    "rv64".to_string()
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
        }
    }
}

/// Parse RAM string such as `"512M"`, `"512MiB"`, `"1G"`, `"2GiB"`, or plain megabytes `"512"`.
pub fn parse_ram_mb(input: &str) -> Result<u64, ConfigError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::InvalidRam(
            input.to_string(),
            "empty value".to_string(),
        ));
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
        assert!(parse_ram_mb("32M").is_err());
        assert!(parse_ram_mb("16G").is_err());
        assert!(parse_ram_mb("abc").is_err());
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
        let sb = cfg.sandbox_config();
        assert_eq!(sb.memory_limit_bytes(), (1024 + 128) * 1024 * 1024);
        assert!(!sb.allow_jit);
    }
}
