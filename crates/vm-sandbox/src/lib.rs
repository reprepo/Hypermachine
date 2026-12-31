//! User-space process sandboxing (Windows Job Object, Restricted Token, Mitigations; Linux rlimit/seccomp).

use serde::{Deserialize, Serialize};

/// Fixed host overhead added to guest RAM for the hard sandbox memory ceiling (128 MiB).
pub const SANDBOX_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub guest_ram_bytes: u64,
    pub allow_jit: bool,
    pub two_process_isolation: bool,
}

impl SandboxConfig {
    pub fn memory_limit_bytes(&self) -> u64 {
        self.guest_ram_bytes.saturating_add(SANDBOX_OVERHEAD_BYTES)
    }
}
