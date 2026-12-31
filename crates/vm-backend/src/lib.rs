//! Common `VmBackend` trait supporting Plan A (`Rv64Backend`) and Plan B (`QemuTcgBackend`).

use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("VM configuration error: {0}")]
    Config(String),
    #[error("Snapshot error: {0}")]
    Snapshot(String),
    #[error("Execution error: {0}")]
    Execution(String),
}

/// Abstract virtual machine backend interface.
pub trait VmBackend: Send {
    fn ram_bytes(&self) -> u64;
    fn step_batch(&mut self, max_instructions: u64) -> Result<u64, BackendError>;
    fn reset(&mut self) -> Result<(), BackendError>;
    fn save_snapshot(&mut self, path: &Path) -> Result<(), BackendError>;
    fn load_snapshot(&mut self, path: &Path) -> Result<(), BackendError>;
    fn set_network_enabled(&mut self, enabled: bool);
    fn push_serial_input(&mut self, data: &[u8]);
    fn drain_serial_output(&mut self) -> Vec<u8>;
}
