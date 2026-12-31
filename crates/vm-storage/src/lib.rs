//! Isolated sparse CoW disk images (`.isodisk`) and compressed live snapshots (`.isosnap`).

pub const BLOCK_SIZE: usize = 65536; // 64 KiB
pub const SECTOR_SIZE: usize = 512;
