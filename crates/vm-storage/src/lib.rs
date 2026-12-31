//! Isolated sparse CoW disk images (`.isodisk`) and compressed live snapshots (`.isosnap`).

pub mod cow_disk;
pub mod snapshot;

pub use cow_disk::{
    BlockDevice, CowDisk, RawDisk, BLOCK_SIZE, HEADER_SIZE, ISODISK_MAGIC, ISODISK_VERSION,
    L2_ENTRIES, MAX_BACKING_PATH_LEN, SECTOR_SIZE,
};
pub use snapshot::{
    inspect_snapshot, inspect_snapshot_from_bytes, load_snapshot, load_snapshot_from_bytes,
    save_snapshot, save_snapshot_to_vec, SnapshotData, SnapshotHeader, SnapshotStats,
    ISOSNAP_MAGIC, ISOSNAP_VERSION, PAGE_SIZE,
};

/// Errors returned by storage and snapshot operations.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid magic bytes (expected {expected:?}, got {actual:?})")]
    InvalidMagic {
        expected: [u8; 8],
        actual: [u8; 8],
    },

    #[error("unsupported format version {0}")]
    UnsupportedVersion(u32),

    #[error("checksum mismatch (expected 0x{expected:08x}, got 0x{actual:08x})")]
    ChecksumMismatch { expected: u32, actual: u32 },

    #[error("corrupt image: {0}")]
    CorruptImage(String),

    #[error("access out of bounds: offset {offset} + len {len} exceeds size {size}")]
    OutOfBounds {
        offset: u64,
        len: usize,
        size: u64,
    },

    #[error("disk is read-only")]
    ReadOnly,

    #[error("backing path too long ({len} bytes, max {max})")]
    BackingPathTooLong { len: usize, max: usize },

    #[error("backing disk chain too deep (max {0})")]
    BackingChainTooDeep(usize),

    #[error("invalid size: {0}")]
    InvalidSize(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] bincode::Error),
}
