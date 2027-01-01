//! Isolated sparse CoW disk images (`.isodisk`), compressed live snapshots (`.isosnap`),
//! and optional AES-256-GCM + Argon2id encryption with zeroization.

pub mod cow_disk;
pub mod crypto;
pub mod snapshot;

pub use cow_disk::{
    BlockDevice, CowDisk, DiskInfo, RawDisk, BLOCK_SIZE, ENCRYPTED_BLOCK_SIZE, FLAG_ENCRYPTED,
    HEADER_SIZE, ISODISK_MAGIC, ISODISK_VERSION, L2_ENTRIES, MAX_BACKING_PATH_LEN, SECTOR_SIZE,
};
pub use crypto::{
    aead_decrypt, aead_encrypt, decrypt_envelope, derive_key, encrypt_envelope,
    encrypt_envelope_with_params, feed_entropy, fill_random, inspect_envelope_header,
    is_entropy_seeded, is_isoenc_bytes, is_isoenc_file, zeroize_entropy_pool, CtrDrbg,
    IsoEncHeader, KdfParams, SecretKey, Zeroize, ZeroizeOnDrop, Zeroizing, DEFAULT_ARGON2_M_COST,
    DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, ISOENC_HEADER_LEN, ISOENC_MAGIC, ISOENC_VERSION,
    KDF_ID_ARGON2ID, KEY_LEN, MIN_ENTROPY_BYTES, NONCE_LEN, SALT_LEN, TAG_LEN,
};
pub use snapshot::{
    decrypt_snapshot_file, encrypt_snapshot_file, inspect_snapshot, inspect_snapshot_encrypted,
    inspect_snapshot_encrypted_from_bytes, inspect_snapshot_from_bytes,
    is_encrypted_snapshot_bytes, is_encrypted_snapshot_file, load_snapshot,
    load_snapshot_encrypted, load_snapshot_encrypted_from_bytes,
    load_snapshot_encrypted_from_bytes_into_ram, load_snapshot_encrypted_into_ram,
    load_snapshot_from_bytes, load_snapshot_from_bytes_into_ram, load_snapshot_into_ram,
    save_snapshot, save_snapshot_encrypted, save_snapshot_encrypted_from_slice_with_meta,
    save_snapshot_encrypted_to_vec_from_slice_with_meta, save_snapshot_from_slice,
    save_snapshot_from_slice_with_meta, save_snapshot_to_vec, save_snapshot_to_vec_from_slice,
    save_snapshot_to_vec_from_slice_with_meta, SnapshotData, SnapshotHeader, SnapshotStats,
    ISOSNAP_MAGIC, ISOSNAP_VERSION, MAX_SNAPSHOT_RAM_BYTES, MAX_SNAPSHOT_STATE_BYTES, PAGE_SIZE,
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

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("passphrase required for encrypted image")]
    PassphraseRequired,

    #[error("authentication failed (wrong passphrase or corrupted/tampered data)")]
    AuthenticationFailed,
}
