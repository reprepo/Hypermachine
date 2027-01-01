//! Sparse Copy-on-Write (`.isodisk`) block storage and raw disk wrapper.
//!
//! ## On-disk `.isodisk` layout (little-endian)
//!
//! - **Offset `0..4096` (4 KiB fixed header):**
//!   - `0..8`: `magic` (`*b"ISODISK\0"`)
//!   - `8..12`: `version` (`u32`, currently `1`)
//!   - `12..16`: `block_size` (`u32`, `65536`)
//!   - `16..24`: `virtual_size` (`u64`)
//!   - `24..32`: `l1_offset` (`u64`, `4096` for newly created images)
//!   - `32..36`: `l1_entries` (`u32`)
//!   - `36..40`: `flags` (`u32`)
//!   - `40..44`: `backing_path_len` (`u32`, up to `2048`)
//!   - `44..2092`: `backing_path` UTF-8 bytes (zero-padded)
//!   - `2092..4092`: reserved (zero-filled)
//!   - `4092..4096`: `header_crc32` (`u32` CRC32 over bytes `0..4092`)
//! - **Offset `l1_offset` (L1 table, rounded up to 4 KiB):**
//!   - `l1_entries` × `u64` file offsets to 64 KiB L2 tables (`0` = unallocated).
//! - **Data & L2 region:**
//!   - Each L2 table is 64 KiB (`8192` × `u64` data block file offsets, covering 512 MiB).
//!   - Each allocated data block is 64 KiB.

use std::collections::{BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crypto::{
    aead_decrypt, aead_encrypt, derive_key, fill_random, KdfParams, SecretKey, Zeroize, Zeroizing,
    KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use crate::StorageError;

/// Data block size for `.isodisk` images (64 KiB).
pub const BLOCK_SIZE: usize = 65536;
/// On-disk size of an AES-256-GCM encrypted data block: `nonce (12) + ciphertext (65536) + tag (16)`.
pub const ENCRYPTED_BLOCK_SIZE: usize = NONCE_LEN + BLOCK_SIZE + TAG_LEN;
/// Header flag bit (`flags & FLAG_ENCRYPTED != 0`) indicating per-block AES-256-GCM encryption.
pub const FLAG_ENCRYPTED: u32 = 1 << 0;
/// Standard block device sector size (512 bytes).
pub const SECTOR_SIZE: usize = 512;
/// Fixed header size on disk (4 KiB).
pub const HEADER_SIZE: usize = 4096;
/// Magic bytes identifying an `.isodisk` image.
pub const ISODISK_MAGIC: [u8; 8] = *b"ISODISK\0";
/// Current `.isodisk` format version.
pub const ISODISK_VERSION: u32 = 1;
/// Maximum byte length of a UTF-8 backing file path stored in the header.
pub const MAX_BACKING_PATH_LEN: usize = 2048;
/// Number of `u64` entries per 64 KiB L2 table (`65536 / 8 = 8192`).
pub const L2_ENTRIES: usize = BLOCK_SIZE / 8;
/// Maximum allowed backing-file chain depth to guard against cycles.
const MAX_BACKING_DEPTH: usize = 64;

const HEADER_BACKING_PATH_OFFSET: usize = 44;
const HEADER_CRYPTO_OFFSET: usize = 2092;
const HEADER_WRAPPED_DEK_OFFSET: usize = 2136;
const HEADER_WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN; // 48 bytes
const HEADER_CRYPTO_END: usize = HEADER_WRAPPED_DEK_OFFSET + HEADER_WRAPPED_DEK_LEN; // 2184
const HEADER_CRC_OFFSET: usize = HEADER_SIZE - 4;
const BLOCK_AAD_PREFIX: &[u8; 12] = b"ISODISK-BLK\0";

/// Public metadata returned by [`CowDisk::inspect_header`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskInfo {
    pub virtual_size: u64,
    pub allocated_blocks: u64,
    pub encrypted: bool,
    pub backing_path: Option<String>,
    pub kdf: Option<KdfParams>,
}

/// Cryptographic metadata stored in header bytes `2092..2184` when `FLAG_ENCRYPTED` is set.
#[derive(Debug, Clone, Copy)]
struct DiskCryptoHeader {
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    wrap_nonce: [u8; NONCE_LEN],
    wrapped_dek: [u8; HEADER_WRAPPED_DEK_LEN],
}

impl DiskCryptoHeader {
    fn unwrap_dek(
        &self,
        header_aad: &[u8],
        passphrase: &[u8],
    ) -> Result<SecretKey, StorageError> {
        if passphrase.is_empty() {
            return Err(StorageError::PassphraseRequired);
        }
        let kek = derive_key(passphrase, &self.salt, self.kdf)?;
        let raw_dek = aead_decrypt(&kek, &self.wrap_nonce, &self.wrapped_dek, header_aad)?;
        if raw_dek.len() != KEY_LEN {
            return Err(StorageError::CorruptImage(format!(
                "unwrapped DEK has invalid length {}",
                raw_dek.len()
            )));
        }
        let mut dek_bytes = [0u8; KEY_LEN];
        dek_bytes.copy_from_slice(&raw_dek);
        Ok(SecretKey::from_bytes(dek_bytes))
    }
}

fn block_aad(block_idx: u64) -> [u8; 20] {
    let mut aad = [0u8; 20];
    aad[0..12].copy_from_slice(BLOCK_AAD_PREFIX);
    aad[12..20].copy_from_slice(&block_idx.to_le_bytes());
    aad
}

fn encrypt_disk_block(
    dek: &SecretKey,
    block_idx: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, StorageError> {
    debug_assert_eq!(plaintext.len(), BLOCK_SIZE);
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let aad = block_aad(block_idx);
    let ct_and_tag = aead_encrypt(dek, &nonce, plaintext, &aad)?;
    debug_assert_eq!(ct_and_tag.len(), BLOCK_SIZE + TAG_LEN);
    let mut out = Vec::with_capacity(ENCRYPTED_BLOCK_SIZE);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

fn decrypt_disk_block(
    dek: &SecretKey,
    block_idx: u64,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    if raw.len() != ENCRYPTED_BLOCK_SIZE {
        return Err(StorageError::CorruptImage(format!(
            "encrypted block has invalid size {} (expected {ENCRYPTED_BLOCK_SIZE})",
            raw.len()
        )));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[0..NONCE_LEN]);
    let aad = block_aad(block_idx);
    let plain = aead_decrypt(dek, &nonce, &raw[NONCE_LEN..], &aad)?;
    if plain.len() != BLOCK_SIZE {
        return Err(StorageError::CorruptImage(format!(
            "decrypted block length {} != {BLOCK_SIZE}",
            plain.len()
        )));
    }
    Ok(plain)
}

/// Common interface for virtual block devices (`CowDisk`, `RawDisk`).
pub trait BlockDevice: Send {
    /// Total virtual capacity of the block device in bytes.
    fn size_bytes(&self) -> u64;

    /// Read `buf.len()` bytes starting at byte offset `offset`.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError>;

    /// Write `data` starting at byte offset `offset`.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError>;

    /// Flush buffered writes to underlying storage.
    fn flush(&mut self) -> Result<(), StorageError>;
}

/// Parsed `.isodisk` on-disk header.
struct DiskHeader {
    virtual_size: u64,
    l1_offset: u64,
    l1_entries: u32,
    flags: u32,
    backing_path: Option<String>,
    crypto: Option<DiskCryptoHeader>,
}

impl DiskHeader {
    fn encode(&self) -> Result<[u8; HEADER_SIZE], StorageError> {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..8].copy_from_slice(&ISODISK_MAGIC);
        buf[8..12].copy_from_slice(&ISODISK_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        buf[16..24].copy_from_slice(&self.virtual_size.to_le_bytes());
        buf[24..32].copy_from_slice(&self.l1_offset.to_le_bytes());
        buf[32..36].copy_from_slice(&self.l1_entries.to_le_bytes());
        buf[36..40].copy_from_slice(&self.flags.to_le_bytes());

        if let Some(ref bp) = self.backing_path {
            let bytes = bp.as_bytes();
            if bytes.len() > MAX_BACKING_PATH_LEN {
                return Err(StorageError::BackingPathTooLong {
                    len: bytes.len(),
                    max: MAX_BACKING_PATH_LEN,
                });
            }
            buf[40..44].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            buf[HEADER_BACKING_PATH_OFFSET..HEADER_BACKING_PATH_OFFSET + bytes.len()]
                .copy_from_slice(bytes);
        }

        if let Some(ref c) = self.crypto {
            buf[HEADER_CRYPTO_OFFSET..HEADER_CRYPTO_OFFSET + 4]
                .copy_from_slice(&c.kdf.kdf_id.to_le_bytes());
            buf[HEADER_CRYPTO_OFFSET + 4..HEADER_CRYPTO_OFFSET + 8]
                .copy_from_slice(&c.kdf.m_cost.to_le_bytes());
            buf[HEADER_CRYPTO_OFFSET + 8..HEADER_CRYPTO_OFFSET + 12]
                .copy_from_slice(&c.kdf.t_cost.to_le_bytes());
            buf[HEADER_CRYPTO_OFFSET + 12..HEADER_CRYPTO_OFFSET + 16]
                .copy_from_slice(&c.kdf.p_cost.to_le_bytes());
            buf[HEADER_CRYPTO_OFFSET + 16..HEADER_CRYPTO_OFFSET + 32].copy_from_slice(&c.salt);
            buf[HEADER_CRYPTO_OFFSET + 32..HEADER_WRAPPED_DEK_OFFSET]
                .copy_from_slice(&c.wrap_nonce);
            buf[HEADER_WRAPPED_DEK_OFFSET..HEADER_CRYPTO_END].copy_from_slice(&c.wrapped_dek);
        }

        let crc = crc32fast::hash(&buf[0..HEADER_CRC_OFFSET]);
        buf[HEADER_CRC_OFFSET..HEADER_SIZE].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    fn encode_encrypted(
        &mut self,
        dek: &SecretKey,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<[u8; HEADER_SIZE], StorageError> {
        params.validate()?;
        let mut salt = [0u8; SALT_LEN];
        let mut wrap_nonce = [0u8; NONCE_LEN];
        fill_random(&mut salt)?;
        fill_random(&mut wrap_nonce)?;

        self.flags |= FLAG_ENCRYPTED;
        self.crypto = Some(DiskCryptoHeader {
            kdf: params,
            salt,
            wrap_nonce,
            wrapped_dek: [0u8; HEADER_WRAPPED_DEK_LEN],
        });

        // Build header prefix `0..2136` to authenticate as AEAD AAD for the wrapped DEK.
        let mut buf = self.encode()?;
        let kek = derive_key(passphrase, &salt, params)?;
        let wrapped = aead_encrypt(&kek, &wrap_nonce, dek.as_bytes(), &buf[0..HEADER_WRAPPED_DEK_OFFSET])?;
        if wrapped.len() != HEADER_WRAPPED_DEK_LEN {
            return Err(StorageError::Crypto("unexpected wrapped DEK length".into()));
        }
        buf[HEADER_WRAPPED_DEK_OFFSET..HEADER_CRYPTO_END].copy_from_slice(&wrapped);
        if let Some(ref mut c) = self.crypto {
            c.wrapped_dek.copy_from_slice(&wrapped);
        }

        let crc = crc32fast::hash(&buf[0..HEADER_CRC_OFFSET]);
        buf[HEADER_CRC_OFFSET..HEADER_SIZE].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    fn decode(buf: &[u8; HEADER_SIZE]) -> Result<Self, StorageError> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&buf[0..8]);
        if magic != ISODISK_MAGIC {
            return Err(StorageError::InvalidMagic {
                expected: ISODISK_MAGIC,
                actual: magic,
            });
        }

        let version = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        if version != ISODISK_VERSION {
            return Err(StorageError::UnsupportedVersion(version));
        }

        let expected_crc = u32::from_le_bytes(buf[HEADER_CRC_OFFSET..HEADER_SIZE].try_into().unwrap());
        let actual_crc = crc32fast::hash(&buf[0..HEADER_CRC_OFFSET]);
        if actual_crc != expected_crc {
            return Err(StorageError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let block_size = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        if block_size as usize != BLOCK_SIZE {
            return Err(StorageError::CorruptImage(format!(
                "unsupported block size {block_size} (expected {BLOCK_SIZE})"
            )));
        }

        let virtual_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let l1_offset = u64::from_le_bytes(buf[24..32].try_into().unwrap());
        let l1_entries = u32::from_le_bytes(buf[32..36].try_into().unwrap());
        let flags = u32::from_le_bytes(buf[36..40].try_into().unwrap());
        let backing_path_len = u32::from_le_bytes(buf[40..44].try_into().unwrap()) as usize;

        if backing_path_len > MAX_BACKING_PATH_LEN {
            return Err(StorageError::CorruptImage(format!(
                "backing_path_len {backing_path_len} exceeds max {MAX_BACKING_PATH_LEN}"
            )));
        }

        if l1_offset < HEADER_SIZE as u64 {
            return Err(StorageError::CorruptImage(format!(
                "invalid l1_offset {l1_offset} (must be >= {HEADER_SIZE})"
            )));
        }

        let expected_l1 = compute_l1_entries(virtual_size)?;
        if l1_entries != expected_l1 {
            return Err(StorageError::CorruptImage(format!(
                "l1_entries mismatch: header has {l1_entries}, expected {expected_l1} for virtual_size {virtual_size}"
            )));
        }

        let backing_path = if backing_path_len > 0 {
            let slice =
                &buf[HEADER_BACKING_PATH_OFFSET..HEADER_BACKING_PATH_OFFSET + backing_path_len];
            let s = std::str::from_utf8(slice)
                .map_err(|e| StorageError::CorruptImage(format!("invalid UTF-8 backing path: {e}")))?;
            Some(s.to_owned())
        } else {
            None
        };

        let crypto = if (flags & FLAG_ENCRYPTED) != 0 {
            let kdf = KdfParams {
                kdf_id: u32::from_le_bytes(
                    buf[HEADER_CRYPTO_OFFSET..HEADER_CRYPTO_OFFSET + 4]
                        .try_into()
                        .unwrap(),
                ),
                m_cost: u32::from_le_bytes(
                    buf[HEADER_CRYPTO_OFFSET + 4..HEADER_CRYPTO_OFFSET + 8]
                        .try_into()
                        .unwrap(),
                ),
                t_cost: u32::from_le_bytes(
                    buf[HEADER_CRYPTO_OFFSET + 8..HEADER_CRYPTO_OFFSET + 12]
                        .try_into()
                        .unwrap(),
                ),
                p_cost: u32::from_le_bytes(
                    buf[HEADER_CRYPTO_OFFSET + 12..HEADER_CRYPTO_OFFSET + 16]
                        .try_into()
                        .unwrap(),
                ),
            };
            kdf.validate()?;
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&buf[HEADER_CRYPTO_OFFSET + 16..HEADER_CRYPTO_OFFSET + 32]);
            let mut wrap_nonce = [0u8; NONCE_LEN];
            wrap_nonce
                .copy_from_slice(&buf[HEADER_CRYPTO_OFFSET + 32..HEADER_WRAPPED_DEK_OFFSET]);
            let mut wrapped_dek = [0u8; HEADER_WRAPPED_DEK_LEN];
            wrapped_dek.copy_from_slice(&buf[HEADER_WRAPPED_DEK_OFFSET..HEADER_CRYPTO_END]);
            Some(DiskCryptoHeader {
                kdf,
                salt,
                wrap_nonce,
                wrapped_dek,
            })
        } else {
            None
        };

        Ok(Self {
            virtual_size,
            l1_offset,
            l1_entries,
            flags,
            backing_path,
            crypto,
        })
    }

    fn is_encrypted(&self) -> bool {
        (self.flags & FLAG_ENCRYPTED) != 0
    }
}

enum StorageBackend {
    File {
        file: File,
        read_only: bool,
        path: PathBuf,
        l1_offset: u64,
        l1_table: Vec<u64>,
        l2_cache: HashMap<usize, Vec<u64>>,
        next_alloc_offset: u64,
    },
    Memory {
        blocks: HashMap<u64, Vec<u8>>,
    },
}

/// Sparse Copy-on-Write `.isodisk` block device with optional backing chain,
/// per-block AES-256-GCM encryption, and ephemeral RAM-only overlay support.
pub struct CowDisk {
    virtual_size: u64,
    allocated_blocks: u64,
    backing_path: Option<PathBuf>,
    backing: Option<Box<CowDisk>>,
    backend: StorageBackend,
    dek: Option<SecretKey>,
    ephemeral: bool,
}

impl Drop for CowDisk {
    fn drop(&mut self) {
        // Zeroize all in-memory data blocks on drop; `self.dek` zeroizes via `ZeroizeOnDrop`.
        if let StorageBackend::Memory { blocks } = &mut self.backend {
            for block in blocks.values_mut() {
                block.zeroize();
            }
            blocks.clear();
        }
    }
}

impl CowDisk {
    /// Checks whether an `.isodisk` file has `FLAG_ENCRYPTED` set in its header.
    pub fn is_encrypted_file(path: impl AsRef<Path>) -> Result<bool, StorageError> {
        let mut file = OpenOptions::new().read(true).open(path.as_ref())?;
        let mut header_buf = [0u8; HEADER_SIZE];
        file.read_exact(&mut header_buf)?;
        let header = DiskHeader::decode(&header_buf)?;
        Ok(header.is_encrypted())
    }

    /// Checks whether an in-memory `.isodisk` byte slice has `FLAG_ENCRYPTED` set in its header.
    pub fn is_encrypted_bytes(bytes: &[u8]) -> Result<bool, StorageError> {
        if bytes.len() < HEADER_SIZE {
            return Err(StorageError::CorruptImage(format!(
                "isodisk image too small ({} bytes, minimum {HEADER_SIZE})",
                bytes.len()
            )));
        }
        let header_arr: &[u8; HEADER_SIZE] = bytes[0..HEADER_SIZE]
            .try_into()
            .expect("header slice length checked");
        let header = DiskHeader::decode(header_arr)?;
        Ok(header.is_encrypted())
    }

    /// Inspects an `.isodisk` file header without requiring a passphrase.
    pub fn inspect_header(path: impl AsRef<Path>) -> Result<DiskInfo, StorageError> {
        let mut file = OpenOptions::new().read(true).open(path.as_ref())?;
        let file_len = file.metadata()?.len();
        if file_len < HEADER_SIZE as u64 {
            return Err(StorageError::CorruptImage(format!(
                "file too small ({file_len} bytes, expected at least {HEADER_SIZE})"
            )));
        }
        let mut header_buf = [0u8; HEADER_SIZE];
        file_read_exact_at(&mut file, 0, &mut header_buf)?;
        let header = DiskHeader::decode(&header_buf)?;

        let l1_bytes_len = (header.l1_entries as u64)
            .checked_mul(8)
            .ok_or_else(|| StorageError::CorruptImage("l1 table size overflow".into()))?;
        let l1_end = header
            .l1_offset
            .checked_add(l1_bytes_len)
            .ok_or_else(|| StorageError::CorruptImage("l1 table end overflow".into()))?;
        let mut allocated_blocks = 0u64;
        if l1_end <= file_len {
            let mut l1_raw = vec![0u8; l1_bytes_len as usize];
            file_read_exact_at(&mut file, header.l1_offset, &mut l1_raw)?;
            for chunk in l1_raw.chunks_exact(8) {
                let l2_off = u64::from_le_bytes(chunk.try_into().unwrap());
                if l2_off != 0 && l2_off + BLOCK_SIZE as u64 <= file_len {
                    let l2_table = read_l2_table(&mut file, l2_off)?;
                    allocated_blocks += l2_table.iter().filter(|&&o| o != 0).count() as u64;
                }
            }
        }

        Ok(DiskInfo {
            virtual_size: header.virtual_size,
            allocated_blocks,
            encrypted: header.is_encrypted(),
            backing_path: header.backing_path,
            kdf: header.crypto.map(|c| c.kdf),
        })
    }

    /// Create a new sparse `.isodisk` file of `virtual_size` bytes.
    pub fn create(path: impl AsRef<Path>, virtual_size: u64) -> Result<Self, StorageError> {
        if virtual_size == 0 {
            return Err(StorageError::InvalidSize(
                "virtual disk size must be greater than zero".into(),
            ));
        }
        Self::create_internal(path.as_ref(), virtual_size, None, None, None)
    }

    /// Create a new encrypted sparse `.isodisk` file using default OWASP Argon2id parameters
    /// and per-block AES-256-GCM.
    pub fn create_encrypted(
        path: impl AsRef<Path>,
        virtual_size: u64,
        passphrase: &[u8],
    ) -> Result<Self, StorageError> {
        Self::create_encrypted_with_params(
            path,
            virtual_size,
            passphrase,
            KdfParams::default_argon2id(),
        )
    }

    /// Create a new encrypted sparse `.isodisk` file with explicit [`KdfParams`].
    pub fn create_encrypted_with_params(
        path: impl AsRef<Path>,
        virtual_size: u64,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<Self, StorageError> {
        if virtual_size == 0 {
            return Err(StorageError::InvalidSize(
                "virtual disk size must be greater than zero".into(),
            ));
        }
        if passphrase.is_empty() {
            return Err(StorageError::PassphraseRequired);
        }
        Self::create_internal(
            path.as_ref(),
            virtual_size,
            None,
            None,
            Some((passphrase, params)),
        )
    }

    /// Create a new CoW delta `.isodisk` backed by `backing_path`.
    ///
    /// The backing image is opened read-only to verify its format and inherit its
    /// virtual capacity. Relative `backing_path` inputs are normalized relative to
    /// `delta_path`'s parent directory so reopening the delta works from any working
    /// directory.
    pub fn create_delta(
        delta_path: impl AsRef<Path>,
        backing_path: impl AsRef<Path>,
    ) -> Result<Self, StorageError> {
        let delta_path = delta_path.as_ref();
        let backing_path = backing_path.as_ref();

        if delta_path == backing_path {
            return Err(StorageError::CorruptImage(
                "delta path must not be identical to backing path".into(),
            ));
        }

        let backing_input_str = backing_path.to_str().ok_or_else(|| {
            StorageError::CorruptImage("backing path is not valid UTF-8".into())
        })?;

        // Resolve existing backing file: prefer CWD-relative / absolute path when it exists,
        // falling back to delta-parent-relative resolution for callers passing a stored relative path.
        let resolved_backing = if backing_path.is_absolute() || backing_path.exists() {
            backing_path.to_path_buf()
        } else {
            resolve_backing_path(delta_path, backing_input_str)
        };
        let canonical_backing = std::fs::canonicalize(&resolved_backing)?;

        // Determine canonical parent directory and canonical target path for `delta_path`
        // BEFORE creating/truncating `delta_path` so path aliases (`.`, `..`, symlinks,
        // hardlinks) pointing at the backing disk can never destroy it.
        let delta_file_name = delta_path.file_name().ok_or_else(|| {
            StorageError::CorruptImage("delta path must include a file name".into())
        })?;
        let delta_parent_raw = match delta_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let canonical_delta_parent = std::fs::canonicalize(delta_parent_raw)?;
        let canonical_delta = if delta_path.exists() {
            std::fs::canonicalize(delta_path)?
        } else {
            canonical_delta_parent.join(delta_file_name)
        };

        if canonical_delta == canonical_backing || is_same_file_unix(delta_path, &canonical_backing)
        {
            return Err(StorageError::CorruptImage(
                "delta path must not refer to the same file as backing path".into(),
            ));
        }

        // Preserve absolute backing paths as-is; rewrite relative backing paths relative to
        // `delta_path`'s parent directory so `CowDisk::open` works from any later CWD.
        let stored_backing_str = if backing_path.is_absolute() {
            backing_input_str.to_owned()
        } else {
            let rel_path = relative_path_from(&canonical_delta_parent, &canonical_backing)
                .unwrap_or_else(|| canonical_backing.clone());
            rel_path
                .to_str()
                .ok_or_else(|| {
                    StorageError::CorruptImage(
                        "computed relative backing path is not valid UTF-8".into(),
                    )
                })?
                .to_owned()
        };

        if stored_backing_str.len() > MAX_BACKING_PATH_LEN {
            return Err(StorageError::BackingPathTooLong {
                len: stored_backing_str.len(),
                max: MAX_BACKING_PATH_LEN,
            });
        }

        let backing = Self::open_with_depth(&canonical_backing, true, None, 1)?;
        let virtual_size = backing.size_bytes();

        Self::create_internal(
            delta_path,
            virtual_size,
            Some(stored_backing_str),
            Some(Box::new(backing)),
            None,
        )
    }

    /// Open an existing `.isodisk` file for reading and writing.
    ///
    /// Any backing disk chain referenced in the header is opened recursively in read-only mode.
    /// Returns [`StorageError::PassphraseRequired`] if the disk is encrypted.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_depth(path.as_ref(), false, None, 0)
    }

    /// Open an existing `.isodisk` file in read-only mode.
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_depth(path.as_ref(), true, None, 0)
    }

    /// Open an encrypted (or plaintext) `.isodisk` file for reading and writing with `passphrase`.
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<Self, StorageError> {
        Self::open_with_depth(path.as_ref(), false, Some(passphrase), 0)
    }

    /// Open an encrypted (or plaintext) `.isodisk` file in read-only mode with `passphrase`.
    pub fn open_encrypted_readonly(
        path: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<Self, StorageError> {
        Self::open_with_depth(path.as_ref(), true, Some(passphrase), 0)
    }

    /// Open an `.isodisk` file with optional `passphrase` and `read_only` mode.
    pub fn open_with_passphrase(
        path: impl AsRef<Path>,
        passphrase: Option<&[u8]>,
        read_only: bool,
    ) -> Result<Self, StorageError> {
        Self::open_with_depth(path.as_ref(), read_only, passphrase, 0)
    }

    /// Create an ephemeral sparse in-memory `CowDisk` (useful for tests, Wasm, or scratch disks).
    pub fn in_memory(virtual_size: u64) -> Self {
        Self {
            virtual_size,
            allocated_blocks: 0,
            backing_path: None,
            backing: None,
            backend: StorageBackend::Memory {
                blocks: HashMap::new(),
            },
            dek: None,
            ephemeral: true,
        }
    }

    /// Wraps an existing `CowDisk` (plaintext or encrypted) in an ephemeral RAM-only CoW overlay.
    ///
    /// The backing disk is forced read-only and never modified; all guest writes stay strictly in
    /// RAM and are automatically zeroized on drop.
    pub fn ephemeral_overlay(mut backing: CowDisk) -> Self {
        backing.force_read_only();
        let virtual_size = backing.size_bytes();
        let backing_path = backing.path().map(Path::to_path_buf);
        Self {
            virtual_size,
            allocated_blocks: 0,
            backing_path,
            backing: Some(Box::new(backing)),
            backend: StorageBackend::Memory {
                blocks: HashMap::new(),
            },
            dek: None,
            ephemeral: true,
        }
    }

    fn force_read_only(&mut self) {
        if let StorageBackend::File { read_only, .. } = &mut self.backend {
            *read_only = true;
        }
        if let Some(ref mut b) = self.backing {
            b.force_read_only();
        }
    }

    /// Returns `true` if this disk uses per-block AES-256-GCM encryption.
    pub fn is_encrypted(&self) -> bool {
        self.dek.is_some()
    }

    /// Returns `true` if this disk is an ephemeral RAM-only disk or RAM overlay.
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// Encrypts an existing plaintext `.isodisk` file into a new AES-256-GCM encrypted `.isodisk`.
    pub fn encrypt_file(
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<u64, StorageError> {
        if Self::is_encrypted_file(src.as_ref())? {
            return Err(StorageError::Crypto(
                "source disk is already encrypted".into(),
            ));
        }
        let mut src_disk = Self::open_readonly(src.as_ref())?;
        let mut dst_disk = Self::create_encrypted(dst.as_ref(), src_disk.size_bytes(), passphrase)?;
        let copied = copy_allocated_blocks(&mut src_disk, &mut dst_disk)?;
        dst_disk.flush()?;
        Ok(copied)
    }

    /// Decrypts an encrypted `.isodisk` file into a new plaintext `.isodisk`.
    pub fn decrypt_file(
        src: impl AsRef<Path>,
        dst: impl AsRef<Path>,
        passphrase: &[u8],
    ) -> Result<u64, StorageError> {
        if !Self::is_encrypted_file(src.as_ref())? {
            return Err(StorageError::Crypto(
                "source disk is not encrypted".into(),
            ));
        }
        let mut src_disk = Self::open_encrypted_readonly(src.as_ref(), passphrase)?;
        let mut dst_disk = Self::create(dst.as_ref(), src_disk.size_bytes())?;
        let copied = copy_allocated_blocks(&mut src_disk, &mut dst_disk)?;
        dst_disk.flush()?;
        Ok(copied)
    }

    /// Parse a self-contained plaintext `.isodisk` image from an in-memory byte slice into a sparse
    /// in-memory `CowDisk` (100% binary-compatible with on-disk `.isodisk` files).
    pub fn from_isodisk_bytes(bytes: &[u8]) -> Result<Self, StorageError> {
        Self::from_isodisk_bytes_internal(bytes, None)
    }

    /// Parse a self-contained encrypted (or plaintext) `.isodisk` image from an in-memory byte
    /// slice into a sparse in-memory `CowDisk`.
    pub fn from_isodisk_bytes_encrypted(
        bytes: &[u8],
        passphrase: &[u8],
    ) -> Result<Self, StorageError> {
        Self::from_isodisk_bytes_internal(bytes, Some(passphrase))
    }

    fn from_isodisk_bytes_internal(
        bytes: &[u8],
        passphrase: Option<&[u8]>,
    ) -> Result<Self, StorageError> {
        if bytes.len() < HEADER_SIZE {
            return Err(StorageError::CorruptImage(format!(
                "isodisk image too small ({} bytes, minimum {HEADER_SIZE})",
                bytes.len()
            )));
        }

        let header_arr: &[u8; HEADER_SIZE] = bytes[0..HEADER_SIZE]
            .try_into()
            .expect("header slice length checked");
        let header = DiskHeader::decode(header_arr)?;

        if header.backing_path.is_some() {
            return Err(StorageError::CorruptImage(
                "in-memory .isodisk import does not support external backing chains".into(),
            ));
        }

        let dek = if let Some(ref crypto) = header.crypto {
            let pass = passphrase.ok_or(StorageError::PassphraseRequired)?;
            Some(crypto.unwrap_dek(&header_arr[0..HEADER_WRAPPED_DEK_OFFSET], pass)?)
        } else {
            None
        };
        let disk_block_size = if dek.is_some() {
            ENCRYPTED_BLOCK_SIZE as u64
        } else {
            BLOCK_SIZE as u64
        };

        let file_len = bytes.len() as u64;
        let l1_bytes_len = (header.l1_entries as u64)
            .checked_mul(8)
            .ok_or_else(|| StorageError::CorruptImage("l1 table size overflow".into()))?;
        let l1_end = header
            .l1_offset
            .checked_add(l1_bytes_len)
            .ok_or_else(|| StorageError::CorruptImage("l1 table end overflow".into()))?;
        if l1_end > file_len {
            return Err(StorageError::CorruptImage(format!(
                "truncated L1 table: needs {l1_end} bytes, buffer is {file_len} bytes"
            )));
        }

        let l1_start = header.l1_offset as usize;
        let mut blocks: HashMap<u64, Vec<u8>> = HashMap::new();

        for l1_idx in 0..(header.l1_entries as usize) {
            let off = l1_start + l1_idx * 8;
            let l2_off = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            if l2_off == 0 {
                continue;
            }
            let l2_end = l2_off
                .checked_add(BLOCK_SIZE as u64)
                .ok_or_else(|| StorageError::CorruptImage("L2 offset overflow".into()))?;
            if l2_off < l1_end || l2_end > file_len {
                return Err(StorageError::CorruptImage(format!(
                    "L2 table offset {l2_off} out of bounds ({file_len})"
                )));
            }

            let l2_base = l2_off as usize;
            for l2_idx in 0..L2_ENTRIES {
                let eoff = l2_base + l2_idx * 8;
                let data_off = u64::from_le_bytes(bytes[eoff..eoff + 8].try_into().unwrap());
                if data_off == 0 {
                    continue;
                }
                let data_end = data_off
                    .checked_add(disk_block_size)
                    .ok_or_else(|| StorageError::CorruptImage("data block offset overflow".into()))?;
                if data_off < l1_end || data_end > file_len {
                    return Err(StorageError::CorruptImage(format!(
                        "data block offset {data_off} out of bounds ({file_len})"
                    )));
                }
                let block_idx = (l1_idx as u64) * (L2_ENTRIES as u64) + (l2_idx as u64);
                let raw_slice = &bytes[data_off as usize..data_end as usize];
                let data = if let Some(ref key) = dek {
                    let plain = decrypt_disk_block(key, block_idx, raw_slice)?;
                    plain.to_vec()
                } else {
                    raw_slice.to_vec()
                };
                blocks.insert(block_idx, data);
            }
        }

        let allocated_blocks = blocks.len() as u64;
        Ok(Self {
            virtual_size: header.virtual_size,
            allocated_blocks,
            backing_path: None,
            backing: None,
            backend: StorageBackend::Memory { blocks },
            dek: None,
            ephemeral: false,
        })
    }

    fn collect_allocated_block_indices(&self, out: &mut BTreeSet<u64>) {
        if let Some(ref backing) = self.backing {
            backing.collect_allocated_block_indices(out);
        }
        match &self.backend {
            StorageBackend::Memory { blocks } => {
                out.extend(blocks.keys().copied());
            }
            StorageBackend::File { l2_cache, .. } => {
                for (&l1_idx, l2_table) in l2_cache {
                    for (l2_idx, &data_off) in l2_table.iter().enumerate() {
                        if data_off != 0 {
                            let block_idx = (l1_idx as u64) * (L2_ENTRIES as u64) + (l2_idx as u64);
                            out.insert(block_idx);
                        }
                    }
                }
            }
        }
    }

    /// Export the current disk contents as a self-contained plaintext `.isodisk` byte vector
    /// (compatible with `CowDisk::open` on Windows/Linux).
    pub fn to_isodisk_bytes(&mut self) -> Result<Vec<u8>, StorageError> {
        self.to_isodisk_bytes_internal(None)
    }

    /// Export the current disk contents as a self-contained AES-256-GCM encrypted `.isodisk`
    /// byte vector (100% binary-compatible with `CowDisk::open_encrypted`).
    pub fn to_isodisk_bytes_encrypted(&mut self, passphrase: &[u8]) -> Result<Vec<u8>, StorageError> {
        self.to_isodisk_bytes_encrypted_with_params(passphrase, KdfParams::default_argon2id())
    }

    /// Like [`CowDisk::to_isodisk_bytes_encrypted`] with explicit [`KdfParams`].
    pub fn to_isodisk_bytes_encrypted_with_params(
        &mut self,
        passphrase: &[u8],
        params: KdfParams,
    ) -> Result<Vec<u8>, StorageError> {
        if passphrase.is_empty() {
            return Err(StorageError::PassphraseRequired);
        }
        self.to_isodisk_bytes_internal(Some((passphrase, params)))
    }

    fn to_isodisk_bytes_internal(
        &mut self,
        encryption: Option<(&[u8], KdfParams)>,
    ) -> Result<Vec<u8>, StorageError> {
        let l1_entries = compute_l1_entries(self.virtual_size)?;
        let l1_offset = HEADER_SIZE as u64;
        let l1_bytes_len = (l1_entries as u64) * 8;
        let l1_disk_size = align_up(l1_bytes_len.max(HEADER_SIZE as u64), HEADER_SIZE as u64);

        // Collect all non-zero 64 KiB blocks across this layer and any backing layers.
        let mut indices = BTreeSet::new();
        self.collect_allocated_block_indices(&mut indices);
        let mut sorted_blocks: Vec<(u64, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut buf = Zeroizing::new(vec![0u8; BLOCK_SIZE]);
        for blk in indices {
            let offset = blk * BLOCK_SIZE as u64;
            if offset >= self.virtual_size {
                continue;
            }
            let len = ((self.virtual_size - offset) as usize).min(BLOCK_SIZE);
            buf.fill(0);
            self.read_at(offset, &mut buf[..len])?;
            if buf.iter().any(|&v| v != 0) {
                sorted_blocks.push((blk, Zeroizing::new(buf.to_vec())));
            }
        }

        let (mut header, dek, disk_block_size) = if let Some((passphrase, params)) = encryption {
            let dek = SecretKey::generate()?;
            let mut header = DiskHeader {
                virtual_size: self.virtual_size,
                l1_offset,
                l1_entries,
                flags: FLAG_ENCRYPTED,
                backing_path: None,
                crypto: None,
            };
            let _ = header.encode_encrypted(&dek, passphrase, params)?;
            (header, Some(dek), ENCRYPTED_BLOCK_SIZE as u64)
        } else {
            (
                DiskHeader {
                    virtual_size: self.virtual_size,
                    l1_offset,
                    l1_entries,
                    flags: 0,
                    backing_path: None,
                    crypto: None,
                },
                None,
                BLOCK_SIZE as u64,
            )
        };

        let header_bytes = header.encode()?;
        // Ensure `header` is not mutated again.
        let _ = &mut header;

        // Group blocks by L1 index.
        let mut l2_groups: std::collections::BTreeMap<usize, Vec<(usize, u64, Zeroizing<Vec<u8>>)>> =
            std::collections::BTreeMap::new();
        for (block_idx, data) in sorted_blocks {
            let l1_idx = (block_idx / L2_ENTRIES as u64) as usize;
            let l2_idx = (block_idx % L2_ENTRIES as u64) as usize;
            l2_groups
                .entry(l1_idx)
                .or_default()
                .push((l2_idx, block_idx, data));
        }

        let mut next_off = l1_offset + l1_disk_size;
        let mut l1_table = vec![0u64; l1_entries as usize];
        let mut l2_tables: Vec<(u64, Vec<u64>)> = Vec::with_capacity(l2_groups.len());
        let mut data_blocks: Vec<(u64, Vec<u8>)> = Vec::new();

        for (l1_idx, entries) in l2_groups {
            let l2_off = next_off;
            next_off += BLOCK_SIZE as u64;
            l1_table[l1_idx] = l2_off;

            let mut l2_table = vec![0u64; L2_ENTRIES];
            for (l2_idx, block_idx, data) in entries {
                let data_off = next_off;
                next_off += disk_block_size;
                l2_table[l2_idx] = data_off;
                let encoded = if let Some(ref key) = dek {
                    encrypt_disk_block(key, block_idx, &data)?
                } else {
                    data.to_vec()
                };
                data_blocks.push((data_off, encoded));
            }
            l2_tables.push((l2_off, l2_table));
        }

        let mut out = vec![0u8; next_off as usize];
        out[0..HEADER_SIZE].copy_from_slice(&header_bytes);

        let l1_base = l1_offset as usize;
        for (i, &val) in l1_table.iter().enumerate() {
            out[l1_base + i * 8..l1_base + (i + 1) * 8].copy_from_slice(&val.to_le_bytes());
        }

        for (l2_off, l2_table) in l2_tables {
            let base = l2_off as usize;
            for (i, &val) in l2_table.iter().enumerate() {
                out[base + i * 8..base + (i + 1) * 8].copy_from_slice(&val.to_le_bytes());
            }
        }

        for (data_off, data) in data_blocks {
            let base = data_off as usize;
            let copy_len = data.len().min(disk_block_size as usize);
            out[base..base + copy_len].copy_from_slice(&data[..copy_len]);
        }

        Ok(out)
    }

    /// Total virtual size of the disk in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.virtual_size
    }

    /// Number of 64 KiB data blocks currently allocated in this layer (excluding backing layers).
    pub fn allocated_blocks(&self) -> u64 {
        self.allocated_blocks
    }

    /// Path to the backing disk stored in this image's header, if any.
    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    /// Path to this `.isodisk` file, or `None` for in-memory disks.
    pub fn path(&self) -> Option<&Path> {
        match &self.backend {
            StorageBackend::File { path, .. } => Some(path.as_path()),
            StorageBackend::Memory { .. } => None,
        }
    }

    /// Returns `true` if this disk was opened read-only.
    pub fn is_read_only(&self) -> bool {
        match &self.backend {
            StorageBackend::File { read_only, .. } => *read_only,
            StorageBackend::Memory { .. } => false,
        }
    }

    /// Read `buf.len()` bytes starting at virtual byte offset `offset`.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        check_bounds(offset, buf.len(), self.virtual_size)?;
        if buf.is_empty() {
            return Ok(());
        }

        let mut cur_offset = offset;
        let mut pos = 0usize;
        let mut remaining = buf.len();

        while remaining > 0 {
            let block_idx = cur_offset / BLOCK_SIZE as u64;
            let in_block = (cur_offset % BLOCK_SIZE as u64) as usize;
            let chunk_len = (BLOCK_SIZE - in_block).min(remaining);
            let dst = &mut buf[pos..pos + chunk_len];

            let found = match &mut self.backend {
                StorageBackend::Memory { blocks } => {
                    if let Some(block) = blocks.get(&block_idx) {
                        dst.copy_from_slice(&block[in_block..in_block + chunk_len]);
                        true
                    } else {
                        false
                    }
                }
                StorageBackend::File {
                    file,
                    l1_table,
                    l2_cache,
                    ..
                } => {
                    let l1_idx = (block_idx / L2_ENTRIES as u64) as usize;
                    let l2_idx = (block_idx % L2_ENTRIES as u64) as usize;
                    let l2_off = l1_table[l1_idx];
                    if l2_off == 0 {
                        false
                    } else {
                        let l2_table = get_or_load_l2(file, l2_cache, l1_idx, l2_off)?;
                        let data_off = l2_table[l2_idx];
                        if data_off == 0 {
                            false
                        } else if let Some(ref dek) = self.dek {
                            let mut enc_buf = vec![0u8; ENCRYPTED_BLOCK_SIZE];
                            file_read_exact_at(file, data_off, &mut enc_buf)?;
                            let plain = decrypt_disk_block(dek, block_idx, &enc_buf)?;
                            dst.copy_from_slice(&plain[in_block..in_block + chunk_len]);
                            true
                        } else {
                            file_read_exact_at(file, data_off + in_block as u64, dst)?;
                            true
                        }
                    }
                }
            };

            if !found {
                if let Some(ref mut backing) = self.backing {
                    backing.read_at(cur_offset, dst)?;
                } else {
                    dst.fill(0);
                }
            }

            cur_offset += chunk_len as u64;
            pos += chunk_len;
            remaining -= chunk_len;
        }

        Ok(())
    }

    /// Write `data` starting at virtual byte offset `offset`.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        if self.is_read_only() {
            return Err(StorageError::ReadOnly);
        }
        check_bounds(offset, data.len(), self.virtual_size)?;
        if data.is_empty() {
            return Ok(());
        }

        let mut cur_offset = offset;
        let mut pos = 0usize;
        let mut remaining = data.len();

        while remaining > 0 {
            let block_idx = cur_offset / BLOCK_SIZE as u64;
            let in_block = (cur_offset % BLOCK_SIZE as u64) as usize;
            let chunk_len = (BLOCK_SIZE - in_block).min(remaining);
            let src = &data[pos..pos + chunk_len];

            match &mut self.backend {
                StorageBackend::Memory { blocks } => {
                    if let Some(block) = blocks.get_mut(&block_idx) {
                        block[in_block..in_block + chunk_len].copy_from_slice(src);
                    } else {
                        let mut block_buf = vec![0u8; BLOCK_SIZE];
                        if in_block == 0 && chunk_len == BLOCK_SIZE {
                            block_buf.copy_from_slice(src);
                        } else {
                            if let Some(ref mut backing) = self.backing {
                                let block_start = block_idx * BLOCK_SIZE as u64;
                                let valid_len =
                                    (self.virtual_size - block_start).min(BLOCK_SIZE as u64)
                                        as usize;
                                backing.read_at(block_start, &mut block_buf[..valid_len])?;
                            }
                            block_buf[in_block..in_block + chunk_len].copy_from_slice(src);
                        }
                        blocks.insert(block_idx, block_buf);
                        self.allocated_blocks += 1;
                    }
                }
                StorageBackend::File {
                    file,
                    l1_offset,
                    l1_table,
                    l2_cache,
                    next_alloc_offset,
                    ..
                } => {
                    let l1_idx = (block_idx / L2_ENTRIES as u64) as usize;
                    let l2_idx = (block_idx % L2_ENTRIES as u64) as usize;

                    let existing_data_off = if l1_table[l1_idx] != 0 {
                        let l2_table =
                            get_or_load_l2(file, l2_cache, l1_idx, l1_table[l1_idx])?;
                        l2_table[l2_idx]
                    } else {
                        0
                    };

                    if existing_data_off != 0 {
                        if let Some(ref dek) = self.dek {
                            let mut plain = if in_block == 0 && chunk_len == BLOCK_SIZE {
                                Zeroizing::new(src.to_vec())
                            } else {
                                let mut enc_buf = vec![0u8; ENCRYPTED_BLOCK_SIZE];
                                file_read_exact_at(file, existing_data_off, &mut enc_buf)?;
                                let mut dec = decrypt_disk_block(dek, block_idx, &enc_buf)?;
                                dec[in_block..in_block + chunk_len].copy_from_slice(src);
                                dec
                            };
                            let re_enc = encrypt_disk_block(dek, block_idx, &plain)?;
                            plain.zeroize();
                            file_write_all_at(file, existing_data_off, &re_enc)?;
                        } else {
                            file_write_all_at(file, existing_data_off + in_block as u64, src)?;
                        }
                    } else {
                        let mut block_buf = Zeroizing::new(vec![0u8; BLOCK_SIZE]);
                        if in_block == 0 && chunk_len == BLOCK_SIZE {
                            block_buf.copy_from_slice(src);
                        } else {
                            if let Some(ref mut backing) = self.backing {
                                let block_start = block_idx * BLOCK_SIZE as u64;
                                let valid_len =
                                    (self.virtual_size - block_start).min(BLOCK_SIZE as u64)
                                        as usize;
                                backing.read_at(block_start, &mut block_buf[..valid_len])?;
                            }
                            block_buf[in_block..in_block + chunk_len].copy_from_slice(src);
                        }

                        let (encoded_block, disk_block_size) = if let Some(ref dek) = self.dek {
                            let enc = encrypt_disk_block(dek, block_idx, &block_buf)?;
                            (enc, ENCRYPTED_BLOCK_SIZE as u64)
                        } else {
                            (block_buf.to_vec(), BLOCK_SIZE as u64)
                        };
                        block_buf.zeroize();

                        if l1_table[l1_idx] == 0 {
                            // Allocate data block first, then L2 table, then update L1 entry.
                            let data_off = *next_alloc_offset;
                            let l2_off = data_off + disk_block_size;

                            file_write_all_at(file, data_off, &encoded_block)?;

                            let mut l2_table = vec![0u64; L2_ENTRIES];
                            l2_table[l2_idx] = data_off;
                            let mut l2_bytes = vec![0u8; BLOCK_SIZE];
                            l2_bytes[l2_idx * 8..(l2_idx + 1) * 8]
                                .copy_from_slice(&data_off.to_le_bytes());
                            file_write_all_at(file, l2_off, &l2_bytes)?;

                            let l1_entry_off = *l1_offset + (l1_idx as u64) * 8;
                            file_write_all_at(file, l1_entry_off, &l2_off.to_le_bytes())?;

                            *next_alloc_offset = l2_off + BLOCK_SIZE as u64;
                            l1_table[l1_idx] = l2_off;
                            l2_cache.insert(l1_idx, l2_table);
                        } else {
                            // L2 table already exists; allocate data block and update L2 entry.
                            let data_off = *next_alloc_offset;
                            let l2_off = l1_table[l1_idx];

                            file_write_all_at(file, data_off, &encoded_block)?;

                            let l2_entry_off = l2_off + (l2_idx as u64) * 8;
                            file_write_all_at(file, l2_entry_off, &data_off.to_le_bytes())?;

                            *next_alloc_offset = data_off + disk_block_size;
                            if let Some(l2_table) = l2_cache.get_mut(&l1_idx) {
                                l2_table[l2_idx] = data_off;
                            }
                        }

                        self.allocated_blocks += 1;
                    }
                }
            }

            cur_offset += chunk_len as u64;
            pos += chunk_len;
            remaining -= chunk_len;
        }

        Ok(())
    }

    /// Sync pending writes to disk (no-op for read-only or in-memory disks).
    pub fn flush(&mut self) -> Result<(), StorageError> {
        match &mut self.backend {
            StorageBackend::File {
                file, read_only, ..
            } => {
                if !*read_only {
                    file.sync_data()?;
                }
                Ok(())
            }
            StorageBackend::Memory { .. } => Ok(()),
        }
    }

    fn create_internal(
        path: &Path,
        virtual_size: u64,
        backing_path_str: Option<String>,
        backing: Option<Box<CowDisk>>,
        encryption: Option<(&[u8], KdfParams)>,
    ) -> Result<Self, StorageError> {
        let l1_entries = compute_l1_entries(virtual_size)?;
        let l1_offset = HEADER_SIZE as u64;
        let l1_raw_bytes = (l1_entries as u64) * 8;
        let l1_disk_size = align_up(l1_raw_bytes.max(HEADER_SIZE as u64), HEADER_SIZE as u64);

        let mut header = DiskHeader {
            virtual_size,
            l1_offset,
            l1_entries,
            flags: 0,
            backing_path: backing_path_str.clone(),
            crypto: None,
        };
        let (header_bytes, dek) = if let Some((passphrase, params)) = encryption {
            let dek = SecretKey::generate()?;
            let hb = header.encode_encrypted(&dek, passphrase, params)?;
            (hb, Some(dek))
        } else {
            (header.encode()?, None)
        };

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

        file.write_all(&header_bytes)?;

        // Write zeroed L1 table (rounded to 4 KiB pages) in bounded chunks.
        let zero_page = [0u8; HEADER_SIZE];
        let mut remaining = l1_disk_size;
        while remaining > 0 {
            let to_write = (remaining as usize).min(zero_page.len());
            file.write_all(&zero_page[..to_write])?;
            remaining -= to_write as u64;
        }
        file.sync_data()?;

        let next_alloc_offset = l1_offset + l1_disk_size;
        let l1_table = vec![0u64; l1_entries as usize];

        Ok(Self {
            virtual_size,
            allocated_blocks: 0,
            backing_path: backing_path_str.map(PathBuf::from),
            backing,
            backend: StorageBackend::File {
                file,
                read_only: false,
                path: path.to_path_buf(),
                l1_offset,
                l1_table,
                l2_cache: HashMap::new(),
                next_alloc_offset,
            },
            dek,
            ephemeral: false,
        })
    }

    fn open_with_depth(
        path: &Path,
        read_only: bool,
        passphrase: Option<&[u8]>,
        depth: usize,
    ) -> Result<Self, StorageError> {
        if depth > MAX_BACKING_DEPTH {
            return Err(StorageError::BackingChainTooDeep(MAX_BACKING_DEPTH));
        }

        let mut file = if read_only {
            OpenOptions::new().read(true).open(path)?
        } else {
            OpenOptions::new().read(true).write(true).open(path)?
        };

        let file_len = file.metadata()?.len();
        if file_len < HEADER_SIZE as u64 {
            return Err(StorageError::CorruptImage(format!(
                "file too small ({file_len} bytes, expected at least {HEADER_SIZE})"
            )));
        }

        let mut header_buf = [0u8; HEADER_SIZE];
        file_read_exact_at(&mut file, 0, &mut header_buf)?;
        let header = DiskHeader::decode(&header_buf)?;

        let dek = if let Some(ref crypto) = header.crypto {
            let pass = passphrase.ok_or(StorageError::PassphraseRequired)?;
            Some(crypto.unwrap_dek(&header_buf[0..HEADER_WRAPPED_DEK_OFFSET], pass)?)
        } else {
            None
        };
        let disk_block_size = if dek.is_some() {
            ENCRYPTED_BLOCK_SIZE as u64
        } else {
            BLOCK_SIZE as u64
        };

        let l1_bytes_len = (header.l1_entries as u64)
            .checked_mul(8)
            .ok_or_else(|| StorageError::CorruptImage("l1 table size overflow".into()))?;
        let l1_end = header
            .l1_offset
            .checked_add(l1_bytes_len)
            .ok_or_else(|| StorageError::CorruptImage("l1 table end overflow".into()))?;
        if l1_end > file_len {
            return Err(StorageError::CorruptImage(format!(
                "truncated L1 table: needs {l1_end} bytes, file is {file_len} bytes"
            )));
        }

        let mut l1_raw = vec![0u8; l1_bytes_len as usize];
        file_read_exact_at(&mut file, header.l1_offset, &mut l1_raw)?;
        let mut l1_table = Vec::with_capacity(header.l1_entries as usize);
        for chunk in l1_raw.chunks_exact(8) {
            l1_table.push(u64::from_le_bytes(chunk.try_into().unwrap()));
        }

        // Validate allocated L2 tables and count allocated data blocks.
        let mut l2_cache = HashMap::new();
        let mut allocated_blocks = 0u64;
        for (l1_idx, &l2_off) in l1_table.iter().enumerate() {
            if l2_off == 0 {
                continue;
            }
            let l2_end = l2_off
                .checked_add(BLOCK_SIZE as u64)
                .ok_or_else(|| StorageError::CorruptImage("L2 offset overflow".into()))?;
            if l2_off < l1_end || l2_end > file_len {
                return Err(StorageError::CorruptImage(format!(
                    "L2 table offset {l2_off} out of file bounds ({file_len})"
                )));
            }

            let l2_table = read_l2_table(&mut file, l2_off)?;
            for &data_off in &l2_table {
                if data_off != 0 {
                    let data_end = data_off
                        .checked_add(disk_block_size)
                        .ok_or_else(|| StorageError::CorruptImage("data block offset overflow".into()))?;
                    if data_off < l1_end || data_end > file_len {
                        return Err(StorageError::CorruptImage(format!(
                            "data block offset {data_off} out of file bounds ({file_len})"
                        )));
                    }
                    allocated_blocks += 1;
                }
            }
            l2_cache.insert(l1_idx, l2_table);
        }

        let backing = if let Some(ref bp_str) = header.backing_path {
            let resolved = resolve_backing_path(path, bp_str);
            let parent = Self::open_with_depth(&resolved, true, passphrase, depth + 1)?;
            if parent.size_bytes() != header.virtual_size {
                return Err(StorageError::CorruptImage(format!(
                    "backing disk size {} does not match delta virtual size {}",
                    parent.size_bytes(),
                    header.virtual_size
                )));
            }
            Some(Box::new(parent))
        } else {
            None
        };

        let l1_disk_size = align_up(l1_bytes_len.max(HEADER_SIZE as u64), HEADER_SIZE as u64);
        let min_alloc_start = header.l1_offset + l1_disk_size;
        let next_alloc_offset = align_up(file_len.max(min_alloc_start), HEADER_SIZE as u64);

        Ok(Self {
            virtual_size: header.virtual_size,
            allocated_blocks,
            backing_path: header.backing_path.map(PathBuf::from),
            backing,
            backend: StorageBackend::File {
                file,
                read_only,
                path: path.to_path_buf(),
                l1_offset: header.l1_offset,
                l1_table,
                l2_cache,
                next_alloc_offset,
            },
            dek,
            ephemeral: false,
        })
    }
}

fn copy_allocated_blocks(src: &mut CowDisk, dst: &mut CowDisk) -> Result<u64, StorageError> {
    let mut indices = BTreeSet::new();
    src.collect_allocated_block_indices(&mut indices);
    let mut buf = Zeroizing::new(vec![0u8; BLOCK_SIZE]);
    let mut copied = 0u64;
    let total_size = src.size_bytes();
    for blk in indices {
        let offset = blk * BLOCK_SIZE as u64;
        if offset >= total_size {
            continue;
        }
        let len = ((total_size - offset) as usize).min(BLOCK_SIZE);
        buf.fill(0);
        src.read_at(offset, &mut buf[..len])?;
        if buf[..len].iter().any(|&b| b != 0) {
            dst.write_at(offset, &buf[..len])?;
            copied += 1;
        }
    }
    Ok(copied)
}

impl BlockDevice for CowDisk {
    fn size_bytes(&self) -> u64 {
        CowDisk::size_bytes(self)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        CowDisk::read_at(self, offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        CowDisk::write_at(self, offset, data)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        CowDisk::flush(self)
    }
}

/// Wrapper for attaching raw flat disk images (`.img` / `.raw`) directly as a [`BlockDevice`].
pub struct RawDisk {
    file: File,
    path: PathBuf,
    size_bytes: u64,
    read_only: bool,
}

impl RawDisk {
    /// Open an existing raw disk image for reading and writing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let size_bytes = file.metadata()?.len();
        Ok(Self {
            file,
            path: path.to_path_buf(),
            size_bytes,
            read_only: false,
        })
    }

    /// Open an existing raw disk image in read-only mode.
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let file = OpenOptions::new().read(true).open(path)?;
        let size_bytes = file.metadata()?.len();
        Ok(Self {
            file,
            path: path.to_path_buf(),
            size_bytes,
            read_only: true,
        })
    }

    /// Create a new zero-initialized raw disk image of `size_bytes` bytes.
    pub fn create(path: impl AsRef<Path>, size_bytes: u64) -> Result<Self, StorageError> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(size_bytes)?;
        file.sync_data()?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            size_bytes,
            read_only: false,
        })
    }

    /// Path to the raw disk image file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if opened read-only.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Total size of the raw image in bytes.
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Read `buf.len()` bytes starting at `offset`.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        check_bounds(offset, buf.len(), self.size_bytes)?;
        if buf.is_empty() {
            return Ok(());
        }
        file_read_exact_at(&mut self.file, offset, buf)
    }

    /// Write `data` starting at `offset`.
    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::ReadOnly);
        }
        check_bounds(offset, data.len(), self.size_bytes)?;
        if data.is_empty() {
            return Ok(());
        }
        file_write_all_at(&mut self.file, offset, data)
    }

    /// Flush buffered writes to disk (no-op if read-only).
    pub fn flush(&mut self) -> Result<(), StorageError> {
        if !self.read_only {
            self.file.sync_data()?;
        }
        Ok(())
    }
}

impl BlockDevice for RawDisk {
    fn size_bytes(&self) -> u64 {
        RawDisk::size_bytes(self)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        RawDisk::read_at(self, offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        RawDisk::write_at(self, offset, data)
    }

    fn flush(&mut self) -> Result<(), StorageError> {
        RawDisk::flush(self)
    }
}

fn compute_l1_entries(virtual_size: u64) -> Result<u32, StorageError> {
    let num_blocks = virtual_size.div_ceil(BLOCK_SIZE as u64);
    let l1_entries = num_blocks.div_ceil(L2_ENTRIES as u64);
    u32::try_from(l1_entries)
        .map_err(|_| StorageError::InvalidSize("virtual disk size exceeds L1 capacity".into()))
}

fn align_up(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    value.saturating_add(mask) & !mask
}

fn check_bounds(offset: u64, len: usize, size: u64) -> Result<(), StorageError> {
    let end = offset
        .checked_add(len as u64)
        .ok_or(StorageError::OutOfBounds { offset, len, size })?;
    if end > size {
        return Err(StorageError::OutOfBounds { offset, len, size });
    }
    Ok(())
}

fn is_same_file_unix(path_a: &Path, path_b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(meta_a), Ok(meta_b)) = (std::fs::metadata(path_a), std::fs::metadata(path_b)) {
            return meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino();
        }
        false
    }
    #[cfg(not(unix))]
    {
        let _ = (path_a, path_b);
        false
    }
}

/// Compute a relative path from canonical directory `from_dir` to canonical file `to_file`.
/// Returns `None` if the two paths do not share the same root/prefix (e.g. different drive letters).
fn relative_path_from(from_dir: &Path, to_file: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let from_comps: Vec<Component<'_>> = from_dir.components().collect();
    let to_comps: Vec<Component<'_>> = to_file.components().collect();

    let mut common = 0usize;
    while common < from_comps.len()
        && common < to_comps.len()
        && from_comps[common] == to_comps[common]
    {
        common += 1;
    }

    if common == 0 {
        return None;
    }

    let mut rel = PathBuf::new();
    for comp in &from_comps[common..] {
        if matches!(comp, Component::Normal(_)) {
            rel.push(Component::ParentDir);
        }
    }
    for comp in &to_comps[common..] {
        rel.push(comp.as_os_str());
    }
    Some(rel)
}

fn resolve_backing_path(disk_path: &Path, stored_backing: &str) -> PathBuf {
    let bp = PathBuf::from(stored_backing);
    if bp.is_absolute() {
        return bp;
    }
    if let Some(parent) = disk_path.parent() {
        if !parent.as_os_str().is_empty() {
            let candidate = parent.join(&bp);
            if candidate.exists() {
                return candidate;
            }
        }
    }
    bp
}

fn file_read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

fn file_write_all_at(file: &mut File, offset: u64, data: &[u8]) -> Result<(), StorageError> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    Ok(())
}

fn read_l2_table(file: &mut File, l2_off: u64) -> Result<Vec<u64>, StorageError> {
    let mut raw = vec![0u8; BLOCK_SIZE];
    file_read_exact_at(file, l2_off, &mut raw)?;
    let mut table = Vec::with_capacity(L2_ENTRIES);
    for chunk in raw.chunks_exact(8) {
        table.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    Ok(table)
}

fn get_or_load_l2<'a>(
    file: &mut File,
    l2_cache: &'a mut HashMap<usize, Vec<u64>>,
    l1_idx: usize,
    l2_off: u64,
) -> Result<&'a Vec<u64>, StorageError> {
    if !l2_cache.contains_key(&l1_idx) {
        let table = read_l2_table(file, l2_off)?;
        l2_cache.insert(l1_idx, table);
    }
    Ok(&l2_cache[&l1_idx])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempFile {
        path: PathBuf,
    }

    impl TempFile {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("isovm_cow_{label}_{pid}_{id}.isodisk"));
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn sparse_16gib_disk_is_tiny_initially() {
        let tmp = TempFile::new("sparse16g");
        let size_16g: u64 = 16 * 1024 * 1024 * 1024;
        let mut disk = CowDisk::create(tmp.path(), size_16g).unwrap();

        assert_eq!(disk.size_bytes(), size_16g);
        assert_eq!(disk.allocated_blocks(), 0);
        assert_eq!(disk.path(), Some(tmp.path()));
        assert_eq!(disk.backing_path(), None);

        let file_len = std::fs::metadata(tmp.path()).unwrap().len();
        assert!(
            file_len < BLOCK_SIZE as u64,
            "16 GiB sparse disk used {file_len} bytes initially (expected < {BLOCK_SIZE})"
        );

        // Reading unallocated areas returns all zeros.
        let mut buf = vec![0xAAu8; 4096];
        disk.read_at(0, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        disk.read_at(size_16g - 4096, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));

        // Writing near the end allocates only 1 data block.
        let payload = b"IsoVM near 16 GiB end";
        disk.write_at(size_16g - 1024, payload).unwrap();
        disk.flush().unwrap();
        assert_eq!(disk.allocated_blocks(), 1);

        let mut verify = vec![0u8; payload.len()];
        disk.read_at(size_16g - 1024, &mut verify).unwrap();
        assert_eq!(&verify, payload);
    }

    #[test]
    fn read_write_cross_block_boundaries_and_unaligned() {
        let tmp = TempFile::new("boundaries");
        let disk_size = 4 * BLOCK_SIZE as u64;
        let mut disk = CowDisk::create(tmp.path(), disk_size).unwrap();

        // Span across block 0 -> block 1 -> block 2 at an unaligned offset.
        let start = (BLOCK_SIZE as u64) - 137;
        let data: Vec<u8> = (0..(BLOCK_SIZE + 500)).map(|i| ((i * 31) & 0xFF) as u8).collect();
        disk.write_at(start, &data).unwrap();
        assert_eq!(disk.allocated_blocks(), 3);

        // Read back exact range.
        let mut read_back = vec![0u8; data.len()];
        disk.read_at(start, &mut read_back).unwrap();
        assert_eq!(read_back, data);

        // Surrounding bytes outside the written range must remain zero.
        let mut before = [0xFFu8; 64];
        disk.read_at(start - 64, &mut before).unwrap();
        assert!(before.iter().all(|&b| b == 0));

        let mut after = [0xFFu8; 64];
        disk.read_at(start + data.len() as u64, &mut after).unwrap();
        assert!(after.iter().all(|&b| b == 0));

        // Overwriting an already-allocated block in place must not allocate extra blocks.
        let patch = [0x5Au8; 200];
        disk.write_at(start + 10, &patch).unwrap();
        assert_eq!(disk.allocated_blocks(), 3);
        disk.flush().unwrap();
        drop(disk);

        // Reopen and verify persistence.
        let mut reopened = CowDisk::open(tmp.path()).unwrap();
        assert_eq!(reopened.allocated_blocks(), 3);
        let mut check_patch = [0u8; 200];
        reopened.read_at(start + 10, &mut check_patch).unwrap();
        assert_eq!(check_patch, patch);

        // Out-of-bounds checks.
        let mut small = [0u8; 16];
        assert!(matches!(
            reopened.read_at(disk_size - 8, &mut small),
            Err(StorageError::OutOfBounds { .. })
        ));
        assert!(matches!(
            reopened.write_at(disk_size - 8, &small),
            Err(StorageError::OutOfBounds { .. })
        ));
    }

    #[test]
    fn delta_cow_chain_preserves_base_and_persists_on_reopen() {
        let base_tmp = TempFile::new("cow_base");
        let delta_tmp = TempFile::new("cow_delta");
        let disk_size = 8 * BLOCK_SIZE as u64;

        // Populate base disk in blocks 0, 1, 2.
        {
            let mut base = CowDisk::create(base_tmp.path(), disk_size).unwrap();
            let b0 = vec![0x11u8; BLOCK_SIZE];
            let b1 = vec![0x22u8; BLOCK_SIZE];
            let b2 = vec![0x33u8; BLOCK_SIZE];
            base.write_at(0, &b0).unwrap();
            base.write_at(BLOCK_SIZE as u64, &b1).unwrap();
            base.write_at(2 * BLOCK_SIZE as u64, &b2).unwrap();
            base.flush().unwrap();
        }

        // Create delta disk backed by base disk.
        {
            let mut delta = CowDisk::create_delta(delta_tmp.path(), base_tmp.path()).unwrap();
            assert_eq!(delta.size_bytes(), disk_size);
            assert_eq!(delta.allocated_blocks(), 0);
            assert_eq!(delta.backing_path(), Some(base_tmp.path()));

            // Unmodified reads fall through to base.
            let mut buf = vec![0u8; 1024];
            delta.read_at(0, &mut buf).unwrap();
            assert!(buf.iter().all(|&b| b == 0x11));

            // Partial write into block 0 triggers Copy-on-Write.
            let patch = b"DELTA_PATCH_BLOCK0";
            delta.write_at(100, patch).unwrap();
            assert_eq!(delta.allocated_blocks(), 1);

            // Full-block overwrite of block 2.
            let new_b2 = vec![0x99u8; BLOCK_SIZE];
            delta.write_at(2 * BLOCK_SIZE as u64, &new_b2).unwrap();
            assert_eq!(delta.allocated_blocks(), 2);
            delta.flush().unwrap();
        }

        // Reopen delta disk and verify CoW semantics persisted.
        {
            let mut delta = CowDisk::open(delta_tmp.path()).unwrap();
            assert_eq!(delta.allocated_blocks(), 2);

            // Block 0: bytes before/after patch came from base (0x11); patched region has new data.
            let mut b0 = vec![0u8; BLOCK_SIZE];
            delta.read_at(0, &mut b0).unwrap();
            assert!(b0[..100].iter().all(|&b| b == 0x11));
            assert_eq!(&b0[100..118], b"DELTA_PATCH_BLOCK0");
            assert!(b0[118..].iter().all(|&b| b == 0x11));

            // Block 1: untouched in delta, falls through to base (0x22).
            let mut b1 = vec![0u8; BLOCK_SIZE];
            delta.read_at(BLOCK_SIZE as u64, &mut b1).unwrap();
            assert!(b1.iter().all(|&b| b == 0x22));

            // Block 2: completely overwritten in delta (0x99).
            let mut b2 = vec![0u8; BLOCK_SIZE];
            delta.read_at(2 * BLOCK_SIZE as u64, &mut b2).unwrap();
            assert!(b2.iter().all(|&b| b == 0x99));

            // Block 3: unallocated in both base and delta -> zeros.
            let mut b3 = vec![0xFFu8; 4096];
            delta.read_at(3 * BLOCK_SIZE as u64, &mut b3).unwrap();
            assert!(b3.iter().all(|&b| b == 0));
        }

        // Base disk must remain completely untouched.
        {
            let mut base = CowDisk::open_readonly(base_tmp.path()).unwrap();
            let mut b0 = vec![0u8; BLOCK_SIZE];
            let mut b2 = vec![0u8; BLOCK_SIZE];
            base.read_at(0, &mut b0).unwrap();
            base.read_at(2 * BLOCK_SIZE as u64, &mut b2).unwrap();
            assert!(b0.iter().all(|&b| b == 0x11));
            assert!(b2.iter().all(|&b| b == 0x33));

            // Read-only disk rejects writes.
            assert!(matches!(base.write_at(0, &[1, 2, 3]), Err(StorageError::ReadOnly)));
        }
    }

    #[test]
    fn header_corruption_and_in_memory_and_raw_disk() {
        let tmp = TempFile::new("corrupt");
        {
            let mut d = CowDisk::create(tmp.path(), 1024 * 1024).unwrap();
            d.flush().unwrap();
        }
        // Flip a byte inside the header.
        {
            let mut f = OpenOptions::new().read(true).write(true).open(tmp.path()).unwrap();
            f.seek(SeekFrom::Start(20)).unwrap();
            let mut byte = [0u8; 1];
            f.read_exact(&mut byte).unwrap();
            byte[0] ^= 0xFF;
            f.seek(SeekFrom::Start(20)).unwrap();
            f.write_all(&byte).unwrap();
        }
        assert!(matches!(
            CowDisk::open(tmp.path()),
            Err(StorageError::ChecksumMismatch { .. })
        ));

        // In-memory CowDisk via BlockDevice trait.
        let mut mem: Box<dyn BlockDevice> = Box::new(CowDisk::in_memory(256 * 1024));
        mem.write_at(65530, b"hello world!").unwrap();
        let mut out = [0u8; 12];
        mem.read_at(65530, &mut out).unwrap();
        assert_eq!(&out, b"hello world!");
        mem.flush().unwrap();

        // RawDisk via BlockDevice trait.
        let raw_tmp = TempFile::new("raw");
        {
            let mut raw = RawDisk::create(raw_tmp.path(), 8192).unwrap();
            let dev: &mut dyn BlockDevice = &mut raw;
            assert_eq!(dev.size_bytes(), 8192);
            dev.write_at(512, b"raw-sector-data").unwrap();
            dev.flush().unwrap();
            let mut buf = [0u8; 15];
            dev.read_at(512, &mut buf).unwrap();
            assert_eq!(&buf, b"raw-sector-data");
        }
        {
            let mut ro = RawDisk::open_readonly(raw_tmp.path()).unwrap();
            assert!(ro.is_read_only());
            assert!(matches!(ro.write_at(0, &[0]), Err(StorageError::ReadOnly)));
        }
    }

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("isovm_cow_dir_{label}_{pid}_{id}"));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn create_delta_rejects_path_aliases_and_preserves_base_disk() {
        let dir = TempDir::new("alias");
        let sub = dir.path.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let base_path = dir.path.join("base.isodisk");

        let sentinel = b"CRITICAL_BASE_IMAGE_SENTINEL_1234";
        {
            let mut base = CowDisk::create(&base_path, 4 * BLOCK_SIZE as u64).unwrap();
            base.write_at(512, sentinel).unwrap();
            base.flush().unwrap();
        }

        // 1. Dot-segment alias: dir/./base.isodisk
        let dot_alias = dir.path.join(".").join("base.isodisk");
        assert!(matches!(
            CowDisk::create_delta(&dot_alias, &base_path),
            Err(StorageError::CorruptImage(_))
        ));

        // 2. Parent-segment alias: dir/sub/../base.isodisk
        let parent_alias = sub.join("..").join("base.isodisk");
        assert!(matches!(
            CowDisk::create_delta(&parent_alias, &base_path),
            Err(StorageError::CorruptImage(_))
        ));

        // 3. Symlink and hardlink aliases (Unix)
        #[cfg(unix)]
        {
            let sym_alias = dir.path.join("sym_base.isodisk");
            std::os::unix::fs::symlink(&base_path, &sym_alias).unwrap();
            assert!(matches!(
                CowDisk::create_delta(&sym_alias, &base_path),
                Err(StorageError::CorruptImage(_))
            ));

            let hard_alias = dir.path.join("hard_base.isodisk");
            std::fs::hard_link(&base_path, &hard_alias).unwrap();
            assert!(matches!(
                CowDisk::create_delta(&hard_alias, &base_path),
                Err(StorageError::CorruptImage(_))
            ));
        }

        // Verify base disk was NOT truncated or modified by any alias rejection.
        let mut base = CowDisk::open_readonly(&base_path).unwrap();
        let mut verify = vec![0u8; sentinel.len()];
        base.read_at(512, &mut verify).unwrap();
        assert_eq!(&verify, sentinel);
    }

    #[test]
    fn create_delta_stores_delta_relative_backing_path_for_any_cwd() {
        let root = TempDir::new("rel_backing");
        let sub_a = root.path.join("sub_a");
        let sub_b = root.path.join("sub_b");
        let other = root.path.join("other");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        std::fs::create_dir_all(&other).unwrap();

        let base_abs = sub_a.join("base.isodisk");
        let sentinel = b"BASE_FROM_SUB_A";
        {
            let mut base = CowDisk::create(&base_abs, 2 * BLOCK_SIZE as u64).unwrap();
            base.write_at(0, sentinel).unwrap();
            base.flush().unwrap();
        }

        struct CwdGuard(PathBuf);
        impl Drop for CwdGuard {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let _cwd_guard = CwdGuard(std::env::current_dir().unwrap());

        std::env::set_current_dir(&root.path).unwrap();
        {
            let delta =
                CowDisk::create_delta(Path::new("sub_b/delta.isodisk"), Path::new("sub_a/base.isodisk"))
                    .unwrap();
            let expected_rel = PathBuf::from("..").join("sub_a").join("base.isodisk");
            assert_eq!(delta.backing_path(), Some(expected_rel.as_path()));
        }

        // Switch to an unrelated working directory and reopen the delta -> must still find base!
        std::env::set_current_dir(&other).unwrap();
        let mut reopened = CowDisk::open(sub_b.join("delta.isodisk")).unwrap();
        let mut buf = vec![0u8; sentinel.len()];
        reopened.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, sentinel);
    }

    #[test]
    fn encrypted_disk_roundtrip_wrong_passphrase_tamper_and_block_swap() {
        let tmp = TempFile::new("enc_disk");
        let disk_size = 8 * BLOCK_SIZE as u64;
        let pass = b"top-secret-disk-passphrase";
        let fast_kdf = KdfParams {
            kdf_id: crate::KDF_ID_ARGON2ID,
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        };

        let secret_b0 = b"BLOCK_ZERO_TOP_SECRET_DATA_AAAA";
        let secret_b1 = b"BLOCK_ONE_TOP_SECRET_DATA_BBBBB";
        {
            let mut disk =
                CowDisk::create_encrypted_with_params(tmp.path(), disk_size, pass, fast_kdf)
                    .unwrap();
            assert!(disk.is_encrypted());
            disk.write_at(100, secret_b0).unwrap();
            disk.write_at(BLOCK_SIZE as u64 + 100, secret_b1).unwrap();
            // Partial in-place overwrite on block 0 (must use fresh nonce & re-encrypt).
            disk.write_at(200, b"PATCHED_IN_PLACE").unwrap();
            disk.flush().unwrap();
            assert_eq!(disk.allocated_blocks(), 2);
        }

        // Plaintext must NOT appear anywhere in the raw file on disk.
        let raw_file = std::fs::read(tmp.path()).unwrap();
        assert!(!raw_file.windows(secret_b0.len()).any(|w| w == secret_b0));
        assert!(!raw_file.windows(secret_b1.len()).any(|w| w == secret_b1));
        assert!(CowDisk::is_encrypted_file(tmp.path()).unwrap());
        assert!(CowDisk::is_encrypted_bytes(&raw_file).unwrap());

        let info = CowDisk::inspect_header(tmp.path()).unwrap();
        assert!(info.encrypted);
        assert_eq!(info.virtual_size, disk_size);
        assert_eq!(info.allocated_blocks, 2);
        assert_eq!(info.kdf, Some(fast_kdf));

        // Opening without passphrase returns PassphraseRequired.
        assert!(matches!(
            CowDisk::open(tmp.path()),
            Err(StorageError::PassphraseRequired)
        ));
        // Wrong passphrase returns AuthenticationFailed.
        assert!(matches!(
            CowDisk::open_encrypted(tmp.path(), b"wrong-pass"),
            Err(StorageError::AuthenticationFailed)
        ));

        // Reopen with correct passphrase and verify data.
        {
            let mut disk = CowDisk::open_encrypted(tmp.path(), pass).unwrap();
            assert!(disk.is_encrypted());
            let mut out0 = vec![0u8; secret_b0.len()];
            disk.read_at(100, &mut out0).unwrap();
            assert_eq!(&out0, secret_b0);
            let mut out_patch = [0u8; 16];
            disk.read_at(200, &mut out_patch).unwrap();
            assert_eq!(&out_patch, b"PATCHED_IN_PLACE");
            let mut out1 = vec![0u8; secret_b1.len()];
            disk.read_at(BLOCK_SIZE as u64 + 100, &mut out1).unwrap();
            assert_eq!(&out1, secret_b1);
        }

        // In-memory bytes cross-compatibility (native file <-> Wasm memory bytes).
        {
            let mut mem = CowDisk::from_isodisk_bytes_encrypted(&raw_file, pass).unwrap();
            let mut out0 = vec![0u8; secret_b0.len()];
            mem.read_at(100, &mut out0).unwrap();
            assert_eq!(&out0, secret_b0);

            let re_exported = mem
                .to_isodisk_bytes_encrypted_with_params(b"wasm-pass", fast_kdf)
                .unwrap();
            assert!(CowDisk::is_encrypted_bytes(&re_exported).unwrap());
            let tmp_from_mem = TempFile::new("enc_from_mem");
            std::fs::write(tmp_from_mem.path(), &re_exported).unwrap();
            let mut native_open =
                CowDisk::open_encrypted_readonly(tmp_from_mem.path(), b"wasm-pass").unwrap();
            let mut out1 = vec![0u8; secret_b1.len()];
            native_open.read_at(BLOCK_SIZE as u64 + 100, &mut out1).unwrap();
            assert_eq!(&out1, secret_b1);
        }

        // Encrypt/decrypt file CLI conversion helpers.
        let tmp_dec = TempFile::new("conv_dec");
        let tmp_enc = TempFile::new("conv_enc");
        CowDisk::decrypt_file(tmp.path(), tmp_dec.path(), pass).unwrap();
        assert!(!CowDisk::is_encrypted_file(tmp_dec.path()).unwrap());
        {
            let mut plain = CowDisk::open_readonly(tmp_dec.path()).unwrap();
            let mut out0 = vec![0u8; secret_b0.len()];
            plain.read_at(100, &mut out0).unwrap();
            assert_eq!(&out0, secret_b0);
        }
        CowDisk::encrypt_file(tmp_dec.path(), tmp_enc.path(), b"new-pass").unwrap();
        assert!(CowDisk::is_encrypted_file(tmp_enc.path()).unwrap());
        {
            let mut enc = CowDisk::open_encrypted_readonly(tmp_enc.path(), b"new-pass").unwrap();
            let mut out1 = vec![0u8; secret_b1.len()];
            enc.read_at(BLOCK_SIZE as u64 + 100, &mut out1).unwrap();
            assert_eq!(&out1, secret_b1);
        }

        // Block-swap attack detection: swap L2 pointers for block 0 and block 1 -> AAD mismatch!
        let mut swapped = raw_file.clone();
        let l1_entry0 = u64::from_le_bytes(swapped[HEADER_SIZE..HEADER_SIZE + 8].try_into().unwrap())
            as usize;
        let b0_ptr: [u8; 8] = swapped[l1_entry0..l1_entry0 + 8].try_into().unwrap();
        let b1_ptr: [u8; 8] = swapped[l1_entry0 + 8..l1_entry0 + 16].try_into().unwrap();
        assert_ne!(b0_ptr, [0u8; 8]);
        assert_ne!(b1_ptr, [0u8; 8]);
        swapped[l1_entry0..l1_entry0 + 8].copy_from_slice(&b1_ptr);
        swapped[l1_entry0 + 8..l1_entry0 + 16].copy_from_slice(&b0_ptr);
        assert!(matches!(
            CowDisk::from_isodisk_bytes_encrypted(&swapped, pass),
            Err(StorageError::AuthenticationFailed)
        ));

        // Single-bit ciphertext tamper detection.
        let b0_off = u64::from_le_bytes(b0_ptr) as usize;
        let mut tampered = raw_file;
        tampered[b0_off + NONCE_LEN + 42] ^= 0x01;
        assert!(matches!(
            CowDisk::from_isodisk_bytes_encrypted(&tampered, pass),
            Err(StorageError::AuthenticationFailed)
        ));
    }

    #[test]
    fn ephemeral_overlay_never_modifies_backing_disk() {
        let base_tmp = TempFile::new("ephem_base");
        let disk_size = 4 * BLOCK_SIZE as u64;
        let pass = b"backing-pass";
        let fast_kdf = KdfParams {
            kdf_id: crate::KDF_ID_ARGON2ID,
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        };

        {
            let mut base =
                CowDisk::create_encrypted_with_params(base_tmp.path(), disk_size, pass, fast_kdf)
                    .unwrap();
            base.write_at(0, b"ORIGINAL_BASE_CONTENT").unwrap();
            base.flush().unwrap();
        }
        let raw_before = std::fs::read(base_tmp.path()).unwrap();

        {
            let backing = CowDisk::open_encrypted_readonly(base_tmp.path(), pass).unwrap();
            let mut overlay = CowDisk::ephemeral_overlay(backing);
            assert!(overlay.is_ephemeral());
            assert!(!overlay.is_read_only());

            // Reads fall through to encrypted backing disk.
            let mut buf = [0u8; 21];
            overlay.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf, b"ORIGINAL_BASE_CONTENT");

            // Writes go strictly to RAM overlay.
            overlay.write_at(0, b"EPHEMERAL_RAM_WRITE!!").unwrap();
            overlay.write_at(BLOCK_SIZE as u64, b"SECOND_BLOCK_RAM").unwrap();
            overlay.flush().unwrap();

            overlay.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf, b"EPHEMERAL_RAM_WRITE!!");
        }

        // Underlying backing file is byte-for-byte identical after overlay drops.
        let raw_after = std::fs::read(base_tmp.path()).unwrap();
        assert_eq!(raw_before, raw_after);
    }
}
