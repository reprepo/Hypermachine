//! Compressed deterministic live snapshots (`.isosnap`).
//!
//! ## On-disk `.isosnap` layout (little-endian)
//!
//! - `0..8`: `magic` (`*b"ISOSNAP\0"`)
//! - `8..12`: `version` (`u32`, currently `1`)
//! - `12..16`: `header_len` (`u32`, byte length of bincode-serialized [`SnapshotHeader`])
//! - `16..20`: `header_crc32` (`u32`, CRC32 over preamble `0..16` concatenated with `header_bytes`)
//! - `20..20 + header_len`: `header_bytes` (bincode-serialized [`SnapshotHeader`])
//! - `20 + header_len..EOF`: zstd-compressed payload (`payload_crc32` in [`SnapshotHeader`] covers
//!   these compressed bytes):
//!   - Uncompressed payload starts with `machine_state` (`state_len` bytes), followed by
//!     `ram_nonzero_pages` sparse page records of `(page_index: u32 LE, page_data: [u8; 4096])`.
//!     All-zero 4 KiB pages are omitted during save and zero-filled during load.

use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::crypto::{
    decrypt_envelope, encrypt_envelope, encrypt_envelope_with_params, is_isoenc_bytes,
    is_isoenc_file, KdfParams, Zeroize, Zeroizing, ISOENC_MAGIC,
};
use crate::StorageError;

/// Magic bytes identifying an `.isosnap` live snapshot file.
pub const ISOSNAP_MAGIC: [u8; 8] = *b"ISOSNAP\0";
/// Current `.isosnap` format version.
pub const ISOSNAP_VERSION: u32 = 1;
/// Guest RAM page granularity for zero-page skipping (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// Maximum allowed guest RAM size in a snapshot header (32 GiB).
pub const MAX_SNAPSHOT_RAM_BYTES: u64 = 32 * 1024 * 1024 * 1024;
/// Maximum allowed serialized machine state size in a snapshot header (64 MiB).
pub const MAX_SNAPSHOT_STATE_BYTES: u64 = 64 * 1024 * 1024;

const MAX_HEADER_BYTES: usize = 1024 * 1024; // 1 MiB safety cap
const PREAMBLE_BYTES: usize = 20;
const STREAM_BUF_BYTES: usize = 64 * 1024;

/// Metadata header stored at the start of an `.isosnap` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub ram_bytes: u64,
    pub disk_ref: Option<String>,
    pub timestamp_unix: u64,
    pub state_len: u64,
    pub ram_nonzero_pages: u64,
    pub payload_crc32: u32,
}

/// Complete live snapshot payload passed to [`save_snapshot`] and returned by [`load_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotData {
    /// Total guest DRAM size in bytes (must equal `ram.len() as u64`).
    pub ram_bytes: u64,
    /// Optional reference to the matching CoW disk image / delta version.
    pub disk_ref: Option<String>,
    /// Opaque serialized machine state (CPU, CSRs, CLINT, PLIC, UART, VirtIO states).
    pub machine_state: Vec<u8>,
    /// Full guest DRAM contents.
    pub ram: Vec<u8>,
}

/// Compression and sparse-page statistics returned by [`save_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotStats {
    /// Size of the zstd-compressed payload in bytes.
    pub compressed_bytes: u64,
    /// Total size of the written `.isosnap` file in bytes.
    pub total_file_bytes: u64,
    /// Number of all-zero 4 KiB RAM pages omitted.
    pub skipped_zero_pages: u64,
    /// Number of non-zero 4 KiB RAM pages stored.
    pub nonzero_pages: u64,
    /// Total number of 4 KiB RAM pages covering `ram_bytes`.
    pub total_pages: u64,
}

fn current_unix_timestamp() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0u64
    }
}

fn validate_save_sizes(ram_len: usize, state_len: usize) -> Result<u64, StorageError> {
    let ram_bytes = ram_len as u64;
    if ram_bytes > MAX_SNAPSHOT_RAM_BYTES {
        return Err(StorageError::InvalidSize(format!(
            "RAM size ({ram_bytes} bytes) exceeds maximum ({MAX_SNAPSHOT_RAM_BYTES})"
        )));
    }
    if ram_bytes % (PAGE_SIZE as u64) != 0 {
        return Err(StorageError::InvalidSize(format!(
            "RAM size ({ram_bytes} bytes) must be a multiple of page size ({PAGE_SIZE})"
        )));
    }
    let state_bytes = state_len as u64;
    if state_bytes > MAX_SNAPSHOT_STATE_BYTES {
        return Err(StorageError::InvalidSize(format!(
            "machine state size ({state_bytes} bytes) exceeds maximum ({MAX_SNAPSHOT_STATE_BYTES})"
        )));
    }
    let total_pages = ram_bytes / (PAGE_SIZE as u64);
    if total_pages > u32::MAX as u64 {
        return Err(StorageError::InvalidSize(format!(
            "RAM page count {total_pages} exceeds u32 index limit"
        )));
    }
    Ok(total_pages)
}

fn validate_header_bounds(header: &SnapshotHeader) -> Result<(usize, usize, usize), StorageError> {
    if header.ram_bytes > MAX_SNAPSHOT_RAM_BYTES {
        return Err(StorageError::CorruptImage(format!(
            "header ram_bytes ({}) exceeds maximum ({MAX_SNAPSHOT_RAM_BYTES})",
            header.ram_bytes
        )));
    }
    if header.ram_bytes % (PAGE_SIZE as u64) != 0 {
        return Err(StorageError::CorruptImage(format!(
            "header ram_bytes ({}) is not a multiple of page size ({PAGE_SIZE})",
            header.ram_bytes
        )));
    }
    let total_pages = header.ram_bytes / (PAGE_SIZE as u64);
    if header.ram_nonzero_pages > total_pages {
        return Err(StorageError::CorruptImage(format!(
            "header ram_nonzero_pages ({}) exceeds total RAM pages ({total_pages})",
            header.ram_nonzero_pages
        )));
    }
    if header.state_len > MAX_SNAPSHOT_STATE_BYTES {
        return Err(StorageError::CorruptImage(format!(
            "header state_len ({}) exceeds maximum ({MAX_SNAPSHOT_STATE_BYTES})",
            header.state_len
        )));
    }

    let ram_len = usize::try_from(header.ram_bytes)
        .map_err(|_| StorageError::CorruptImage("ram_bytes overflows usize".into()))?;
    let state_len = usize::try_from(header.state_len)
        .map_err(|_| StorageError::CorruptImage("state_len overflows usize".into()))?;
    let nonzero_pages = usize::try_from(header.ram_nonzero_pages)
        .map_err(|_| StorageError::CorruptImage("ram_nonzero_pages overflows usize".into()))?;
    let record_size = 4usize + PAGE_SIZE;
    let pages_bytes = nonzero_pages
        .checked_mul(record_size)
        .ok_or_else(|| StorageError::CorruptImage("snapshot pages size overflow".into()))?;
    let expected_raw_len = state_len
        .checked_add(pages_bytes)
        .ok_or_else(|| StorageError::CorruptImage("snapshot payload size overflow".into()))?;

    Ok((ram_len, state_len, expected_raw_len))
}

/// Zero-copy streaming [`Read`] adapter that yields `machine_state` followed by sparse
/// `(page_index: u32 LE, page_data: [u8; 4096])` records directly from `ram`, skipping
/// all-zero pages without allocating an intermediate payload buffer.
struct SparseSnapshotReader<'a> {
    state: &'a [u8],
    state_pos: usize,
    ram: &'a [u8],
    next_page_idx: usize,
    cur_record_header: [u8; 4],
    cur_record_page: &'a [u8],
    cur_record_pos: usize, // 0..4 = header, 4..4+PAGE_SIZE = page bytes
    in_record: bool,
    skipped_zero_pages: u64,
    nonzero_pages: u64,
}

impl<'a> SparseSnapshotReader<'a> {
    fn new(ram: &'a [u8], state: &'a [u8]) -> Self {
        Self {
            state,
            state_pos: 0,
            ram,
            next_page_idx: 0,
            cur_record_header: [0u8; 4],
            cur_record_page: &[],
            cur_record_pos: 0,
            in_record: false,
            skipped_zero_pages: 0,
            nonzero_pages: 0,
        }
    }

    fn advance_to_next_nonzero_page(&mut self) -> bool {
        let total_pages = self.ram.len() / PAGE_SIZE;
        while self.next_page_idx < total_pages {
            let idx = self.next_page_idx;
            self.next_page_idx += 1;
            let base = idx * PAGE_SIZE;
            let page = &self.ram[base..base + PAGE_SIZE];
            if is_zero_page(page) {
                self.skipped_zero_pages += 1;
            } else {
                self.nonzero_pages += 1;
                self.cur_record_header = (idx as u32).to_le_bytes();
                self.cur_record_page = page;
                self.cur_record_pos = 0;
                self.in_record = true;
                return true;
            }
        }
        false
    }
}

impl Read for SparseSnapshotReader<'_> {
    fn read(&mut self, mut buf: &mut [u8]) -> std::io::Result<usize> {
        let mut total_written = 0usize;

        while !buf.is_empty() {
            if self.state_pos < self.state.len() {
                let avail = &self.state[self.state_pos..];
                let n = buf.len().min(avail.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.state_pos += n;
                buf = &mut buf[n..];
                total_written += n;
                continue;
            }

            if !self.in_record && !self.advance_to_next_nonzero_page() {
                break;
            }

            if self.cur_record_pos < 4 {
                let avail = &self.cur_record_header[self.cur_record_pos..4];
                let n = buf.len().min(avail.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.cur_record_pos += n;
                buf = &mut buf[n..];
                total_written += n;
                continue;
            }

            let page_off = self.cur_record_pos - 4;
            let avail = &self.cur_record_page[page_off..];
            let n = buf.len().min(avail.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.cur_record_pos += n;
            buf = &mut buf[n..];
            total_written += n;

            if self.cur_record_pos == 4 + PAGE_SIZE {
                self.in_record = false;
            }
        }

        Ok(total_written)
    }
}

/// [`Write`] wrapper that computes CRC32 and byte count on the fly while capturing any I/O
/// error instead of letting `ruzstd::encoding::FrameCompressor` unwrap and panic on write failure.
struct CrcWriteTracker<W: Write> {
    inner: W,
    hasher: crc32fast::Hasher,
    bytes_written: u64,
    io_err: Option<std::io::Error>,
}

impl<W: Write> CrcWriteTracker<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: crc32fast::Hasher::new(),
            bytes_written: 0,
            io_err: None,
        }
    }

    fn finish(mut self) -> Result<(W, u32, u64), StorageError> {
        if let Some(err) = self.io_err.take() {
            return Err(StorageError::Io(err));
        }
        self.inner.flush()?;
        Ok((self.inner, self.hasher.finalize(), self.bytes_written))
    }
}

impl<W: Write> Write for CrcWriteTracker<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.io_err.is_some() {
            return Ok(buf.len());
        }
        match self.inner.write_all(buf) {
            Ok(()) => {
                self.hasher.update(buf);
                self.bytes_written = self.bytes_written.saturating_add(buf.len() as u64);
                Ok(buf.len())
            }
            Err(err) => {
                self.io_err = Some(err);
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.io_err.is_some() {
            return Ok(());
        }
        if let Err(err) = self.inner.flush() {
            self.io_err = Some(err);
        }
        Ok(())
    }
}

fn serialize_checked_header(header: &SnapshotHeader) -> Result<([u8; PREAMBLE_BYTES], Vec<u8>), StorageError> {
    let header_bytes = bincode::serialize(header)?;
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(StorageError::CorruptImage(format!(
            "serialized header ({} bytes) exceeds limit ({MAX_HEADER_BYTES})",
            header_bytes.len()
        )));
    }
    let header_len_u32 = header_bytes.len() as u32;
    let header_crc32 =
        compute_header_crc(&ISOSNAP_MAGIC, ISOSNAP_VERSION, header_len_u32, &header_bytes);

    let mut preamble = [0u8; PREAMBLE_BYTES];
    preamble[0..8].copy_from_slice(&ISOSNAP_MAGIC);
    preamble[8..12].copy_from_slice(&ISOSNAP_VERSION.to_le_bytes());
    preamble[12..16].copy_from_slice(&header_len_u32.to_le_bytes());
    preamble[16..20].copy_from_slice(&header_crc32.to_le_bytes());

    Ok((preamble, header_bytes))
}

/// Zero-copy helper that streams `ram` and `state` into an in-memory `.isosnap` byte vector
/// with explicit `disk_ref` and `timestamp_unix`, avoiding intermediate uncompressed payload copies.
pub fn save_snapshot_to_vec_from_slice_with_meta(
    ram: &[u8],
    state: &[u8],
    disk_ref: Option<&str>,
    timestamp_unix: u64,
) -> Result<(Vec<u8>, SnapshotStats), StorageError> {
    let total_pages = validate_save_sizes(ram.len(), state.len())?;

    let mut header = SnapshotHeader {
        magic: ISOSNAP_MAGIC,
        version: ISOSNAP_VERSION,
        ram_bytes: ram.len() as u64,
        disk_ref: disk_ref.map(str::to_owned),
        timestamp_unix,
        state_len: state.len() as u64,
        ram_nonzero_pages: 0,
        payload_crc32: 0,
    };

    let (placeholder_preamble, placeholder_header) = serialize_checked_header(&header)?;
    let header_region_len = PREAMBLE_BYTES + placeholder_header.len();

    let mut out = Vec::with_capacity(header_region_len + state.len().min(STREAM_BUF_BYTES) + 4096);
    out.extend_from_slice(&placeholder_preamble);
    out.extend_from_slice(&placeholder_header);

    let mut reader = SparseSnapshotReader::new(ram, state);
    let mut tracker = CrcWriteTracker::new(&mut out);
    ruzstd::encoding::compress(
        &mut reader,
        &mut tracker,
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let skipped_zero_pages = reader.skipped_zero_pages;
    let nonzero_pages = reader.nonzero_pages;
    let (_, payload_crc32, compressed_bytes) = tracker.finish()?;

    header.ram_nonzero_pages = nonzero_pages;
    header.payload_crc32 = payload_crc32;
    let (final_preamble, final_header) = serialize_checked_header(&header)?;
    if final_header.len() != placeholder_header.len() {
        return Err(StorageError::CorruptImage(
            "serialized snapshot header length changed between placeholder and final write".into(),
        ));
    }

    out[..PREAMBLE_BYTES].copy_from_slice(&final_preamble);
    out[PREAMBLE_BYTES..header_region_len].copy_from_slice(&final_header);

    let total_file_bytes = out.len() as u64;
    Ok((
        out,
        SnapshotStats {
            compressed_bytes,
            total_file_bytes,
            skipped_zero_pages,
            nonzero_pages,
            total_pages,
        },
    ))
}

/// Zero-copy helper that streams `ram` and `state` into an in-memory `.isosnap` byte vector.
pub fn save_snapshot_to_vec_from_slice(
    ram: &[u8],
    state: &[u8],
) -> Result<(Vec<u8>, SnapshotStats), StorageError> {
    save_snapshot_to_vec_from_slice_with_meta(ram, state, None, current_unix_timestamp())
}

/// Save a live VM snapshot into an in-memory `.isosnap` byte vector (portable across native & Wasm).
pub fn save_snapshot_to_vec(
    data: &SnapshotData,
    timestamp_unix: u64,
) -> Result<(Vec<u8>, SnapshotStats), StorageError> {
    if data.ram.len() as u64 != data.ram_bytes {
        return Err(StorageError::InvalidSize(format!(
            "ram buffer length ({}) does not match ram_bytes ({})",
            data.ram.len(),
            data.ram_bytes
        )));
    }
    save_snapshot_to_vec_from_slice_with_meta(
        &data.ram,
        &data.machine_state,
        data.disk_ref.as_deref(),
        timestamp_unix,
    )
}

/// Zero-copy streaming save of `ram` and `state` directly to `path` with explicit metadata.
///
/// Streams non-zero 4 KiB pages straight into the zstd encoder and buffered file writer
/// without duplicating guest RAM or building an intermediate uncompressed payload buffer.
pub fn save_snapshot_from_slice_with_meta(
    path: impl AsRef<Path>,
    ram: &[u8],
    state: &[u8],
    disk_ref: Option<&str>,
    timestamp_unix: u64,
) -> Result<SnapshotStats, StorageError> {
    let total_pages = validate_save_sizes(ram.len(), state.len())?;

    let mut header = SnapshotHeader {
        magic: ISOSNAP_MAGIC,
        version: ISOSNAP_VERSION,
        ram_bytes: ram.len() as u64,
        disk_ref: disk_ref.map(str::to_owned),
        timestamp_unix,
        state_len: state.len() as u64,
        ram_nonzero_pages: 0,
        payload_crc32: 0,
    };

    let (placeholder_preamble, placeholder_header) = serialize_checked_header(&header)?;
    let header_region_len = (PREAMBLE_BYTES + placeholder_header.len()) as u64;

    let file = File::create(path.as_ref())?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_BYTES, file);
    writer.write_all(&placeholder_preamble)?;
    writer.write_all(&placeholder_header)?;

    let mut reader = SparseSnapshotReader::new(ram, state);
    let mut tracker = CrcWriteTracker::new(writer);
    ruzstd::encoding::compress(
        &mut reader,
        &mut tracker,
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let skipped_zero_pages = reader.skipped_zero_pages;
    let nonzero_pages = reader.nonzero_pages;
    let (mut writer, payload_crc32, compressed_bytes) = tracker.finish()?;

    header.ram_nonzero_pages = nonzero_pages;
    header.payload_crc32 = payload_crc32;
    let (final_preamble, final_header) = serialize_checked_header(&header)?;
    if final_header.len() != placeholder_header.len() {
        return Err(StorageError::CorruptImage(
            "serialized snapshot header length changed between placeholder and final write".into(),
        ));
    }

    writer.flush()?;
    let mut file = writer
        .into_inner()
        .map_err(|e| StorageError::Io(e.into_error()))?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&final_preamble)?;
    file.write_all(&final_header)?;
    file.sync_data()?;

    let total_file_bytes = header_region_len.saturating_add(compressed_bytes);
    Ok(SnapshotStats {
        compressed_bytes,
        total_file_bytes,
        skipped_zero_pages,
        nonzero_pages,
        total_pages,
    })
}

/// Zero-copy streaming save of `ram` and `state` directly to `path`.
pub fn save_snapshot_from_slice(
    path: impl AsRef<Path>,
    ram: &[u8],
    state: &[u8],
) -> Result<SnapshotStats, StorageError> {
    save_snapshot_from_slice_with_meta(path, ram, state, None, current_unix_timestamp())
}

/// Save a live VM snapshot to `path`, skipping all-zero 4 KiB RAM pages and compressing with zstd.
pub fn save_snapshot(
    path: impl AsRef<Path>,
    data: &SnapshotData,
) -> Result<SnapshotStats, StorageError> {
    if data.ram.len() as u64 != data.ram_bytes {
        return Err(StorageError::InvalidSize(format!(
            "ram buffer length ({}) does not match ram_bytes ({})",
            data.ram.len(),
            data.ram_bytes
        )));
    }
    save_snapshot_from_slice_with_meta(
        path,
        &data.ram,
        &data.machine_state,
        data.disk_ref.as_deref(),
        current_unix_timestamp(),
    )
}

/// Returns `true` if `bytes` is an `ISOENC\0\0`-encrypted snapshot.
pub fn is_encrypted_snapshot_bytes(bytes: &[u8]) -> bool {
    is_isoenc_bytes(bytes)
}

/// Returns `true` if the snapshot file at `path` is encrypted (`ISOENC\0\0` envelope).
pub fn is_encrypted_snapshot_file(path: impl AsRef<Path>) -> Result<bool, StorageError> {
    is_isoenc_file(path)
}

/// Saves a live VM snapshot into an encrypted `ISOENC\0\0` in-memory byte vector.
///
/// The plaintext `.isosnap` staging buffer is immediately zeroized after encryption.
pub fn save_snapshot_encrypted_to_vec_from_slice_with_meta(
    ram: &[u8],
    state: &[u8],
    disk_ref: Option<&str>,
    timestamp_unix: u64,
    passphrase: &[u8],
) -> Result<(Vec<u8>, SnapshotStats), StorageError> {
    save_snapshot_encrypted_to_vec_with_params(
        ram,
        state,
        disk_ref,
        timestamp_unix,
        passphrase,
        KdfParams::default_argon2id(),
    )
}

/// Like [`save_snapshot_encrypted_to_vec_from_slice_with_meta`] with explicit [`KdfParams`].
pub fn save_snapshot_encrypted_to_vec_with_params(
    ram: &[u8],
    state: &[u8],
    disk_ref: Option<&str>,
    timestamp_unix: u64,
    passphrase: &[u8],
    params: KdfParams,
) -> Result<(Vec<u8>, SnapshotStats), StorageError> {
    let (plain, mut stats) =
        save_snapshot_to_vec_from_slice_with_meta(ram, state, disk_ref, timestamp_unix)?;
    let plain = Zeroizing::new(plain);
    let encrypted = encrypt_envelope_with_params(&plain, passphrase, params)?;
    stats.total_file_bytes = encrypted.len() as u64;
    Ok((encrypted, stats))
}

/// Saves a live VM snapshot to `path` wrapped in an `ISOENC\0\0` AES-256-GCM envelope.
pub fn save_snapshot_encrypted_from_slice_with_meta(
    path: impl AsRef<Path>,
    ram: &[u8],
    state: &[u8],
    disk_ref: Option<&str>,
    timestamp_unix: u64,
    passphrase: &[u8],
) -> Result<SnapshotStats, StorageError> {
    let (encrypted, stats) = save_snapshot_encrypted_to_vec_from_slice_with_meta(
        ram,
        state,
        disk_ref,
        timestamp_unix,
        passphrase,
    )?;
    let mut file = File::create(path.as_ref())?;
    file.write_all(&encrypted)?;
    file.sync_data()?;
    Ok(stats)
}

/// Saves a [`SnapshotData`] struct to `path` wrapped in an `ISOENC\0\0` AES-256-GCM envelope.
pub fn save_snapshot_encrypted(
    path: impl AsRef<Path>,
    data: &SnapshotData,
    passphrase: &[u8],
) -> Result<SnapshotStats, StorageError> {
    if data.ram.len() as u64 != data.ram_bytes {
        return Err(StorageError::InvalidSize(format!(
            "ram buffer length ({}) does not match ram_bytes ({})",
            data.ram.len(),
            data.ram_bytes
        )));
    }
    save_snapshot_encrypted_from_slice_with_meta(
        path,
        &data.ram,
        &data.machine_state,
        data.disk_ref.as_deref(),
        current_unix_timestamp(),
        passphrase,
    )
}

/// Inspects an encrypted `ISOENC\0\0` snapshot header from an in-memory byte slice.
pub fn inspect_snapshot_encrypted_from_bytes(
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<SnapshotHeader, StorageError> {
    let plain = decrypt_envelope(bytes, passphrase)?;
    inspect_snapshot_from_bytes(&plain)
}

/// Inspects an encrypted `ISOENC\0\0` snapshot header from `path`.
pub fn inspect_snapshot_encrypted(
    path: impl AsRef<Path>,
    passphrase: &[u8],
) -> Result<SnapshotHeader, StorageError> {
    let bytes = std::fs::read(path.as_ref())?;
    inspect_snapshot_encrypted_from_bytes(&bytes, passphrase)
}

/// Decrypts an `ISOENC\0\0` snapshot byte slice and loads it directly into `dram` in-place.
///
/// The decrypted plaintext `.isosnap` staging buffer is automatically zeroized on return.
pub fn load_snapshot_encrypted_from_bytes_into_ram(
    bytes: &[u8],
    dram: &mut Vec<u8>,
    passphrase: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let plain = decrypt_envelope(bytes, passphrase)?;
    load_snapshot_from_bytes_into_ram(&plain, dram)
}

/// Decrypts an `ISOENC\0\0` snapshot file and loads it directly into `dram` in-place.
pub fn load_snapshot_encrypted_into_ram(
    path: impl AsRef<Path>,
    dram: &mut Vec<u8>,
    passphrase: &[u8],
) -> Result<Vec<u8>, StorageError> {
    let bytes = std::fs::read(path.as_ref())?;
    load_snapshot_encrypted_from_bytes_into_ram(&bytes, dram, passphrase)
}

/// Decrypts and loads a full [`SnapshotData`] from an `ISOENC\0\0` byte slice.
pub fn load_snapshot_encrypted_from_bytes(
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<SnapshotData, StorageError> {
    let plain = decrypt_envelope(bytes, passphrase)?;
    load_snapshot_from_bytes(&plain)
}

/// Decrypts and loads a full [`SnapshotData`] from an `ISOENC\0\0` file.
pub fn load_snapshot_encrypted(
    path: impl AsRef<Path>,
    passphrase: &[u8],
) -> Result<SnapshotData, StorageError> {
    let bytes = std::fs::read(path.as_ref())?;
    load_snapshot_encrypted_from_bytes(&bytes, passphrase)
}

/// Encrypts an existing plaintext `.isosnap` file into an `ISOENC\0\0`-encrypted snapshot file.
pub fn encrypt_snapshot_file(
    src: impl AsRef<Path>,
    dst: impl AsRef<Path>,
    passphrase: &[u8],
) -> Result<u64, StorageError> {
    let src_bytes = Zeroizing::new(std::fs::read(src.as_ref())?);
    if is_isoenc_bytes(&src_bytes) {
        return Err(StorageError::Crypto(
            "source snapshot is already encrypted".into(),
        ));
    }
    // Validate plaintext snapshot header before wrapping.
    inspect_snapshot_from_bytes(&src_bytes)?;
    let encrypted = encrypt_envelope(&src_bytes, passphrase)?;
    let mut file = File::create(dst.as_ref())?;
    file.write_all(&encrypted)?;
    file.sync_data()?;
    Ok(encrypted.len() as u64)
}

/// Decrypts an `ISOENC\0\0`-encrypted snapshot file into a plaintext `.isosnap` file.
pub fn decrypt_snapshot_file(
    src: impl AsRef<Path>,
    dst: impl AsRef<Path>,
    passphrase: &[u8],
) -> Result<u64, StorageError> {
    let src_bytes = std::fs::read(src.as_ref())?;
    if !is_isoenc_bytes(&src_bytes) {
        return Err(StorageError::Crypto(
            "source snapshot is not encrypted".into(),
        ));
    }
    let plain = decrypt_envelope(&src_bytes, passphrase)?;
    // Verify decrypted payload is a valid .isosnap header.
    inspect_snapshot_from_bytes(&plain)?;
    let mut file = File::create(dst.as_ref())?;
    file.write_all(&plain)?;
    file.sync_data()?;
    Ok(plain.len() as u64)
}

/// Inspect a snapshot's [`SnapshotHeader`] from an in-memory `.isosnap` byte slice.
pub fn inspect_snapshot_from_bytes(bytes: &[u8]) -> Result<SnapshotHeader, StorageError> {
    let mut cursor = Cursor::new(bytes);
    read_and_validate_header(&mut cursor)
}

/// Inspect a snapshot's [`SnapshotHeader`] without reading or decompressing the RAM payload.
pub fn inspect_snapshot(path: impl AsRef<Path>) -> Result<SnapshotHeader, StorageError> {
    let mut file = File::open(path.as_ref())?;
    read_and_validate_header(&mut file)
}

/// Load a live snapshot from an in-memory `.isosnap` byte slice directly into `dram` in-place,
/// returning the serialized `machine_state` bytes.
///
/// Reuses `dram` in-place when its length matches `header.ram_bytes` (zeroing before applying
/// sparse pages) or frees excess capacity before resizing, avoiding a second full RAM allocation.
pub fn load_snapshot_from_bytes_into_ram(
    bytes: &[u8],
    dram: &mut Vec<u8>,
) -> Result<Vec<u8>, StorageError> {
    let mut cursor = Cursor::new(bytes);
    let (_, machine_state) = load_snapshot_from_seek_reader_into_ram(&mut cursor, dram)?;
    Ok(machine_state)
}

/// Load a live snapshot from `path` directly into `dram` in-place, returning `machine_state`.
///
/// Streams CRC32 verification and zstd decompression page-by-page without allocating a second
/// full RAM buffer or an intermediate uncompressed payload buffer.
pub fn load_snapshot_into_ram(
    path: impl AsRef<Path>,
    dram: &mut Vec<u8>,
) -> Result<Vec<u8>, StorageError> {
    let mut file = BufReader::with_capacity(STREAM_BUF_BYTES, File::open(path.as_ref())?);
    let (_, machine_state) = load_snapshot_from_seek_reader_into_ram(&mut file, dram)?;
    Ok(machine_state)
}

/// Load a full live snapshot from an in-memory `.isosnap` byte slice.
pub fn load_snapshot_from_bytes(bytes: &[u8]) -> Result<SnapshotData, StorageError> {
    let mut cursor = Cursor::new(bytes);
    let mut ram = Vec::new();
    let (header, machine_state) = load_snapshot_from_seek_reader_into_ram(&mut cursor, &mut ram)?;
    Ok(SnapshotData {
        ram_bytes: header.ram_bytes,
        disk_ref: header.disk_ref,
        machine_state,
        ram,
    })
}

/// Load a full live snapshot from `path`, verifying magic, version, header CRC32, and payload CRC32.
pub fn load_snapshot(path: impl AsRef<Path>) -> Result<SnapshotData, StorageError> {
    let mut file = BufReader::with_capacity(STREAM_BUF_BYTES, File::open(path.as_ref())?);
    let mut ram = Vec::new();
    let (header, machine_state) = load_snapshot_from_seek_reader_into_ram(&mut file, &mut ram)?;
    Ok(SnapshotData {
        ram_bytes: header.ram_bytes,
        disk_ref: header.disk_ref,
        machine_state,
        ram,
    })
}

fn read_exact_or_corrupt<R: Read>(reader: &mut R, dst: &mut [u8], label: &str) -> Result<(), StorageError> {
    reader.read_exact(dst).map_err(|err| match err.kind() {
        ErrorKind::UnexpectedEof => {
            StorageError::CorruptImage(format!("decompressed payload truncated while reading {label}"))
        }
        _ => StorageError::CorruptImage(format!("zstd decode error while reading {label}: {err}")),
    })
}

fn load_snapshot_from_seek_reader_into_ram<R: Read + Seek>(
    reader: &mut R,
    dram: &mut Vec<u8>,
) -> Result<(SnapshotHeader, Vec<u8>), StorageError> {
    let header = read_and_validate_header(reader)?;
    let (ram_len, state_len, expected_raw_len) = validate_header_bounds(&header)?;

    // Verify compressed payload CRC32 via streaming read before mutating `dram` or decoding.
    let payload_offset = reader.stream_position()?;
    let mut hasher = crc32fast::Hasher::new();
    let mut crc_buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut crc_buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&crc_buf[..n]);
    }
    let actual_payload_crc = hasher.finalize();
    if actual_payload_crc != header.payload_crc32 {
        return Err(StorageError::ChecksumMismatch {
            expected: header.payload_crc32,
            actual: actual_payload_crc,
        });
    }

    reader.seek(SeekFrom::Start(payload_offset))?;

    let decoder = ruzstd::decoding::StreamingDecoder::new(reader)
        .map_err(|e| StorageError::CorruptImage(format!("zstd decode init failed: {e}")))?;
    // Cap decompression strictly at `expected_raw_len + 1` bytes so a zstd decompression bomb
    // cannot exhaust host memory; any byte past `expected_raw_len` is rejected as corrupt.
    let cap = (expected_raw_len as u64).saturating_add(1);
    let mut capped = decoder.take(cap);

    let mut machine_state = vec![0u8; state_len];
    if state_len > 0 {
        read_exact_or_corrupt(&mut capped, &mut machine_state, "machine_state")?;
    }

    // Reuse `dram` in-place when lengths match; otherwise drop excess allocation first so we
    // never hold two full RAM buffers simultaneously under tight `RLIMIT_AS`.
    if dram.len() == ram_len {
        dram.fill(0);
    } else {
        dram.clear();
        dram.shrink_to_fit();
        dram.resize(ram_len, 0);
    }

    let total_pages = header.ram_bytes / (PAGE_SIZE as u64);
    let nonzero_pages = header.ram_nonzero_pages as usize;
    let mut page_idx_buf = [0u8; 4];
    let mut page_buf = [0u8; PAGE_SIZE];

    for _ in 0..nonzero_pages {
        read_exact_or_corrupt(&mut capped, &mut page_idx_buf, "page index")?;
        read_exact_or_corrupt(&mut capped, &mut page_buf, "page data")?;
        let page_idx = u32::from_le_bytes(page_idx_buf) as u64;
        if page_idx >= total_pages {
            page_buf.zeroize();
            return Err(StorageError::CorruptImage(format!(
                "page index {page_idx} out of range (total pages {total_pages})"
            )));
        }
        let dst_start = (page_idx as usize) * PAGE_SIZE;
        dram[dst_start..dst_start + PAGE_SIZE].copy_from_slice(&page_buf);
    }
    page_buf.zeroize();

    // Probe for any extra trailing decompressed byte (catches zstd decompression bombs and
    // payload length mismatches without decoding past `expected_raw_len + 1`).
    let mut extra = [0u8; 1];
    match capped.read(&mut extra) {
        Ok(0) => {}
        Ok(_) => {
            return Err(StorageError::CorruptImage(format!(
                "decompressed payload exceeds expected length ({expected_raw_len} bytes)"
            )));
        }
        Err(err) => {
            return Err(StorageError::CorruptImage(format!(
                "zstd decode error at end of payload: {err}"
            )));
        }
    }

    Ok((header, machine_state))
}

fn read_and_validate_header<R: Read>(file: &mut R) -> Result<SnapshotHeader, StorageError> {
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
    if magic == ISOENC_MAGIC {
        return Err(StorageError::PassphraseRequired);
    }
    if magic != ISOSNAP_MAGIC {
        return Err(StorageError::InvalidMagic {
            expected: ISOSNAP_MAGIC,
            actual: magic,
        });
    }

    let mut version_bytes = [0u8; 4];
    file.read_exact(&mut version_bytes)?;
    let version = u32::from_le_bytes(version_bytes);
    if version != ISOSNAP_VERSION {
        return Err(StorageError::UnsupportedVersion(version));
    }

    let mut header_len_bytes = [0u8; 4];
    file.read_exact(&mut header_len_bytes)?;
    let header_len = u32::from_le_bytes(header_len_bytes);
    if header_len as usize > MAX_HEADER_BYTES {
        return Err(StorageError::CorruptImage(format!(
            "header_len {header_len} exceeds max {MAX_HEADER_BYTES}"
        )));
    }

    let mut crc_bytes = [0u8; 4];
    file.read_exact(&mut crc_bytes)?;
    let expected_header_crc = u32::from_le_bytes(crc_bytes);

    let mut header_bytes = vec![0u8; header_len as usize];
    file.read_exact(&mut header_bytes)?;

    let actual_header_crc = compute_header_crc(&magic, version, header_len, &header_bytes);
    if actual_header_crc != expected_header_crc {
        return Err(StorageError::ChecksumMismatch {
            expected: expected_header_crc,
            actual: actual_header_crc,
        });
    }

    let header: SnapshotHeader = bincode::deserialize(&header_bytes)?;
    if header.magic != ISOSNAP_MAGIC {
        return Err(StorageError::InvalidMagic {
            expected: ISOSNAP_MAGIC,
            actual: header.magic,
        });
    }
    if header.version != ISOSNAP_VERSION {
        return Err(StorageError::UnsupportedVersion(header.version));
    }

    Ok(header)
}

fn compute_header_crc(magic: &[u8; 8], version: u32, header_len: u32, header_bytes: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(magic);
    hasher.update(&version.to_le_bytes());
    hasher.update(&header_len.to_le_bytes());
    hasher.update(header_bytes);
    hasher.finalize()
}

fn is_zero_page(page: &[u8]) -> bool {
    let mut chunks = page.chunks_exact(8);
    for chunk in &mut chunks {
        if u64::from_ne_bytes(chunk.try_into().unwrap()) != 0 {
            return false;
        }
    }
    chunks.remainder().iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Seek, SeekFrom};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SNAP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempSnap {
        path: PathBuf,
    }

    impl TempSnap {
        fn new(label: &str) -> Self {
            let id = SNAP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir().join(format!("isovm_snap_{label}_{pid}_{id}.isosnap"));
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempSnap {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn snapshot_4mib_roundtrip_and_zero_page_compression() {
        let tmp = TempSnap::new("roundtrip4m");
        let ram_bytes: usize = 4 * 1024 * 1024; // 4 MiB = 1024 pages
        let mut ram = vec![0u8; ram_bytes];

        // Populate 5 distinct non-zero pages across the 4 MiB buffer.
        let patterned_pages = [0usize, 7, 511, 512, 1023];
        for (p_idx, &page) in patterned_pages.iter().enumerate() {
            let base = page * PAGE_SIZE;
            for offset in 0..PAGE_SIZE {
                ram[base + offset] = ((page * 17 + offset * 3 + p_idx + 1) & 0xFF) as u8;
            }
        }

        let machine_state: Vec<u8> = (0..1024).map(|i| ((i * 7 + 13) & 0xFF) as u8).collect();
        let original = SnapshotData {
            ram_bytes: ram_bytes as u64,
            disk_ref: Some("snapshots/clean-boot.delta".to_owned()),
            machine_state,
            ram,
        };

        let stats = save_snapshot(tmp.path(), &original).unwrap();
        assert_eq!(stats.total_pages, 1024);
        assert_eq!(stats.nonzero_pages, 5);
        assert_eq!(stats.skipped_zero_pages, 1019);
        assert!(
            stats.total_file_bytes < 32 * 1024,
            "expected huge zero-page compression (< 32 KiB for 4 MiB mostly-zero RAM), got {} bytes",
            stats.total_file_bytes
        );

        // inspect_snapshot reads header cleanly without loading RAM.
        let header = inspect_snapshot(tmp.path()).unwrap();
        assert_eq!(header.magic, ISOSNAP_MAGIC);
        assert_eq!(header.version, ISOSNAP_VERSION);
        assert_eq!(header.ram_bytes, ram_bytes as u64);
        assert_eq!(header.disk_ref.as_deref(), Some("snapshots/clean-boot.delta"));
        assert_eq!(header.state_len, original.machine_state.len() as u64);
        assert_eq!(header.ram_nonzero_pages, 5);

        // load_snapshot restores exact RAM and machine_state byte-for-byte.
        let restored = load_snapshot(tmp.path()).unwrap();
        assert_eq!(restored.ram_bytes, original.ram_bytes);
        assert_eq!(restored.disk_ref, original.disk_ref);
        assert_eq!(restored.machine_state, original.machine_state);
        assert_eq!(restored.ram, original.ram);
    }

    #[test]
    fn snapshot_detects_crc32_corruption_and_bad_magic() {
        let tmp = TempSnap::new("corrupt");
        let mut ram = vec![0u8; 64 * 1024];
        ram[4096] = 0x42;
        let snap = SnapshotData {
            ram_bytes: ram.len() as u64,
            disk_ref: None,
            machine_state: b"cpu_state_v1".to_vec(),
            ram,
        };
        save_snapshot(tmp.path(), &snap).unwrap();

        // 1. Corrupt last byte of compressed payload -> payload CRC32 mismatch on load.
        let file_len = std::fs::metadata(tmp.path()).unwrap().len();
        {
            let mut f = OpenOptions::new().read(true).write(true).open(tmp.path()).unwrap();
            f.seek(SeekFrom::Start(file_len - 1)).unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0x01;
            f.seek(SeekFrom::Start(file_len - 1)).unwrap();
            f.write_all(&b).unwrap();
        }
        // Header is still valid when inspecting.
        assert!(inspect_snapshot(tmp.path()).is_ok());
        assert!(matches!(
            load_snapshot(tmp.path()),
            Err(StorageError::ChecksumMismatch { .. })
        ));

        // 2. Corrupt a byte in the serialized header -> header CRC32 mismatch on inspect & load.
        {
            let mut f = OpenOptions::new().read(true).write(true).open(tmp.path()).unwrap();
            f.seek(SeekFrom::Start(24)).unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0xFF;
            f.seek(SeekFrom::Start(24)).unwrap();
            f.write_all(&b).unwrap();
        }
        assert!(matches!(
            inspect_snapshot(tmp.path()),
            Err(StorageError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            load_snapshot(tmp.path()),
            Err(StorageError::ChecksumMismatch { .. })
        ));

        // 3. Corrupt magic bytes -> InvalidMagic.
        {
            let mut f = OpenOptions::new().read(true).write(true).open(tmp.path()).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"BADMAGIC").unwrap();
        }
        assert!(matches!(
            inspect_snapshot(tmp.path()),
            Err(StorageError::InvalidMagic { .. })
        ));
    }

    #[test]
    fn snapshot_all_zero_ram_and_invalid_size() {
        let tmp = TempSnap::new("allzero");
        let snap = SnapshotData {
            ram_bytes: 64 * 1024,
            disk_ref: None,
            machine_state: Vec::new(),
            ram: vec![0u8; 64 * 1024],
        };
        let stats = save_snapshot(tmp.path(), &snap).unwrap();
        assert_eq!(stats.total_pages, 16);
        assert_eq!(stats.nonzero_pages, 0);
        assert_eq!(stats.skipped_zero_pages, 16);

        let loaded = load_snapshot(tmp.path()).unwrap();
        assert_eq!(loaded, snap);

        // Mismatched ram_bytes vs ram.len() is rejected.
        let bad = SnapshotData {
            ram_bytes: 8192,
            disk_ref: None,
            machine_state: Vec::new(),
            ram: vec![0u8; 4096],
        };
        assert!(matches!(
            save_snapshot(tmp.path(), &bad),
            Err(StorageError::InvalidSize(_))
        ));
    }

    fn craft_snapshot_bytes(header: &SnapshotHeader, compressed_payload: &[u8]) -> Vec<u8> {
        let mut h = header.clone();
        h.payload_crc32 = crc32fast::hash(compressed_payload);
        let (preamble, header_bytes) = serialize_checked_header(&h).unwrap();
        let mut out = Vec::with_capacity(preamble.len() + header_bytes.len() + compressed_payload.len());
        out.extend_from_slice(&preamble);
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(compressed_payload);
        out
    }

    #[test]
    fn snapshot_zero_copy_slice_save_and_in_place_load_reuses_ram_buffer() {
        let tmp = TempSnap::new("inplace_reuse");
        let ram_bytes = 256 * 1024;
        let mut src_ram = vec![0u8; ram_bytes];
        src_ram[PAGE_SIZE * 2 + 17] = 0xAB;
        src_ram[PAGE_SIZE * 31 + 4095] = 0xCD;
        let state = b"deterministic-cpu-state-v1".to_vec();

        let stats = save_snapshot_from_slice(tmp.path(), &src_ram, &state).unwrap();
        assert_eq!(stats.nonzero_pages, 2);
        assert_eq!(stats.total_pages, (ram_bytes / PAGE_SIZE) as u64);

        // Pre-fill a dirty RAM buffer of the same size and record its backing pointer.
        let mut dram = vec![0xFFu8; ram_bytes];
        let ptr_before = dram.as_ptr();
        let loaded_state = load_snapshot_into_ram(tmp.path(), &mut dram).unwrap();
        assert_eq!(
            dram.as_ptr(),
            ptr_before,
            "load_snapshot_into_ram must reuse existing dram buffer in-place when length matches"
        );
        assert_eq!(loaded_state, state);
        assert_eq!(dram, src_ram);

        // Also verify in-memory slice helpers and resizing from a different-sized buffer.
        let (vec_bytes, vec_stats) = save_snapshot_to_vec_from_slice(&src_ram, &state).unwrap();
        assert_eq!(vec_stats.nonzero_pages, 2);
        let mut other_dram = vec![0xEEu8; PAGE_SIZE * 4];
        let loaded_state2 = load_snapshot_from_bytes_into_ram(&vec_bytes, &mut other_dram).unwrap();
        assert_eq!(loaded_state2, state);
        assert_eq!(other_dram, src_ram);
    }

    #[test]
    fn snapshot_rejects_oversized_or_unaligned_header_fields_before_allocation() {
        let empty_zstd = ruzstd::encoding::compress_to_vec(
            &[][..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );

        let base_hdr = SnapshotHeader {
            magic: ISOSNAP_MAGIC,
            version: ISOSNAP_VERSION,
            ram_bytes: PAGE_SIZE as u64,
            disk_ref: None,
            timestamp_unix: 0,
            state_len: 0,
            ram_nonzero_pages: 0,
            payload_crc32: 0,
        };

        // 1. ram_bytes > 32 GiB
        let mut too_big_ram = base_hdr.clone();
        too_big_ram.ram_bytes = MAX_SNAPSHOT_RAM_BYTES + PAGE_SIZE as u64;
        let bytes = craft_snapshot_bytes(&too_big_ram, &empty_zstd);
        assert!(matches!(
            load_snapshot_from_bytes(&bytes),
            Err(StorageError::CorruptImage(_))
        ));

        // 2. ram_bytes not a multiple of PAGE_SIZE
        let mut unaligned_ram = base_hdr.clone();
        unaligned_ram.ram_bytes = PAGE_SIZE as u64 + 1;
        let bytes = craft_snapshot_bytes(&unaligned_ram, &empty_zstd);
        assert!(matches!(
            load_snapshot_from_bytes(&bytes),
            Err(StorageError::CorruptImage(_))
        ));

        // 3. ram_nonzero_pages > ram_bytes / PAGE_SIZE
        let mut too_many_pages = base_hdr.clone();
        too_many_pages.ram_nonzero_pages = 2;
        let bytes = craft_snapshot_bytes(&too_many_pages, &empty_zstd);
        assert!(matches!(
            load_snapshot_from_bytes(&bytes),
            Err(StorageError::CorruptImage(_))
        ));

        // 4. state_len > 64 MiB
        let mut too_big_state = base_hdr;
        too_big_state.state_len = MAX_SNAPSHOT_STATE_BYTES + 1;
        let bytes = craft_snapshot_bytes(&too_big_state, &empty_zstd);
        assert!(matches!(
            load_snapshot_from_bytes(&bytes),
            Err(StorageError::CorruptImage(_))
        ));
    }

    #[test]
    fn snapshot_rejects_zstd_decompression_bomb() {
        // Compress 4 MiB of zeros (highly compressible), while claiming expected_raw_len == 0.
        let bomb_raw = vec![0u8; 4 * 1024 * 1024];
        let bomb_compressed = ruzstd::encoding::compress_to_vec(
            bomb_raw.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert!(bomb_compressed.len() < 32 * 1024);

        let hdr = SnapshotHeader {
            magic: ISOSNAP_MAGIC,
            version: ISOSNAP_VERSION,
            ram_bytes: PAGE_SIZE as u64,
            disk_ref: None,
            timestamp_unix: 0,
            state_len: 0,
            ram_nonzero_pages: 0,
            payload_crc32: 0,
        };
        let bytes = craft_snapshot_bytes(&hdr, &bomb_compressed);
        let err = load_snapshot_from_bytes(&bytes).expect_err("zstd bomb must be rejected");
        assert!(
            matches!(err, StorageError::CorruptImage(_)),
            "expected CorruptImage for zstd decompression bomb, got {err:?}"
        );
    }

    #[test]
    fn encrypted_snapshot_roundtrip_wrong_passphrase_and_tamper() {
        let tmp = TempSnap::new("enc_roundtrip");
        let mut ram = vec![0u8; 256 * 1024];
        ram[PAGE_SIZE + 13] = 0x5A;
        ram[PAGE_SIZE * 10 + 99] = 0xC3;
        let state = b"encrypted-machine-state-v1".to_vec();
        let original = SnapshotData {
            ram_bytes: ram.len() as u64,
            disk_ref: Some("secret-disk.isodisk".to_owned()),
            machine_state: state.clone(),
            ram: ram.clone(),
        };

        let stats = save_snapshot_encrypted(tmp.path(), &original, b"my-strong-pass").unwrap();
        assert_eq!(stats.nonzero_pages, 2);
        assert!(is_encrypted_snapshot_file(tmp.path()).unwrap());

        // Plain load/inspect returns PassphraseRequired.
        assert!(matches!(
            inspect_snapshot(tmp.path()),
            Err(StorageError::PassphraseRequired)
        ));
        assert!(matches!(
            load_snapshot(tmp.path()),
            Err(StorageError::PassphraseRequired)
        ));

        // Wrong passphrase fails authentication.
        assert!(matches!(
            load_snapshot_encrypted(tmp.path(), b"wrong-pass"),
            Err(StorageError::AuthenticationFailed)
        ));

        // Correct passphrase inspects and restores exact bytes.
        let hdr = inspect_snapshot_encrypted(tmp.path(), b"my-strong-pass").unwrap();
        assert_eq!(hdr.ram_bytes, original.ram_bytes);
        assert_eq!(hdr.disk_ref.as_deref(), Some("secret-disk.isodisk"));

        let loaded = load_snapshot_encrypted(tmp.path(), b"my-strong-pass").unwrap();
        assert_eq!(loaded, original);

        // Encrypt & decrypt file conversion roundtrip.
        let tmp_plain = TempSnap::new("conv_plain");
        let tmp_reenc = TempSnap::new("conv_reenc");
        decrypt_snapshot_file(tmp.path(), tmp_plain.path(), b"my-strong-pass").unwrap();
        assert!(!is_encrypted_snapshot_file(tmp_plain.path()).unwrap());
        assert_eq!(load_snapshot(tmp_plain.path()).unwrap(), original);

        encrypt_snapshot_file(tmp_plain.path(), tmp_reenc.path(), b"new-pass").unwrap();
        assert!(is_encrypted_snapshot_file(tmp_reenc.path()).unwrap());
        assert_eq!(
            load_snapshot_encrypted(tmp_reenc.path(), b"new-pass").unwrap(),
            original
        );

        // Bitflip tamper detection on encrypted file.
        let mut raw = std::fs::read(tmp.path()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        assert!(matches!(
            load_snapshot_encrypted_from_bytes(&raw, b"my-strong-pass"),
            Err(StorageError::AuthenticationFailed)
        ));
    }
}
