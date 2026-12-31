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
use std::io::{Cursor, Read, Write};
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::StorageError;

/// Magic bytes identifying an `.isosnap` live snapshot file.
pub const ISOSNAP_MAGIC: [u8; 8] = *b"ISOSNAP\0";
/// Current `.isosnap` format version.
pub const ISOSNAP_VERSION: u32 = 1;
/// Guest RAM page granularity for zero-page skipping (4 KiB).
pub const PAGE_SIZE: usize = 4096;

const MAX_HEADER_BYTES: usize = 1024 * 1024; // 1 MiB safety cap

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

    let total_pages = data.ram_bytes.div_ceil(PAGE_SIZE as u64);
    if total_pages > u32::MAX as u64 {
        return Err(StorageError::InvalidSize(format!(
            "RAM page count {total_pages} exceeds u32 index limit"
        )));
    }

    let mut raw_payload = Vec::with_capacity(data.machine_state.len() + PAGE_SIZE);
    raw_payload.extend_from_slice(&data.machine_state);

    let mut skipped_zero_pages = 0u64;
    let mut nonzero_pages = 0u64;

    for (idx, chunk) in data.ram.chunks(PAGE_SIZE).enumerate() {
        if is_zero_page(chunk) {
            skipped_zero_pages += 1;
        } else {
            nonzero_pages += 1;
            raw_payload.extend_from_slice(&(idx as u32).to_le_bytes());
            raw_payload.extend_from_slice(chunk);
            if chunk.len() < PAGE_SIZE {
                raw_payload.resize(raw_payload.len() + (PAGE_SIZE - chunk.len()), 0);
            }
        }
    }

    let compressed_payload = ruzstd::encoding::compress_to_vec(
        raw_payload.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let payload_crc32 = crc32fast::hash(&compressed_payload);

    let header = SnapshotHeader {
        magic: ISOSNAP_MAGIC,
        version: ISOSNAP_VERSION,
        ram_bytes: data.ram_bytes,
        disk_ref: data.disk_ref.clone(),
        timestamp_unix,
        state_len: data.machine_state.len() as u64,
        ram_nonzero_pages: nonzero_pages,
        payload_crc32,
    };

    let header_bytes = bincode::serialize(&header)?;
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err(StorageError::CorruptImage(format!(
            "serialized header ({} bytes) exceeds limit ({MAX_HEADER_BYTES})",
            header_bytes.len()
        )));
    }
    let header_len_u32 = header_bytes.len() as u32;
    let header_crc32 =
        compute_header_crc(&ISOSNAP_MAGIC, ISOSNAP_VERSION, header_len_u32, &header_bytes);

    let compressed_bytes = compressed_payload.len() as u64;
    let total_file_bytes = 20u64 + (header_bytes.len() as u64) + compressed_bytes;

    let mut out = Vec::with_capacity(total_file_bytes as usize);
    out.extend_from_slice(&ISOSNAP_MAGIC);
    out.extend_from_slice(&ISOSNAP_VERSION.to_le_bytes());
    out.extend_from_slice(&header_len_u32.to_le_bytes());
    out.extend_from_slice(&header_crc32.to_le_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&compressed_payload);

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

/// Save a live VM snapshot to `path`, skipping all-zero 4 KiB RAM pages and compressing with zstd.
pub fn save_snapshot(
    path: impl AsRef<Path>,
    data: &SnapshotData,
) -> Result<SnapshotStats, StorageError> {
    #[cfg(not(target_arch = "wasm32"))]
    let timestamp_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    #[cfg(target_arch = "wasm32")]
    let timestamp_unix = 0u64;

    let (bytes, stats) = save_snapshot_to_vec(data, timestamp_unix)?;
    let mut file = File::create(path.as_ref())?;
    file.write_all(&bytes)?;
    file.sync_data()?;
    Ok(stats)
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

/// Load a full live snapshot from an in-memory `.isosnap` byte slice.
pub fn load_snapshot_from_bytes(bytes: &[u8]) -> Result<SnapshotData, StorageError> {
    let mut cursor = Cursor::new(bytes);
    load_snapshot_from_reader(&mut cursor)
}

/// Load a full live snapshot from `path`, verifying magic, version, header CRC32, and payload CRC32.
pub fn load_snapshot(path: impl AsRef<Path>) -> Result<SnapshotData, StorageError> {
    let mut file = File::open(path.as_ref())?;
    load_snapshot_from_reader(&mut file)
}

fn load_snapshot_from_reader<R: Read>(reader: &mut R) -> Result<SnapshotData, StorageError> {
    let header = read_and_validate_header(reader)?;

    let mut compressed_payload = Vec::new();
    reader.read_to_end(&mut compressed_payload)?;

    let actual_payload_crc = crc32fast::hash(&compressed_payload);
    if actual_payload_crc != header.payload_crc32 {
        return Err(StorageError::ChecksumMismatch {
            expected: header.payload_crc32,
            actual: actual_payload_crc,
        });
    }

    let mut decoder = ruzstd::decoding::StreamingDecoder::new(compressed_payload.as_slice())
        .map_err(|e| StorageError::CorruptImage(format!("zstd decode init failed: {e}")))?;
    let mut raw_payload = Vec::new();
    decoder.read_to_end(&mut raw_payload)?;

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

    if raw_payload.len() != expected_raw_len {
        return Err(StorageError::CorruptImage(format!(
            "decompressed payload length mismatch: expected {expected_raw_len}, got {}",
            raw_payload.len()
        )));
    }

    let machine_state = raw_payload[..state_len].to_vec();

    let ram_len = usize::try_from(header.ram_bytes)
        .map_err(|_| StorageError::CorruptImage("ram_bytes overflows usize".into()))?;
    let mut ram = vec![0u8; ram_len];
    let total_pages = header.ram_bytes.div_ceil(PAGE_SIZE as u64);

    for i in 0..nonzero_pages {
        let rec_off = state_len + i * record_size;
        let page_idx =
            u32::from_le_bytes(raw_payload[rec_off..rec_off + 4].try_into().unwrap()) as u64;
        if page_idx >= total_pages {
            return Err(StorageError::CorruptImage(format!(
                "page index {page_idx} out of range (total pages {total_pages})"
            )));
        }
        let dst_start = (page_idx as usize) * PAGE_SIZE;
        let copy_len = PAGE_SIZE.min(ram_len - dst_start);
        let src_start = rec_off + 4;
        ram[dst_start..dst_start + copy_len]
            .copy_from_slice(&raw_payload[src_start..src_start + copy_len]);
    }

    Ok(SnapshotData {
        ram_bytes: header.ram_bytes,
        disk_ref: header.disk_ref,
        machine_state,
        ram,
    })
}

fn read_and_validate_header<R: Read>(file: &mut R) -> Result<SnapshotHeader, StorageError> {
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)?;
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
}
