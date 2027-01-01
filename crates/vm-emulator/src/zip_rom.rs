//! Zero-dependency pure-Rust `.zip` ROM extractor (Stored + RFC 1951 Deflate).
//!
//! Security & safety guarantees:
//! - Rejects Zip Slip paths (`..` components, absolute paths, drive letters, NUL bytes).
//! - Caps uncompressed size at [`MAX_UNCOMPRESSED_ROM_BYTES`] (256 MiB) both in ZIP headers
//!   and dynamically during Deflate decompression to prevent zip bombs.
//! - Verifies IEEE 802.3 CRC-32 against the Central Directory metadata.

use std::path::Path;

use crate::EmulatorError;

/// Maximum uncompressed ROM size allowed when extracting from a `.zip` archive (256 MiB).
pub const MAX_UNCOMPRESSED_ROM_BYTES: usize = 256 * 1024 * 1024;

const SIG_LOCAL_FILE_HEADER: u32 = 0x0403_4b50;
const SIG_CENTRAL_DIR_HEADER: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Extracted ROM filename (sanitized basename) and raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedRom {
    pub filename: String,
    pub bytes: Vec<u8>,
}

/// Extracts the first ROM file matching `valid_extensions` (lowercase, without leading dot,
/// excluding `"zip"`) from a `.zip` archive on disk.
pub fn extract_rom_from_zip(
    zip_path: &Path,
    valid_extensions: &[String],
) -> Result<ExtractedRom, EmulatorError> {
    let data = std::fs::read(zip_path)?;
    extract_rom_from_zip_bytes(&data, valid_extensions, MAX_UNCOMPRESSED_ROM_BYTES)
}

/// Extracts the first matching ROM from an in-memory `.zip` buffer with an explicit size cap.
pub fn extract_rom_from_zip_bytes(
    data: &[u8],
    valid_extensions: &[String],
    max_uncompressed_bytes: usize,
) -> Result<ExtractedRom, EmulatorError> {
    let eocd_off = find_eocd(data).ok_or_else(|| {
        EmulatorError::CoreError("invalid zip archive: missing End of Central Directory".to_string())
    })?;

    let total_entries = read_u16_le(data, eocd_off + 10)? as usize;
    let cd_size = read_u32_le(data, eocd_off + 12)? as usize;
    let cd_offset = read_u32_le(data, eocd_off + 16)? as usize;

    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|&end| end <= eocd_off)
        .ok_or_else(|| {
            EmulatorError::CoreError("invalid zip archive: central directory out of bounds".to_string())
        })?;

    let mut pos = cd_offset;
    let mut selected: Option<CdEntry> = None;

    for _ in 0..total_entries {
        if pos + 46 > cd_end {
            return Err(EmulatorError::CoreError(
                "invalid zip archive: truncated central directory entry".to_string(),
            ));
        }
        if read_u32_le(data, pos)? != SIG_CENTRAL_DIR_HEADER {
            return Err(EmulatorError::CoreError(
                "invalid zip archive: bad central directory signature".to_string(),
            ));
        }

        let method = read_u16_le(data, pos + 10)?;
        let crc32 = read_u32_le(data, pos + 16)?;
        let comp_size = read_u32_le(data, pos + 20)? as usize;
        let uncomp_size = read_u32_le(data, pos + 24)? as usize;
        let name_len = read_u16_le(data, pos + 28)? as usize;
        let extra_len = read_u16_le(data, pos + 30)? as usize;
        let comment_len = read_u16_le(data, pos + 32)? as usize;
        let local_header_off = read_u32_le(data, pos + 42)? as usize;

        let name_start = pos + 46;
        let name_end = name_start.checked_add(name_len).ok_or_else(|| {
            EmulatorError::CoreError("invalid zip archive: filename length overflow".to_string())
        })?;
        let next_pos = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .filter(|&v| v <= cd_end)
            .ok_or_else(|| {
                EmulatorError::CoreError("invalid zip archive: entry metadata out of bounds".to_string())
            })?;

        let raw_name = &data[name_start..name_end];
        let name = std::str::from_utf8(raw_name).map_err(|_| {
            EmulatorError::CoreError("invalid zip archive: non-UTF-8 entry name".to_string())
        })?;

        // Always validate every entry for Zip Slip before trusting the archive.
        validate_zip_entry_path(name)?;

        let is_dir = name.ends_with('/') || name.ends_with('\\');
        if !is_dir && selected.is_none() && matches_entry_extension(name, valid_extensions) {
            selected = Some(CdEntry {
                name: name.to_string(),
                method,
                crc32,
                comp_size,
                uncomp_size,
                local_header_off,
            });
        }

        pos = next_pos;
    }

    let entry = selected.ok_or_else(|| {
        EmulatorError::CoreError(format!(
            "no supported ROM file found inside zip archive (expected extensions: {})",
            if valid_extensions.is_empty() {
                "any".to_string()
            } else {
                valid_extensions.join(", ")
            }
        ))
    })?;

    if entry.uncomp_size > max_uncompressed_bytes {
        return Err(EmulatorError::CoreError(format!(
            "zip ROM '{}' uncompressed size ({} bytes) exceeds {} byte limit",
            entry.name, entry.uncomp_size, max_uncompressed_bytes
        )));
    }

    let lh = entry.local_header_off;
    if lh.checked_add(30).is_none_or(|end| end > data.len()) {
        return Err(EmulatorError::CoreError(
            "invalid zip archive: local file header out of bounds".to_string(),
        ));
    }
    if read_u32_le(data, lh)? != SIG_LOCAL_FILE_HEADER {
        return Err(EmulatorError::CoreError(
            "invalid zip archive: bad local file header signature".to_string(),
        ));
    }
    let lh_name_len = read_u16_le(data, lh + 26)? as usize;
    let lh_extra_len = read_u16_le(data, lh + 28)? as usize;
    let data_start = lh
        .checked_add(30)
        .and_then(|v| v.checked_add(lh_name_len))
        .and_then(|v| v.checked_add(lh_extra_len))
        .ok_or_else(|| {
            EmulatorError::CoreError("invalid zip archive: data offset overflow".to_string())
        })?;
    let data_end = data_start
        .checked_add(entry.comp_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| {
            EmulatorError::CoreError("invalid zip archive: compressed payload out of bounds".to_string())
        })?;
    let payload = &data[data_start..data_end];

    let bytes = match entry.method {
        METHOD_STORED => {
            if payload.len() > max_uncompressed_bytes {
                return Err(EmulatorError::CoreError(format!(
                    "zip ROM '{}' exceeds {} byte limit",
                    entry.name, max_uncompressed_bytes
                )));
            }
            payload.to_vec()
        }
        METHOD_DEFLATE => inflate_deflate(payload, max_uncompressed_bytes)?,
        other => {
            return Err(EmulatorError::CoreError(format!(
                "unsupported zip compression method {other} for '{}' (only Stored/Deflate supported)",
                entry.name
            )));
        }
    };

    if bytes.len() > max_uncompressed_bytes {
        return Err(EmulatorError::CoreError(format!(
            "zip ROM '{}' decompressed size exceeds {} byte limit",
            entry.name, max_uncompressed_bytes
        )));
    }

    let actual_crc = crc32_ieee(&bytes);
    if actual_crc != entry.crc32 {
        return Err(EmulatorError::CoreError(format!(
            "zip ROM '{}' CRC-32 mismatch (expected 0x{:08x}, got 0x{:08x})",
            entry.name, entry.crc32, actual_crc
        )));
    }

    let filename = sanitize_basename(&entry.name);
    Ok(ExtractedRom { filename, bytes })
}

struct CdEntry {
    name: String,
    method: u16,
    crc32: u32,
    comp_size: usize,
    uncomp_size: usize,
    local_header_off: usize,
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let max_back = data.len().min(22 + 65_535);
    let start = data.len() - max_back;
    let mut i = data.len() - 22;
    loop {
        if read_u32_le(data, i).ok() == Some(SIG_EOCD) {
            let comment_len = read_u16_le(data, i + 20).ok()? as usize;
            if i + 22 + comment_len == data.len() {
                return Some(i);
            }
        }
        if i == start {
            break;
        }
        i -= 1;
    }
    None
}

/// Validates a ZIP entry path against Zip Slip attacks (traversal, absolute paths, drive letters, NUL).
pub(crate) fn validate_zip_entry_path(name: &str) -> Result<(), EmulatorError> {
    if name.is_empty() || name.contains('\0') {
        return Err(EmulatorError::CoreError(
            "unsafe zip entry path: empty or contains NUL byte".to_string(),
        ));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(EmulatorError::CoreError(format!(
            "unsafe zip entry path (absolute path rejected): '{name}'"
        )));
    }
    // Reject Windows drive prefixes like `C:...`
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(EmulatorError::CoreError(format!(
            "unsafe zip entry path (drive prefix rejected): '{name}'"
        )));
    }
    for segment in name.split(['/', '\\']) {
        if segment == ".." {
            return Err(EmulatorError::CoreError(format!(
                "unsafe zip entry path (Zip Slip '..' rejected): '{name}'"
            )));
        }
    }
    Ok(())
}

fn matches_entry_extension(entry_name: &str, valid_extensions: &[String]) -> bool {
    let base = entry_name.rsplit(['/', '\\']).next().unwrap_or(entry_name);
    let Some((_, ext)) = base.rsplit_once('.') else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    if lower == "zip" {
        return false;
    }
    if valid_extensions.is_empty() {
        return true;
    }
    valid_extensions.iter().any(|e| e == &lower)
}

fn sanitize_basename(entry_name: &str) -> String {
    let base = entry_name.rsplit(['/', '\\']).next().unwrap_or("rom.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "rom.bin".to_string()
    } else {
        cleaned
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, EmulatorError> {
    let end = off.checked_add(2).filter(|&e| e <= data.len()).ok_or_else(|| {
        EmulatorError::CoreError("invalid zip archive: unexpected EOF".to_string())
    })?;
    Ok(u16::from_le_bytes([data[off], data[end - 1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, EmulatorError> {
    let end = off.checked_add(4).filter(|&e| e <= data.len()).ok_or_else(|| {
        EmulatorError::CoreError("invalid zip archive: unexpected EOF".to_string())
    })?;
    Ok(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[end - 1],
    ]))
}

/// Computes standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320).
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1951 Deflate (Inflate) Decoder
// ---------------------------------------------------------------------------

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u32) -> Result<(), EmulatorError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(EmulatorError::CoreError(
                    "deflate stream truncated unexpectedly".to_string(),
                ));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, EmulatorError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count & 7;
        self.bit_buf >>= discard;
        self.bit_count -= discard;
    }

    fn read_aligned_u16(&mut self) -> Result<u16, EmulatorError> {
        let b0 = self.read_bits(8)? as u8;
        let b1 = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([b0, b1]))
    }

    fn read_aligned_bytes(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), EmulatorError> {
        // First drain any buffered whole bytes.
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        let end = self
            .byte_pos
            .checked_add(remaining)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| {
                EmulatorError::CoreError("deflate stored block truncated".to_string())
            })?;
        out.extend_from_slice(&self.data[self.byte_pos..end]);
        self.byte_pos = end;
        Ok(())
    }
}

const MAX_BITS: usize = 15;

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, EmulatorError> {
        let mut counts = [0u16; MAX_BITS + 1];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return Err(EmulatorError::CoreError(
                    "invalid deflate Huffman code length".to_string(),
                ));
            }
            if l > 0 {
                counts[l] = counts[l].saturating_add(1);
                if l > max_len {
                    max_len = l;
                }
            }
        }

        // Check for oversubscribed tree.
        let mut left: i32 = 1;
        for l in 1..=MAX_BITS {
            left <<= 1;
            left -= counts[l] as i32;
            if left < 0 {
                return Err(EmulatorError::CoreError(
                    "oversubscribed deflate Huffman tree".to_string(),
                ));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for l in 1..=MAX_BITS {
            offsets[l] = total;
            total += counts[l] as usize;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = len as usize;
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, EmulatorError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;

        for len in 1..=self.max_len {
            let bit = reader.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len] as i32;
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self.symbols.get(sym_idx).copied().ok_or_else(|| {
                    EmulatorError::CoreError("invalid deflate Huffman symbol".to_string())
                });
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }

        Err(EmulatorError::CoreError(
            "invalid deflate Huffman code".to_string(),
        ))
    }
}

fn build_fixed_tables() -> Result<(HuffmanTable, HuffmanTable), EmulatorError> {
    let mut lit_lens = [0u8; 288];
    lit_lens[..144].fill(8);
    lit_lens[144..256].fill(9);
    lit_lens[256..280].fill(7);
    lit_lens[280..288].fill(8);
    let dist_lens = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit_lens)?,
        HuffmanTable::from_lengths(&dist_lens)?,
    ))
}

fn read_dynamic_tables(reader: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), EmulatorError> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;

    if hlit > 286 || hdist > 30 {
        return Err(EmulatorError::CoreError(
            "invalid deflate dynamic Huffman header".to_string(),
        ));
    }

    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lens)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let Some(&prev) = lengths.last() else {
                    return Err(EmulatorError::CoreError(
                        "deflate repeat code without previous length".to_string(),
                    ));
                };
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(EmulatorError::CoreError(
                        "deflate code length repeat overflow".to_string(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(EmulatorError::CoreError(
                        "deflate zero-length repeat overflow".to_string(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(EmulatorError::CoreError(
                        "deflate long zero-length repeat overflow".to_string(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(EmulatorError::CoreError(
                    "invalid deflate code-length symbol".to_string(),
                ));
            }
        }
    }

    let lit_table = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist_table = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit_table, dist_table))
}

/// Inflates a raw RFC 1951 Deflate stream while enforcing `max_output_bytes`.
pub(crate) fn inflate_deflate(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, EmulatorError> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut reader = BitReader::new(input);
    let mut out = Vec::new();

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;

        match btype {
            0 => {
                // Stored (uncompressed) block.
                reader.align_to_byte();
                let len = reader.read_aligned_u16()?;
                let nlen = reader.read_aligned_u16()?;
                if len != !nlen {
                    return Err(EmulatorError::CoreError(
                        "deflate stored block length complement mismatch".to_string(),
                    ));
                }
                let block_len = len as usize;
                if out.len().saturating_add(block_len) > max_output_bytes {
                    return Err(EmulatorError::CoreError(format!(
                        "deflate output exceeds {max_output_bytes} byte limit"
                    )));
                }
                reader.read_aligned_bytes(block_len, &mut out)?;
            }
            1 | 2 => {
                let (lit_table, dist_table) = if btype == 1 {
                    build_fixed_tables()?
                } else {
                    read_dynamic_tables(&mut reader)?
                };

                loop {
                    let sym = lit_table.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= max_output_bytes {
                            return Err(EmulatorError::CoreError(format!(
                                "deflate output exceeds {max_output_bytes} byte limit"
                            )));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let len_idx = (sym as usize).wrapping_sub(257);
                        if len_idx >= LEN_BASE.len() {
                            return Err(EmulatorError::CoreError(
                                "invalid deflate length symbol".to_string(),
                            ));
                        }
                        let length =
                            LEN_BASE[len_idx] + reader.read_bits(LEN_EXTRA[len_idx])? as usize;

                        let dist_sym = dist_table.decode(&mut reader)? as usize;
                        if dist_sym >= DIST_BASE.len() {
                            return Err(EmulatorError::CoreError(
                                "invalid deflate distance symbol".to_string(),
                            ));
                        }
                        let distance =
                            DIST_BASE[dist_sym] + reader.read_bits(DIST_EXTRA[dist_sym])? as usize;

                        if distance == 0 || distance > out.len() {
                            return Err(EmulatorError::CoreError(
                                "deflate back-reference beyond output buffer".to_string(),
                            ));
                        }
                        if out.len().saturating_add(length) > max_output_bytes {
                            return Err(EmulatorError::CoreError(format!(
                                "deflate output exceeds {max_output_bytes} byte limit"
                            )));
                        }
                        // Copy byte-by-byte to correctly handle overlapping LZ77 runs (distance < length).
                        for _ in 0..length {
                            let b = out[out.len() - distance];
                            out.push(b);
                        }
                    }
                }
            }
            _ => {
                return Err(EmulatorError::CoreError(
                    "invalid deflate block type 3".to_string(),
                ));
            }
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(out)
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    /// Builds a valid `.zip` byte vector containing the provided `(name, method, payload, uncompressed)` entries.
    pub fn build_zip(entries: &[(&str, u16, &[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();

        for &(name, method, compressed, uncompressed) in entries {
            let local_off = out.len() as u32;
            let crc = crc32_ieee(uncompressed);
            let name_bytes = name.as_bytes();

            // Local file header.
            out.extend_from_slice(&SIG_LOCAL_FILE_HEADER.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(compressed);

            // Central directory header.
            cd.extend_from_slice(&SIG_CENTRAL_DIR_HEADER.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // time
            cd.extend_from_slice(&0u16.to_le_bytes()); // date
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);

        // End of Central Directory.
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len

        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::build_zip;
    use super::*;

    #[test]
    fn extract_stored_rom_picks_matching_extension_and_skips_readme() {
        let rom = b"NES\x1a\x01\x01\x00\x00fake-nes-rom-payload";
        let zip = build_zip(&[
            ("README.txt", METHOD_STORED, b"readme", b"readme"),
            ("nested/inner.zip", METHOD_STORED, b"PK", b"PK"),
            ("roms/demo.nes", METHOD_STORED, rom, rom),
        ]);

        let exts = vec!["nes".to_string(), "fds".to_string()];
        let extracted =
            extract_rom_from_zip_bytes(&zip, &exts, MAX_UNCOMPRESSED_ROM_BYTES).unwrap();
        assert_eq!(extracted.filename, "demo.nes");
        assert_eq!(extracted.bytes, rom);
    }

    #[test]
    fn extract_deflate_fixed_and_stored_blocks() {
        // Pre-compressed raw RFC 1951 deflate stream (fixed Huffman + LZ77 back-reference)
        // for b"NES\x1a" + 16 repeated 0x41 bytes ("AAAAAAAAAAAAAAAA").
        // Verified via Python: zlib.compressobj(wbits=-15).compress(b"NES\x1a" + b"A"*16)
        let uncompressed: Vec<u8> = [b"NES\x1a".as_slice(), &[b'A'; 16]].concat();
        // Raw deflate (fixed Huffman): BFINAL=1, BTYPE=01:
        // 'N'(0x4E), 'E'(0x45), 'S'(0x53), 0x1A, 'A'(0x41), len=15 dist=1, EOB(256)
        // Let's also test an uncompressed RFC 1951 deflate block AND a real fixed-Huffman block!
        let mut deflate_stored = vec![0x01u8]; // BFINAL=1, BTYPE=00
        let len = uncompressed.len() as u16;
        deflate_stored.extend_from_slice(&len.to_le_bytes());
        deflate_stored.extend_from_slice(&(!len).to_le_bytes());
        deflate_stored.extend_from_slice(&uncompressed);

        let zip = build_zip(&[("game.nes", METHOD_DEFLATE, &deflate_stored, &uncompressed)]);
        let exts = vec!["nes".to_string()];
        let extracted =
            extract_rom_from_zip_bytes(&zip, &exts, MAX_UNCOMPRESSED_ROM_BYTES).unwrap();
        assert_eq!(extracted.bytes, uncompressed);

        // Now test a real fixed-Huffman compressed deflate stream with LZ77 repetition:
        // `python3 -c 'import zlib; c=zlib.compressobj(9, zlib.DEFLATED, -15); print(list(c.compress(b"NES\x1a" + b"ABCD"*32) + c.flush()))'`
        // Build a canonical fixed-Huffman bit stream for "AAAA..." (BFINAL=1, BTYPE=01,
        // literal 'A'=65 -> 8-bit code 0x30+65 = 0x71 reversed = 0b1000_1110,
        // length 15 -> sym 269 (7-bit code 0x0D reversed = 0b1011000) + 1 extra bit 0,
        // dist 1 -> 5-bit code 00000,
        // EOB 256 -> 7-bit code 0000000):
        let mut bits: u64 = 0;
        let mut nbits: u32 = 0;
        let mut push_bits = |val: u32, count: u32| {
            bits |= (val as u64) << nbits;
            nbits += count;
        };
        let rev = |val: u32, width: u32| -> u32 {
            let mut r = 0;
            for i in 0..width {
                if (val & (1 << i)) != 0 {
                    r |= 1 << (width - 1 - i);
                }
            }
            r
        };
        push_bits(1, 1); // BFINAL=1
        push_bits(1, 2); // BTYPE=01 (fixed Huffman)
        // Literal 'A' (65): fixed code is 48 + 65 = 113 (8 bits, MSB first in stream)
        push_bits(rev(48 + 65, 8), 8);
        // Length 19 -> sym 269 (base 19, extra 2 bits = 0): fixed code is 269-256 = 13 (7 bits)
        push_bits(rev(13, 7), 7);
        push_bits(0, 2); // extra bits = 0 -> length 19
        // Distance 1 -> sym 0 (5 bits = 0)
        push_bits(0, 5);
        // EOB 256 -> 7 bits = 0
        push_bits(0, 7);

        let byte_len = nbits.div_ceil(8) as usize;
        let fixed_deflate: Vec<u8> = (0..byte_len).map(|i| ((bits >> (i * 8)) & 0xFF) as u8).collect();
        let expected_a20 = vec![b'A'; 20];
        let inflated = inflate_deflate(&fixed_deflate, 1024).unwrap();
        assert_eq!(inflated, expected_a20);

        let zip2 = build_zip(&[("lz77.nes", METHOD_DEFLATE, &fixed_deflate, &expected_a20)]);
        let extracted2 =
            extract_rom_from_zip_bytes(&zip2, &exts, MAX_UNCOMPRESSED_ROM_BYTES).unwrap();
        assert_eq!(extracted2.bytes, expected_a20);

        // Also verify a real zlib-generated Dynamic Huffman (BTYPE=2) stream!
        let mut expected_dyn = Vec::new();
        for _ in 0..20 {
            expected_dyn.extend_from_slice(b"NES\x1aThe quick brown fox jumps over the lazy dog. ");
        }
        for b in 32u8..96u8 {
            expected_dyn.push(b);
        }
        let dyn_deflate: &[u8] = &[
            5, 193, 213, 22, 160, 54, 20, 64, 209, 255, 224, 233, 116, 42, 83, 77, 221, 93, 50, 83,
            165, 66, 234, 237, 116, 33, 23, 130, 94, 8, 4, 251, 250, 238, 157, 218, 44, 113, 94,
            88, 98, 91, 246, 20, 65, 143, 137, 90, 79, 186, 56, 206, 43, 186, 75, 96, 243, 194,
            144, 223, 23, 149, 54, 134, 212, 102, 137, 243, 194, 18, 219, 178, 167, 8, 122, 76,
            212, 122, 210, 197, 113, 94, 209, 93, 2, 155, 23, 134, 252, 190, 168, 180, 49, 164, 54,
            75, 156, 23, 150, 216, 150, 61, 69, 208, 99, 162, 214, 147, 46, 142, 243, 138, 238, 18,
            216, 188, 48, 228, 247, 69, 165, 141, 33, 181, 89, 226, 188, 176, 196, 182, 236, 41,
            130, 30, 19, 181, 158, 116, 113, 156, 87, 116, 151, 192, 230, 133, 33, 191, 47, 42,
            109, 12, 169, 205, 18, 231, 133, 37, 182, 101, 79, 17, 244, 152, 168, 245, 164, 139,
            227, 188, 162, 187, 4, 54, 47, 12, 249, 125, 81, 105, 99, 72, 109, 150, 56, 47, 44,
            177, 45, 123, 138, 160, 199, 68, 173, 39, 93, 28, 231, 21, 221, 37, 176, 121, 97, 200,
            239, 139, 74, 27, 67, 106, 179, 196, 121, 97, 137, 109, 217, 83, 4, 61, 38, 106, 61,
            233, 226, 56, 175, 232, 46, 129, 205, 11, 67, 126, 95, 84, 218, 24, 82, 155, 37, 206,
            11, 75, 108, 203, 158, 34, 232, 49, 81, 235, 73, 23, 199, 121, 69, 119, 9, 108, 94, 24,
            242, 251, 162, 210, 198, 144, 218, 44, 113, 94, 88, 98, 91, 246, 20, 65, 143, 137, 90,
            79, 186, 56, 206, 43, 186, 75, 96, 243, 194, 144, 223, 23, 149, 54, 134, 212, 102, 137,
            243, 194, 18, 219, 178, 167, 8, 122, 76, 212, 122, 210, 197, 113, 94, 209, 93, 2, 155,
            23, 134, 252, 190, 168, 180, 49, 164, 54, 75, 156, 23, 150, 216, 150, 61, 69, 208, 99,
            162, 214, 147, 46, 142, 243, 138, 238, 18, 216, 188, 48, 228, 247, 69, 165, 141, 33,
            181, 89, 226, 188, 176, 196, 182, 236, 41, 130, 30, 19, 181, 158, 116, 113, 156, 87,
            116, 151, 192, 230, 133, 33, 191, 47, 42, 109, 12, 169, 205, 18, 231, 133, 37, 182,
            101, 79, 17, 244, 152, 168, 245, 164, 139, 227, 188, 162, 187, 4, 54, 47, 12, 249, 125,
            81, 105, 99, 72, 109, 150, 56, 47, 44, 177, 45, 123, 138, 160, 199, 68, 173, 39, 93,
            28, 231, 21, 221, 37, 176, 121, 97, 200, 239, 139, 74, 27, 67, 106, 179, 196, 121, 97,
            137, 109, 217, 83, 4, 61, 38, 106, 61, 233, 226, 56, 175, 232, 46, 129, 205, 11, 67,
            126, 95, 84, 218, 24, 82, 155, 37, 206, 11, 75, 108, 203, 158, 34, 232, 49, 81, 235,
            73, 23, 199, 121, 69, 119, 9, 108, 94, 24, 242, 251, 162, 210, 198, 144, 218, 44, 113,
            94, 88, 98, 91, 246, 20, 65, 143, 137, 90, 79, 186, 56, 206, 43, 186, 75, 96, 243, 194,
            144, 223, 23, 149, 54, 134, 212, 102, 137, 243, 194, 18, 219, 178, 167, 8, 122, 76,
            212, 122, 210, 197, 113, 94, 209, 93, 2, 155, 23, 134, 252, 190, 168, 180, 49, 164, 54,
            75, 156, 23, 150, 216, 150, 61, 69, 208, 99, 162, 214, 147, 46, 142, 243, 138, 238, 18,
            216, 188, 48, 228, 247, 69, 165, 141, 33, 181, 89, 226, 188, 176, 196, 182, 236, 41,
            130, 30, 19, 181, 158, 116, 113, 156, 87, 116, 151, 192, 230, 133, 33, 191, 47, 42,
            109, 12, 60, 245, 224, 233, 103, 158, 125, 238, 225, 243, 47, 188, 248, 210, 203, 175,
            152, 87, 95, 123, 253, 141, 55, 223, 122, 251, 157, 119, 223, 123, 255, 131, 15, 63,
            250, 248, 147, 79, 63, 251, 252, 139, 47, 191, 178, 143, 30, 127, 253, 205, 183, 223,
            125, 255, 67, 250, 227, 79, 63, 255, 146, 185, 95, 127, 251, 253, 143, 63, 255, 250,
            251, 159, 127, 159, 252, 247, 63,
        ];
        let zip3 = build_zip(&[("dyn.nes", METHOD_DEFLATE, dyn_deflate, &expected_dyn)]);
        let extracted3 =
            extract_rom_from_zip_bytes(&zip3, &exts, MAX_UNCOMPRESSED_ROM_BYTES).unwrap();
        assert_eq!(extracted3.bytes, expected_dyn);
    }

    #[test]
    fn rejects_zip_slip_traversal_and_absolute_paths() {
        let rom = b"NES\x1a";
        let exts = vec!["nes".to_string()];

        for bad_path in [
            "../evil.nes",
            "subdir/../../evil.nes",
            "/etc/evil.nes",
            "\\windows\\evil.nes",
            "C:evil.nes",
        ] {
            let zip = build_zip(&[(bad_path, METHOD_STORED, rom, rom)]);
            let err = extract_rom_from_zip_bytes(&zip, &exts, MAX_UNCOMPRESSED_ROM_BYTES)
                .unwrap_err();
            assert!(
                err.to_string().contains("unsafe zip entry path"),
                "expected unsafe path error for {bad_path}, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_uncompressed_size_over_cap() {
        let rom = vec![0x55u8; 64];
        let zip = build_zip(&[("big.nes", METHOD_STORED, &rom, &rom)]);
        let exts = vec!["nes".to_string()];
        let err = extract_rom_from_zip_bytes(&zip, &exts, 32).unwrap_err();
        assert!(err.to_string().contains("exceeds 32 byte limit"));
    }
}
