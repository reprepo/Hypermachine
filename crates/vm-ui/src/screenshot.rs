//! Minimal zero-dependency PNG encoder for saving guest framebuffer screenshots.

use std::path::Path;

/// Encodes row-major `0x00RRGGBB` pixels as a valid 24-bit RGB PNG file.
///
/// Uses standard zlib uncompressed DEFLATE blocks so no external compression crate is needed.
pub fn encode_png_0rgb(width: u32, height: u32, pixels: &[u32]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let expected = w.saturating_mul(h);
    if w == 0 || h == 0 || pixels.len() < expected {
        return Vec::new();
    }

    // Build raw PNG image data: each scanline starts with filter byte 0 followed by RGB triples.
    let row_bytes = 1 + w * 3;
    let raw_len = row_bytes * h;
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0u8); // Filter type 0 (None)
        let row = &pixels[y * w..(y + 1) * w];
        for &px in row {
            raw.push(((px >> 16) & 0xFF) as u8);
            raw.push(((px >> 8) & 0xFF) as u8);
            raw.push((px & 0xFF) as u8);
        }
    }

    // Wrap raw scanlines in a valid zlib stream using uncompressed DEFLATE stored blocks.
    let zlib_stream = build_stored_zlib(&raw);

    let mut out = Vec::with_capacity(64 + zlib_stream.len());
    out.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    // IHDR chunk
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // Bit depth
    ihdr[9] = 2; // Color type: Truecolor (RGB)
    ihdr[10] = 0; // Compression method: deflate
    ihdr[11] = 0; // Filter method: adaptive
    ihdr[12] = 0; // Interlace: none
    write_png_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT chunk
    write_png_chunk(&mut out, b"IDAT", &zlib_stream);

    // IEND chunk
    write_png_chunk(&mut out, b"IEND", &[]);

    out
}

/// Saves a `0x00RRGGBB` pixel buffer to `path` as a PNG file, creating parent directories if needed.
pub fn save_png_0rgb(path: &Path, width: u32, height: u32, pixels: &[u32]) -> std::io::Result<()> {
    let bytes = encode_png_0rgb(width, height, pixels);
    if bytes.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot encode empty framebuffer as PNG",
        ));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_two(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn build_stored_zlib(data: &[u8]) -> Vec<u8> {
    const MAX_BLOCK: usize = 65_535;
    let num_blocks = data.len().div_ceil(MAX_BLOCK).max(1);
    let mut out = Vec::with_capacity(2 + data.len() + num_blocks * 5 + 4);
    // Zlib header: CMF=0x78 (deflate, 32K window), FLG=0x01 (no dict, fastest, FCHECK valid: 0x7801 % 31 == 0)
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0;
    loop {
        let remaining = data.len().saturating_sub(offset);
        let chunk_len = remaining.min(MAX_BLOCK);
        let is_final = offset + chunk_len >= data.len();
        out.push(if is_final { 0x01 } else { 0x00 }); // BFINAL + BTYPE=00 (stored)
        let len16 = chunk_len as u16;
        let nlen16 = !len16;
        out.extend_from_slice(&len16.to_le_bytes());
        out.extend_from_slice(&nlen16.to_le_bytes());
        out.extend_from_slice(&data[offset..offset + chunk_len]);
        offset += chunk_len;
        if is_final {
            break;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + byte as u32) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn crc32_two(a: &[u8], b: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= byte as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_png_structure() {
        let pixels = vec![0x00FF_0000, 0x0000_FF00, 0x0000_00FF, 0x00FF_FFFF];
        let png = encode_png_0rgb(2, 2, &pixels);
        assert_eq!(&png[0..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        // Verify width=2, height=2 in IHDR
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 2);
        // Must end with IEND chunk
        let end = &png[png.len() - 12..];
        assert_eq!(&end[0..4], &[0, 0, 0, 0]);
        assert_eq!(&end[4..8], b"IEND");
        assert_eq!(&end[8..12], &[0xAE, 0x42, 0x60, 0x82]);
    }
}
