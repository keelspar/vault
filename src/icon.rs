// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! The window icon, drawn in code instead of shipped as a file.
//!
//! It is the same sail as the terminal banner: a triangle over a hull. Drawing
//! it here rather than embedding a PNG keeps the crate free of an image decoder
//! and of binary blobs, and it lets the pixels be tested on any machine — the
//! window itself needs 275 crates and a desktop, this does not.

/// Edge length of the icon in pixels. A multiple of four, as egui asks.
pub const SIZE: u32 = 32;

/// Sail cloth.
const SAIL: [u8; 4] = [94, 200, 229, 255];
/// Hull, a shade darker.
const HULL: [u8; 4] = [58, 130, 155, 255];

/// RGBA pixels, row by row, transparent where the sail is not.
pub fn rgba() -> Vec<u8> {
    let mut px = vec![0u8; (SIZE * SIZE * 4) as usize];
    let put = |px: &mut Vec<u8>, x: u32, y: u32, c: [u8; 4]| {
        let i = ((y * SIZE + x) * 4) as usize;
        px[i..i + 4].copy_from_slice(&c);
    };

    let mid = SIZE / 2;
    // Sail: a triangle whose width grows with the distance from the masthead.
    for y in 4..=22u32 {
        let half = (y - 3) * 5 / 10; // 0 at the top, ~9 at the deck
        for x in mid.saturating_sub(half)..=(mid + half).min(SIZE - 1) {
            put(&mut px, x, y, SAIL);
        }
    }
    // Mast: one column through the sail, so the triangle reads as a sail.
    for y in 3..=24u32 {
        put(&mut px, mid, y, HULL);
    }
    // Hull: two rows under the sail, wider than it.
    for y in 24..=26u32 {
        for x in 6..=SIZE - 7 {
            put(&mut px, x, y, HULL);
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_icon_has_the_shape_egui_expects() {
        let px = rgba();
        assert_eq!(px.len(), (SIZE * SIZE * 4) as usize);
        assert_eq!(SIZE % 4, 0, "egui wants a multiple of four");
    }

    #[test]
    fn pixels_are_either_opaque_or_clear() {
        let px = rgba();
        for (i, chunk) in px.chunks(4).enumerate() {
            assert!(
                matches!(chunk[3], 0 | 255),
                "pixel {i} has alpha {} — no anti-aliasing means no grey edges",
                chunk[3]
            );
        }
    }

    #[test]
    fn the_corners_are_empty_and_the_middle_is_not() {
        let px = rgba();
        let at = |x: u32, y: u32| px[((y * SIZE + x) * 4 + 3) as usize];
        for (x, y) in [(0, 0), (SIZE - 1, 0), (0, SIZE - 1), (SIZE - 1, SIZE - 1)] {
            assert_eq!(at(x, y), 0, "corner ({x}, {y}) is not transparent");
        }
        assert_eq!(at(SIZE / 2, SIZE / 2), 255, "nothing drawn in the middle");
        assert_eq!(at(SIZE / 2, 25), 255, "the hull is missing");
    }

    #[test]
    fn drawing_is_deterministic() {
        assert_eq!(rgba(), rgba());
    }
}

/// The icon as a PNG file, for packaging: window managers and `.desktop` entries
/// want a picture, not a buffer of pixels.
///
/// The encoder is thirty lines because it has to be: a deflate compressor would
/// be a dependency for one file, so the image is stored uncompressed — a legal
/// zlib stream of stored blocks that every decoder accepts.
pub fn png() -> Vec<u8> {
    let rgba = rgba();
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&SIZE.to_be_bytes());
    ihdr.extend_from_slice(&SIZE.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit, RGBA, no interlace
    chunk(&mut out, b"IHDR", &ihdr);

    // Raw scanlines: a filter byte (0 = none) then the pixels.
    let mut raw = Vec::with_capacity((SIZE * (SIZE * 4 + 1)) as usize);
    for y in 0..SIZE {
        raw.push(0);
        let start = (y * SIZE * 4) as usize;
        raw.extend_from_slice(&rgba[start..start + (SIZE * 4) as usize]);
    }

    // zlib header, then stored deflate blocks (max 65535 bytes each).
    let mut z = vec![0x78, 0x01];
    let mut rest = &raw[..];
    loop {
        let take = rest.len().min(65_535);
        let last = take == rest.len();
        z.push(if last { 1 } else { 0 });
        z.extend_from_slice(&(take as u16).to_le_bytes());
        z.extend_from_slice(&(!(take as u16)).to_le_bytes());
        z.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        if last {
            break;
        }
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut body = Vec::with_capacity(4 + data.len());
    body.extend_from_slice(kind);
    body.extend_from_slice(data);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32fast::hash(&body).to_be_bytes());
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod png_tests {
    use super::*;

    fn chunks(png: &[u8]) -> Vec<(String, usize)> {
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n", "PNG signature");
        let mut at = 8;
        let mut out = Vec::new();
        while at + 12 <= png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let kind = String::from_utf8_lossy(&png[at + 4..at + 8]).to_string();
            let body = &png[at + 4..at + 8 + len];
            let crc = u32::from_be_bytes(png[at + 8 + len..at + 12 + len].try_into().unwrap());
            assert_eq!(crc, crc32fast::hash(body), "CRC of the {kind} chunk");
            out.push((kind, len));
            at += 12 + len;
        }
        assert_eq!(at, png.len(), "chunks must fill the file exactly");
        out
    }

    #[test]
    fn the_png_is_well_formed() {
        let png = png();
        let parts = chunks(&png);
        let kinds: Vec<&str> = parts.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(kinds, ["IHDR", "IDAT", "IEND"]);
        assert_eq!(parts[0].1, 13, "IHDR is 13 bytes");
    }

    #[test]
    fn the_header_describes_an_rgba_image_of_the_right_size() {
        let png = png();
        let w = u32::from_be_bytes(png[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(png[20..24].try_into().unwrap());
        assert_eq!((w, h), (SIZE, SIZE));
        assert_eq!(png[24], 8, "8 bits per channel");
        assert_eq!(png[25], 6, "colour type 6 is RGBA");
    }

    #[test]
    fn the_deflate_stream_holds_the_filtered_pixels() {
        let png = png();
        // IDAT follows the 8-byte signature + 25-byte IHDR chunk.
        let idat_len = u32::from_be_bytes(png[33..37].try_into().unwrap()) as usize;
        let z = &png[41..41 + idat_len];
        assert_eq!(&z[..2], &[0x78, 0x01], "zlib header");
        let (mut at, mut raw) = (2, Vec::new());
        loop {
            let header = z[at];
            let len = u16::from_le_bytes(z[at + 1..at + 3].try_into().unwrap()) as usize;
            let nlen = u16::from_le_bytes(z[at + 3..at + 5].try_into().unwrap());
            assert_eq!(
                nlen,
                !(len as u16),
                "stored block lengths must be complements"
            );
            raw.extend_from_slice(&z[at + 5..at + 5 + len]);
            at += 5 + len;
            if header & 1 == 1 {
                break;
            }
        }
        let want = (SIZE * (SIZE * 4 + 1)) as usize;
        assert_eq!(
            raw.len(),
            want,
            "one filter byte plus four per pixel, per row"
        );
        assert!(raw.iter().step_by(SIZE as usize * 4 + 1).all(|&f| f == 0));
    }

    #[test]
    fn the_adler_checksum_is_right() {
        assert_eq!(adler32(b"abc"), 0x024d0127);
        assert_eq!(adler32(b""), 1);
    }
}
