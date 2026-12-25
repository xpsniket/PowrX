//! Small, dependency-light helpers used across the engine.

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Shannon entropy in bits per byte (0.0 – 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h.clamp(0.0, 8.0)
}

/// Entropy of the highest-entropy non-overlapping `block_size` block.
pub fn peak_block_entropy(data: &[u8], block_size: usize) -> (f64, usize) {
    if data.is_empty() {
        return (0.0, 0);
    }
    let step = block_size.max(1);
    let mut best = (0.0f64, 0usize);
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + step).min(data.len());
        let block = &data[offset..end];
        // Tiny trailing blocks are noisy; ignore blocks shorter than 256 bytes
        // unless the whole file is smaller than that.
        if block.len() >= 256 || offset == 0 {
            let h = shannon_entropy(block);
            if h > best.0 {
                best = (h, offset);
            }
        }
        offset += step;
    }
    (best.0, best.1)
}

pub fn le16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

pub fn le32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn le64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub fn be16(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

pub fn be32(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn be64(data: &[u8], off: usize) -> Option<u64> {
    data.get(off..off + 8)
        .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Hex + ASCII window around `[offset, offset + length)`.
/// Returns `(hex_dump, ascii_dump, window_start)`.
pub fn byte_window(
    data: &[u8],
    offset: usize,
    length: usize,
) -> Option<(String, String, usize)> {
    if data.is_empty() {
        return None;
    }
    let start = offset.saturating_sub(16);
    let end = offset
        .saturating_add(length.max(1))
        .saturating_add(16)
        .min(data.len());
    let end = end.min(start.saturating_add(64));
    let slice = data.get(start..end)?;
    let mut hex = String::new();
    let mut ascii = String::new();
    for (row, chunk) in slice.chunks(16).enumerate() {
        if row > 0 {
            hex.push('\n');
            ascii.push('\n');
        }
        hex.push_str(&format!("{:04x}  ", start + row * 16));
        for i in 0..16 {
            if let Some(&b) = chunk.get(i) {
                hex.push_str(&format!("{b:02x} "));
                ascii.push(if (0x20..=0x7e).contains(&b) { b as char } else { '.' });
            } else {
                hex.push_str("   ");
            }
        }
        hex.push(' ');
        ascii.push_str(" |");
    }
    Some((hex.trim_end().to_string(), ascii, start))
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

/// Lower-cased extension without the dot, if any. Dotfiles such as `.gitignore`
/// are treated as having no extension.
pub fn extension_of(file_name: &str) -> Option<String> {
    let base = file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file_name)
        .trim();
    let idx = base.rfind('.')?;
    if idx == 0 || idx + 1 >= base.len() {
        return None;
    }
    let ext = base[idx + 1..].to_ascii_lowercase();
    if ext.is_empty() || ext.len() > 16 {
        return None;
    }
    Some(ext)
}

pub fn base_name(file_name: &str) -> String {
    file_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file_name)
        .to_string()
}

/// Last path component, normalised for display.
pub fn sanitize_display_name(file_name: &str, max_chars: usize) -> String {
    let base = base_name(file_name);
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_chars(cleaned.trim(), max_chars)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut value = n as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Format a Unix timestamp (seconds) as `YYYY-MM-DD HH:MM UTC`.
pub fn format_unix_utc(secs: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(secs) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute()
        ),
        Err(_) => "unknown".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn extensions() {
        assert_eq!(extension_of("Invoice.PDF"), Some("pdf".into()));
        assert_eq!(extension_of(".gitignore"), None);
        assert_eq!(extension_of("archive.tar.gz"), Some("gz".into()));
        assert_eq!(extension_of("noext"), None);
        assert_eq!(extension_of("C:\\Users\\a.b\\file"), None);
    }

    #[test]
    fn entropy_bounds() {
        assert!((shannon_entropy(&[0u8; 1024]) - 0.0).abs() < 1e-9);
        let all: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
        assert!(shannon_entropy(&all) <= 8.0);
    }

    #[test]
    fn byte_window_is_bounded() {
        let data: Vec<u8> = (0..=255).collect();
        let (hex, ascii, start) = byte_window(&data, 100, 8).unwrap();
        assert_eq!(start, 84);
        assert!(hex.lines().count() <= 4);
        assert_eq!(hex.lines().count(), ascii.lines().count());
    }
}
