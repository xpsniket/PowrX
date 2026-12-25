//! Bounded extraction helpers for PDF streams, GZIP members and OOXML
//! relationship parts. Everything here treats input as hostile and caps output.

use flate2::read::{GzDecoder, ZlibDecoder};
use std::io::Read;

#[derive(Debug, Clone)]
pub struct ExtractedStream {
    pub index: usize,
    /// Offset of the compressed bytes in the PDF view.
    pub offset: usize,
    pub data: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PdfExtract {
    pub streams: Vec<ExtractedStream>,
    /// FlateDecode streams seen, including those skipped or failed.
    pub flate_seen: usize,
    /// Streams that could not be decoded or exceeded limits.
    pub skipped: usize,
    /// Streams whose decoded bytes were cut at the per-stream cap.
    pub truncated: usize,
}

fn looks_like_flate_filter(dict: &[u8]) -> bool {
    // Accept /FlateDecode and the /Fl abbreviation. Dicts with other filters
    // (e.g. DCTDecode for JPEG images) are left alone so we do not waste work
    // or produce garbage.
    if memchr::memmem::find(dict, b"/FlateDecode").is_some() {
        return true;
    }
    let mut pos = 0usize;
    while let Some(rel) = memchr::memmem::find(&dict[pos..], b"/Fl") {
        let at = pos + rel;
        let next = dict.get(at + 3).copied();
        if matches!(next, None | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'>') | Some(b'/') | Some(b']')) {
            return true;
        }
        pos = at + 3;
        if pos >= dict.len() {
            break;
        }
    }
    false
}

/// Locate `stream ... endstream` pairs, zlib-inflate FlateDecode streams and
/// return at most `max_streams` decoded views (each at most `max_per_stream`,
/// total at most `max_total`).
pub fn extract_pdf_flate_streams(
    bytes: &[u8],
    max_streams: usize,
    max_per_stream: usize,
    max_total: usize,
) -> PdfExtract {
    let mut result = PdfExtract::default();
    let mut pos = 0usize;
    let mut total = 0usize;

    while pos < bytes.len() {
        let Some(rel) = memchr::memmem::find(&bytes[pos..], b"stream") else {
            break;
        };
        let kw = pos + rel;
        // Not the keyword inside "endstream".
        if kw >= 3 && &bytes[kw - 3..kw] == b"end" {
            pos = kw + 6;
            continue;
        }
        let after = kw + 6;
        // PDF requires an EOL immediately after the stream keyword.
        let Some(&first) = bytes.get(after) else {
            break;
        };
        let data_start = if first == b'\r' {
            if bytes.get(after + 1) == Some(&b'\n') {
                after + 2
            } else {
                after + 1
            }
        } else if first == b'\n' {
            after + 1
        } else {
            pos = after;
            continue;
        };
        let Some(end_rel) = memchr::memmem::find(&bytes[data_start..], b"endstream") else {
            break;
        };
        let mut data_end = data_start + end_rel;
        while data_end > data_start && matches!(bytes[data_end - 1], b'\r' | b'\n') {
            data_end -= 1;
        }
        let dict_start = kw.saturating_sub(2048);
        let dict = &bytes[dict_start..kw];
        if looks_like_flate_filter(dict) {
            result.flate_seen += 1;
            if result.streams.len() >= max_streams || total >= max_total {
                result.skipped += 1;
            } else {
                let cap = max_per_stream.min(max_total - total);
                let compressed = &bytes[data_start..data_end];
                let mut decoded = Vec::new();
                let mut decoder = ZlibDecoder::new(compressed).take(cap as u64 + 1);
                match decoder.read_to_end(&mut decoded) {
                    Ok(n) if n > 0 => {
                        let truncated = decoded.len() > cap;
                        if truncated {
                            decoded.truncate(cap);
                            result.truncated += 1;
                        }
                        total += decoded.len();
                        result.streams.push(ExtractedStream {
                            index: result.flate_seen,
                            offset: data_start,
                            data: decoded,
                            truncated,
                        });
                    }
                    _ => {
                        result.skipped += 1;
                    }
                }
            }
        }
        pos = data_end.max(data_start + end_rel + 9).min(bytes.len());
    }
    result
}

/// Inflate a GZIP member with a hard output cap. Returns `(bytes, truncated)`.
pub fn gunzip_limited(bytes: &[u8], limit: usize) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let mut decoder = GzDecoder::new(bytes).take(limit as u64 + 1);
    decoder
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip decompression failed: {e}"))?;
    if out.is_empty() {
        return Err("gzip member decoded to zero bytes".to_string());
    }
    let truncated = out.len() > limit;
    if truncated {
        out.truncate(limit);
    }
    Ok((out, truncated))
}

// ---------------------------------------------------------------------------
// OOXML relationships
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Relationship {
    pub rel_type: String,
    pub target: String,
    pub target_mode: Option<String>,
}

impl Relationship {
    pub fn is_external(&self) -> bool {
        self.target_mode
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("External"))
            .unwrap_or(false)
    }
}

/// Extract the value of an XML attribute from a single tag, tolerating either
/// quote style and whitespace around `=`.
fn attr_value(tag: &[u8], name: &str) -> Option<String> {
    let lower_tag = tag.to_ascii_lowercase();
    let lower_name = name.to_ascii_lowercase();
    let needle = lower_name.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = memchr::memmem::find(&lower_tag[search..], needle) {
        let pos = search + rel;
        let before_ok = pos == 0
            || matches!(lower_tag[pos - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'/');
        let mut j = pos + needle.len();
        while j < lower_tag.len() && lower_tag[j].is_ascii_whitespace() {
            j += 1;
        }
        if before_ok && lower_tag.get(j) == Some(&b'=') {
            j += 1;
            while j < lower_tag.len() && lower_tag[j].is_ascii_whitespace() {
                j += 1;
            }
            if let Some(&quote) = lower_tag.get(j) {
                if quote == b'"' || quote == b'\'' {
                    let start = j + 1;
                    if let Some(end_rel) = tag[start..].iter().position(|&c| c == quote) {
                        let raw = &tag[start..start + end_rel];
                        return Some(String::from_utf8_lossy(raw).into_owned());
                    }
                }
            }
        }
        search = pos + 1;
        if search >= lower_tag.len() {
            break;
        }
    }
    None
}

/// Parse `<Relationship ...>` elements from a `.rels` part.
pub fn parse_relationships(xml: &[u8]) -> Vec<Relationship> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < 2048 {
        let Some(rel) = memchr::memmem::find(&xml[pos..], b"<Relationship") else {
            break;
        };
        let start = pos + rel;
        let Some(close_rel) = xml[start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let end = start + close_rel + 1;
        let tag = &xml[start..end];
        if let Some(target) = attr_value(tag, "Target") {
            out.push(Relationship {
                rel_type: attr_value(tag, "Type").unwrap_or_default(),
                target,
                target_mode: attr_value(tag, "TargetMode"),
            });
        }
        pos = end;
        if pos >= xml.len() {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn extracts_flate_streams_from_pdf_bytes() {
        let payload = b"app.launchURL('http://example.test/a'); %u0c0c%u0c0c";
        let compressed = deflate(payload);
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Length 10 /Filter /FlateDecode >>\nstream\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let ex = extract_pdf_flate_streams(&pdf, 16, 1024 * 1024, 4 * 1024 * 1024);
        assert_eq!(ex.streams.len(), 1);
        assert_eq!(ex.streams[0].data, payload);
        assert_eq!(ex.skipped, 0);
    }

    #[test]
    fn respects_stream_caps() {
        let compressed = deflate(&vec![b'A'; 100_000]);
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"<< /Filter /FlateDecode >>\nstream\r\n");
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\r\nendstream");
        let ex = extract_pdf_flate_streams(&pdf, 4, 1024, 4096);
        assert_eq!(ex.streams.len(), 1);
        assert_eq!(ex.streams[0].data.len(), 1024);
        assert!(ex.streams[0].truncated);
        assert_eq!(ex.truncated, 1);
    }

    #[test]
    fn parses_relationships_with_either_quote_style() {
        let xml = br#"<Relationships xmlns="x">
            <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://evil.test/t.dotm" TargetMode="External"/>
            <Relationship Id='rId2' Type='http://x/hyperlink' Target='https://example.test' TargetMode='External'/>
            <Relationship Id="rId3" Type="http://x/image" Target="media/image1.png"/>
        </Relationships>"#;
        let rels = parse_relationships(xml);
        assert_eq!(rels.len(), 3);
        assert!(rels[0].is_external());
        assert!(rels[0].rel_type.ends_with("/attachedTemplate"));
        assert_eq!(rels[1].target, "https://example.test");
        assert!(!rels[2].is_external());
    }
}
