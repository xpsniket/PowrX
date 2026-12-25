//! Content-view inspection: rule passes, embedded-executable search, native
//! executable structure, archive/PDF/GZIP expansion, OOXML details and the
//! bounded UTF-16 / Base64 decoding pipeline.

use std::io::{Cursor, Read};
use std::sync::LazyLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use regex::bytes::Regex;
use zip::ZipArchive;

use super::{
    containers, detect, evidence_at, evidence_empty, pe, text_rules, Analyzer, ViewCtx,
    BASE64_RUN_RE, MAX_BASE64_LAYERS, MAX_BASE64_RUNS_PER_VIEW, MAX_BASE64_RUN_BYTES,
    MAX_DECODED_LAYER_BYTES, MAX_DEPTH, MAX_ENCODE_DEPTH, MAX_GZIP_BYTES, MAX_PDF_STREAMS,
    MAX_PDF_STREAM_BYTES, MAX_PDF_TOTAL_BYTES, MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES,
    MAX_ZIP_TOTAL_BYTES,
};
use super::types::*;
use super::util::*;

static MACRO_AUTOEXEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(autoopen|auto_open|workbook_open|document_open|autoexec|autoexecmacro|autoclose|auto_close|workbook_beforeclose|workbook_activate|workbook_beforeclose|worksheet_activate|document_close|document_new|autoexit|auto_new)\b")
        .expect("macro autoexec regex")
});

static MACRO_API_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(wscript\.shell|createobject|getobject|powershell|pwsh|cmd\.exe|wmic|urlmon|urldownloadtofile|xmlhttp|winhttprequest|adodb\.stream|scripting\.filesystemobject|vba\.shell|kernel32|virtualalloc|createremotethread|writeprocessmemory|frombase64string|downloadstring|mshta|regwrite|shell\.application|shellexecute|winmgmts|execquery|win32_process|shell)\b")
        .expect("macro API regex")
});

impl Analyzer<'_> {
    /// Inspect one byte view that has already been registered as a layer (or is
    /// the raw file). Runs structural checks for native executables at offset
    /// zero, the pattern rules, the embedded-executable search and bounded
    /// encoding decoders.
    pub(super) fn scan_view(&mut self, data: &[u8], label: &str, ctx: ViewCtx) {
        if data.is_empty() {
            return;
        }
        if detect::looks_like_pe_at(data, 0) {
            self.analyze_pe_view(data, label);
        } else if detect::looks_like_elf_at(data, 0) {
            self.analyze_elf_view(data, label);
        }

        self.scan_text_rules(data, label, ctx.pdf, ctx.ooxml);

        if ctx.scan_embedded && !self.seen.contains("EMBEDDED_EXECUTABLE") {
            self.scan_embedded_exec(data, label);
        }

        if ctx.allow_encodings && ctx.depth < MAX_ENCODE_DEPTH {
            self.decode_utf16_layers(data, label, ctx);
            self.decode_base64_layers(data, label, ctx);
        }
    }

    /// Run the compiled regex rule sets over one view, emitting the first
    /// occurrence of each rule with a bounded hex/ASCII evidence window.
    fn scan_text_rules(&mut self, data: &[u8], label: &str, pdf: bool, ooxml: bool) {
        let hits = text_rules::scan(data, pdf, ooxml);
        for hit in hits {
            if self.seen.contains(hit.rule_id) {
                continue;
            }
            let excerpt = match_excerpt(data, hit.offset, hit.len);
            let detail = format!(
                "Pattern matched at byte offset 0x{:x} in {label} ({} occurrence{} in this view); matched text: `{excerpt}`.",
                hit.offset,
                hit.occurrences,
                if hit.occurrences == 1 { "" } else { "s" }
            );
            let ev = evidence_at(data, label, hit.offset, hit.len);
            self.emit(hit.rule_id, detail, ev);
        }
    }

    // -----------------------------------------------------------------------
    // Embedded executables
    // -----------------------------------------------------------------------

    fn scan_embedded_exec(&mut self, data: &[u8], label: &str) {
        let Some((offset, kind)) = find_embedded_exec(data, true) else {
            return;
        };
        let detail = if offset == 0 {
            format!(
                "This view begins with a structurally valid {kind} header, but it is non-executable or decoded data rather than a native file."
            )
        } else {
            format!(
                "Structurally valid {kind} header found at byte offset 0x{offset:x} inside {label}."
            )
        };
        let ev = evidence_at(data, label, offset, 64);
        self.emit("EMBEDDED_EXECUTABLE", detail, ev);
    }

    // -----------------------------------------------------------------------
    // PE / ELF structural findings
    // -----------------------------------------------------------------------

    pub(super) fn analyze_pe_view(&mut self, data: &[u8], label: &str) {
        let Some(analysis) = pe::analyze_pe(data, 0) else {
            return;
        };
        for caveat in &analysis.caveats {
            self.add_caveat(format!("{label}: {caveat}"));
        }

        if !analysis.rwx_sections.is_empty() {
            let names = analysis.rwx_sections.join(", ");
            self.emit(
                "PE_RWX_SECTION",
                format!(
                    "Section(s) marked writable and executable (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE): {names}."
                ),
                evidence_empty(label),
            );
        }

        if let Some((name, entropy, offset)) = &analysis.peak_exec_entropy {
            self.emit(
                "PE_PACKED_SECTION",
                format!(
                    "Executable section \"{name}\" has Shannon entropy {entropy:.2} bits/byte (threshold 7.0) at raw offset 0x{offset:x}."
                ),
                evidence_at(data, label, *offset, 64),
            );
        }

        if !analysis.packer_sections.is_empty() {
            self.emit(
                "PE_PACKER_SECTION_NAMES",
                format!(
                    "Section names associated with packers or protectors: {}.",
                    analysis.packer_sections.join(", ")
                ),
                evidence_empty(label),
            );
        }

        if let Some(overlay) = &analysis.overlay {
            if !overlay.embedded_pes.is_empty() {
                let first = overlay.embedded_pes[0];
                self.emit(
                    "PE_EMBEDDED_IN_OVERLAY",
                    format!(
                        "{} structurally valid PE header{} inside overlay data ({} total overlay bytes, entropy {:.2} bits/byte); first at offset 0x{first:x}.",
                        overlay.embedded_pes.len(),
                        if overlay.embedded_pes.len() == 1 { "" } else { "s" },
                        human_bytes(overlay.total_size),
                        overlay.entropy
                    ),
                    evidence_at(data, label, first, 64),
                );
            }
            if overlay.total_size > 0 {
                let cert_note = if overlay.certificate_present {
                    " (Authenticode certificate table excluded)"
                } else {
                    ""
                };
                self.emit(
                    "PE_OVERLAY_DATA",
                    format!(
                        "{} appended outside the PE sections{cert_note}; overlay entropy {:.2} bits/byte.",
                        human_bytes(overlay.total_size),
                        overlay.entropy
                    ),
                    evidence_empty(label),
                );
            }
        }

        if analysis.imports_complete
            && analysis.import_count == 0
            && analysis.peak_exec_entropy.is_some()
        {
            self.emit(
                "PE_NO_IMPORTS_HIGH_ENTROPY",
                "The import directory resolves no functions while an executable section has entropy of at least 7.0 bits/byte; APIs may be resolved dynamically.".to_string(),
                evidence_empty(label),
            );
        }

        for cluster in &analysis.clusters {
            self.emit(cluster.rule_id, cluster.detail.clone(), evidence_empty(label));
        }
    }

    pub(super) fn analyze_elf_view(&mut self, data: &[u8], label: &str) {
        let Some(analysis) = pe::analyze_elf(data, 0) else {
            return;
        };
        if !analysis.rwx_segments.is_empty() {
            let indices = analysis
                .rwx_segments
                .iter()
                .map(|i| format!("#{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            self.emit(
                "ELF_RWX_SEGMENT",
                format!(
                    "ELF program header segment(s) {indices} carry both PF_W (writable) and PF_X (executable) flags."
                ),
                evidence_empty(label),
            );
        }
    }

    // -----------------------------------------------------------------------
    // VBA project heuristics
    // -----------------------------------------------------------------------

    /// Inspect a `vbaProject.bin` for auto-execution entry points and high-risk
    /// API strings. OLE-wrapped VBA source is often compressed, so this scans
    /// printable ASCII strings and UTF-16 text; absence of a match here is not
    /// proof that a macro is harmless.
    pub(super) fn scan_vba_project(&mut self, data: &[u8], layer_label: &str) {
        let mut views: Vec<(&'static str, Vec<u8>)> = Vec::new();
        let ascii = extract_printable_strings(data, 4, 4 * 1024 * 1024);
        if !ascii.is_empty() {
            views.push(("ASCII strings", ascii));
        }
        if let Some(decoded) = decode_utf16_text(data, true) {
            views.push(("UTF-16LE text", decoded.bytes));
        }
        let evidence_layer = format!("{layer_label} › extracted text");

        for (view_name, text) in &views {
            if !self.seen.contains("OOXML_MACRO_AUTOEXEC") {
                let (names, first) = collect_matches(&MACRO_AUTOEXEC_RE, text, 6);
                if let (Some((offset, len)), false) = (first, names.is_empty()) {
                    self.emit(
                        "OOXML_MACRO_AUTOEXEC",
                        format!(
                            "VBA project in {layer_label} exposes auto-execution entry point(s) in its {view_name}: {}.",
                            names.join(", ")
                        ),
                        evidence_at(text, &evidence_layer, offset, len),
                    );
                }
            }
            if !self.seen.contains("OOXML_MACRO_SUSPICIOUS_API") {
                let (names, first) = collect_matches(&MACRO_API_RE, text, 8);
                if let (Some((offset, len)), false) = (first, names.is_empty()) {
                    self.emit(
                        "OOXML_MACRO_SUSPICIOUS_API",
                        format!(
                            "VBA project in {layer_label} references high-risk API or command strings in its {view_name}: {}.",
                            names.join(", ")
                        ),
                        evidence_at(text, &evidence_layer, offset, len),
                    );
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // OOXML relationships
    // -----------------------------------------------------------------------

    pub(super) fn handle_relationships(&mut self, xml: &[u8], layer: &str) {
        for rel in containers::parse_relationships(xml) {
            let target = rel.target.trim();
            if target.is_empty() {
                continue;
            }
            let short_target = truncate_chars(target, 140);
            let type_name = rel.rel_type.rsplit('/').next().unwrap_or("").to_string();
            let lower_target = target.to_ascii_lowercase();

            let is_dde = lower_target.contains("dde:")
                || lower_target.contains("ddeauto")
                || rel.rel_type.to_ascii_lowercase().contains("dde");
            if is_dde {
                self.emit(
                    "OOXML_DDE",
                    format!(
                        "Relationship{} in {layer} references a DDE target: {short_target}.",
                        if type_name.is_empty() {
                            String::new()
                        } else {
                            format!(" of type \"{type_name}\"")
                        }
                    ),
                    evidence_empty(layer),
                );
                continue;
            }

            let remote_scheme = lower_target.starts_with("http://")
                || lower_target.starts_with("https://")
                || lower_target.starts_with("ftp://")
                || lower_target.starts_with("file://")
                || lower_target.starts_with("//")
                || lower_target.starts_with("\\\\")
                || lower_target.starts_with("ms-msdt:")
                || lower_target.starts_with("mhtml:")
                || lower_target.starts_with("ms-word:")
                || lower_target.starts_with("ms-excel:");
            let external = rel.is_external() || remote_scheme;
            if !external {
                continue;
            }

            let high_risk = matches!(
                type_name.as_str(),
                "attachedTemplate"
                    | "oleObject"
                    | "subDocument"
                    | "frame"
                    | "aFChunk"
                    | "package"
                    | "externalLink"
                    | "externalLinkPath"
                    | "control"
            );
            let mode_note = if rel.is_external() {
                " with TargetMode=\"External\""
            } else {
                ""
            };
            if high_risk {
                self.emit(
                    "OOXML_REMOTE_RELATION",
                    format!(
                        "Relationship of type \"{type_name}\" in {layer}{mode_note} points to external target {short_target}."
                    ),
                    evidence_empty(layer),
                );
            } else {
                self.emit(
                    "OOXML_EXTERNAL_LINK",
                    format!(
                        "Relationship of type \"{}\" in {layer}{mode_note} points to external target {short_target}.",
                        if type_name.is_empty() { "unknown" } else { &type_name }
                    ),
                    evidence_empty(layer),
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

/// Printable, length-bounded excerpt of a matched region for rule details.
fn match_excerpt(data: &[u8], offset: usize, len: usize) -> String {
    const MAX_EXCERPT: usize = 96;
    let Some(slice) = data.get(offset..offset.saturating_add(len).min(data.len())) else {
        return String::new();
    };
    let mut out = String::new();
    for &b in slice.iter().take(MAX_EXCERPT + 1) {
        if out.len() >= MAX_EXCERPT {
            out.push('.');
            break;
        }
        out.push(match b {
            0x20..=0x7e => b as char,
            b'\n' | b'\r' | b'\t' => ' ',
            _ => '.',
        });
    }
    out
}

/// Locate the first structurally plausible native executable header inside a
/// view. `MZ` scanning is candidate-capped so hostile noise cannot make this
/// quadratic.
fn find_embedded_exec(data: &[u8], include_offset_zero: bool) -> Option<(usize, &'static str)> {
    const MAX_CANDIDATES: usize = 512;

    let mut search = 0usize;
    let mut candidates = 0usize;
    while search + 2 <= data.len() && candidates < MAX_CANDIDATES {
        let Some(rel) = memchr::memmem::find(&data[search..], b"MZ") else {
            break;
        };
        let pos = search + rel;
        if pos > 0 || include_offset_zero {
            if detect::looks_like_pe_at(data, pos) {
                return Some((pos, "PE"));
            }
        }
        candidates += 1;
        search = pos + 2;
    }

    let mut search = 0usize;
    let mut candidates = 0usize;
    while search + 4 <= data.len() && candidates < MAX_CANDIDATES {
        let Some(rel) = memchr::memmem::find(&data[search..], b"\x7fELF") else {
            break;
        };
        let pos = search + rel;
        if pos > 0 || include_offset_zero {
            if detect::looks_like_elf_at(data, pos) {
                return Some((pos, "ELF"));
            }
        }
        candidates += 1;
        search = pos + 4;
    }

    const MACHO_MAGICS: [&[u8]; 6] = [
        &[0xfe, 0xed, 0xfa, 0xce],
        &[0xce, 0xfa, 0xed, 0xfe],
        &[0xfe, 0xed, 0xfa, 0xcf],
        &[0xcf, 0xfa, 0xed, 0xfe],
        &[0xca, 0xfe, 0xba, 0xbe],
        &[0xbe, 0xba, 0xfe, 0xca],
    ];
    let mut macho_candidates = 0usize;
    for magic in MACHO_MAGICS {
        let mut search = 0usize;
        while search + 4 <= data.len() && macho_candidates < MAX_CANDIDATES {
            let Some(rel) = memchr::memmem::find(&data[search..], magic) else {
                break;
            };
            let pos = search + rel;
            if (pos > 0 || include_offset_zero) && detect::looks_like_macho_at(data, pos) {
                return Some((pos, "Mach-O"));
            }
            macho_candidates += 1;
            search = pos + 4;
            let _ = &mut macho_candidates;
        }
    }
    None
}

/// Extract printable ASCII runs of at least `min_run` bytes, separated by
/// newlines so regex word boundaries do not fuse unrelated strings.
fn extract_printable_strings(data: &[u8], min_run: usize, max_out: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut run_start: Option<usize> = None;
    let flush = |out: &mut Vec<u8>, start: usize, end: usize| {
        if end - start >= min_run && out.len() + (end - start) + 1 <= max_out {
            out.extend_from_slice(&data[start..end]);
            out.push(b'\n');
        }
    };
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) || b == b'\t' {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(start) = run_start.take() {
            flush(&mut out, start, i);
            if out.len() >= max_out {
                break;
            }
        }
    }
    if let Some(start) = run_start {
        flush(&mut out, start, data.len());
    }
    out
}

/// Collect distinct lower-cased matches of `re` (up to `cap`) plus the first
/// match offset and length.
fn collect_matches(re: &Regex, bytes: &[u8], cap: usize) -> (Vec<String>, Option<(usize, usize)>) {
    let mut names: Vec<String> = Vec::new();
    let mut first: Option<(usize, usize)> = None;
    for m in re.find_iter(bytes) {
        if first.is_none() {
            first = Some((m.start(), (m.end() - m.start()).max(1)));
        }
        let s = String::from_utf8_lossy(m.as_bytes()).to_ascii_lowercase();
        if !names.contains(&s) {
            names.push(s);
            if names.len() >= cap {
                break;
            }
        }
    }
    (names, first)
}

/// Decode UTF-16 ASCII-range text to a byte view. `little == true` selects
/// UTF-16LE, otherwise UTF-16BE. Returns None unless the NUL pattern is strong
/// enough (or a BOM is present) to avoid turning arbitrary binary into noise.
struct Utf16Decoded {
    bytes: Vec<u8>,
    truncated: bool,
}

fn decode_utf16_text(data: &[u8], little: bool) -> Option<Utf16Decoded> {
    if data.len() < 16 {
        return None;
    }
    let bom = if little {
        data.starts_with(&[0xff, 0xfe])
    } else {
        data.starts_with(&[0xfe, 0xff])
    };
    let body = if bom { &data[2..] } else { data };
    let pairs = body.len() / 2;
    if pairs < 4 {
        return None;
    }

    let sample_pairs = pairs.min(4096);
    let mut good = 0usize;
    for i in 0..sample_pairs {
        let first = body[i * 2];
        let second = body[i * 2 + 1];
        let (ascii, ch) = if little {
            (second == 0, first)
        } else {
            (first == 0, second)
        };
        if ascii && (ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0c || (0x20..=0x7e).contains(&ch)) {
            good += 1;
        }
    }
    if bom {
        if good == 0 {
            return None;
        }
    } else if good * 10 < sample_pairs * 6 || good < 8 {
        return None;
    }

    let limit = pairs.min(MAX_DECODED_LAYER_BYTES);
    let mut out = Vec::with_capacity(limit);
    for i in 0..limit {
        let first = body[i * 2];
        let second = body[i * 2 + 1];
        let (ascii, ch) = if little {
            (second == 0, first)
        } else {
            (first == 0, second)
        };
        if ascii {
            if ch == b'\t' || ch == b'\n' || ch == b'\r' || ch == 0x0c || (0x20..=0x7e).contains(&ch) {
                out.push(ch);
            } else {
                out.push(b' ');
            }
        } else {
            out.push(b'?');
        }
    }
    Some(Utf16Decoded {
        bytes: out,
        truncated: pairs > limit,
    })
}

// The remaining view logic (archives, PDF, GZIP, Base64 decoding) lives in
// `views_more.rs` to keep each file reviewable.
include!("views_more.rs");
