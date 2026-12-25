//! PowrX analysis engine.
//!
//! The engine is deliberately a pure function over bytes: no network access,
//! no shell, no execution of the sample. It streams every raw byte through
//! hashing, coverage statistics and rule scanning, then inspects bounded
//! derived views (UTF-16 text, Base64 runs, archive members, PDF streams and
//! GZIP payloads) while tracking exactly what was covered and what was not.
//!
//! Scoring is additive and explainable: every finding's weight is visible in
//! [`rules::RULES`], duplicate rule IDs only count once, and the total is
//! capped at 100. See [`SUSPICIOUS_THRESHOLD`] and [`MALICIOUS_THRESHOLD`].

pub mod containers;
pub mod detect;
pub mod pe;
pub mod rules;
pub mod text_rules;
pub mod types;
pub mod util;

mod views;

use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Instant;

use regex::bytes::Regex;

use types::*;
use util::*;

/// SHA-256 of the canonical 68-byte EICAR antivirus test string. Only the
/// digest is stored so PowrX's own binary does not embed the test string.
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Additive score at which a file is reported as Suspicious.
pub const SUSPICIOUS_THRESHOLD: u16 = 28;
/// Additive score at which a file is reported as Malicious.
pub const MALICIOUS_THRESHOLD: u16 = 65;

const MAX_LAYERS: usize = 64;
const MAX_DERIVED_BYTES: u64 = 96 * 1024 * 1024;
const MAX_DEPTH: u8 = 2;
const MAX_ENCODE_DEPTH: u8 = 2;
const MAX_ZIP_ENTRIES: usize = 256;
const MAX_ZIP_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZIP_TOTAL_BYTES: u64 = 48 * 1024 * 1024;
const MAX_PDF_STREAMS: usize = 48;
const MAX_PDF_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_PDF_TOTAL_BYTES: usize = 24 * 1024 * 1024;
const MAX_GZIP_BYTES: usize = 16 * 1024 * 1024;
const MAX_BASE64_RUNS_PER_VIEW: usize = 16;
const MAX_BASE64_LAYERS: usize = 24;
const MAX_BASE64_RUN_BYTES: usize = 10 * 1024 * 1024;
const MAX_DECODED_LAYER_BYTES: usize = 8 * 1024 * 1024;
const BLOCK_SIZE: usize = 4096;

static BASE64_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{64,}={0,2}").expect("base64 run regex"));

/// Analyze one sample with no progress reporting.
pub fn analyze(
    file_name: &str,
    bytes: &[u8],
    intel: &[HashEntry],
    modified_unix: Option<i64>,
) -> ScanReport {
    analyze_with_progress(file_name, bytes, intel, modified_unix, &mut |_, _| {})
}

/// Analyze one sample. `progress` receives a rough percentage (0–100) and a
/// short human-readable phase label. The report itself is deterministic; only
/// `scan_ms` varies between runs.
pub fn analyze_with_progress(
    file_name: &str,
    bytes: &[u8],
    intel: &[HashEntry],
    modified_unix: Option<i64>,
    progress: &mut dyn FnMut(u8, &str),
) -> ScanReport {
    let started = Instant::now();
    let mut analyzer = Analyzer::new(file_name, intel);
    analyzer.run(bytes, modified_unix, progress);
    progress(94, "Scoring findings and building report");
    analyzer.finish(started)
}

/// Flags passed down while inspecting a particular byte view.
#[derive(Debug, Clone, Copy)]
pub(super) struct ViewCtx {
    /// Run the PDF-scoped pattern rules on this view.
    pub pdf: bool,
    /// Run the OOXML-scoped pattern rules on this view.
    pub ooxml: bool,
    /// Extract UTF-16 and Base64 derived layers from this view.
    pub allow_encodings: bool,
    /// Search this view for embedded native executable headers.
    pub scan_embedded: bool,
    /// Nesting depth for container and encoding recursion.
    pub depth: u8,
}

pub(super) struct Analyzer<'a> {
    pub file_name: &'a str,
    pub intel: &'a [HashEntry],

    pub findings: Vec<Finding>,
    /// Rule IDs already emitted. A rule contributes at most once to the score
    /// and report, no matter how many times its logic matches.
    pub seen: HashSet<&'static str>,
    pub layers: Vec<LayerReport>,
    pub caveats: Vec<String>,
    pub notes: Vec<String>,

    pub derived_bytes: u64,
    pub derived_budget_hit: bool,
    pub base64_layers: usize,

    pub sha256: String,
    pub modified_unix: Option<i64>,
    pub type_info: Option<TypeInfo>,
    pub kind: FileKind,
    pub size_bytes: u64,
    pub raw_scanned: u64,

    pub raw_ones: u64,
    pub raw_zeros: u64,
    pub raw_entropy: f64,
    pub raw_peak_entropy: f64,
    pub raw_peak_offset: u64,
    pub raw_printable_percent: f64,
    pub raw_zero_percent: f64,

    pub eicar_hit: bool,
    pub local_malicious_hit: bool,
    pub trusted_hit: bool,
    pub trusted_label: Option<String>,
    pub hash_match: Option<HashMatchInfo>,
}

impl<'a> Analyzer<'a> {
    fn new(file_name: &'a str, intel: &'a [HashEntry]) -> Self {
        Self {
            file_name,
            intel,
            findings: Vec::new(),
            seen: HashSet::new(),
            layers: Vec::new(),
            caveats: Vec::new(),
            notes: Vec::new(),
            derived_bytes: 0,
            derived_budget_hit: false,
            base64_layers: 0,
            sha256: String::new(),
            modified_unix: None,
            type_info: None,
            kind: FileKind::Unknown,
            size_bytes: 0,
            raw_scanned: 0,
            raw_ones: 0,
            raw_zeros: 0,
            raw_entropy: 0.0,
            raw_peak_entropy: 0.0,
            raw_peak_offset: 0,
            raw_printable_percent: 0.0,
            raw_zero_percent: 0.0,
            eicar_hit: false,
            local_malicious_hit: false,
            trusted_hit: false,
            trusted_label: None,
            hash_match: None,
        }
    }

    fn run(
        &mut self,
        bytes: &[u8],
        modified_unix: Option<i64>,
        progress: &mut dyn FnMut(u8, &str),
    ) {
        self.modified_unix = modified_unix;
        self.size_bytes = bytes.len() as u64;
        let cap = MAX_SAMPLE_BYTES as usize;
        let capped = bytes.len() > cap;
        let raw = &bytes[..bytes.len().min(cap)];
        self.raw_scanned = raw.len() as u64;
        if capped {
            self.caveats.push(format!(
                "The file is {}; the fixed sample limit is {}, so only the first {} were read, scanned and hashed.",
                human_bytes(bytes.len() as u64),
                human_bytes(MAX_SAMPLE_BYTES),
                human_bytes(MAX_SAMPLE_BYTES)
            ));
        }

        progress(4, "Hashing and measuring every raw byte");
        self.sha256 = sha256_hex(raw);

        // Raw coverage metrics: every raw byte is read once here.
        let mut ones = 0u64;
        let mut zeros = 0u64;
        let mut printable = 0u64;
        for &b in raw {
            ones += b.count_ones() as u64;
            if b == 0 {
                zeros += 1;
            }
            if matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r' | 0x0c) {
                printable += 1;
            }
        }
        self.raw_ones = ones;
        self.raw_zeros = zeros;
        let len = raw.len() as f64;
        self.raw_printable_percent = if raw.is_empty() { 0.0 } else { printable as f64 / len * 100.0 };
        self.raw_zero_percent = if raw.is_empty() { 0.0 } else { zeros as f64 / len * 100.0 };
        self.raw_entropy = shannon_entropy(raw);
        let (peak, peak_offset) = peak_block_entropy(raw, BLOCK_SIZE);
        self.raw_peak_entropy = peak;
        self.raw_peak_offset = peak_offset as u64;

        let type_info = detect::detect(raw, self.file_name);
        self.kind = type_info.kind;
        self.type_info = Some(type_info.clone());

        self.layers.push(LayerReport {
            name: "Raw bytes".to_string(),
            kind: format!("raw:{}", self.kind.key()),
            bytes: raw.len() as u64,
            depth: 0,
            status: if capped { LayerStatus::Partial } else { LayerStatus::Scanned },
            note: if capped {
                Some(format!("Read limit {}; the rest of the file was not inspected.", human_bytes(MAX_SAMPLE_BYTES)))
            } else {
                None
            },
        });

        self.check_hashes();
        self.check_filename(&type_info);

        progress(12, "Scanning raw bytes for patterns and embedded executables");
        let raw_ctx = ViewCtx {
            pdf: self.kind == FileKind::Pdf,
            ooxml: self.kind.is_ooxml(),
            allow_encodings: matches!(
                self.kind,
                FileKind::Text
                    | FileKind::Script
                    | FileKind::Rtf
                    | FileKind::Pdf
                    | FileKind::OoxmlWord
                    | FileKind::OoxmlExcel
                    | FileKind::OoxmlPowerpoint
                    | FileKind::Ole2
                    | FileKind::Lnk
                    | FileKind::Unknown
            ) && !raw.is_empty(),
            scan_embedded: !matches!(
                self.kind,
                FileKind::Pe
                    | FileKind::Elf
                    | FileKind::MachO
                    | FileKind::Zip
                    | FileKind::OoxmlWord
                    | FileKind::OoxmlExcel
                    | FileKind::OoxmlPowerpoint
                    | FileKind::Gzip
            ),
            depth: 0,
        };
        self.scan_view(raw, "Raw bytes", raw_ctx);

        progress(32, "Inspecting file family structure and containers");
        match self.kind {
            FileKind::Pdf => self.inspect_pdf(raw, "PDF", 0),
            FileKind::Zip | FileKind::OoxmlWord | FileKind::OoxmlExcel | FileKind::OoxmlPowerpoint => {
                let ooxml_pkg = self.kind.is_ooxml();
                let prefix = if ooxml_pkg { "OOXML" } else { "ZIP" };
                self.inspect_zip(raw, prefix, 0, ooxml_pkg);
            }
            FileKind::Gzip => self.inspect_gzip(raw, "GZIP", 0),
            _ => {}
        }

        progress(86, "Checking coverage limits and caveats");
        if self.derived_budget_hit {
            self.caveats.push(format!(
                "The derived-content budget ({} bytes of decoded, extracted or decompressed views) was reached; some derived data was not inspected.",
                human_bytes(MAX_DERIVED_BYTES)
            ));
        }
        if self.layers.len() >= MAX_LAYERS {
            self.caveats.push(format!(
                "The report reached its limit of {MAX_LAYERS} inspected views; additional decoded or extracted views were not inspected."
            ));
        }
    }

    // -----------------------------------------------------------------------
    // Hash intelligence
    // -----------------------------------------------------------------------

    fn check_hashes(&mut self) {
        let ev = evidence_empty("Raw bytes");
        if self.sha256 == EICAR_SHA256 {
            self.eicar_hit = true;
            self.emit(
                "HASH_EICAR",
                "SHA-256 equals the canonical digest of the EICAR antivirus test string.".to_string(),
                ev.clone(),
            );
        }

        for entry in self.intel {
            if !entry.sha256.eq_ignore_ascii_case(&self.sha256) {
                continue;
            }
            match entry.disposition {
                HashDisposition::Malicious => {
                    let label = if entry.label.trim().is_empty() {
                        "unnamed entry".to_string()
                    } else {
                        truncate_chars(entry.label.trim(), 120)
                    };
                    let source = if entry.source.trim().is_empty() {
                        "unknown source".to_string()
                    } else {
                        truncate_chars(entry.source.trim(), 80)
                    };
                    self.local_malicious_hit = true;
                    self.emit(
                        "HASH_LOCAL_MALICIOUS",
                        format!("SHA-256 matches local blocklist entry \"{label}\" (source: {source})."),
                        ev.clone(),
                    );
                    if self.hash_match.is_none() {
                        self.hash_match = Some(HashMatchInfo {
                            sha256: self.sha256.clone(),
                            disposition: HashDisposition::Malicious,
                            label,
                            source,
                            layer: "Raw bytes".to_string(),
                        });
                    }
                }
                HashDisposition::Trusted => {
                    let label = if entry.label.trim().is_empty() {
                        "unnamed entry".to_string()
                    } else {
                        truncate_chars(entry.label.trim(), 120)
                    };
                    let source = if entry.source.trim().is_empty() {
                        "unknown source".to_string()
                    } else {
                        truncate_chars(entry.source.trim(), 80)
                    };
                    self.trusted_hit = true;
                    if self.trusted_label.is_none() {
                        self.trusted_label = Some(format!("{label} ({source})"));
                    }
                    self.emit(
                        "HASH_LOCAL_TRUSTED",
                        format!("SHA-256 matches local trust-list entry \"{label}\" (source: {source})."),
                        ev.clone(),
                    );
                    if self.hash_match.is_none() {
                        self.hash_match = Some(HashMatchInfo {
                            sha256: self.sha256.clone(),
                            disposition: HashDisposition::Trusted,
                            label,
                            source,
                            layer: "Raw bytes".to_string(),
                        });
                    }
                }
            }
        }

        if self.trusted_hit && (self.eicar_hit || self.local_malicious_hit) {
            self.caveats.push(
                "The file's SHA-256 matched both a trust-list entry and a malicious signature; the malicious match takes precedence and the trust override was not applied."
                    .to_string(),
            );
        }
    }

    fn check_filename(&mut self, info: &TypeInfo) {
        if let Some(mismatch) = &info.mismatch {
            if mismatch.executable {
                self.emit(
                    "TYPE_MISMATCH_EXEC",
                    format!(
                        "The name claims {} but the bytes begin with {}.",
                        mismatch.claimed, mismatch.actual
                    ),
                    evidence_empty("Filename"),
                );
            } else {
                self.emit(
                    "TYPE_MISMATCH_OTHER",
                    format!(
                        "The .{} extension claims {} but the content looks like {}.",
                        mismatch.extension, mismatch.claimed, mismatch.actual
                    ),
                    evidence_empty("Filename"),
                );
            }
        }
        if let Some(d) = detect::deceptive_double_extension(self.file_name) {
            let base = base_name(self.file_name);
            self.emit(
                "DOUBLE_EXTENSION",
                format!(
                    "\"{}\" ends with .{} after .{}; the final extension .{} is the one Windows associates with the file.",
                    truncate_chars(&base, 120),
                    d.final_ext,
                    d.disguise,
                    d.final_ext
                ),
                evidence_empty("Filename"),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Shared finding / layer helpers
    // -----------------------------------------------------------------------

    /// Record a finding once per rule ID. Later hits of the same rule are
    /// ignored, keeping the first (closest to raw bytes) evidence.
    pub(super) fn emit(&mut self, rule_id: &'static str, detail: String, evidence: Evidence) -> bool {
        let def = rules::get(rule_id);
        if !self.seen.insert(def.id) {
            return false;
        }
        self.findings.push(Finding {
            rule_id: def.id.to_string(),
            title: def.title.to_string(),
            severity: def.severity,
            category: def.category,
            weight: def.weight,
            engine: def.engine.to_string(),
            description: def.description.to_string(),
            detail,
            technique: if def.reference.is_empty() {
                format!("{} analysis", def.engine)
            } else {
                def.reference.to_string()
            },
            evidence,
        });
        true
    }

    pub(super) fn add_caveat(&mut self, text: String) {
        if !self.caveats.contains(&text) {
            self.caveats.push(text);
        }
    }

    /// Register a derived layer and charge its bytes against the global
    /// derived-content budget. Returns false when the layer budget is spent.
    pub(super) fn derive_layer(
        &mut self,
        name: &str,
        kind: &str,
        bytes: u64,
        depth: u8,
        status: LayerStatus,
        note: Option<String>,
    ) -> bool {
        if self.layers.len() >= MAX_LAYERS {
            self.derived_budget_hit = true;
            return false;
        }
        let charge = if status == LayerStatus::Skipped { 0 } else { bytes };
        if self.derived_bytes.saturating_add(charge) > MAX_DERIVED_BYTES {
            self.derived_budget_hit = true;
            return false;
        }
        self.derived_bytes += charge;
        self.layers.push(LayerReport {
            name: name.to_string(),
            kind: kind.to_string(),
            bytes: if status == LayerStatus::Skipped { 0 } else { bytes },
            depth,
            status,
            note,
        });
        true
    }

    /// Register a layer that was intentionally not inspected, so the coverage
    /// list shows the gap instead of hiding it.
    pub(super) fn skip_layer(&mut self, name: &str, kind: &str, depth: u8, note: String) {
        if self.layers.len() < MAX_LAYERS {
            self.layers.push(LayerReport {
                name: name.to_string(),
                kind: kind.to_string(),
                bytes: 0,
                depth,
                status: LayerStatus::Skipped,
                note: Some(note),
            });
        }
    }

    // -----------------------------------------------------------------------
    // Final scoring and report
    // -----------------------------------------------------------------------

    fn finish(mut self, started: Instant) -> ScanReport {
        self.findings.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| b.weight.cmp(&a.weight))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let malicious_hash_hit = self.eicar_hit || self.local_malicious_hit;
        let trusted_override = self.trusted_hit && !malicious_hash_hit;

        let raw_total = self.size_bytes;
        let raw_scanned = self.raw_scanned;
        let raw_coverage_percent = if raw_total == 0 {
            100.0
        } else {
            (raw_scanned as f64 / raw_total as f64 * 100.0).clamp(0.0, 100.0)
        };
        let ones_percent = if raw_scanned == 0 {
            0.0
        } else {
            self.raw_ones as f64 / (raw_scanned as f64 * 8.0) * 100.0
        };
        let total_view_bytes = raw_scanned.saturating_add(self.derived_bytes);

        let raw_weight_sum: u16 = self.findings.iter().map(|f| f.weight as u16).sum();
        let score: u8 = raw_weight_sum.min(100) as u8;
        let verdict = if trusted_override {
            Verdict::Clean
        } else if malicious_hash_hit || raw_weight_sum >= MALICIOUS_THRESHOLD {
            Verdict::Malicious
        } else if raw_weight_sum >= SUSPICIOUS_THRESHOLD {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        };

        let reported_score = if trusted_override { 0 } else { score };
        let top_titles = |n: usize| -> String {
            self.findings
                .iter()
                .filter(|f| f.weight > 0)
                .take(n)
                .map(|f| f.title.clone())
                .collect::<Vec<_>>()
                .join("; ")
        };

        let summary = if trusted_override {
            let label = self.trusted_label.clone().unwrap_or_else(|| "local trust list".to_string());
            format!(
                "Trusted: SHA-256 matches {label}. The trust-list override suppresses heuristic scoring; {} raw-byte and derived views were still scanned and {malicious_or_not}.",
                self.layers.len(),
                malicious_or_not = "no malicious hash signature matched"
            )
        } else {
            match verdict {
                Verdict::Malicious if self.eicar_hit => {
                    "Malicious (test file): this is the EICAR antivirus test string. EICAR is harmless and exists only to verify that scanning works."
                        .to_string()
                }
                Verdict::Malicious if self.local_malicious_hit => {
                    let label = self
                        .hash_match
                        .as_ref()
                        .map(|m| format!("{} ({})", m.label, m.source))
                        .unwrap_or_else(|| "a local blocklist entry".to_string());
                    format!("Malicious: SHA-256 matches {label}. The exact bytes are listed as malicious.")
                }
                Verdict::Malicious => format!(
                    "Malicious: score {score}/100 from {} finding{}. Leading evidence: {}.",
                    self.findings.len(),
                    if self.findings.len() == 1 { "" } else { "s" },
                    top_titles(3)
                ),
                Verdict::Suspicious => format!(
                    "Suspicious: score {score}/100 is at or above the suspicious threshold ({SUSPICIOUS_THRESHOLD}) but below the malicious threshold ({MALICIOUS_THRESHOLD}). Leading evidence: {}.",
                    top_titles(3)
                ),
                Verdict::Clean if score > 0 => format!(
                    "Clean: low-confidence observations total {score}/100, below the suspicious threshold of {SUSPICIOUS_THRESHOLD}. Leading observation: {}.",
                    top_titles(2)
                ),
                Verdict::Clean => format!(
                    "Clean: no detection rule matched across {:.1}% of raw bytes and {} inspected view{}.",
                    raw_coverage_percent,
                    self.layers.len(),
                    if self.layers.len() == 1 { "" } else { "s" }
                ),
            }
        };

        let mut notes = self.notes.clone();
        notes.push(format!(
            "SHA-256 {} was checked against the built-in EICAR signature and {} supplied hash-intelligence entr{}.",
            self.sha256,
            self.intel.len(),
            if self.intel.len() == 1 { "y" } else { "ies" }
        ));
        notes.push(format!(
            "Inspected {} view{} totaling {}: {} raw byte{} plus {} derived byte{} from decoded, decompressed or extracted content.",
            self.layers.len(),
            if self.layers.len() == 1 { "" } else { "s" },
            human_bytes(total_view_bytes),
            human_bytes(raw_scanned),
            if raw_scanned == 1 { "" } else { "s" },
            human_bytes(self.derived_bytes),
            if self.derived_bytes == 1 { "" } else { "s" }
        ));
        if !self.caveats.is_empty() {
            notes.push(format!(
                "{} coverage caveat{} recorded; a Clean verdict does not cover bytes or views that could not be inspected.",
                self.caveats.len(),
                if self.caveats.len() == 1 { "" } else { "s" }
            ));
        }
        notes.push(
            "Static analysis only: the sample was never executed, and no network, registry or process activity was generated."
                .to_string(),
        );

        let type_info = self.type_info.take().unwrap_or_else(|| detect::detect(&[], self.file_name));
        let coverage = Coverage {
            raw_bytes_total: raw_total,
            raw_bytes_scanned: raw_scanned,
            raw_bits_total: raw_total.saturating_mul(8),
            raw_bits_scanned: raw_scanned.saturating_mul(8),
            raw_coverage_percent,
            layers: std::mem::take(&mut self.layers),
            derived_bytes: self.derived_bytes,
            total_view_bytes,
            ones: self.raw_ones,
            zeros: self.raw_zeros,
            ones_percent,
            entropy: self.raw_entropy,
            max_block_entropy: self.raw_peak_entropy,
            max_block_offset: self.raw_peak_offset,
            block_size: BLOCK_SIZE as u32,
            printable_percent: self.raw_printable_percent,
            zero_percent: self.raw_zero_percent,
            caveats: std::mem::take(&mut self.caveats),
        };

        ScanReport {
            schema_version: REPORT_SCHEMA_VERSION,
            engine_version: ENGINE_VERSION.to_string(),
            file_name: sanitize_display_name(self.file_name, 180),
            size_bytes: self.size_bytes,
            modified_unix: self.modified_unix,
            sha256: self.sha256,
            type_info,
            verdict,
            score: reported_score,
            summary,
            findings: std::mem::take(&mut self.findings),
            coverage,
            trusted_override,
            hash_match: self.hash_match.take(),
            notes,
            scan_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }
}

pub(super) fn evidence_empty(layer: &str) -> Evidence {
    Evidence {
        layer: layer.to_string(),
        offset: None,
        length: None,
        hex: None,
        ascii: None,
    }
}

/// Evidence pointing at `[offset, offset + length)` inside `data`.
pub(super) fn evidence_at(data: &[u8], layer: &str, offset: usize, length: usize) -> Evidence {
    let len = length.max(1);
    match byte_window(data, offset, len) {
        Some((hex, ascii, _start)) => Evidence {
            layer: layer.to_string(),
            offset: Some(offset as u64),
            length: Some(len as u64),
            hex: Some(hex),
            ascii: Some(ascii),
        },
        None => Evidence {
            layer: layer.to_string(),
            offset: Some(offset as u64),
            length: Some(len as u64),
            hex: None,
            ascii: None,
        },
    }
}
