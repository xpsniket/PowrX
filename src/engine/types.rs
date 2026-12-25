//! Serialisable data model shared by the analyzer worker and the UI.

use serde::{Deserialize, Serialize};

/// Hard ceiling for a single sample. The host refuses larger files before staging
/// and the worker enforces the same ceiling independently.
pub const MAX_SAMPLE_BYTES: u64 = 1024 * 1024 * 1024;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 5,
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    TestSignature,
    HashIntel,
    FileIdentity,
    Archive,
    Executable,
    Script,
    Document,
    DefenseEvasion,
    Persistence,
    Ransomware,
    Impact,
    Credential,
    Miner,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::TestSignature => "Test signature",
            Category::HashIntel => "Hash intelligence",
            Category::FileIdentity => "File identity",
            Category::Archive => "Archive",
            Category::Executable => "Executable behaviour",
            Category::Script => "Script & command",
            Category::Document => "Document",
            Category::DefenseEvasion => "Defense evasion",
            Category::Persistence => "Persistence",
            Category::Ransomware => "Ransomware",
            Category::Impact => "Impact",
            Category::Credential => "Credential access",
            Category::Miner => "Cryptomining",
        }
    }

    pub fn all() -> &'static [Category] {
        &[
            Category::TestSignature,
            Category::HashIntel,
            Category::FileIdentity,
            Category::Archive,
            Category::Executable,
            Category::Script,
            Category::Document,
            Category::DefenseEvasion,
            Category::Persistence,
            Category::Ransomware,
            Category::Impact,
            Category::Credential,
            Category::Miner,
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Clean => "Clean",
            Verdict::Suspicious => "Suspicious",
            Verdict::Malicious => "Malicious",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Pe,
    Elf,
    MachO,
    Pdf,
    Zip,
    OoxmlWord,
    OoxmlExcel,
    OoxmlPowerpoint,
    Ole2,
    Rtf,
    Gzip,
    Script,
    Text,
    ImagePng,
    ImageJpeg,
    ImageGif,
    ImageWebp,
    ImageBmp,
    Lnk,
    Unknown,
}

impl FileKind {
    pub fn is_executable(self) -> bool {
        matches!(self, FileKind::Pe | FileKind::Elf | FileKind::MachO)
    }

    pub fn is_ooxml(self) -> bool {
        matches!(
            self,
            FileKind::OoxmlWord | FileKind::OoxmlExcel | FileKind::OoxmlPowerpoint
        )
    }

    pub fn is_textual(self) -> bool {
        matches!(self, FileKind::Text | FileKind::Script | FileKind::Rtf)
    }

    pub fn key(self) -> &'static str {
        match self {
            FileKind::Pe => "pe",
            FileKind::Elf => "elf",
            FileKind::MachO => "macho",
            FileKind::Pdf => "pdf",
            FileKind::Zip => "zip",
            FileKind::OoxmlWord => "ooxml_word",
            FileKind::OoxmlExcel => "ooxml_excel",
            FileKind::OoxmlPowerpoint => "ooxml_powerpoint",
            FileKind::Ole2 => "ole2",
            FileKind::Rtf => "rtf",
            FileKind::Gzip => "gzip",
            FileKind::Script => "script",
            FileKind::Text => "text",
            FileKind::ImagePng => "png",
            FileKind::ImageJpeg => "jpeg",
            FileKind::ImageGif => "gif",
            FileKind::ImageWebp => "webp",
            FileKind::ImageBmp => "bmp",
            FileKind::Lnk => "lnk",
            FileKind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeMismatch {
    /// Human label for what the extension claims, e.g. "PDF document (.pdf)".
    pub claimed: String,
    /// What the bytes actually are.
    pub actual: String,
    /// Raw extension without the dot, lower-cased.
    pub extension: String,
    /// True when the real content is a native executable (PE / ELF / Mach-O).
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeInfo {
    pub kind: FileKind,
    pub label: String,
    pub mime: String,
    /// Lower-cased extension without the dot, when the name has one.
    pub extension: Option<String>,
    pub mismatch: Option<TypeMismatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// Name of the view the evidence came from, e.g. "Raw bytes" or
    /// "ZIP › word/vbaProject.bin".
    pub layer: String,
    /// Byte offset inside that view, when the finding points at concrete bytes.
    pub offset: Option<u64>,
    /// Length of the matched region in bytes.
    pub length: Option<u64>,
    /// Hex dump window around the match (optional for structural findings).
    pub hex: Option<String>,
    /// Printable rendering of the same window.
    pub ascii: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    /// Risk contribution, 0–100. Info findings contribute 0.
    pub weight: u8,
    pub engine: String,
    pub description: String,
    /// Finding-specific specifics: matched APIs, target URL, section name, etc.
    pub detail: String,
    pub technique: String,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerStatus {
    Scanned,
    Partial,
    Skipped,
}

impl LayerStatus {
    pub fn label(self) -> &'static str {
        match self {
            LayerStatus::Scanned => "Scanned",
            LayerStatus::Partial => "Partial",
            LayerStatus::Skipped => "Skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerReport {
    pub name: String,
    pub kind: String,
    pub bytes: u64,
    pub depth: u8,
    pub status: LayerStatus,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub raw_bytes_total: u64,
    pub raw_bytes_scanned: u64,
    pub raw_bits_total: u64,
    pub raw_bits_scanned: u64,
    pub raw_coverage_percent: f64,
    /// Raw + every decoded, decompressed and extracted view that was inspected.
    pub layers: Vec<LayerReport>,
    pub derived_bytes: u64,
    pub total_view_bytes: u64,
    pub ones: u64,
    pub zeros: u64,
    pub ones_percent: f64,
    pub entropy: f64,
    pub max_block_entropy: f64,
    pub max_block_offset: u64,
    pub block_size: u32,
    pub printable_percent: f64,
    pub zero_percent: f64,
    /// Things the scanner could not inspect (encrypted entries, unsupported
    /// stream filters, parser limits). Empty means nothing was left opaque.
    pub caveats: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashDisposition {
    Malicious,
    Trusted,
}

/// One SHA-256 intelligence entry. Supplied by the host through the worker's
/// stdin pipe so the worker never reads a configuration file itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashEntry {
    /// 64 lower-case hex characters.
    pub sha256: String,
    pub disposition: HashDisposition,
    pub label: String,
    /// "Built-in", "Local list", "Local list (override)", etc.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashMatchInfo {
    pub sha256: String,
    pub disposition: HashDisposition,
    pub label: String,
    pub source: String,
    pub layer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub engine_version: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub modified_unix: Option<i64>,
    pub sha256: String,
    pub type_info: TypeInfo,
    pub verdict: Verdict,
    pub score: u8,
    pub summary: String,
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
    /// A local trust-list hit overrides heuristic scoring (but never a
    /// malicious hash match).
    pub trusted_override: bool,
    /// First raw-file hash-intelligence match, if any.
    pub hash_match: Option<HashMatchInfo>,
    /// Informational observations about what was checked.
    pub notes: Vec<String>,
    pub scan_ms: u64,
}
