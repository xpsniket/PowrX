//! Host-side loading of the optional local SHA-256 intelligence list.
//!
//! The worker never reads configuration files. The host loads the list, turns
//! it into trusted [`HashEntry`] values and passes it to the worker on stdin as
//! part of the job request. The built-in EICAR digest is handled by the engine
//! itself (`HASH_EICAR`), so it is not duplicated in this list.
//!
//! File format (UTF-8, one entry per line, `#` comments allowed):
//!
//! ```text
//! <64-hex-sha256><TAB>malicious<TAB>optional label
//! <64-hex-sha256><TAB>trusted<TAB>optional label
//! ```
//!
//! If the same digest appears more than once, the last line wins and its
//! `source` is marked `(override)`.

use std::path::{Path, PathBuf};

use crate::engine::types::{HashDisposition, HashEntry};
use crate::engine::util::{is_sha256_hex, truncate_chars};

/// Upper bound on the size of a local `hashes.txt` file.
pub const MAX_HASH_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_WARNINGS: usize = 20;

/// Human-readable description of the built-in signature that is always active.
pub const BUILTIN_SIGNATURE: &str = "EICAR antivirus test-string SHA-256 (built in)";

#[derive(Debug, Clone)]
pub struct HashIntelStatus {
    /// Path of the list that was actually loaded, when one was found.
    pub loaded_path: Option<String>,
    /// Short state label for the UI, e.g. "Loaded" or "No local list found".
    pub state: String,
    /// Where the loaded list came from, e.g. "Local app data".
    pub origin: String,
    pub total: usize,
    pub malicious: usize,
    pub trusted: usize,
    /// Parse or I/O warnings. Never includes file contents.
    pub warnings: Vec<String>,
    /// Candidate locations that were checked, in order.
    pub searched: Vec<String>,
    pub builtin: String,
}

impl Default for HashIntelStatus {
    fn default() -> Self {
        Self {
            loaded_path: None,
            state: "No local list found".to_string(),
            origin: String::new(),
            total: 0,
            malicious: 0,
            trusted: 0,
            warnings: Vec::new(),
            searched: Vec::new(),
            builtin: BUILTIN_SIGNATURE.to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HashIntel {
    pub entries: Vec<HashEntry>,
    pub status: HashIntelStatus,
}

impl Default for HashIntel {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            status: HashIntelStatus::default(),
        }
    }
}

/// A candidate `hashes.txt` location with a short description of its origin.
#[derive(Debug, Clone)]
pub struct HashCandidate {
    pub origin: String,
    pub path: PathBuf,
}

/// Resolve the locations searched for a local hash list.
///
/// `POWRX_HASHES` is an explicit override: when it is set, only that file is
/// consulted. Otherwise the search order is:
/// 1. `%LOCALAPPDATA%\PowrX\hashes.txt` (or `$HOME/.config/powrx/hashes.txt`)
/// 2. `hashes.txt` next to the PowrX executable.
pub fn candidate_paths() -> Vec<HashCandidate> {
    if let Ok(explicit) = std::env::var("POWRX_HASHES") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return vec![HashCandidate {
                origin: "POWRX_HASHES".to_string(),
                path: PathBuf::from(trimmed),
            }];
        }
    }

    let mut out = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let trimmed = local.trim();
        if !trimmed.is_empty() {
            out.push(HashCandidate {
                origin: "Local app data".to_string(),
                path: PathBuf::from(trimmed).join("PowrX").join("hashes.txt"),
            });
        }
    } else if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            out.push(HashCandidate {
                origin: "User config".to_string(),
                path: PathBuf::from(trimmed).join(".config").join("powrx").join("hashes.txt"),
            });
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(HashCandidate {
                origin: "Next to PowrX.exe".to_string(),
                path: dir.join("hashes.txt"),
            });
        }
    }
    out
}

impl HashIntel {
    /// Load the first available local hash list from the standard locations.
    pub fn load() -> Self {
        let candidates = candidate_paths();
        Self::load_from_candidates(&candidates)
    }

    pub fn load_from_candidates(candidates: &[HashCandidate]) -> Self {
        let mut status = HashIntelStatus::default();
        status.searched = candidates
            .iter()
            .map(|c| format!("{} ({})", c.path.display(), c.origin))
            .collect();

        for candidate in candidates {
            if !candidate.path.is_file() {
                continue;
            }
            match load_file(&candidate.path) {
                Ok(mut intel) => {
                    status.loaded_path = Some(candidate.path.display().to_string());
                    status.origin = candidate.origin.clone();
                    status.state = "Loaded".to_string();
                    status.total = intel.entries.len();
                    status.malicious = intel
                        .entries
                        .iter()
                        .filter(|e| e.disposition == HashDisposition::Malicious)
                        .count();
                    status.trusted = intel
                        .entries
                        .iter()
                        .filter(|e| e.disposition == HashDisposition::Trusted)
                        .count();
                    status.warnings.append(&mut intel.warnings);
                    let _ = &mut intel.entries;
                    return Self {
                        entries: intel.entries,
                        status,
                    };
                }
                Err(message) => {
                    status.state = "Could not read local list".to_string();
                    status.warnings.push(format!(
                        "{}: {message}",
                        candidate.path.display()
                    ));
                    return Self {
                        entries: Vec::new(),
                        status,
                    };
                }
            }
        }

        status.state = "No local list found".to_string();
        Self {
            entries: Vec::new(),
            status,
        }
    }

    /// Load one explicit file, recording the path in the returned status.
    pub fn load_from_path(path: &Path) -> Self {
        let origin = "Explicit path".to_string();
        match load_file(path) {
            Ok(intel) => {
                let mut status = HashIntelStatus {
                    loaded_path: Some(path.display().to_string()),
                    origin,
                    state: "Loaded".to_string(),
                    searched: vec![path.display().to_string()],
                    ..HashIntelStatus::default()
                };
                status.total = intel.entries.len();
                status.malicious = intel
                    .entries
                    .iter()
                    .filter(|e| e.disposition == HashDisposition::Malicious)
                    .count();
                status.trusted = intel.entries.len().saturating_sub(status.malicious);
                status.warnings = intel.warnings;
                Self {
                    entries: intel.entries,
                    status,
                }
            }
            Err(message) => Self {
                entries: Vec::new(),
                status: HashIntelStatus {
                    loaded_path: None,
                    origin,
                    state: "Could not read local list".to_string(),
                    searched: vec![path.display().to_string()],
                    warnings: vec![format!("{}: {message}", path.display())],
                    ..HashIntelStatus::default()
                },
            },
        }
    }
}

struct LoadedFile {
    entries: Vec<HashEntry>,
    warnings: Vec<String>,
}

fn load_file(path: &Path) -> Result<LoadedFile, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read metadata: {e}"))?;
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Err(format!(
            "file is {} bytes, larger than the {} byte limit",
            meta.len(),
            MAX_HASH_FILE_BYTES
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("read failed: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let (entries, warnings) = parse_hashes(&text);
    Ok(LoadedFile { entries, warnings })
}

/// Parse the tab-separated hash-list format. Never panics on hostile input;
/// malformed lines become warnings and are skipped.
pub fn parse_hashes(text: &str) -> (Vec<HashEntry>, Vec<String>) {
    let mut entries: Vec<HashEntry> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut omitted_warnings = 0usize;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (sha_raw, disposition_raw, label_raw) = split_fields(line);
        if !is_sha256_hex(sha_raw) {
            warn(
                &mut warnings,
                &mut omitted_warnings,
                format!("Line {line_no}: skipped because the first field is not a 64-character hexadecimal SHA-256."),
            );
            continue;
        }
        let disposition = match disposition_raw.to_ascii_lowercase().as_str() {
            "malicious" => HashDisposition::Malicious,
            "trusted" => HashDisposition::Trusted,
            _ => {
                warn(
                    &mut warnings,
                    &mut omitted_warnings,
                    format!("Line {line_no}: skipped because the second field must be `malicious` or `trusted`."),
                );
                continue;
            }
        };
        let sha256 = sha_raw.to_ascii_lowercase();
        let label = if label_raw.trim().is_empty() {
            "(no label)".to_string()
        } else {
            truncate_chars(label_raw.trim(), 160)
        };
        let base_source = match disposition {
            HashDisposition::Malicious => "Local list",
            HashDisposition::Trusted => "Local trust list",
        };
        if let Some(existing) = entries.iter_mut().find(|e| e.sha256 == sha256) {
            *existing = HashEntry {
                sha256,
                disposition,
                label,
                source: format!("{base_source} (override)"),
            };
        } else {
            entries.push(HashEntry {
                sha256,
                disposition,
                label,
                source: base_source.to_string(),
            });
        }
    }

    if omitted_warnings > 0 {
        warnings.push(format!(
            "{omitted_warnings} additional malformed line(s) were skipped."
        ));
    }
    (entries, warnings)
}

fn warn(warnings: &mut Vec<String>, omitted: &mut usize, message: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(message);
    } else {
        *omitted += 1;
    }
}

/// Split a line into `(sha, disposition, label)`. Tabs are the documented
/// separator; single spaces or runs of whitespace are tolerated for the first
/// two fields so hand-edited lists do not fail silently.
fn split_fields(line: &str) -> (&str, &str, &str) {
    if let Some((first, rest)) = line.split_once('\t') {
        let first = first.trim();
        let (disposition, inline_label) = match rest.trim().split_once(char::is_whitespace) {
            Some((d, l)) => (d.trim(), l.trim()),
            None => (rest.trim(), ""),
        };
        // If the remainder itself contains a tab, the final piece is the label.
        let label = match rest.split_once('\t') {
            Some((_, after)) => after.trim(),
            None => inline_label,
        };
        return (first, disposition, label);
    }

    // Whitespace-only fallback: first two tokens are fields, the rest a label.
    let (a, a_end) = next_token(line, 0);
    let (b, b_end) = next_token(line, a_end);
    let label = line
        .get(skip_ws(line, b_end)..)
        .unwrap_or("")
        .trim();
    (a, b, label)
}

fn next_token(s: &str, from: usize) -> (&str, usize) {
    let bytes = s.as_bytes();
    let mut i = skip_ws(s, from);
    let start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    (s.get(start..i).unwrap_or(""), i)
}

fn skip_ws(s: &str, from: usize) -> usize {
    let bytes = s.as_bytes();
    let mut i = from.min(bytes.len());
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Content for `hashes.txt.example`, kept here so tests and the UI can refer
/// to the exact supported format.
pub const EXAMPLE_HASHES_TXT: &str = "\
# PowrX local SHA-256 intelligence list
# One entry per line:  <sha256>\tmalicious|trusted\t<label>
# Lines starting with # and blank lines are ignored.
#
# Copy this file to one of these locations and rename it to `hashes.txt`:
#   Windows : %LOCALAPPDATA%\\PowrX\\hashes.txt
#   Portable: next to PowrX.exe
#   Override: set the POWRX_HASHES environment variable to an explicit path
#
# The built-in EICAR test-file digest is always active and does not need an entry here.
# Duplicate digests are allowed; the last line wins and is marked as an override.
#
# Examples (replace these placeholder digests with real SHA-256 values):
# 0000000000000000000000000000000000000000000000000000000000000000\tmalicious\tExample blocked sample
# 1111111111111111111111111111111111111111111111111111111111111111\ttrusted\tExample trusted installer
";

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const H2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn parses_valid_lines_and_ignores_comments() {
        let text = format!(
            "\u{feff}# comment\n\n{H1}\tmalicious\tBlocked dropper\n{H2}\ttrusted\tApproved installer\n"
        );
        let (entries, warnings) = parse_hashes(&text);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].sha256, H1);
        assert_eq!(entries[0].disposition, HashDisposition::Malicious);
        assert_eq!(entries[0].source, "Local list");
        assert_eq!(entries[0].label, "Blocked dropper");
        assert_eq!(entries[1].sha256, H2.to_ascii_lowercase());
        assert_eq!(entries[1].disposition, HashDisposition::Trusted);
        assert_eq!(entries[1].source, "Local trust list");
    }

    #[test]
    fn duplicate_digest_is_overridden_by_last_line() {
        let text = format!(
            "{H1}\tmalicious\tFirst opinion\n{H1}\ttrusted\tSecond opinion\n"
        );
        let (entries, warnings) = parse_hashes(&text);
        assert!(warnings.is_empty());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].disposition, HashDisposition::Trusted);
        assert_eq!(entries[0].source, "Local trust list (override)");
        assert_eq!(entries[0].label, "Second opinion");
    }

    #[test]
    fn malformed_lines_become_warnings_not_entries() {
        let text = "not-a-hash\tmalicious\tBad\n1234\tmalicious\tShort\n".to_string()
            + &format!("{H1}\tunknown\tWhat\n{H1}\tmalicious\n{H2}\tmalicious\tLabel with spaces\n");
        let (entries, warnings) = parse_hashes(&text);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].label, "(no label)");
        assert_eq!(entries[1].label, "Label with spaces");
    }

    #[test]
    fn whitespace_separated_lines_are_tolerated() {
        let (entries, warnings) = parse_hashes(&format!("{H1} malicious Something bad here\n"));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].label, "Something bad here");
    }

    #[test]
    fn loads_from_explicit_path_and_reports_counts() {
        let dir = std::env::temp_dir().join(format!("powrx-hash-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hashes.txt");
        std::fs::write(
            &path,
            format!("{H1}\tmalicious\tBad\n{H2}\ttrusted\tGood\n"),
        )
        .unwrap();
        let intel = HashIntel::load_from_path(&path);
        assert_eq!(intel.entries.len(), 2);
        assert_eq!(intel.status.total, 2);
        assert_eq!(intel.status.malicious, 1);
        assert_eq!(intel.status.trusted, 1);
        assert_eq!(intel.status.state, "Loaded");

        let missing = HashIntel::load_from_path(&dir.join("does-not-exist.txt"));
        assert!(missing.entries.is_empty());
        assert!(missing.status.state.starts_with("Could not read"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_search_uses_first_existing_file() {
        let dir = std::env::temp_dir().join(format!("powrx-hash-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("first.txt");
        let second = dir.join("second.txt");
        std::fs::write(&first, format!("{H1}\tmalicious\tFirst\n")).unwrap();
        std::fs::write(&second, format!("{H2}\ttrusted\tSecond\n")).unwrap();
        let intel = HashIntel::load_from_candidates(&[
            HashCandidate {
                origin: "First".into(),
                path: first,
            },
            HashCandidate {
                origin: "Second".into(),
                path: second,
            },
        ]);
        assert_eq!(intel.entries.len(), 1);
        assert_eq!(intel.entries[0].label, "First");
        assert_eq!(intel.status.origin, "First");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
