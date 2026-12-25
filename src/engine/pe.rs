//! Structural analysis of native executables: PE sections, overlay, imports,
//! capability clusters, and a minimal ELF program-header check.
//!
//! This is a parser for untrusted bytes. It never maps or executes the file,
//! bounds-checks every offset and stops at fixed budgets.

use super::detect::looks_like_pe_at;
use super::util::{le16, le32, le64, shannon_entropy};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_offset: usize,
    pub raw_size: usize,
    pub characteristics: u32,
    pub entropy: f64,
}

impl SectionInfo {
    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }
    pub fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
}

#[derive(Debug, Clone)]
pub struct OverlayInfo {
    /// Non-certificate bytes outside the section table.
    pub total_size: u64,
    pub entropy: f64,
    /// Offsets of valid PE headers inside overlay data, relative to the start
    /// of the PE image.
    pub embedded_pes: Vec<usize>,
    pub certificate_present: bool,
}

#[derive(Debug, Clone)]
pub struct ClusterHit {
    pub rule_id: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PeAnalysis {
    pub is_64: bool,
    pub machine: u16,
    pub sections: Vec<SectionInfo>,
    pub rwx_sections: Vec<String>,
    /// (section name, entropy, raw offset) of the highest-entropy executable
    /// section, when it reaches 7.0 bits/byte.
    pub peak_exec_entropy: Option<(String, f64, usize)>,
    pub packer_sections: Vec<String>,
    pub overlay: Option<OverlayInfo>,
    pub imports_complete: bool,
    pub import_count: usize,
    pub clusters: Vec<ClusterHit>,
    pub caveats: Vec<String>,
}

const PACKER_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", "upx3", "upx!", ".upx", ".aspack", ".adata", ".aspr", ".mpress1",
    ".mpress2", "mpress1", "mpress2", ".themida", ".winlice", ".vmp0", ".vmp1", ".vmp2", ".vmp3",
    ".packed", ".petite", ".nsp0", ".nsp1", ".y0da", ".enigma1", ".enigma2", ".boom", ".ccg",
    ".charmve", ".perplex", ".shrink1", ".shrink2",
];

fn normalized_section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    raw[..end]
        .iter()
        .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '?' })
        .collect()
}

fn is_packer_section(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    PACKER_NAMES.contains(&lower.as_str()) || lower.starts_with(".upx") || lower.starts_with("upx")
}

fn read_c_string(data: &[u8], offset: usize, max: usize) -> Option<String> {
    let start = offset.checked_add(0)?;
    let bytes = data.get(start..start.saturating_add(max).min(data.len()))?;
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    let s: String = bytes[..end]
        .iter()
        .map(|&b| if (0x20..=0x7e).contains(&b) { b as char } else { '?' })
        .collect();
    Some(s.trim().to_string())
}

fn rva_to_offset(rva: u32, sections: &[SectionInfo]) -> Option<usize> {
    if rva == 0 {
        return None;
    }
    for s in sections {
        let span = s.virtual_size.max(s.raw_size as u32) as u64;
        let va = s.virtual_address as u64;
        let r = rva as u64;
        if r >= va && r < va.saturating_add(span) {
            let delta = (r - va) as usize;
            if delta < s.raw_size {
                return Some(s.raw_offset + delta);
            }
            return None;
        }
    }
    None
}

/// Analyze a PE image that begins at `pe_offset` in `bytes`.
/// Returned offsets are relative to `pe_offset`.
pub fn analyze_pe(bytes: &[u8], pe_offset: usize) -> Option<PeAnalysis> {
    let pe = bytes.get(pe_offset..)?;
    if !looks_like_pe_at(pe, 0) {
        return None;
    }
    let e_lfanew = le32(pe, 0x3c)? as usize;
    let coff = e_lfanew.checked_add(4)?;
    let machine = le16(pe, coff)?;
    let num_sections = le16(pe, coff + 2)? as usize;
    let opt_size = le16(pe, coff + 16)? as usize;
    let opt = coff.checked_add(20)?;
    let magic = le16(pe, opt)?;
    let is_64 = magic == 0x20b;
    let (num_dirs_off, dirs_off) = if is_64 {
        (opt.checked_add(108)?, opt.checked_add(112)?)
    } else {
        (opt.checked_add(92)?, opt.checked_add(96)?)
    };
    let num_dirs = le32(pe, num_dirs_off).unwrap_or(0).min(16) as usize;
    let data_dir = |idx: usize| -> Option<(u32, u32)> {
        if idx >= num_dirs {
            return None;
        }
        let off = dirs_off.checked_add(idx.checked_mul(8)?)?;
        Some((le32(pe, off)?, le32(pe, off + 4)?))
    };

    let sec_table = opt.checked_add(opt_size)?;
    let mut caveats: Vec<String> = Vec::new();
    let mut sections: Vec<SectionInfo> = Vec::new();
    for i in 0..num_sections.min(96) {
        let off = match sec_table.checked_add(i.checked_mul(40)?) {
            Some(v) if v + 40 <= pe.len() => v,
            _ => {
                caveats.push(
                    "PE section table extends past end of file; remaining sections ignored."
                        .to_string(),
                );
                break;
            }
        };
        let name = normalized_section_name(&pe[off..off + 8]);
        let virtual_size = le32(pe, off + 8).unwrap_or(0);
        let virtual_address = le32(pe, off + 12).unwrap_or(0);
        let raw_size_declared = le32(pe, off + 16).unwrap_or(0);
        let raw_ptr = le32(pe, off + 20).unwrap_or(0) as usize;
        let characteristics = le32(pe, off + 36).unwrap_or(0);
        let clamped_off = raw_ptr.min(pe.len());
        let clamped_size = (raw_size_declared as usize).min(pe.len().saturating_sub(clamped_off));
        if raw_ptr > pe.len() || clamped_size < raw_size_declared as usize {
            caveats.push(format!(
                "Section {name:?} raw data extends past end of file; truncated view used."
            ));
        }
        let entropy = if clamped_size > 0 {
            shannon_entropy(&pe[clamped_off..clamped_off + clamped_size])
        } else {
            0.0
        };
        sections.push(SectionInfo {
            name,
            virtual_size,
            virtual_address,
            raw_offset: clamped_off,
            raw_size: clamped_size,
            characteristics,
            entropy,
        });
    }

    let rwx_sections: Vec<String> = sections
        .iter()
        .filter(|s| s.is_executable() && s.is_writable())
        .map(|s| s.name.clone())
        .collect();

    let packer_sections: Vec<String> = sections
        .iter()
        .filter(|s| is_packer_section(&s.name))
        .map(|s| s.name.clone())
        .collect();

    let peak_exec_entropy = sections
        .iter()
        .filter(|s| s.is_executable() && s.raw_size >= 2048 && s.entropy >= 7.0)
        .max_by(|a, b| {
            a.entropy
                .partial_cmp(&b.entropy)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|s| (s.name.clone(), s.entropy, s.raw_offset));

    // ---- Overlay, excluding the Authenticode certificate table ----
    let last_section_end = sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| s.raw_offset.saturating_add(s.raw_size))
        .max()
        .unwrap_or(0)
        .min(pe.len());
    let file_len = pe.len();
    let mut overlay_ranges: Vec<(usize, usize)> = Vec::new();
    let mut certificate_present = false;
    let overlay_start = last_section_end;
    let cert = data_dir(4).and_then(|(off, size)| {
        let o = off as usize;
        let s = size as usize;
        if s >= 8 && o >= overlay_start && o.checked_add(s).map(|e| e <= file_len).unwrap_or(false)
        {
            Some((o, s))
        } else {
            None
        }
    });
    if let Some((cstart, csize)) = cert {
        certificate_present = true;
        if cstart > overlay_start {
            overlay_ranges.push((overlay_start, cstart - overlay_start));
        }
        let cend = cstart.saturating_add(csize);
        if cend < file_len {
            overlay_ranges.push((cend, file_len - cend));
        }
    } else if overlay_start < file_len {
        overlay_ranges.push((overlay_start, file_len - overlay_start));
    }

    let overlay_total: usize = overlay_ranges.iter().map(|(_, l)| *l).sum();
    let mut overlay_nonzero = 0u64;
    let mut embedded_pes: Vec<usize> = Vec::new();
    let mut overlay_entropy = 0.0f64;
    if overlay_total > 0 {
        let mut joined: Vec<u8> = Vec::with_capacity(overlay_total.min(4 * 1024 * 1024));
        for &(start, len) in &overlay_ranges {
            let slice = &pe[start..start + len];
            overlay_nonzero += slice.iter().filter(|&&b| b != 0).count() as u64;
            if joined.len() < 4 * 1024 * 1024 {
                let take = (4 * 1024 * 1024 - joined.len()).min(slice.len());
                joined.extend_from_slice(&slice[..take]);
            }
            // Search lazily for embedded PE headers inside this range.
            let mut search_from = 0usize;
            let mut candidates = 0usize;
            while candidates < 128 && embedded_pes.len() < 16 {
                let Some(rel) = memchr::memmem::find(&slice[search_from..], b"MZ") else {
                    break;
                };
                let pos = start + search_from + rel;
                candidates += 1;
                if looks_like_pe_at(pe, pos) {
                    embedded_pes.push(pos);
                }
                search_from += rel + 2;
                if search_from >= slice.len() {
                    break;
                }
            }
        }
        overlay_entropy = shannon_entropy(&joined);
    }
    let overlay = if overlay_total > 0 && overlay_nonzero > 0 {
        Some(OverlayInfo {
            total_size: overlay_total as u64,
            entropy: overlay_entropy,
            embedded_pes,
            certificate_present,
        })
    } else if certificate_present {
        Some(OverlayInfo {
            total_size: 0,
            entropy: 0.0,
            embedded_pes: Vec::new(),
            certificate_present: true,
        })
    } else {
        None
    };

    // ---- Imports ----
    let mut functions: Vec<(String, String)> = Vec::new();
    let mut imports_complete = true;
    let import_dir = data_dir(1);
    let has_import_dir = matches!(import_dir, Some((rva, size)) if rva != 0 && size != 0);
    if has_import_dir {
        let (rva, _) = import_dir.unwrap();
        if let Some(mut desc_off) = rva_to_offset(rva, &sections) {
            let thunk_size = if is_64 { 8 } else { 4 };
            for _ in 0..256 {
                if desc_off + 20 > pe.len() {
                    imports_complete = false;
                    caveats.push("PE import descriptor table is truncated.".to_string());
                    break;
                }
                let original_first_thunk = le32(pe, desc_off).unwrap_or(0);
                let name_rva = le32(pe, desc_off + 12).unwrap_or(0);
                let first_thunk = le32(pe, desc_off + 16).unwrap_or(0);
                if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                let dll = rva_to_offset(name_rva, &sections)
                    .and_then(|off| read_c_string(pe, off, 128))
                    .map(|s| s.to_ascii_lowercase());
                let Some(dll) = dll else {
                    imports_complete = false;
                    caveats.push("A PE import descriptor has an unmappable or empty DLL name.".to_string());
                    desc_off += 20;
                    continue;
                };
                let thunk_rva = if original_first_thunk != 0 {
                    original_first_thunk
                } else {
                    first_thunk
                };
                let Some(mut thunk_off) = rva_to_offset(thunk_rva, &sections) else {
                    imports_complete = false;
                    caveats.push(format!("Import thunk table for {dll} could not be mapped."));
                    desc_off += 20;
                    continue;
                };
                for _ in 0..4096 {
                    if thunk_off + thunk_size > pe.len() {
                        imports_complete = false;
                        caveats.push(format!("Import thunk table for {dll} is truncated."));
                        break;
                    }
                    let value = if is_64 {
                        le64(pe, thunk_off).unwrap_or(0)
                    } else {
                        le32(pe, thunk_off).unwrap_or(0) as u64
                    };
                    if value == 0 {
                        break;
                    }
                    let is_ordinal = if is_64 {
                        value & (1u64 << 63) != 0
                    } else {
                        value & (1u64 << 31) != 0
                    };
                    if !is_ordinal {
                        let hint_rva = (value as u32) & 0x7fff_ffff;
                        match rva_to_offset(hint_rva, &sections) {
                            Some(hint_off) if hint_off + 2 < pe.len() => {
                                if let Some(func) = read_c_string(pe, hint_off + 2, 160) {
                                    functions.push((dll.clone(), func));
                                } else {
                                    imports_complete = false;
                                }
                            }
                            _ => imports_complete = false,
                        }
                    }
                    thunk_off += thunk_size;
                }
                desc_off += 20;
            }
        } else {
            imports_complete = false;
            caveats.push("PE import directory RVA could not be mapped to file data.".to_string());
        }
    }

    let clusters = capability_clusters(&functions);
    let import_count = functions.len();

    Some(PeAnalysis {
        is_64,
        machine,
        sections,
        rwx_sections,
        peak_exec_entropy,
        packer_sections,
        overlay,
        imports_complete,
        import_count,
        clusters,
        caveats,
    })
}

fn simplify(func: &str) -> String {
    let f = func.trim().to_ascii_lowercase();
    // Strip stdcall decoration like Foo@8.
    match f.split_once('@') {
        Some((base, suffix))
            if !base.is_empty() && !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) =>
        {
            base.to_string()
        }
        _ => f,
    }
}

/// Collect distinct imported names that belong to an API group. A/W variants
/// collapse to one entry so that a single function cannot satisfy a cluster
/// threshold on its own.
fn collect_group(functions: &[(String, String)], group: &[&str]) -> Vec<String> {
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for (_, orig) in functions {
        let norm = simplify(orig);
        if group.contains(&norm.as_str()) {
            let key = variant_key(&norm);
            if seen_keys.insert(key) {
                out.push(orig.clone());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn variant_key(name: &str) -> String {
    // API groups list both A and W variants and their undecorated base. Strip a
    // single trailing variant suffix so all three collapse to the same key.
    let base = name.trim_end_matches(['a', 'w']);
    if base.len() >= 6 {
        base.to_string()
    } else {
        name.to_string()
    }
}

fn group_has(functions: &[(String, String)], group: &[&str]) -> bool {
    functions
        .iter()
        .any(|(_, f)| group.contains(&simplify(f).as_str()))
}

fn capability_clusters(functions: &[(String, String)]) -> Vec<ClusterHit> {
    let mut hits = Vec::new();

    const INJECTION: &[&str] = &[
        "virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex",
        "ntunmapviewofsection", "zwunmapviewofsection", "queueuserapc", "setthreadcontext",
        "wow64setthreadcontext", "virtualprotectex", "openprocess", "resumethread", "suspendthread",
        "ntcreatethreadex", "rtlcreateuserthread", "ntwritevirtualmemory", "ntallocatevirtualmemory",
        "ntprotectvirtualmemory", "ntcreatethread", "ntqueueapcthread", "setwindowshookexa",
        "setwindowshookexw", "ntmapviewofsection", "ntreadvirtualmemory",
    ];
    let injection = collect_group(functions, INJECTION);
    if injection.len() >= 3 {
        hits.push(ClusterHit {
            rule_id: "PE_INJECTION_CAPS",
            detail: format!(
                "{} distinct injection-capable APIs imported: {}",
                injection.len(),
                injection.join(", ")
            ),
        });
    }

    const NETWORK: &[&str] = &[
        "urldownloadtofilea", "urldownloadtofilew", "urldownloadtocachefilea",
        "urldownloadtocachefilew", "internetopenurla", "internetopenurlw", "internetopena",
        "internetopenw", "internetopen", "internetreadfile", "winhttpopen", "winhttpconnect",
        "winhttpsendrequest", "winhttpreceiveresponse", "httpsendrequesta", "httpsendrequestw",
        "httpsendrequest",
    ];
    const LAUNCH: &[&str] = &[
        "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw", "winexec",
        "createprocessa", "createprocessw", "createprocessasusera", "createprocessasuserw",
        "createprocesswithlogonw", "createprocesswithtokenw",
    ];
    let net = collect_group(functions, NETWORK);
    let launch = collect_group(functions, LAUNCH);
    let has_url_download = group_has(functions, &["urldownloadtofilea", "urldownloadtofilew"]);
    let download_exec = (net.len() >= 2 && !launch.is_empty())
        || (!net.is_empty() && launch.len() >= 2)
        || (has_url_download && !launch.is_empty());
    if download_exec {
        hits.push(ClusterHit {
            rule_id: "PE_DOWNLOAD_EXEC_CAPS",
            detail: format!(
                "Network retrieval: {} | Process launch: {}",
                if net.is_empty() { "none".into() } else { net.join(", ") },
                if launch.is_empty() { "none".into() } else { launch.join(", ") }
            ),
        });
    }

    const PERSIST_REG: &[&str] = &[
        "regsetvalueexa", "regsetvalueexw", "regcreatekeyexa", "regcreatekeyexw", "regsetkeyvaluea",
        "regsetkeyvaluew", "regopenkeyexa", "regopenkeyexw",
    ];
    const PERSIST_SVC: &[&str] = &[
        "createservicea", "createservicew", "openscmanagera", "openscmanagerw",
        "changeserviceconfiga", "changeserviceconfigw", "startservicea", "startservicew",
    ];
    let reg = collect_group(functions, PERSIST_REG);
    let svc = collect_group(functions, PERSIST_SVC);
    if (reg.len() + svc.len() >= 3) && (!svc.is_empty() || reg.len() >= 3) {
        hits.push(ClusterHit {
            rule_id: "PE_PERSISTENCE_CAPS",
            detail: format!(
                "Registry autostart APIs: {} | Service control APIs: {}",
                if reg.is_empty() { "none".into() } else { reg.join(", ") },
                if svc.is_empty() { "none".into() } else { svc.join(", ") }
            ),
        });
    }

    const ANTI_DEBUG: &[&str] = &[
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "outputdebugstringa", "outputdebugstringw", "ntsetinformationthread",
        "ntquerysysteminformation", "gettickcount", "gettickcount64", "queryperformancecounter",
        "findwindowa", "findwindoww", "getforegroundwindow",
    ];
    let anti = collect_group(functions, ANTI_DEBUG);
    if anti.len() >= 4 {
        hits.push(ClusterHit {
            rule_id: "PE_ANTI_DEBUG_CAPS",
            detail: format!(
                "{} distinct anti-debug-related APIs imported: {}",
                anti.len(),
                anti.join(", ")
            ),
        });
    }

    hits
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ElfAnalysis {
    pub rwx_segments: Vec<usize>,
    pub parsed: bool,
}

/// Minimal ELF program-header walk (little-endian ELF32/ELF64).
pub fn analyze_elf(bytes: &[u8], offset: usize) -> Option<ElfAnalysis> {
    let e = bytes.get(offset..)?;
    if e.len() < 52 || &e[0..4] != b"\x7fELF" {
        return None;
    }
    if e[5] != 1 {
        return Some(ElfAnalysis::default());
    }
    let is64 = match e[4] {
        1 => false,
        2 => true,
        _ => return Some(ElfAnalysis::default()),
    };
    let mut rwx_segments = Vec::new();
    if is64 {
        if e.len() < 64 {
            return Some(ElfAnalysis::default());
        }
        let phoff = le64(e, 0x20).unwrap_or(0) as usize;
        let phentsize = le16(e, 0x36).unwrap_or(0) as usize;
        let phnum = le16(e, 0x38).unwrap_or(0) as usize;
        if phentsize < 56 || phnum == 0 || phnum > 256 {
            return Some(ElfAnalysis::default());
        }
        for i in 0..phnum {
            let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else {
                break;
            };
            if off + 56 > e.len() {
                break;
            }
            let p_type = le32(e, off).unwrap_or(0);
            let p_flags = le32(e, off + 4).unwrap_or(0);
            let loadable = p_type == 1; // PT_LOAD
            let stack = p_type == 0x6474_e551; // PT_GNU_STACK
            if (loadable || stack) && (p_flags & 2 != 0) && (p_flags & 1 != 0) {
                rwx_segments.push(i);
            }
        }
    } else {
        let phoff = le32(e, 0x1c).unwrap_or(0) as usize;
        let phentsize = le16(e, 0x2a).unwrap_or(0) as usize;
        let phnum = le16(e, 0x2c).unwrap_or(0) as usize;
        if phentsize < 32 || phnum == 0 || phnum > 256 {
            return Some(ElfAnalysis::default());
        }
        for i in 0..phnum {
            let Some(off) = i.checked_mul(phentsize).and_then(|d| phoff.checked_add(d)) else {
                break;
            };
            if off + 32 > e.len() {
                break;
            }
            let p_type = le32(e, off).unwrap_or(0);
            let p_flags = le32(e, off + 24).unwrap_or(0);
            let loadable = p_type == 1;
            let stack = p_type == 0x6474_e551;
            if (loadable || stack) && (p_flags & 2 != 0) && (p_flags & 1 != 0) {
                rwx_segments.push(i);
            }
        }
    }
    Some(ElfAnalysis {
        rwx_segments,
        parsed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_keys_collapse_a_w_pairs() {
        assert_eq!(variant_key("urldownloadtofilea"), variant_key("urldownloadtofilew"));
        assert_eq!(variant_key("createprocessa"), variant_key("createprocessw"));
        assert_ne!(variant_key("virtualallocex"), variant_key("writeprocessmemory"));
    }

    #[test]
    fn cluster_requires_distinct_apis_and_collapses_variants() {
        let f = |dll: &str, name: &str| (dll.to_string(), name.to_string());
        let only_variants = vec![
            f("kernel32.dll", "OpenProcess"),
            f("kernel32.dll", "WriteProcessMemory"),
            f("kernel32.dll", "CreateRemoteThread"),
            f("kernel32.dll", "CreateRemoteThreadEx"),
            f("user32.dll", "SetWindowsHookExA"),
            f("user32.dll", "SetWindowsHookExW"),
        ];
        let hits = capability_clusters(&only_variants);
        let inj = hits.iter().find(|h| h.rule_id == "PE_INJECTION_CAPS").expect("injection hit");
        // SetWindowsHookExA/W collapse to one, so the 5 distinct functions are
        // OpenProcess, WriteProcessMemory, CreateRemoteThread, CreateRemoteThreadEx
        // and SetWindowsHookEx.
        assert!(inj.detail.contains("WriteProcessMemory"));
        assert!(inj.detail.contains("OpenProcess"));
        assert!(inj.detail.contains("5 distinct"), "{}", inj.detail);
        assert!(!inj.detail.contains("SetWindowsHookExW"), "{}", inj.detail);

        let downloader = vec![
            f("urlmon.dll", "URLDownloadToFileW"),
            f("kernel32.dll", "WinExec"),
        ];
        let hits = capability_clusters(&downloader);
        assert!(hits.iter().any(|h| h.rule_id == "PE_DOWNLOAD_EXEC_CAPS"));
    }
}
