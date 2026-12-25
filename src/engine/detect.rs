//! Content-based type identification and extension-mismatch logic.

use super::types::{FileKind, TypeInfo, TypeMismatch};
use super::util::{base_name, extension_of, le16, le32};

const SCRIPT_EXTS: &[(&str, &str)] = &[
    ("ps1", "PowerShell script"),
    ("psm1", "PowerShell module"),
    ("psd1", "PowerShell data file"),
    ("bat", "Windows batch script"),
    ("cmd", "Windows command script"),
    ("vbs", "VBScript file"),
    ("vbe", "VBScript file"),
    ("js", "JavaScript file"),
    ("jse", "JScript file"),
    ("wsf", "Windows Script Host file"),
    ("wsh", "Windows Script Host file"),
    ("hta", "HTML Application (hta)"),
    ("py", "Python script"),
    ("pyw", "Python script"),
    ("sh", "Shell script"),
    ("bash", "Bash script"),
    ("zsh", "Zsh script"),
    ("ksh", "Korn shell script"),
    ("pl", "Perl script"),
    ("rb", "Ruby script"),
    ("php", "PHP script"),
    ("ahk", "AutoHotkey script"),
    ("au3", "AutoIt script"),
    ("reg", "Registry script"),
    ("applescript", "AppleScript file"),
    ("scpt", "AppleScript file"),
    ("command", "macOS shell command"),
];

const TEXT_EXTS: &[&str] = &[
    "txt", "text", "md", "markdown", "rst", "csv", "tsv", "log", "json", "jsonl", "xml", "html",
    "htm", "xhtml", "yaml", "yml", "toml", "ini", "cfg", "conf", "properties", "env", "sql",
    "tex", "srt", "nfo", "diff", "patch", "css", "scss", "less", "lock", "gitignore",
    "editorconfig", "readme", "license",
];

const EXEC_FINAL_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
    "ps1", "lnk", "msi", "cpl", "jar",
];

const DISGUISE_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "txt",
    "csv", "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "zip", "rar", "7z", "gz", "tar",
    "mp3", "mp4", "mov", "avi", "mkv", "wav", "iso", "img", "html", "htm", "xml", "json", "log",
];

const PE_EXTS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "efi", "drv", "mui", "ax", "acm", "node",
    "pyd", "winmd", "msstyles", "tsp", "bin", "tmp",
];
const ELF_EXTS: &[&str] = &["so", "elf", "o", "ko", "ax", "bin", "tmp"];
const MACHO_EXTS: &[&str] = &["dylib", "bundle", "o", "macho", "bin", "tmp"];

#[derive(Debug, Clone)]
pub struct DoubleExtension {
    pub disguise: String,
    pub final_ext: String,
}

/// True when `bytes[offset..]` begins with a structurally valid PE header.
/// Shared by the top-level detector and the embedded-executable scanner.
pub fn looks_like_pe_at(bytes: &[u8], offset: usize) -> bool {
    let Some(header) = bytes.get(offset..) else {
        return false;
    };
    if header.len() < 0x40 || &header[0..2] != b"MZ" {
        return false;
    }
    let Some(lfanew) = le32(header, 0x3c).map(|v| v as usize) else {
        return false;
    };
    if lfanew < 0x20 || lfanew > 0x10_0000 {
        return false;
    }
    let Some(pe) = header.get(lfanew..) else {
        return false;
    };
    if pe.len() < 24 || &pe[0..4] != b"PE\0\0" {
        return false;
    }
    let Some(magic) = le16(pe, 24) else {
        return false;
    };
    if magic != 0x10b && magic != 0x20b {
        return false;
    }
    // A sane COFF header has at least one section and a plausible optional header.
    let sections = le16(pe, 6).unwrap_or(0);
    let opt_size = le16(pe, 20).unwrap_or(0);
    (1..=96).contains(&sections) && opt_size >= 96
}

/// True when `bytes[offset..]` begins with a plausible ELF header (32 or 64 bit).
pub fn looks_like_elf_at(bytes: &[u8], offset: usize) -> bool {
    let Some(h) = bytes.get(offset..) else {
        return false;
    };
    if h.len() < 52 || &h[0..4] != b"\x7fELF" {
        return false;
    }
    let class = h[4];
    let data = h[5];
    if !(class == 1 || class == 2) || data != 1 {
        return false; // little-endian only for structural checks
    }
    let e_type = le16(h, 16).unwrap_or(0);
    (1..=4).contains(&e_type)
}

pub fn looks_like_macho_at(bytes: &[u8], offset: usize) -> bool {
    let Some(h) = bytes.get(offset..) else {
        return false;
    };
    if h.len() < 32 {
        return false;
    }
    let magic = [h[0], h[1], h[2], h[3]];
    matches!(
        magic,
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
    )
}

fn zip_kind(bytes: &[u8]) -> FileKind {
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return FileKind::Zip;
    };
    let mut has_content_types = false;
    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;
    let limit = archive.len().min(1024);
    for i in 0..limit {
        let Ok(file) = archive.by_index(i) else {
            continue;
        };
        let name = file.name().replace('\\', "/").to_ascii_lowercase();
        if name == "[content_types].xml" {
            has_content_types = true;
        } else if name.starts_with("word/") {
            has_word = true;
        } else if name.starts_with("xl/") {
            has_xl = true;
        } else if name.starts_with("ppt/") {
            has_ppt = true;
        }
    }
    if has_content_types {
        if has_word {
            return FileKind::OoxmlWord;
        }
        if has_xl {
            return FileKind::OoxmlExcel;
        }
        if has_ppt {
            return FileKind::OoxmlPowerpoint;
        }
    }
    FileKind::Zip
}

fn script_label(ext: &str) -> Option<&'static str> {
    SCRIPT_EXTS
        .iter()
        .find(|(e, _)| *e == ext)
        .map(|(_, label)| *label)
}

/// Decide whether arbitrary bytes look like text rather than binary.
/// Handles UTF-8/ASCII and UTF-16 with BOM or strong NUL patterning.
pub fn is_text_like(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        return true;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    let mut control = 0usize;
    let mut zero = 0usize;
    let mut good = 0usize;
    for &b in sample {
        if b == 0 {
            zero += 1;
        } else if b == b'\t' || b == b'\n' || b == b'\r' || b == 0x0c || (0x20..=0x7e).contains(&b) || b >= 0x80 {
            good += 1;
        } else {
            control += 1;
        }
    }
    let n = sample.len() as f64;
    let zero_ratio = zero as f64 / n;
    let good_ratio = good as f64 / n;
    let control_ratio = control as f64 / n;
    // ASCII / UTF-8 text.
    if zero == 0 && control_ratio <= 0.02 && good_ratio >= 0.94 {
        return true;
    }
    // UTF-16 without BOM: every other byte is NUL and the rest is mostly printable.
    if sample.len() >= 8 && (0.20..=0.65).contains(&zero_ratio) && control_ratio <= 0.03 && good_ratio >= 0.30 {
        return true;
    }
    false
}

/// Sniff whether a text document looks like an HTML/XML/script polyglot.
fn text_mime(ext: Option<&str>) -> &'static str {
    match ext {
        Some("json") | Some("jsonl") => "application/json",
        Some("xml") => "application/xml",
        Some("html") | Some("htm") | Some("xhtml") => "text/html",
        Some("csv") => "text/csv",
        _ => "text/plain",
    }
}

pub fn detect(bytes: &[u8], file_name: &str) -> TypeInfo {
    let ext = extension_of(file_name);
    let ext_ref = ext.as_deref();

    if bytes.is_empty() {
        let kind = FileKind::Text;
        return finish(kind, "Empty file".into(), text_mime(ext_ref).into(), ext);
    }

    // 1. Native executables first: a PE with a `.pdf` extension must be seen as PE.
    if looks_like_pe_at(bytes, 0) {
        let is64 = bytes
            .get(le32(bytes, 0x3c).unwrap_or(0) as usize + 24..)
            .and_then(|s| le16(s, 0))
            .map(|m| m == 0x20b)
            .unwrap_or(false);
        let label = if is64 {
            "Windows PE executable (x64)"
        } else {
            "Windows PE executable (x86)"
        };
        return finish(
            FileKind::Pe,
            label.into(),
            "application/vnd.microsoft.portable-executable".into(),
            ext,
        );
    }
    if looks_like_elf_at(bytes, 0) {
        let bits = if bytes[4] == 2 { "ELF64" } else { "ELF32" };
        let label = format!("{bits} executable or shared object");
        return finish(FileKind::Elf, label, "application/x-elf".into(), ext);
    }
    if looks_like_macho_at(bytes, 0) {
        return finish(
            FileKind::MachO,
            "Mach-O binary".into(),
            "application/x-mach-binary".into(),
            ext,
        );
    }

    // 2. ZIP family, including OOXML packages identified by their parts.
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") || bytes.starts_with(b"PK\x07\x08") {
        let kind = zip_kind(bytes);
        let (label, mime) = match kind {
            FileKind::OoxmlWord => ("Microsoft Word document (OOXML)", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            FileKind::OoxmlExcel => ("Microsoft Excel workbook (OOXML)", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            FileKind::OoxmlPowerpoint => ("Microsoft PowerPoint presentation (OOXML)", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
            _ => ("ZIP archive", "application/zip"),
        };
        return finish(kind, label.into(), mime.into(), ext);
    }

    // 3. PDF: the header is allowed within the first 1024 bytes by the spec.
    let pdf_probe = &bytes[..bytes.len().min(1024)];
    if let Some(pos) = memchr::memmem::find(pdf_probe, b"%PDF-") {
        if pos <= 1024 {
            return finish(FileKind::Pdf, "PDF document".into(), "application/pdf".into(), ext);
        }
    }

    // 4. Other container/document signatures.
    if bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        let label = match ext_ref {
            Some("doc") | Some("dot") => "Legacy Word document (OLE2)",
            Some("xls") | Some("xlt") => "Legacy Excel workbook (OLE2)",
            Some("ppt") | Some("pot") | Some("pps") => "Legacy PowerPoint presentation (OLE2)",
            Some("msi") | Some("msp") => "Windows Installer package (OLE2)",
            Some("msg") => "Outlook message (OLE2)",
            _ => "OLE2 compound document",
        };
        return finish(FileKind::Ole2, label.into(), "application/x-ole-storage".into(), ext);
    }
    if bytes.starts_with(b"{\\rtf") {
        return finish(FileKind::Rtf, "RTF document".into(), "application/rtf".into(), ext);
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return finish(FileKind::Gzip, "GZIP compressed data".into(), "application/gzip".into(), ext);
    }
    if bytes.starts_with(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) {
        return finish(FileKind::ImagePng, "PNG image".into(), "image/png".into(), ext);
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return finish(FileKind::ImageJpeg, "JPEG image".into(), "image/jpeg".into(), ext);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return finish(FileKind::ImageGif, "GIF image".into(), "image/gif".into(), ext);
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return finish(FileKind::ImageWebp, "WebP image".into(), "image/webp".into(), ext);
    }
    if bytes.len() >= 26 && bytes.starts_with(b"BM") {
        return finish(FileKind::ImageBmp, "BMP image".into(), "image/bmp".into(), ext);
    }
    // Windows Shell Link: 4-byte header size (0x4C) followed by the LinkCLSID.
    if bytes.len() >= 20
        && bytes.starts_with(&[0x4c, 0x00, 0x00, 0x00])
        && bytes[4..20] == [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46]
    {
        return finish(FileKind::Lnk, "Windows shortcut (.lnk)".into(), "application/x-ms-shortcut".into(), ext);
    }

    // 5. Text vs unknown binary.
    if is_text_like(bytes) {
        if let Some(ext_name) = ext_ref {
            if let Some(label) = script_label(ext_name) {
                return finish(FileKind::Script, label.into(), "text/plain".into(), ext);
            }
        }
        let label = if bytes.starts_with(b"#!") {
            "Script or plain text (shebang)"
        } else {
            "Plain text"
        };
        return finish(FileKind::Text, label.into(), text_mime(ext_ref).into(), ext);
    }

    finish(
        FileKind::Unknown,
        "Unrecognized binary data".into(),
        "application/octet-stream".into(),
        ext,
    )
}

fn finish(
    kind: FileKind,
    label: String,
    mime: String,
    ext: Option<String>,
) -> TypeInfo {
    let mismatch = compute_mismatch(kind, ext.as_deref(), &label);
    TypeInfo {
        kind,
        label,
        mime,
        extension: ext,
        mismatch,
    }
}

fn claimed_label(ext: &str) -> Option<String> {
    let s = match ext {
        "exe" | "dll" | "sys" | "scr" | "com" | "cpl" | "ocx" => "Windows executable",
        "msi" | "msp" => "Windows Installer package",
        "bat" | "cmd" | "ps1" | "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" | "hta" | "psm1" => {
            "script"
        }
        "jar" | "apk" => "Java/Android package",
        "lnk" => "Windows shortcut",
        "pdf" => "PDF document",
        "doc" | "docx" | "docm" | "dot" | "dotx" | "dotm" => "Word document",
        "xls" | "xlsx" | "xlsm" | "xlt" | "xltx" | "xltm" | "xlsb" => "Excel workbook",
        "ppt" | "pptx" | "pptm" | "pot" | "potx" | "potm" | "pps" | "ppsx" | "ppsm" => {
            "PowerPoint presentation"
        }
        "rtf" => "RTF document",
        "txt" | "md" | "markdown" | "csv" | "tsv" | "log" | "rst" => "text document",
        "json" | "xml" | "yaml" | "yml" | "toml" | "ini" | "cfg" | "conf" => "data/text file",
        "html" | "htm" | "xhtml" | "svg" => "web document",
        "jpg" | "jpeg" | "jpe" | "png" | "gif" | "bmp" | "webp" | "tif" | "tiff" | "ico" | "heic" => {
            "image"
        }
        "zip" | "rar" | "7z" | "gz" | "tgz" | "tar" | "bz2" | "xz" | "cab" | "iso" | "img" => {
            "archive or disk image"
        }
        "mp3" | "wav" | "flac" | "mp4" | "mov" | "avi" | "mkv" | "wmv" | "webm" => "media file",
        "py" | "pyw" | "sh" | "bash" | "zsh" | "pl" | "rb" | "php" | "ahk" | "au3" => "script",
        "reg" => "registry script",
        "bin" | "tmp" | "dat" | "db" | "sqlite" | "pak" | "dmp" | "cache" | "lock" => {
            "data file"
        }
        _ => return None,
    };
    Some(format!("{s} (.{ext})"))
}

fn mismatch_other(ext: &str, actual: &str) -> TypeMismatch {
    TypeMismatch {
        claimed: claimed_label(ext).unwrap_or_else(|| format!("file (.{ext})")),
        actual: actual.to_string(),
        extension: ext.to_string(),
        executable: false,
    }
}

fn compute_mismatch(kind: FileKind, ext: Option<&str>, actual: &str) -> Option<TypeMismatch> {
    let ext = ext?;
    match kind {
        FileKind::Pe | FileKind::Elf | FileKind::MachO => {
            let allowed = match kind {
                FileKind::Pe => PE_EXTS,
                FileKind::Elf => ELF_EXTS,
                _ => MACHO_EXTS,
            };
            if allowed.contains(&ext) {
                return None;
            }
            Some(TypeMismatch {
                claimed: claimed_label(ext).unwrap_or_else(|| format!("file extension .{ext}")),
                actual: actual.to_string(),
                extension: ext.to_string(),
                executable: true,
            })
        }
        FileKind::Pdf => (ext != "pdf").then(|| mismatch_other(ext, actual)),
        FileKind::OoxmlWord => (!matches!(ext, "docx" | "docm" | "dotx" | "dotm"))
            .then(|| mismatch_other(ext, actual)),
        FileKind::OoxmlExcel => (!matches!(ext, "xlsx" | "xlsm" | "xltx" | "xltm" | "xlsb" | "xlam"))
            .then(|| mismatch_other(ext, actual)),
        FileKind::OoxmlPowerpoint => (!matches!(ext, "pptx" | "pptm" | "potx" | "potm" | "ppsx" | "ppsm"))
            .then(|| mismatch_other(ext, actual)),
        FileKind::Zip => (!matches!(
            ext,
            "zip" | "zipx" | "jar" | "war" | "ear" | "apk" | "whl" | "nupkg" | "xpi" | "crx"
                | "vsix" | "epub" | "odt" | "ods" | "odp" | "ipa"
        ))
        .then(|| mismatch_other(ext, actual)),
        FileKind::Gzip => (!matches!(ext, "gz" | "tgz" | "svgz")).then(|| mismatch_other(ext, actual)),
        FileKind::Ole2 => (!matches!(
            ext,
            "doc" | "dot" | "xls" | "xlt" | "ppt" | "pot" | "pps" | "msi" | "msp" | "msg"
                | "pub" | "vsd" | "vsdx" | "one" | "ole"
        ))
        .then(|| mismatch_other(ext, actual)),
        FileKind::Rtf => (!matches!(ext, "rtf" | "doc")).then(|| mismatch_other(ext, actual)),
        FileKind::ImagePng => (ext != "png" && ext != "apng").then(|| mismatch_other(ext, actual)),
        FileKind::ImageJpeg => (!matches!(ext, "jpg" | "jpeg" | "jpe" | "jfif"))
            .then(|| mismatch_other(ext, actual)),
        FileKind::ImageGif => (ext != "gif").then(|| mismatch_other(ext, actual)),
        FileKind::ImageWebp => (ext != "webp").then(|| mismatch_other(ext, actual)),
        FileKind::ImageBmp => (!matches!(ext, "bmp" | "dib")).then(|| mismatch_other(ext, actual)),
        FileKind::Lnk => (ext != "lnk").then(|| mismatch_other(ext, actual)),
        FileKind::Script => None, // classified as Script only when the extension is a script extension
        FileKind::Text => {
            if TEXT_EXTS.contains(&ext) {
                None
            } else if claimed_label(ext).is_some() {
                Some(mismatch_other(ext, actual))
            } else {
                None
            }
        }
        FileKind::Unknown => {
            if TEXT_EXTS.contains(&ext) || claimed_label(ext).is_some() && matches!(ext, "pdf" | "doc" | "docx" | "docm" | "xls" | "xlsx" | "xlsm" | "ppt" | "pptx" | "pptm" | "rtf" | "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "gz" | "tgz" | "tar" | "rar" | "7z" | "mp3" | "mp4" | "mov" | "avi" | "mkv") {
                Some(mismatch_other(ext, actual))
            } else {
                None
            }
        }
    }
}

/// Detect deceptive names like invoice.pdf.exe or photo.jpg.scr.
pub fn deceptive_double_extension(file_name: &str) -> Option<DoubleExtension> {
    let base = base_name(file_name).to_ascii_lowercase();
    let final_ext = extension_of(&base)?;
    if !EXEC_FINAL_EXTS.contains(&final_ext.as_str()) {
        return None;
    }
    let stem = &base[..base.len().saturating_sub(final_ext.len() + 1)];
    let disguise = extension_of(stem)?;
    if !DISGUISE_EXTS.contains(&disguise.as_str()) {
        return None;
    }
    // Require a non-empty name before the disguised extension (".pdf.exe" alone is odd but not deceptive).
    let stem_of_stem = &stem[..stem.len().saturating_sub(disguise.len() + 1)];
    if stem_of_stem.trim().is_empty() {
        return None;
    }
    Some(DoubleExtension {
        disguise,
        final_ext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_common_magic_types() {
        assert_eq!(detect(b"%PDF-1.7\n...", "a.pdf").kind, FileKind::Pdf);
        assert_eq!(detect(b"hello world\nthis is text\n", "notes.txt").kind, FileKind::Text);
        assert_eq!(detect(b"Write-Output 'hi'", "script.ps1").kind, FileKind::Script);
        assert_eq!(detect(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0], "a.png").kind, FileKind::ImagePng);
        assert_eq!(detect(&[0, 1, 2, 3, 250, 251, 252, 253], "a.bin").kind, FileKind::Unknown);
    }

    #[test]
    fn double_extension_rules() {
        assert!(deceptive_double_extension("invoice.pdf.exe").is_some());
        assert!(deceptive_double_extension("photo.jpg.scr").is_some());
        assert!(deceptive_double_extension("report.final.docx").is_none());
        assert!(deceptive_double_extension("archive.tar.gz").is_none());
        assert!(deceptive_double_extension("tool.exe").is_none());
    }

    #[test]
    fn text_named_pdf_is_a_mismatch() {
        let info = detect(b"just some plain text\n", "not-really.pdf");
        assert_eq!(info.kind, FileKind::Text);
        let mismatch = info.mismatch.expect("mismatch");
        assert!(!mismatch.executable);
        assert_eq!(mismatch.extension, "pdf");
    }

    #[test]
    fn no_extension_never_mismatches() {
        let info = detect(b"%PDF-1.4\n", "README");
        assert!(info.mismatch.is_none());
    }
}
