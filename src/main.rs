//! PowrX entry point: desktop GUI by default, headless scanner for
//! automation, and the internal `--powrx-worker` sandbox mode.
//!
//! Release GUI builds use the Windows GUI subsystem. When started in a
//! terminal for a CLI mode, the process attaches to the parent console so help
//! and scan output are visible; redirected pipes work as usual.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use powrx::engine::types::{Verdict, MAX_SAMPLE_BYTES};
use powrx::engine::util::{format_unix_utc, human_bytes, truncate_chars};
use powrx::hash_intel::HashIntel;
use powrx::sandbox::{self, SandboxRunner, SandboxedReport};

const EXIT_OK: u8 = 0;
const EXIT_SCAN_FAILED: u8 = 1;
const EXIT_USAGE: u8 = 2;

fn usage_text() -> String {
    format!(
        "PowrX {} — local, process-isolated, explainable file analysis

USAGE
  PowrX.exe                         Open the desktop application
  PowrX.exe --scan <path> [--json]  Scan one file in a sandboxed worker
  PowrX.exe --scan <path> --hash-file <list>
                                      Use an explicit SHA-256 list for this scan
  PowrX.exe --hash-file <list> --scan <path>
                                      Same, with the options in either order
  PowrX.exe --help | --version

SCANNING
  The host never parses the sample. It stages a read-only copy, launches a
  fresh worker process (same executable with --powrx-worker), and the worker
  returns a JSONL stream of progress and the final report. No sample code is
  ever executed: this is static analysis only.

  Files larger than {} are refused.

  With --json, stdout contains one JSON object:
      {{ \"report\": <ScanReport>, \"receipt\": <SandboxReceipt> }}
  Without --json, a readable summary is printed.

  A completed scan exits 0 regardless of verdict (read the verdict from the
  output). Exit 1 means the scan failed; exit 2 means invalid usage.

HASH INTELLIGENCE
  The EICAR test-string digest is built in. An optional local list adds
  malicious and trusted SHA-256 entries. Search order:
    POWRX_HASHES -> %LOCALAPPDATA%\\PowrX\\hashes.txt -> hashes.txt next to the exe

HONEST LIMITS
  Process isolation is not kernel isolation: the worker shares the Windows
  kernel with the host and other processes. No OS-level network block or
  hypervisor is used. See the Sandbox page in the app or the receipt.{}",
        env!("CARGO_PKG_VERSION"),
        human_bytes(MAX_SAMPLE_BYTES),
        ""
    )
}

enum Cli {
    Gui,
    Help,
    Version,
    Worker(Vec<String>),
    Scan {
        path: PathBuf,
        json: bool,
        hash_file: Option<PathBuf>,
    },
}

fn parse_args(args: &[OsString]) -> Result<Cli, String> {
    if args.is_empty() {
        return Ok(Cli::Gui);
    }
    // The worker protocol is internal; keep its arguments opaque.
    if args[0] == "--powrx-worker" || args[0] == "--worker" {
        let rest: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        return Ok(Cli::Worker(rest));
    }

    let mut scan: Option<PathBuf> = None;
    let mut json = false;
    let mut hash_file: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].to_string_lossy();
        match arg.as_ref() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "--json" => {
                json = true;
                i += 1;
            }
            "--scan" => {
                let Some(value) = args.get(i + 1) else {
                    return Err("--scan requires a file path.".to_string());
                };
                if scan.is_some() {
                    return Err("--scan was provided more than once.".to_string());
                }
                scan = Some(PathBuf::from(value));
                i += 2;
            }
            "--hash-file" => {
                let Some(value) = args.get(i + 1) else {
                    return Err("--hash-file requires a path.".to_string());
                };
                hash_file = Some(PathBuf::from(value));
                i += 2;
            }
            _ => {
                if let Some(value) = arg.strip_prefix("--scan=") {
                    if value.is_empty() {
                        return Err("--scan requires a file path.".to_string());
                    }
                    if scan.is_some() {
                        return Err("--scan was provided more than once.".to_string());
                    }
                    scan = Some(PathBuf::from(value));
                    i += 1;
                } else if let Some(value) = arg.strip_prefix("--hash-file=") {
                    if value.is_empty() {
                        return Err("--hash-file requires a path.".to_string());
                    }
                    hash_file = Some(PathBuf::from(value));
                    i += 1;
                } else {
                    return Err(format!(
                        "Unrecognized argument \"{arg}\". Run with --help for usage."
                    ));
                }
            }
        }
    }

    match scan {
        Some(path) => Ok(Cli::Scan {
            path,
            json,
            hash_file,
        }),
        None => {
            if json || hash_file.is_some() {
                Err("--json and --hash-file require --scan <path>.".to_string())
            } else {
                Ok(Cli::Gui)
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    // CLI modes in a release GUI-subsystem build need the parent's console.
    #[cfg(all(windows, not(debug_assertions)))]
    if !args.is_empty() {
        attach_parent_console();
    }

    let cli = match parse_args(&args) {
        Ok(cli) => cli,
        Err(message) => {
            eprintln!("powrx: {message}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match cli {
        Cli::Worker(rest) => {
            let code = sandbox::run_worker(&rest);
            if code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from((code & 0xff) as u8)
            }
        }
        Cli::Help => {
            println!("{}", usage_text());
            ExitCode::from(EXIT_OK)
        }
        Cli::Version => {
            println!("PowrX {}", env!("CARGO_PKG_VERSION"));
            println!("report schema {}", powrx::engine::types::REPORT_SCHEMA_VERSION);
            ExitCode::from(EXIT_OK)
        }
        Cli::Gui => match app::run() {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(err) => {
                eprintln!("powrx: the desktop interface could not start: {err}");
                ExitCode::from(EXIT_SCAN_FAILED)
            }
        },
        Cli::Scan {
            path,
            json,
            hash_file,
        } => run_headless_scan(&path, json, hash_file.as_deref()),
    }
}

fn run_headless_scan(path: &std::path::Path, json: bool, hash_file: Option<&std::path::Path>) -> ExitCode {
    let intel = match hash_file {
        Some(explicit) => HashIntel::load_from_path(explicit),
        None => HashIntel::load(),
    };
    for warning in &intel.status.warnings {
        eprintln!("powrx: hash list: {warning}");
    }

    let runner = match SandboxRunner::current_exe() {
        Ok(runner) => runner,
        Err(err) => {
            eprintln!("powrx: {err}");
            return ExitCode::from(EXIT_SCAN_FAILED);
        }
    };

    let result = runner.scan_file_simple(path, &intel.entries);
    match result {
        Ok(sandboxed) => {
            if json {
                match serde_json::to_string_pretty(&sandboxed) {
                    Ok(text) => println!("{text}"),
                    Err(err) => {
                        eprintln!("powrx: could not serialize the report: {err}");
                        return ExitCode::from(EXIT_SCAN_FAILED);
                    }
                }
            } else {
                print_readable(&sandboxed, &intel.status.state, intel.status.total);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("powrx: scan failed: {err}");
            ExitCode::from(EXIT_SCAN_FAILED)
        }
    }
}

fn print_readable(result: &SandboxedReport, intel_state: &str, intel_total: usize) {
    let report = &result.report;
    let receipt = &result.receipt;
    let verdict_badge = match report.verdict {
        Verdict::Clean => "CLEAN",
        Verdict::Suspicious => "SUSPICIOUS",
        Verdict::Malicious => "MALICIOUS",
    };

    println!("PowrX {} — static analysis report", report.engine_version);
    println!("Verdict : {verdict_badge}  (score {}/100)", report.score);
    println!(
        "File    : {} ({}, {})",
        report.file_name,
        human_bytes(report.size_bytes),
        report.type_info.label
    );
    println!("SHA-256 : {}", report.sha256);
    if report.trusted_override {
        println!("Note    : local trust-list override applied to heuristic score");
    }
    if let Some(hash) = &report.hash_match {
        println!(
            "Hash    : {:?} match — {} (source: {})",
            hash.disposition, hash.label, hash.source
        );
    }
    println!("Summary : {}", report.summary);
    println!();

    if report.findings.is_empty() {
        println!("Findings: none");
    } else {
        println!("Findings ({})", report.findings.len());
        for (index, finding) in report.findings.iter().enumerate() {
            println!(
                "  {:>2}. [{} +{}] {} — {}",
                index + 1,
                finding.severity.label(),
                finding.weight,
                finding.rule_id,
                finding.title
            );
            for line in wrap_text(&finding.detail, 92) {
                println!("        {line}");
            }
            println!(
                "        {} · {} · weight {} · {}",
                finding.engine, finding.category.label(), finding.weight, finding.technique
            );
            let evidence = &finding.evidence;
            match evidence.offset {
                Some(offset) => println!(
                    "        evidence in \"{}\" at byte offset 0x{offset:x}{}",
                    evidence.layer,
                    evidence
                        .length
                        .map(|l| format!(" (length {l})"))
                        .unwrap_or_default()
                ),
                None => println!("        evidence layer: \"{}\"", evidence.layer),
            }
            if let Some(hex) = &evidence.hex {
                println!("        hex   {}", truncate_chars(hex, 110));
            }
            if let Some(ascii) = &evidence.ascii {
                println!("        ascii {}", truncate_chars(ascii, 110));
            }
        }
    }
    println!();

    let cov = &report.coverage;
    println!(
        "Coverage: {:.2}% of raw bytes ({} of {})",
        cov.raw_coverage_percent,
        human_bytes(cov.raw_bytes_scanned),
        human_bytes(cov.raw_bytes_total)
    );
    println!(
        "          entropy {:.2} bits/byte (peak {:.2} at 0x{:x}); ones {:.1}%; printable {:.1}%; zero bytes {:.1}%",
        cov.entropy, cov.max_block_entropy, cov.max_block_offset, cov.ones_percent, cov.printable_percent, cov.zero_percent
    );
    println!(
        "          {} inspected view(s), {} total bytes ({} derived)",
        cov.layers.len(),
        human_bytes(cov.total_view_bytes),
        human_bytes(cov.derived_bytes)
    );
    for layer in &cov.layers {
        let depth = "  ".repeat(layer.depth as usize);
        let note = layer
            .note
            .as_deref()
            .map(|n| format!(" — {n}"))
            .unwrap_or_default();
        println!(
            "          {depth}- [{}] {} ({}, {}){}",
            layer.status.label(),
            layer.name,
            layer.kind,
            human_bytes(layer.bytes),
            note
        );
    }
    if cov.caveats.is_empty() {
        println!("Caveats : none");
    } else {
        println!("Caveats ({})", cov.caveats.len());
        for caveat in &cov.caveats {
            for (i, line) in wrap_text(caveat, 94).into_iter().enumerate() {
                if i == 0 {
                    println!("  ! {line}");
                } else {
                    println!("    {line}");
                }
            }
        }
    }
    println!();

    let hash_note = match report.modified_unix {
        Some(ts) => format!("modified {}", format_unix_utc(ts)),
        None => "modification time unavailable".to_string(),
    };
    println!("Sandbox receipt");
    println!("  job            {}", receipt.job_id);
    println!(
        "  worker         pid {} ({})",
        receipt
            .worker_pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        receipt.worker_exe
    );
    println!(
        "  isolation      separate process; Windows Job Object {}; kill-on-close; {} active process; {} memory; {} s CPU; {} s wall",
        if receipt.job_object_assigned { "assigned" } else { "not available on this platform" },
        receipt.limits.active_process_limit,
        human_bytes(receipt.limits.memory_limit_bytes),
        receipt.limits.cpu_limit_ms / 1000,
        receipt.limits.wall_timeout_ms / 1000
    );
    println!(
        "  run            {} ms; exit code {}; staging removed: {}; stdout protocol ok: {}",
        receipt.duration_ms,
        receipt
            .worker_exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "none".to_string()),
        receipt.staging_removed,
        receipt.stdout_protocol_ok
    );
    println!(
        "  hash intel     {intel_state} ({intel_total} local entries); sample file: {hash_note}"
    );
    println!("  NOTE: process isolation is not kernel isolation. The worker shares the OS kernel;");
    println!("        no OS-level network egress block or hypervisor is used. Static analysis only;");
    println!("        the sample was never executed. Full enforced and not-enforced lists are in --json.");
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word.chars().count() <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console() {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
        fn GetStdHandle(std_handle: u32) -> *mut c_void;
        fn SetStdHandle(std_handle: u32, handle: *mut c_void) -> i32;
        fn GetFileType(handle: *mut c_void) -> u32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            disposition: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
    }

    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ATTACH_PARENT_PROCESS: u32 = -1i32 as u32;
    const FILE_TYPE_UNKNOWN: u32 = 0;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    const GENERIC_READ_WRITE: u32 = 0xC000_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x3;
    const OPEN_EXISTING: u32 = 3;

    unsafe {
        let existing = GetStdHandle(STD_OUTPUT_HANDLE);
        let redirected = !existing.is_null()
            && existing != INVALID_HANDLE_VALUE
            && GetFileType(existing) != FILE_TYPE_UNKNOWN;
        if redirected {
            return;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        let wide: Vec<u16> = std::ffi::OsStr::new("CONOUT$")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        for std_handle in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = CreateFileW(
                wide.as_ptr(),
                GENERIC_READ_WRITE,
                FILE_SHARE_READ_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                SetStdHandle(std_handle, handle);
            }
        }
    }
}
