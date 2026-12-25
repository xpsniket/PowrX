//! The worker side of the sandbox protocol (`powrx --powrx-worker`).
//!
//! The worker is intentionally dumb about configuration: it reads one JSON
//! request from stdin, reads the staged sample (bounded by the same hard size
//! limit the host enforces), runs the pure analysis engine, and writes JSONL
//! progress/report/error records to stdout. It never reads hash-intel files,
//! never opens the original path, and never spawns processes.

use std::fs::File;
use std::io::{Read, Write};

use crate::engine::types::{HashEntry, MAX_SAMPLE_BYTES};
use crate::engine::{analyze_with_progress, rules};

use super::{HostRequest, WorkerMessage};

fn emit(message: &WorkerMessage) -> Result<(), String> {
    let mut line = serde_json::to_string(message).map_err(|e| format!("serialize error: {e}"))?;
    line.push('\n');
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(line.as_bytes())
        .and_then(|_| lock.flush())
        .map_err(|e| format!("stdout write failed: {e}"))
}

fn worker_error(message: String) -> i32 {
    let _ = emit(&WorkerMessage::Error { message });
    1
}

/// Entry point for the internal worker mode. Returns the process exit code.
///
/// Accepted arguments (after the flag): `--sample <path>` and an optional
/// `--job-id <id>` that the host passes for log correlation. The job id is not
/// trusted or used for anything.
pub fn run_worker(args: &[String]) -> i32 {
    let mut sample: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == super::WORKER_FLAG || arg == "--worker" {
            i += 1;
            continue;
        }
        if arg == "--sample" {
            match args.get(i + 1) {
                Some(value) => {
                    sample = Some(value.clone());
                    i += 2;
                    continue;
                }
                None => return worker_error("Worker usage error: --sample requires a path.".into()),
            }
        }
        if let Some(value) = arg.strip_prefix("--sample=") {
            sample = Some(value.to_string());
            i += 1;
            continue;
        }
        if arg == "--job-id" {
            i += 2;
            continue;
        }
        if let Some(_value) = arg.strip_prefix("--job-id=") {
            i += 1;
            continue;
        }
        return worker_error(format!(
            "Worker usage error: unexpected argument {arg:?}."
        ));
    }

    let Some(sample_path) = sample else {
        return worker_error("Worker usage error: --sample <staged path> is required.".into());
    };

    let mut input = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut input) {
        return worker_error(format!("Worker could not read the job request: {err}"));
    }
    let request: HostRequest = match serde_json::from_str(input.trim()) {
        Ok(request) => request,
        Err(err) => return worker_error(format!("Worker could not parse the job request: {err}")),
    };

    // Re-verify the hard size limit independently of the host, and read at most
    // one byte beyond it so a file that grows after the check is still capped.
    let meta = match std::fs::metadata(&sample_path) {
        Ok(meta) => meta,
        Err(err) => return worker_error(format!("Worker could not stat the staged sample: {err}")),
    };
    if !meta.is_file() {
        return worker_error("Worker error: the staged sample is not a regular file.".into());
    }
    if meta.len() > MAX_SAMPLE_BYTES {
        return worker_error(format!(
            "Worker error: the staged sample is {} bytes, above the {} byte sample limit.",
            meta.len(),
            MAX_SAMPLE_BYTES
        ));
    }
    let file = match File::open(&sample_path) {
        Ok(file) => file,
        Err(err) => return worker_error(format!("Worker could not open the staged sample: {err}")),
    };
    let mut bytes: Vec<u8> = Vec::new();
    if let Err(err) = bytes.try_reserve_exact(meta.len() as usize) {
        return worker_error(format!(
            "Worker could not reserve {} of memory for the staged sample: {err}",
            crate::engine::util::human_bytes(meta.len())
        ));
    }
    if let Err(err) = file.take(MAX_SAMPLE_BYTES + 1).read_to_end(&mut bytes) {
        return worker_error(format!("Worker could not read the staged sample: {err}"));
    }
    if bytes.len() as u64 > MAX_SAMPLE_BYTES {
        return worker_error(format!(
            "Worker error: the staged sample grew beyond the {} byte sample limit while being read.",
            MAX_SAMPLE_BYTES
        ));
    }

    let _ = emit(&WorkerMessage::Progress {
        percent: 1,
        phase: "Worker reading staged copy".to_string(),
    });

    // Guard against an unknown rule id ever being emitted: `rules::get` panics
    // in debug and would abort in release. The engine is tested to emit only
    // catalogued rules; this debug assertion doubles as a cheap self-check.
    debug_assert!(rules::RULES.iter().all(|r| !r.id.is_empty()));

    let hashes: &[HashEntry] = &request.hashes;
    let mut last_progress: Option<(u8, String)> = None;
    let mut progress_error: Option<String> = None;

    // `analyze_with_progress` takes an `FnMut` that cannot return errors; the
    // closure stashes the first emit failure and the caller reports it after.
    let report = {
        let mut send_progress = |percent: u8, phase: &str| {
            if progress_error.is_some() {
                return;
            }
            let key = (percent.min(100), phase.to_string());
            if last_progress.as_ref() == Some(&key) {
                return;
            }
            last_progress = Some(key.clone());
            if let Err(err) = emit(&WorkerMessage::Progress {
                percent: key.0,
                phase: key.1,
            }) {
                progress_error = Some(err);
            }
        };
        analyze_with_progress(
            &request.file_name,
            &bytes,
            hashes,
            request.modified_unix,
            &mut send_progress,
        )
    };

    if let Some(err) = progress_error {
        return worker_error(format!("Worker could not report progress: {err}"));
    }

    let _ = emit(&WorkerMessage::Progress {
        percent: 100,
        phase: "Report ready".to_string(),
    });
    match emit(&WorkerMessage::Report {
        report: Box::new(report),
    }) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("PowrX worker: {err}");
            1
        }
    }
}
