//! Host side of the sandbox: bounded staging, worker launch, Job Object
//! assignment, JSONL consumption, timeout/cancel enforcement and cleanup.

use std::ffi::c_void;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

use crate::engine::types::{HashEntry, ScanReport, MAX_SAMPLE_BYTES};
use crate::engine::util::{human_bytes, truncate_chars};

use super::{
    HostRequest, SandboxLimits, SandboxReceipt, SandboxedReport, WorkerMessage,
    ENFORCED_BOUNDARIES, ENFORCED_BOUNDARIES_NO_JOB, NOT_ENFORCED_BOUNDARIES, WORKER_FLAG,
};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_JOB_TIME,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_PROCESS_TIME,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

#[cfg(windows)]
const WORKER_CREATION_FLAGS: u32 = CREATE_NO_WINDOW;

/// Upper bounds for data accepted from the worker process, so a malfunctioning
/// worker cannot make the host allocate without limit.
const MAX_WORKER_STDOUT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WORKER_STDERR_BYTES: u64 = 16 * 1024;
const MAX_PROTOCOL_ERRORS: usize = 8;
const MAX_HASH_REQUEST_BYTES: usize = 8 * 1024 * 1024;

/// Category of a sandbox failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxErrorKind {
    /// The chosen input is not a regular file, or cannot be read.
    Input,
    /// The file exceeds the hard sample-size limit.
    TooLarge,
    /// Staging or cleanup I/O failed.
    Io,
    /// The job could not be placed inside its isolation boundary.
    Isolation,
    /// The host wall-clock timeout terminated the worker.
    Timeout,
    /// The caller cancelled the scan and the worker was terminated.
    Cancelled,
    /// The worker failed, crashed or emitted a protocol error.
    Worker,
    /// The worker executable or request could not be prepared.
    Internal,
}

/// A sandbox failure with a user-presentable message.
#[derive(Debug, Clone)]
pub struct SandboxError {
    pub kind: SandboxErrorKind,
    pub message: String,
}

impl SandboxError {
    pub(crate) fn new(kind: SandboxErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SandboxError {}

/// Runs scans as isolated worker jobs. By default the worker is the current
/// executable; tests can point it at the built `powrx` binary explicitly.
#[derive(Debug, Clone)]
pub struct SandboxRunner {
    worker_exe: PathBuf,
    limits: SandboxLimits,
}

impl SandboxRunner {
    /// Runner that re-launches the current executable as the worker.
    pub fn current_exe() -> Result<Self, SandboxError> {
        let exe = std::env::current_exe().map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Internal,
                format!("Could not resolve the current executable path: {e}"),
            )
        })?;
        Ok(Self::with_worker_exe(exe))
    }

    /// Runner with an explicit worker executable (used by tests and tooling).
    pub fn with_worker_exe(worker_exe: impl Into<PathBuf>) -> Self {
        Self {
            worker_exe: worker_exe.into(),
            limits: SandboxLimits::default(),
        }
    }

    /// Override the job limits. Intended for tests that exercise timeouts.
    pub fn with_limits(mut self, limits: SandboxLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn limits(&self) -> SandboxLimits {
        self.limits
    }

    pub fn worker_exe(&self) -> &Path {
        &self.worker_exe
    }

    /// Stage `source`, run one isolated worker job and return the report with
    /// its receipt. `progress` is called on this thread with `(percent, phase)`
    /// and `cancel` is polled while the worker runs.
    pub fn scan_file(
        &self,
        source: &Path,
        intel: &[HashEntry],
        progress: &mut dyn FnMut(u8, &str),
        cancel: &dyn Fn() -> bool,
    ) -> Result<SandboxedReport, SandboxError> {
        let meta = fs::metadata(source).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Input,
                format!("Cannot read \"{}\": {e}", source.display()),
            )
        })?;
        if !meta.is_file() {
            return Err(SandboxError::new(
                SandboxErrorKind::Input,
                format!("\"{}\" is not a regular file.", source.display()),
            ));
        }
        if meta.len() > MAX_SAMPLE_BYTES {
            return Err(SandboxError::new(
                SandboxErrorKind::TooLarge,
                format!(
                    "\"{}\" is {}; the hard sample limit is {}. Choose a smaller file.",
                    source.display(),
                    human_bytes(meta.len()),
                    human_bytes(MAX_SAMPLE_BYTES)
                ),
            ));
        }
        if cancel() {
            return Err(SandboxError::new(
                SandboxErrorKind::Cancelled,
                "Scan cancelled before the worker was launched.",
            ));
        }

        let modified_unix = unix_mtime(&meta);
        let file_name = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "sample.bin".to_string());

        let request = HostRequest {
            file_name,
            modified_unix,
            hashes: intel.to_vec(),
        };
        let request_json = serde_json::to_string(&request).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Internal,
                format!("Could not serialize the job request: {e}"),
            )
        })?;
        if request_json.len() > MAX_HASH_REQUEST_BYTES {
            return Err(SandboxError::new(
                SandboxErrorKind::Internal,
                format!(
                    "The hash-intelligence request ({} bytes) is too large to send to the worker.",
                    request_json.len()
                ),
            ));
        }

        let job_id = format!("job-{}", uuid::Uuid::new_v4().simple());
        let jobs_root = std::env::temp_dir().join("powrx").join("jobs");
        let job_dir = jobs_root.join(&job_id);
        fs::create_dir_all(&job_dir).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Io,
                format!(
                    "Could not create the ephemeral staging directory \"{}\": {e}",
                    job_dir.display()
                ),
            )
        })?;
        let staged = job_dir.join("sample.bin");

        let staged_bytes = match stage_sample(source, &staged) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = cleanup_job_dir(&job_dir, &staged);
                return Err(err);
            }
        };

        let started = Instant::now();
        let outcome = self.spawn_and_collect(&job_id, &staged, &request_json, progress, cancel);
        let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let staging_removed = cleanup_job_dir(&job_dir, &staged);
        // Best-effort tidy-up of the shared parent if it is now empty.
        let _ = fs::remove_dir(&jobs_root);

        let outcome = outcome?;
        let cleanup_note = if staging_removed {
            String::new()
        } else {
            " Warning: the ephemeral staging directory could not be fully removed.".to_string()
        };

        if outcome.cancelled {
            return Err(SandboxError::new(
                SandboxErrorKind::Cancelled,
                format!("Scan cancelled; the worker job was terminated and cleanup attempted.{cleanup_note}"),
            ));
        }
        if outcome.timed_out {
            return Err(SandboxError::new(
                SandboxErrorKind::Timeout,
                format!(
                    "The scan exceeded the {} s wall-clock limit and the worker job was terminated (CPU limit {} s).{cleanup_note}",
                    self.limits.wall_timeout_ms as f64 / 1000.0,
                    self.limits.cpu_limit_ms as f64 / 1000.0
                ),
            ));
        }
        if let Some(message) = outcome.worker_error {
            return Err(SandboxError::new(
                SandboxErrorKind::Worker,
                format!("The analysis worker reported an error: {message}{cleanup_note}"),
            ));
        }
        if let Some(message) = outcome.post_eof_hang {
            return Err(SandboxError::new(
                SandboxErrorKind::Worker,
                format!("{message}{cleanup_note}"),
            ));
        }

        let Some(report) = outcome.report else {
            let stderr_note = outcome
                .stderr_excerpt
                .as_deref()
                .map(|s| format!(" Worker stderr: {s}"))
                .unwrap_or_default();
            let exit_note = outcome
                .exit_code
                .map(|c| format!("exit code {c}"))
                .unwrap_or_else(|| "an unknown exit status".to_string());
            let protocol_note = if outcome.protocol_errors.is_empty() {
                String::new()
            } else {
                format!(" Protocol issues: {}.", outcome.protocol_errors.join("; "))
            };
            return Err(SandboxError::new(
                SandboxErrorKind::Worker,
                format!(
                    "The worker ended with {exit_note} without returning a report.{stderr_note}{protocol_note}{cleanup_note}"
                ),
            ));
        };

        if outcome.exit_code != Some(0) {
            return Err(SandboxError::new(
                SandboxErrorKind::Worker,
                format!(
                    "The worker returned a report but exited with {} instead of 0; the result was discarded.{cleanup_note}",
                    outcome
                        .exit_code
                        .map(|c| format!("code {c}"))
                        .unwrap_or_else(|| "an unknown status".to_string())
                ),
            ));
        }
        let _ = staged_bytes;

        let enforced = if outcome.job_object_assigned {
            ENFORCED_BOUNDARIES
        } else {
            ENFORCED_BOUNDARIES_NO_JOB
        };
        let receipt = SandboxReceipt {
            job_id,
            worker_pid: outcome.worker_pid,
            worker_exe: self.worker_exe.display().to_string(),
            job_object_assigned: outcome.job_object_assigned,
            limits: self.limits,
            duration_ms,
            timed_out: outcome.timed_out,
            cancelled: outcome.cancelled,
            worker_exit_code: outcome.exit_code,
            stdout_protocol_ok: outcome.protocol_errors.is_empty(),
            stderr_excerpt: outcome.stderr_excerpt,
            staging_removed,
            enforced: enforced.iter().map(|s| s.to_string()).collect(),
            not_enforced: NOT_ENFORCED_BOUNDARIES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };

        Ok(SandboxedReport { report, receipt })
    }

    /// Scan without progress reporting or cancellation.
    pub fn scan_file_simple(
        &self,
        source: &Path,
        intel: &[HashEntry],
    ) -> Result<SandboxedReport, SandboxError> {
        self.scan_file(source, intel, &mut |_, _| {}, &|| false)
    }

    fn spawn_and_collect(
        &self,
        job_id: &str,
        staged: &Path,
        request_json: &str,
        progress: &mut dyn FnMut(u8, &str),
        cancel: &dyn Fn() -> bool,
    ) -> Result<RawOutcome, SandboxError> {
        if !self.worker_exe.is_file() {
            return Err(SandboxError::new(
                SandboxErrorKind::Internal,
                format!(
                    "Worker executable \"{}\" does not exist.",
                    self.worker_exe.display()
                ),
            ));
        }

        let platform_job = PlatformJob::create(&self.limits)?;

        let mut command = Command::new(&self.worker_exe);
        command
            .arg(WORKER_FLAG)
            .arg("--sample")
            .arg(staged)
            .arg("--job-id")
            .arg(job_id)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        // Minimal environment: only what Windows itself needs to locate the
        // system directory. No PATH, TEMP, user profile or proxy variables.
        for key in ["SYSTEMROOT", "WINDIR", "SYSTEMDRIVE"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        #[cfg(windows)]
        {
            command.creation_flags(WORKER_CREATION_FLAGS);
        }

        let mut child = command.spawn().map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Internal,
                format!(
                    "Could not launch worker \"{}\": {e}",
                    self.worker_exe.display()
                ),
            )
        })?;
        let worker_pid = child.id();

        // Assign the worker to the Job Object before sending any request. The
        // worker cannot do work before it receives stdin, so assignment is
        // complete before untrusted bytes are touched.
        let job_object_assigned = match platform_job.assign(&child) {
            Ok(assigned) => assigned,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };

        // Send the request and close stdin so the worker sees EOF.
        let write_result = match child.stdin.take() {
            Some(mut stdin) => stdin
                .write_all(request_json.as_bytes())
                .and_then(|_| stdin.write_all(b"\n"))
                .and_then(|_| stdin.flush()),
            None => Ok(()),
        };
        let stdin_error = write_result.err();

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let (tx, rx) = mpsc::channel::<WorkerEvent>();
        let stdout_handle = std::thread::spawn(move || {
            let Some(stdout) = stdout else {
                return;
            };
            let mut reader = BufReader::new(stdout.take(MAX_WORKER_STDOUT_BYTES));
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        let Ok(line) = std::str::from_utf8(&buf) else {
                            let _ = tx.send(WorkerEvent::ProtocolError(
                                "Worker emitted non-UTF-8 output.".to_string(),
                            ));
                            continue;
                        };
                        let line = line.trim();
                        if line.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<WorkerMessage>(line) {
                            Ok(WorkerMessage::Progress { percent, phase }) => {
                                let _ = tx.send(WorkerEvent::Progress {
                                    percent: percent.min(100),
                                    phase,
                                });
                            }
                            Ok(WorkerMessage::Report { report }) => {
                                let _ = tx.send(WorkerEvent::Report(*report));
                            }
                            Ok(WorkerMessage::Error { message }) => {
                                let _ = tx.send(WorkerEvent::WorkerError(message));
                            }
                            Err(err) => {
                                // Malformed JSONL is reported as a protocol
                                // error; output beyond the cap is cut off and
                                // surfaces as a parse error or a hang.
                                let _ = tx.send(WorkerEvent::ProtocolError(format!(
                                    "Unparseable worker output line ({err})."
                                )));
                            }
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(WorkerEvent::ProtocolError(format!(
                            "Could not read worker output: {err}"
                        )));
                        break;
                    }
                }
            }
            let _ = tx.send(WorkerEvent::Eof);
        });
        let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Some(stderr) = stderr {
                let _ = stderr.take(MAX_WORKER_STDERR_BYTES).read_to_end(&mut buf);
            }
            buf
        });

        let started = Instant::now();
        let wall = Duration::from_millis(self.limits.wall_timeout_ms.max(1));
        let deadline = started + wall;

        let mut report: Option<ScanReport> = None;
        let mut worker_error: Option<String> = None;
        let mut protocol_errors: Vec<String> = Vec::new();
        let mut timed_out = false;
        let mut cancelled = false;
        let mut saw_eof = false;
        let mut status: Option<ExitStatus> = None;

        loop {
            if !saw_eof {
                match rx.recv_timeout(Duration::from_millis(15)) {
                    Ok(event) => match event {
                        WorkerEvent::Progress { percent, phase } => {
                            progress(percent.min(100), &phase);
                        }
                        WorkerEvent::Report(value) => {
                            report = Some(value);
                        }
                        WorkerEvent::WorkerError(message) => {
                            worker_error = Some(message);
                        }
                        WorkerEvent::ProtocolError(message) => {
                            if protocol_errors.len() < MAX_PROTOCOL_ERRORS {
                                protocol_errors.push(message);
                            }
                        }
                        WorkerEvent::Eof => {
                            saw_eof = true;
                        }
                    },
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        saw_eof = true;
                    }
                }
            }

            if status.is_none() {
                match child.try_wait() {
                    Ok(Some(exit)) => status = Some(exit),
                    Ok(None) => {}
                    Err(err) => {
                        if protocol_errors.len() < MAX_PROTOCOL_ERRORS {
                            protocol_errors.push(format!("Could not query worker status: {err}"));
                        }
                    }
                }
            }

            if saw_eof {
                break;
            }
            if cancel() {
                cancelled = true;
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
        }

        let mut post_eof_hang: Option<String> = None;
        if timed_out || cancelled {
            platform_job.terminate(&mut child, job_object_assigned);
            status = wait_child_bounded(&mut child, Duration::from_secs(3)).or(status);
            // Drain anything the reader thread already queued; do not block.
            while let Ok(event) = rx.try_recv() {
                if let WorkerEvent::Report(value) = event {
                    report = Some(value);
                }
            }
        } else {
            // stdout reached EOF. The worker should exit promptly; give it a
            // short grace period, then terminate the job to avoid hanging.
            if status.is_none() {
                status = wait_child_bounded(&mut child, Duration::from_secs(2));
            }
            if status.is_none() {
                platform_job.terminate(&mut child, job_object_assigned);
                status = wait_child_bounded(&mut child, Duration::from_secs(2));
                post_eof_hang = Some(
                    "The worker closed its output stream but did not exit; the job was terminated."
                        .to_string(),
                );
            }
        }

        // Close the job object first (kill-on-close catches any stray process),
        // then join the reader threads. Terminating the job closes the write
        // ends of the pipes, so both reader threads finish promptly.
        drop(platform_job);
        let _ = stdout_handle.join();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        let stderr_excerpt = {
            let text = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
            if text.is_empty() {
                None
            } else {
                Some(truncate_chars(&text, 600))
            }
        };

        if let Some(err) = stdin_error {
            if protocol_errors.len() < MAX_PROTOCOL_ERRORS {
                protocol_errors.push(format!("Could not send the job request: {err}"));
            }
        }

        // Read the exit code directly, in case `try_wait` raced with status.
        let exit_code = status.and_then(|s| s.code());
        let _ = ExitStatus::success;

        Ok(RawOutcome {
            report,
            worker_pid: Some(worker_pid),
            job_object_assigned,
            timed_out,
            cancelled,
            exit_code,
            protocol_errors,
            worker_error,
            stderr_excerpt,
            post_eof_hang,
        })
    }
}

/// Stage a read-only copy of `source` at `dest`, never copying more than the
/// hard sample limit. Returns the number of bytes copied.
fn stage_sample(source: &Path, dest: &Path) -> Result<u64, SandboxError> {
    let mut src = File::open(source).map_err(|e| {
        SandboxError::new(
            SandboxErrorKind::Input,
            format!("Cannot open \"{}\": {e}", source.display()),
        )
    })?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Io,
                format!(
                    "Could not create the staged copy \"{}\": {e}",
                    dest.display()
                ),
            )
        })?;

    let mut limited = (&mut src).take(MAX_SAMPLE_BYTES + 1);
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = limited.read(&mut buf).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Input,
                format!("Could not read \"{}\": {e}", source.display()),
            )
        })?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > MAX_SAMPLE_BYTES {
            return Err(SandboxError::new(
                SandboxErrorKind::TooLarge,
                format!(
                    "\"{}\" exceeds the hard sample limit of {}.",
                    source.display(),
                    human_bytes(MAX_SAMPLE_BYTES)
                ),
            ));
        }
        dst.write_all(&buf[..read]).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Io,
                format!("Could not write staged copy \"{}\": {e}", dest.display()),
            )
        })?;
    }
    dst.flush().map_err(|e| {
        SandboxError::new(
            SandboxErrorKind::Io,
            format!("Could not flush staged copy \"{}\": {e}", dest.display()),
        )
    })?;
    drop(dst);

    let mut perms = fs::metadata(dest).map_err(|e| {
        SandboxError::new(
            SandboxErrorKind::Io,
            format!("Could not stat staged copy: {e}"),
        )
    })?
    .permissions();
    if !perms.readonly() {
        perms.set_readonly(true);
        fs::set_permissions(dest, perms).map_err(|e| {
            SandboxError::new(
                SandboxErrorKind::Io,
                format!("Could not mark staged copy read-only: {e}"),
            )
        })?;
    }

    Ok(total)
}

/// Remove the ephemeral job directory, clearing the read-only attribute on the
/// staged file first. Returns true only when the directory no longer exists.
fn cleanup_job_dir(job_dir: &Path, staged: &Path) -> bool {
    if let Ok(meta) = fs::metadata(staged) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(staged, perms);
        }
    }
    if fs::remove_dir_all(job_dir).is_ok() {
        return true;
    }
    // Retry once after clearing read-only attributes on anything that remains.
    clear_readonly_tree(job_dir);
    let _ = fs::remove_dir_all(job_dir);
    !job_dir.exists()
}

fn clear_readonly_tree(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                clear_readonly_tree(&entry.path());
            }
        }
    } else {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn unix_mtime(meta: &fs::Metadata) -> Option<i64> {
    let modified = meta.modified().ok()?;
    match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).ok(),
        Err(err) => i64::try_from(err.duration().as_secs())
            .ok()
            .map(|secs| -secs),
    }
}

fn wait_child_bounded(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let end = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= end {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

enum WorkerEvent {
    Progress { percent: u8, phase: String },
    Report(ScanReport),
    WorkerError(String),
    ProtocolError(String),
    Eof,
}

struct RawOutcome {
    report: Option<ScanReport>,
    worker_pid: Option<u32>,
    job_object_assigned: bool,
    timed_out: bool,
    cancelled: bool,
    exit_code: Option<i32>,
    protocol_errors: Vec<String>,
    worker_error: Option<String>,
    stderr_excerpt: Option<String>,
    post_eof_hang: Option<String>,
}

// ---------------------------------------------------------------------------
// Windows Job Object implementation
// ---------------------------------------------------------------------------

#[cfg(windows)]
struct PlatformJob {
    handle: HANDLE,
}

#[cfg(windows)]
impl PlatformJob {
    fn create(limits: &SandboxLimits) -> Result<Self, SandboxError> {
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle == 0 {
            return Err(SandboxError::new(
                SandboxErrorKind::Isolation,
                format!(
                    "Could not create a Windows Job Object (error {}); refusing to run the worker without its isolation boundary.",
                    unsafe { GetLastError() }
                ),
            ));
        }
        let job = Self { handle };

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_TIME
            | JOB_OBJECT_LIMIT_JOB_TIME;
        info.BasicLimitInformation.ActiveProcessLimit = limits.active_process_limit.max(1);
        // Job time limits are expressed in 100-nanosecond units.
        let cpu_ticks = limits.cpu_limit_ms.saturating_mul(10_000).min(i64::MAX as u64) as i64;
        info.BasicLimitInformation.PerProcessUserTimeLimit = cpu_ticks;
        info.BasicLimitInformation.PerJobUserTimeLimit = cpu_ticks;
        info.JobMemoryLimit = limits.memory_limit_bytes.min(usize::MAX as u64) as usize;
        info.ProcessMemoryLimit = limits.memory_limit_bytes.min(usize::MAX as u64) as usize;

        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JobObjectExtendedLimitInformation,
                &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(SandboxError::new(
                SandboxErrorKind::Isolation,
                format!(
                    "Could not configure the Windows Job Object limits (error {code}); refusing to run the worker without them."
                ),
            ));
        }
        Ok(job)
    }

    fn assign(&self, child: &Child) -> Result<bool, SandboxError> {
        let process = child.as_raw_handle() as isize as HANDLE;
        let ok = unsafe { AssignProcessToJobObject(self.handle, process) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(SandboxError::new(
                SandboxErrorKind::Isolation,
                format!(
                    "Could not assign the worker process to its Job Object (error {code}); refusing to run it outside the isolation boundary."
                ),
            ));
        }
        Ok(true)
    }

    fn terminate(&self, child: &mut Child, assigned: bool) {
        if assigned && self.handle != 0 {
            unsafe {
                TerminateJobObject(self.handle, 1);
            }
        } else {
            let _ = child.kill();
        }
        // Give the kernel a brief moment, but never block forever.
        let _ = wait_child_bounded(child, Duration::from_millis(500));
    }
}

#[cfg(windows)]
impl Drop for PlatformJob {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Portable fallback (no Job Object). Used only when built for non-Windows.
// ---------------------------------------------------------------------------

#[cfg(not(windows))]
struct PlatformJob;

#[cfg(not(windows))]
impl PlatformJob {
    fn create(_limits: &SandboxLimits) -> Result<Self, SandboxError> {
        Ok(Self)
    }

    fn assign(&self, _child: &Child) -> Result<bool, SandboxError> {
        Ok(false)
    }

    fn terminate(&self, child: &mut Child, _assigned: bool) {
        let _ = child.kill();
        let _ = wait_child_bounded(child, Duration::from_millis(500));
    }
}

// ---------------------------------------------------------------------------
// Public convenience functions
// ---------------------------------------------------------------------------

/// Run a scan through a worker launched from the current executable, with
/// progress and cancellation callbacks.
pub fn scan_file_with_progress(
    source: &Path,
    intel: &[HashEntry],
    progress: &mut dyn FnMut(u8, &str),
    cancel: &dyn Fn() -> bool,
) -> Result<SandboxedReport, SandboxError> {
    SandboxRunner::current_exe()?.scan_file(source, intel, progress, cancel)
}

/// Run a scan through an isolated worker launched from the current executable.
pub fn scan_file(source: &Path, intel: &[HashEntry]) -> Result<SandboxedReport, SandboxError> {
    SandboxRunner::current_exe()?.scan_file_simple(source, intel)
}
