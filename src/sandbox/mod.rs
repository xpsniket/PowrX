//! Host/worker process isolation for untrusted sample analysis.
//!
//! # What this is
//!
//! The GUI host never parses sample bytes. For every scan it copies the chosen
//! file to an ephemeral read-only staging path, launches a fresh worker process
//! from the same executable (`--powrx-worker`), sends the job request over the
//! worker's stdin, and reads progress and the final report as JSON Lines from
//! stdout. On Windows the worker is placed in a Job Object (kill-on-close, one
//! active process, memory and CPU limits) before the request is delivered.
//!
//! # What this is not
//!
//! This is **process isolation, not kernel isolation**. A user-mode program
//! cannot detach itself from the operating system kernel: the worker shares the
//! Windows kernel and its network stack with the host and every other process
//! on the device. See [`NOT_ENFORCED_BOUNDARIES`] and [`SandboxReceipt`].

use serde::{Deserialize, Serialize};

use crate::engine::types::{HashEntry, ScanReport};

mod host;
mod worker;

pub use host::{
    scan_file, scan_file_with_progress, SandboxError, SandboxErrorKind, SandboxRunner,
};
pub use worker::run_worker;

/// Name of the internal worker flag. Not part of the public interface.
pub const WORKER_FLAG: &str = "--powrx-worker";

/// Wall-clock ceiling for one worker job (the host terminates the job).
pub const WALL_TIMEOUT_MS: u64 = 180_000;
/// User-mode CPU time ceiling per worker process (enforced by the Job Object).
pub const CPU_LIMIT_MS: u64 = 120_000;
/// Committed-memory ceiling for the job and each worker process. Sized so a
/// 1 GB sample can be staged in memory and analyzed without hitting the cap.
pub const MEMORY_LIMIT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum number of processes that may exist in the job at once.
pub const ACTIVE_PROCESS_LIMIT: u32 = 1;

/// Limits applied to every worker job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub wall_timeout_ms: u64,
    pub cpu_limit_ms: u64,
    pub memory_limit_bytes: u64,
    pub active_process_limit: u32,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            wall_timeout_ms: WALL_TIMEOUT_MS,
            cpu_limit_ms: CPU_LIMIT_MS,
            memory_limit_bytes: MEMORY_LIMIT_BYTES,
            active_process_limit: ACTIVE_PROCESS_LIMIT,
        }
    }
}

/// The JSON request written to the worker's stdin (one line, then EOF).
///
/// Only the base name of the sample, its modification time and the SHA-256
/// intelligence entries are sent. The original path never enters the worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRequest {
    pub file_name: String,
    pub modified_unix: Option<i64>,
    pub hashes: Vec<HashEntry>,
}

/// One JSONL record emitted by the worker on stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerMessage {
    Progress { percent: u8, phase: String },
    Report { report: Box<ScanReport> },
    Error { message: String },
}

/// Evidence of how one scan was isolated, returned alongside every report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxReceipt {
    /// Host-generated identifier for the ephemeral job directory.
    pub job_id: String,
    /// Process id of the worker, when it was spawned.
    pub worker_pid: Option<u32>,
    /// Executable that ran as the worker.
    pub worker_exe: String,
    /// True when the worker was assigned to the Windows Job Object before the
    /// request was sent. Always false on non-Windows fallback builds.
    pub job_object_assigned: bool,
    pub limits: SandboxLimits,
    /// Wall-clock lifetime of the job (staging copy excluded).
    pub duration_ms: u64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub worker_exit_code: Option<i32>,
    /// False when the worker emitted malformed JSON or exceeded the output cap.
    pub stdout_protocol_ok: bool,
    /// Bounded excerpt of worker stderr, for diagnosing failures.
    pub stderr_excerpt: Option<String>,
    /// True when the staging directory was deleted after the job.
    pub staging_removed: bool,
    /// Boundaries that were enforced for this job.
    pub enforced: Vec<String>,
    /// Boundaries that are explicitly NOT enforced, so the receipt is not
    /// mistaken for VM or kernel isolation.
    pub not_enforced: Vec<String>,
}

/// A completed scan: the engine report plus the isolation receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxedReport {
    pub report: ScanReport,
    pub receipt: SandboxReceipt,
}

/// Boundaries enforced by the host when the Windows Job Object is active.
pub const ENFORCED_BOUNDARIES: &[&str] = &[
    "Separate worker process: the GUI host never parses sample bytes; the worker runs the same executable in its own process with --powrx-worker.",
    "Read-only staged copy: the host copies the sample to %TEMP%\\powrx\\jobs\\<job-id>\\sample.bin, marks it read-only, and the worker reads only that copy. The original path is not sent to the worker.",
    "Windows Job Object assigned before the request is sent: kill-on-job-close, 1 active process, 2 GiB job and per-process committed-memory limits, and a 120 s user-mode CPU limit.",
    "Host wall-clock timeout (180 s) and cancel both call TerminateJobObject; the job handle is always closed when the scan ends.",
    "Sanitized environment block (only SYSTEMROOT, WINDIR and SYSTEMDRIVE are inherited), no shell is invoked, and the worker window is suppressed with CREATE_NO_WINDOW.",
    "Ephemeral staging: the job directory and read-only staged copy are deleted when the scan finishes.",
];

/// Boundaries enforced on platforms without Windows Job Objects (fallback).
pub const ENFORCED_BOUNDARIES_NO_JOB: &[&str] = &[
    "Separate worker process: the worker runs the same executable in its own process with --powrx-worker.",
    "Read-only staged copy: the host copies the sample to an ephemeral staging file, marks it read-only, and the worker reads only that copy. The original path is not sent to the worker.",
    "Host wall-clock timeout (180 s) and cancel kill the worker process; the host waits for it to exit before returning.",
    "Sanitized environment block and no shell invocation.",
    "Ephemeral staging: the job directory and read-only staged copy are deleted when the scan finishes.",
];

/// Boundaries that are deliberately and honestly NOT enforced.
pub const NOT_ENFORCED_BOUNDARIES: &[&str] = &[
    "No hypervisor, virtual machine or separate kernel: the worker shares the same Windows kernel as the host and every other process on this device. Process isolation is not kernel isolation.",
    "No OS-level network egress block: the worker is not placed behind a firewall, network namespace or network containment. The worker performs no network I/O by design, but that is a property of the worker's code, not a kernel-enforced boundary.",
    "No filesystem, registry or device confinement beyond the staged copy being the only sample path the worker is given: ACLs, AppContainer and device access are not restricted by PowrX.",
    "No protection against kernel-mode malware, exploits or a compromised worker: code running in the worker still shares the kernel with the host.",
    "Static analysis only: the sample is never executed, so behaviour that only appears at runtime is not observed.",
    "A Clean verdict covers only bytes and decoded views that were actually inspected; encrypted, unparsed or budget-skipped content is listed as a coverage caveat.",
];
