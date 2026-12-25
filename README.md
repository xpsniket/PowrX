<p align="center">
  <img src="assets/powrx-banner.svg" alt="PowrX — local, process-isolated, explainable file analysis" width="100%">
</p>

<p align="center">
  <a href="https://github.com/xpsniket/PowrX/releases"><img alt="Download" src="https://img.shields.io/badge/download-Releases-8CB7DA?style=for-the-badge&logo=github"></a>
  <img alt="Version" src="https://img.shields.io/badge/version-0.1.0-E8EDF1?style=for-the-badge">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-11171D?style=for-the-badge&logo=windows">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-8BD1A4?style=for-the-badge">
</p>

<p align="center">
  <strong>PowrX</strong> is a local, process-isolated, explainable file threat analyzer for Windows.<br>
  It inspects files statically - without ever executing them - and shows exactly why a verdict was reached.
</p>

---

## Table of contents

- [Why PowrX](#why-powrx)
- [Features](#features)
- [Download and install](#download-and-install)
- [Quick start](#quick-start)
- [Command-line interface](#command-line-interface)
- [Local hash intelligence](#local-hash-intelligence)
- [How analysis works](#how-analysis-works)
- [Scoring and verdicts](#scoring-and-verdicts)
- [Sandbox model and honest limits](#sandbox-model-and-honest-limits)
- [Limits and performance](#limits-and-performance)
- [Build from source](#build-from-source)
- [Packaging and installer](#packaging-and-installer)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Security](#security)
- [License](#license)

---

## Why PowrX

Most file scanners give you a single word: clean or infected. PowrX is built around three ideas instead:

| Principle | What it means in PowrX |
| --- | --- |
| **Local by design** | Files never leave your machine. There is no cloud lookup, no telemetry and no network code in the analysis engine. |
| **Process isolation** | The GUI never parses untrusted bytes. Every scan runs in a fresh worker process inside a Windows Job Object with time and memory limits. |
| **Explainable verdicts** | Every finding names its rule, risk weight, byte offset and evidence window. Coverage explicitly lists what was inspected and what was not. |

PowrX is a static analyzer, not an antivirus replacement. It does not execute samples, emulate behavior or claim kernel-level isolation. It helps you understand what a file actually contains.

---

## Features

- **Desktop GUI** built with Rust and `egui` - drag and drop a file, or pick one from the file dialog.
- **Headless CLI** with machine-readable `--json` output for automation and pipelines.
- **Static analysis engine** covering:
  - Native executables: PE, ELF and Mach-O structure, section permissions, entropy, packer indicators, overlays and embedded executables.
  - Scripts and commands: PowerShell, Windows Script Host, batch, shell and encoded commands.
  - Documents: PDF actions, JavaScript and streams; OOXML macros, remote templates and DDE; legacy OLE2 and RTF.
  - Archives and containers: ZIP, OOXML, GZIP, path traversal, bomb-like expansion and encrypted entries.
  - Encoded layers: bounded UTF-16LE and Base64 decoding with nesting limits.
  - File identity: executable content behind document extensions, double extensions and type mismatches.
- **Additive, capped scoring** (`0–100`) with published thresholds and a separate weight for every rule.
- **Coverage accounting** for every inspected view and explicit caveats for anything that could not be read.
- **Sandbox job receipt** recording worker PID, exit code, duration, limits, enforced boundaries and boundaries that are *not* enforced.
- **Detection catalog browser** with search, category filters and per-rule details.
- **Optional local SHA-256 hash intelligence** for blocklists and trust lists.
- **Files up to 1 GB** (1 GiB) are accepted and scanned.

---

## Download and install

### Installer (recommended)

1. Open the [Releases](https://github.com/xpsniket/PowrX/releases) page.
2. Download `PowrX-Setup-0.1.0.exe`.
3. Run the setup wizard and follow the prompts.
4. Launch **PowrX** from the Start Menu or the optional desktop shortcut.

The installer places PowrX in its own application folder, registers an uninstaller and includes the license, README, font assets and hash-list example.

To verify the download, compare its SHA-256 with the checksum published in the release notes:

```powershell
Get-FileHash .\PowrX-Setup-0.1.0.exe -Algorithm SHA256
```

### Portable folder

Every release also contains a portable package (`PowrX-0.1.0-portable.zip`) with everything needed in one folder:

```text
PowrX\
├── PowrX.exe              # GUI and CLI in one executable
├── LICENSE                # MIT license (xpsniket)
├── README.md              # This document
├── hashes.txt.example     # Example local SHA-256 intelligence list
└── assets\
    ├── fonts\             # Bundled Inter and JetBrains Mono font files
    ├── powrx.ico          # Application icon
    ├── powrx-banner.svg   # README banner
    └── powrx.rc           # Windows icon and version resource
```

No runtime, installer or external dependency is required. The executable is statically linked and self-contained.

### System requirements

- Windows 10 or Windows 11 (x64)
- No administrator rights required for the installer or the portable build

---

## Quick start

1. Launch **PowrX**.
2. Drop a file onto the scan panel, or click the panel to choose a file.
3. Watch the worker progress. Press `Esc` or **Cancel scan** to terminate the job at any time.
4. Review the result:
   - **Findings** - each rule that matched, its severity, weight, explanation and byte-level evidence.
   - **Coverage** - raw-byte statistics, every inspected view and any coverage caveats.
   - **Job receipt** - worker identity, cleanup status and the enforced / not-enforced boundary lists.
5. Explore **Sandbox** for limits and hash-list state, and **Detections** for the complete rule catalog.

---

## Command-line interface

The same executable powers the desktop app, the headless scanner and the internal worker mode.

```text
PowrX.exe                              Open the desktop application
PowrX.exe --scan <path>                Scan one file in a sandboxed worker
PowrX.exe --scan <path> --json         Print one JSON object with report + receipt
PowrX.exe --scan <path> --hash-file <list>
                                       Use an explicit hash list for this scan
PowrX.exe --help                       Show usage
PowrX.exe --version                    Show version and report schema
```

### Examples

```powershell
# Human-readable report
.\PowrX.exe --scan .\suspicious.ps1

# Machine-readable output for automation
.\PowrX.exe --scan .\suspicious.ps1 --json > report.json

# Use a specific blocklist / trust list
.\PowrX.exe --scan .\invoice.pdf --hash-file .\hashes.txt --json
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed (read the verdict from the output) |
| `1` | Scan failed or could not start |
| `2` | Invalid command-line usage |

With `--json`, stdout contains one JSON object:

```json
{
  "report": { "...": "ScanReport" },
  "receipt": { "...": "SandboxReceipt" }
}
```

---

## Local hash intelligence

PowrX always includes the SHA-256 digest for the harmless EICAR antivirus test string. You can add your own entries with a UTF-8 `hashes.txt` file:

```text
<64-character-sha256><TAB>malicious<TAB>optional label
<64-character-sha256><TAB>trusted<TAB>optional label
```

Lines beginning with `#` and blank lines are ignored. If a digest appears more than once, the last line wins and is marked as an override.

### Search order

1. `POWRX_HASHES` environment variable (an explicit file path — when set, only that file is used)
2. `%LOCALAPPDATA%\PowrX\hashes.txt`
3. `hashes.txt` next to `PowrX.exe`

A trust-list match overrides heuristic scoring, but never overrides a malicious hash match. Copy `hashes.txt.example` to one of the locations above and rename it to `hashes.txt` to begin.

---

## How analysis works

PowrX never executes a sample. The original file is copied to a read-only staging path, then a fresh worker process is launched from the same executable. The host UI never parses untrusted bytes — it only renders the worker's JSON report.

```mermaid
flowchart LR
    A[User picks a file] --> B[PowrX host]
    B -->|1. Copy to read-only staging| C[%TEMP%/powrx/jobs/job-id/sample.bin]
    B -->|2. Launch worker in Job Object| D[Worker process]
    B -->|3. Request over stdin| D
    D -->|4. Read staged copy| E[Static analysis engine]
    E --> F[Hashing, entropy and coverage]
    E --> G[Structure, pattern and container rules]
    E --> H[Bounded derived views]
    D -->|5. JSONL progress and report| B
    B -->|6. Delete staging| I[Report, coverage and job receipt]
```

### Inspected views

The engine records every view it inspects, including:

- Raw bytes at depth 0
- Embedded and extracted archive members (ZIP / OOXML)
- Decompressed GZIP payloads
- PDF streams
- UTF-16LE and Base64 decoded layers

Derived-view expansion is bounded by hard per-view and total budgets so a malicious archive or encoded blob cannot exhaust memory. Anything skipped or only partially inspected is reported as a coverage caveat.

### Detection rules

Rules are declared in [`src/engine/rules.rs`](src/engine/rules.rs) with a stable ID, title, severity, category, weight, engine family, description, target and MITRE ATT&CK or CWE reference where applicable.

Categories include: file identity, archive, executable behavior, script and command, document, defense evasion, persistence, ransomware, impact, credential access, cryptomining, hash intelligence and test signatures.

---

## Scoring and verdicts

Each matching rule contributes its weight once (duplicate rule IDs count only once). The total is capped at 100.

| Verdict | Score |
| --- | --- |
| **Clean** | `0 – 27` |
| **Suspicious** | `28 – 64` |
| **Malicious** | `65 – 100` |

Informational rules carry weight `0` and never raise the score on their own. A malicious SHA-256 hash match or built-in EICAR match decides a Malicious verdict regardless of heuristic weights.

A Clean verdict only covers bytes and views that were actually inspected. Encrypted entries, unsupported filters, parser limits and budget-skipped content are always listed under coverage caveats.

---

## Sandbox model and honest limits

PowrX uses **process isolation, not kernel isolation**. The worker is a separate process with a Windows Job Object, but it shares the same kernel and network stack as every other process on the device.

### Enforced on Windows

- Fresh worker process launched from the same executable with `--powrx-worker`.
- Read-only staged copy under `%TEMP%\powrx\jobs\<job-id>\sample.bin`; the original path is never sent to the worker.
- Job Object assigned before the request is delivered: kill-on-job-close, one active process, 2 GiB committed-memory ceiling and a 120 s user-mode CPU limit.
- Host wall-clock timeout (180 s) and cancel both call `TerminateJobObject`.
- Minimal environment block (only `SYSTEMROOT`, `WINDIR`, `SYSTEMDRIVE`), no shell invocation and `CREATE_NO_WINDOW`.
- Ephemeral staging directory deleted when the scan finishes.

### Not enforced — by design

- No hypervisor, virtual machine or separate kernel.
- No OS-level network egress block.
- No filesystem, registry or device confinement beyond the staged copy being the only sample path given to the worker.
- No protection against kernel-mode malware, exploits or a compromised worker.
- Static analysis only: runtime behavior is not observed.
- A Clean verdict does not cover content that could not be inspected.

These lists are also embedded in every scan's job receipt.

---

## Limits and performance

| Limit | Value |
| --- | --- |
| Maximum sample size | **1 GB (1 GiB)** |
| Worker wall-clock timeout | 180 seconds |
| Worker user-mode CPU limit | 120 seconds |
| Worker committed-memory ceiling | 2 GiB |
| Active worker processes per job | 1 |
| Maximum inspected layers | 64 |
| Maximum derived-view bytes | 96 MiB |
| Per-entry ZIP extraction budget | 16 MiB |
| Total ZIP extraction budget | 48 MiB |
| Maximum archive entries inspected | 256 |

Files larger than 1 GB are refused before a copy is staged. Very large files take proportionally longer to stage, hash and scan; cancellation remains available throughout.

---

## Build from source

### Prerequisites

- Windows 10/11 x64
- [Rust](https://rustup.rs/) 1.76 or newer
- A working C linker/toolchain:
  - MSVC Build Tools, or
  - MinGW-w64 / Rust's `x86_64-pc-windows-gnu` target
- Optional: [Inno Setup 6](https://jrsoftware.org/isinfo.php) (only needed to build the installer)
- Optional: `windres` (MinGW resource compiler) to embed the executable icon and version resource

### Build the release executable

```powershell
git clone https://github.com/xpsniket/PowrX.git
cd PowrX
cargo build --release
```

The output is `target\release\PowrX.exe`. It is self-contained and statically links its dependencies.

> The repository's `.cargo\config.toml` applies static CRT flags when building for `x86_64-pc-windows-gnu`. Builds for the MSVC target work without those flags.

### Run tests

```powershell
cargo test
```

---

## Packaging and installer

A release script builds the executable, stages the portable folder with all assets and docs, creates the portable ZIP, compiles the Inno Setup installer and writes SHA-256 checksums:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\build-release.ps1
```

Outputs are written to `dist\`:

```text
dist\
├── PowrX\                              # Ready-to-use portable folder
│   ├── PowrX.exe
│   ├── LICENSE
│   ├── README.md
│   ├── hashes.txt.example
│   └── assets\...
├── PowrX-0.1.0-portable.zip            # Portable archive
├── PowrX-Setup-0.1.0.exe               # Installation wizard
└── SHA256SUMS.txt                      # Checksums for release upload
```

Upload the contents of `dist\` to a GitHub Release. Do not upload build intermediates from `target\`.

---

## Project structure

```text
PowrX\
├── assets\                 Icons, banner, Windows resource and bundled fonts
├── scripts\                Icon generation and release packaging scripts
├── src\
│   ├── app\                Desktop interface (scan, sandbox, detections, theme, widgets)
│   ├── engine\             Pure static analysis engine, rules, parsers and decoders
│   ├── sandbox\            Host/worker process isolation and Windows Job Object support
│   ├── hash_intel.rs       Local SHA-256 intelligence list loader
│   ├── lib.rs              Library exports
│   └── main.rs             GUI/CLI/worker entry point
├── tests\                  End-to-end engine, sandbox and CLI tests
├── build.rs                Optional Windows icon/version resource embedding
├── installer\              Inno Setup script (PowrX.iss)
├── Cargo.toml              Package manifest
├── Cargo.lock              Locked dependency versions
└── LICENSE                 MIT license
```

---

## Testing

The test suite covers the analysis engine, container and encoding handling, sandbox behavior, CLI exit codes and JSON output:

```powershell
cargo test
```

All samples in the test suite are synthetic. No real malware and no literal EICAR test string are stored in this repository.

---

## Security

- PowrX performs static analysis only and never executes the inspected sample.
- The analysis worker receives only a staged copy, a file name, a modification timestamp and hash entries.
- Report vulnerabilities or isolation concerns through GitHub's private security advisory feature for this repository.
- Do not rely on PowrX as your only security control. Use it alongside up-to-date endpoint protection and safe handling practices.

---

## License

PowrX is released under the **MIT License**. See [LICENSE](LICENSE) for the full text.

```text
MIT License

Copyright (c) 2026 xpsniket
```

---

<p align="center">
  Built with Rust · Local by design · Process-isolated · Explainable<br>
  <sub>Copyright © 2026 xpsniket</sub>
</p>
