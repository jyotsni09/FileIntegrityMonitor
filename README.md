# Cryptographic File Integrity Monitoring (FIM) System

[![Python Version](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/)
[![Security Engine](https://img.shields.io/badge/Algorithm-SHA--256-brightgreen.svg)]()
[![License](https://img.shields.io/badge/License-MIT-orange.svg)]()
[![Tests](https://img.shields.io/badge/Tests-8%20Passed-success.svg)]()

A standalone, terminal-based **File Integrity Monitoring (FIM)** system written in Python. Designed as an endpoint detection and response (EDR) auditing utility, this tool continuously inspects a specified target directory to detect unauthorized modifications, malware drops (new files), and stealthy file deletions using cryptographic **SHA-256** digests.

---

## Table of Contents
1. [Project Overview](#project-overview)
2. [Core Cybersecurity Concepts](#core-cybersecurity-concepts)
3. [Architecture & Module Breakdown](#architecture--module-breakdown)
4. [Security Safeguards](#security-safeguards)
5. [Prerequisites & Installation](#prerequisites--installation)
6. [Usage & Terminal Walkthrough](#usage--terminal-walkthrough)
7. [Example Terminal Output](#example-terminal-output)
8. [Audit Logging (`fim.log`)](#audit-logging-fimlog)
9. [Running the Test Suite](#running-the-test-suite)
10. [Limitations & Future Enhancements](#limitations--future-enhancements)

---

## 1. Project Overview

In cybersecurity, **File Integrity Monitoring (FIM)** is an essential defensive control mandated by standards such as **PCI-DSS (Requirement 11.5)**, **NIST SP 800-53**, and **ISO 27001**. FIM systems validate that critical operating system binaries, web server scripts, application configuration files, and authentication databases have not been tampered with by adversaries, backdoors, or unauthorized operators.

This project implements an enterprise-grade, memory-safe, modular command-line FIM tool with:
- Zero external package dependencies (built purely on the Python standard library).
- Streaming SHA-256 chunked calculation (OOM-safe on multi-gigabyte files).
- Strict baseline immutability guarantees.
- Symlink traversal protection (CWE-59).
- Machine-parseable security audit logs formatted for SIEM ingestion.

---

## 2. Core Cybersecurity Concepts

When defending or presenting this project during a cybersecurity interview, keep these core concepts in mind:

### Cryptographic Hash Functions & SHA-256
- **Deterministic**: Any given file content always produces the exact same 256-bit (64-character hexadecimal) digest.
- **Preimage Resistance**: Computationally infeasible to reverse-engineer the original file contents from the SHA-256 hash.
- **Collision Resistance**: Practically impossible for two different files to produce the same SHA-256 digest ($2^{256}$ possibilities).
- **Avalanche Effect**: Flipping a single bit or adding one whitespace character completely scrambles the output hash, exposing even stealthy modifications.

### Baseline Integrity & Trust Boundary
- The **Baseline** represents the *Known Good State* of the monitored scope.
- **Rule of Least Privilege / Write Protection**: Normal integrity checks must **never** automatically update or overwrite the baseline. If an alert is triggered, human intervention or authorized change control is required before establishing a new baseline.

### Symlink / Path Traversal Defense (CWE-59)
- Attackers might create a symbolic link inside a monitored folder pointing to `/etc/shadow` or `C:\Windows\System32`.
- This FIM verifies canonical target resolution using `pathlib.Path.resolve()` and enforces that all link targets strictly reside within the root directory boundary before reading.

---

## 3. Architecture & Module Breakdown

```text
File-Integrity-Monitor/
│
├── src/
│   ├── __init__.py           # Package indicator and version information
│   ├── hashing.py           # Streaming SHA-256 calculation & file metadata
│   ├── database.py          # Atomic JSON baseline persistence & loading
│   ├── logger.py            # Audit-compliant SIEM event logger (fim.log)
│   ├── monitor.py           # Core FIM engine, traversal, & differential diff
│   └── main.py              # Interactive CLI menu & ANSI alert renderer
│
├── monitored_files/         # Default directory monitored by the engine
│   ├── app_config.ini       # Sample configuration file
│   ├── empty_marker.txt     # Sample 0-byte file (edge-case demonstration)
│   ├── secrets/
│   │   └── credentials.env  # Nested sample credentials file
│   └── deep/
│       └── nested/
│           └── notes.txt    # Deeply nested directory demonstration
│
├── baseline/
│   └── baseline.json        # Cryptographic baseline database (generated)
│
├── logs/
│   └── fim.log              # Security event audit log (generated)
│
├── tests/
│   └── test_fim.py          # Automated unit & integration test suite
│
├── requirements.txt         # Minimalist dependency specification
├── README.md                # Comprehensive documentation & defense guide
└── .gitignore               # Ignores runtime logs, local baselines, pycache
```

### Module Responsibilities

| Module | Core Responsibility | Key Functions / Classes |
| :--- | :--- | :--- |
| `src/hashing.py` | Cryptographic SHA-256 hash generation and metadata extraction. Reads files in 64 KB binary chunks to eliminate memory spikes. | `calculate_sha256()`, `get_file_metadata()` |
| `src/database.py` | JSON baseline storage and loading. Uses atomic file writes (`NamedTemporaryFile` + `replace`) to avoid corruption if interrupted. | `load_baseline()`, `save_baseline()` |
| `src/logger.py` | Structured audit logging using Python's `logging` module. Writes structured event records to `logs/fim.log`. | `SecurityLogger`, `log_event()`, `get_recent_logs()` |
| `src/monitor.py` | Orchestration engine. Performs recursive file discovery, boundary safety checks, and differential analysis against baseline. | `FileIntegrityMonitor`, `IntegrityReport`, `scan_directory()`, `check_integrity()`, `start_monitoring()` |
| `src/main.py` | Interactive terminal UI. Handles user navigation, parameter customization, and colorized alert rendering. | `main()`, `format_report_terminal()`, `print_banner()` |

---

## 4. Security Safeguards

1. **Large File Streaming**: Standard `f.read()` calls read the entire file into RAM, which crashes if a file is larger than available memory. `hashing.py` streams data in **64 KB chunks**, maintaining a constant $O(1)$ memory footprint.
2. **Read-Only Verification**: The `check_integrity()` method cannot write to the baseline file under any circumstances.
3. **Overwrite Safeguard**: Initializing a baseline when `baseline.json` already exists prompts the user for explicit confirmation (`y/N`), preventing accidental loss of baseline records.
4. **Atomic Baseline Persistence**: Baselines are written to a temporary file first before replacing the destination file, preventing partial or corrupted JSON files on disk.
5. **Path Normalization**: File paths are stored as normalized POSIX-style relative paths (`app_config.ini`, `secrets/credentials.env`), making baseline records immune to root mount point changes.

---

## 5. Prerequisites & Installation

### Requirements
- **Python 3.8+** (Tested on Python 3.10, 3.12, 3.14 on Windows, Linux, and macOS)
- Standard library modules used: `hashlib`, `pathlib`, `json`, `logging`, `datetime`, `time`, `tempfile`, `unittest`.
- **Zero external pip packages are mandatory.**

### Setup
Clone the repository or open the project folder in your terminal:
```bash
git clone https://github.com/your-username/File-Integrity-Monitor.git
cd File-Integrity-Monitor
```

*(Optional) Create a virtual environment:*
```bash
python -m venv venv
# Windows:
.\venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate
```

---

## 6. Usage & Terminal Walkthrough

Launch the application directly using Python:
```bash
python src/main.py
```

### Main Menu Options

```text
================================================================================
          FILE INTEGRITY MONITORING (FIM) SYSTEM - CYBERSECURITY SUITE          
                    Cryptographic Integrity Engine (SHA-256)                    
================================================================================
Active Monitored Directory : C:\Users\Jyotsni\FileIntegrityMonitor\monitored_files
Active Baseline Path        : C:\Users\Jyotsni\FileIntegrityMonitor\baseline\baseline.json

Select an Operation:
  1. Initialize Baseline
  2. Start Continuous Monitoring (Real-time)
  3. Check File Integrity (One-time Audit)
  4. View Security Logs
  5. Change Monitored Directory / Baseline
  6. Exit
```

### Step-by-Step Workflow

1. **Option 1: Initialize Baseline**
   - Scans the target folder (`monitored_files/` by default).
   - Generates SHA-256 hashes and metadata for all detected files.
   - Saves records into `baseline/baseline.json`.
2. **Option 3: Check File Integrity (One-Time Audit)**
   - Performs an immediate differential scan.
   - If files are intact, reports `[OK] ALL MONITORED FILES INTACT`.
   - If changes occurred, color-coded alerts detail modifications, creations, or deletions.
3. **Option 2: Start Continuous Monitoring (Real-time)**
   - Prompts for a scan interval (default: 5 seconds).
   - Runs in a continuous loop, checking for changes periodically.
   - Emits immediate alerts when tampering occurs.
   - Press **`Ctrl + C`** anytime to safely return to the main menu.
4. **Option 4: View Security Logs**
   - Displays the last 20 audit events directly from `logs/fim.log`.
5. **Option 5: Change Monitored Directory**
   - Allows switching the target directory to any custom folder on the system.

---

## 7. Example Terminal Output

### Clean State Verification
```text
--- [SCAN RESULTS: 2026-11-21T15:35:10Z] ---
Monitored Scope: C:\Users\Jyotsni\FileIntegrityMonitor\monitored_files

[OK] ALL MONITORED FILES INTACT. NO TAMPERING DETECTED.
Files verified unchanged: 4
```

### Tampering / Intrusion Alert Output
When a file is modified, a backdoor is dropped, and a log file is deleted:
```text
--- [SCAN RESULTS: 2026-11-21T15:36:45Z] ---
Monitored Scope: C:\Users\Jyotsni\FileIntegrityMonitor\monitored_files

[!] MODIFIED FILES DETECTED (1):
  → app_config.ini
      Baseline SHA-256 : 4b92c4b8b693f18e801cfefd9145657ef7a7e8006cb443abefc8801f4c54641d
      Current  SHA-256 : a8f5c90710609da029b867c293673b184f475cb38b9826d9c84918e69ee813e3
      Size Change      : 96 bytes → 112 bytes

[+] NEWLY CREATED / UNTRACKED FILES (1):
  → webshell.py
      Current SHA-256  : e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
      Size             : 42 bytes

[-] DELETED FILES DETECTED (1):
  → secrets/credentials.env
      Expected SHA-256 : d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f

Unchanged Files : 2
Events Logged To: logs/fim.log
```

---

## 8. Audit Logging (`fim.log`)

Every baseline initialization and integrity anomaly is logged to `logs/fim.log` with standardized UTC timestamps and event classification:

```log
2026-11-21T15:30:00+0000 [INFO] [EVENT: BASELINE_INIT] [FILE: C:\Users\...\baseline.json] [STATUS: SUCCESS] - Baseline established with 4 files
2026-11-21T15:36:45+0000 [WARNING] [EVENT: FILE_MODIFIED] [FILE: app_config.ini] [STATUS: ALERT] - Cryptographic hash mismatch. Old: 4b92... | New: a8f5...
2026-11-21T15:36:45+0000 [WARNING] [EVENT: FILE_CREATED] [FILE: webshell.py] [STATUS: ALERT] - Untracked new file detected. SHA-256: e3b0...
2026-11-21T15:36:45+0000 [WARNING] [EVENT: FILE_DELETED] [FILE: secrets/credentials.env] [STATUS: ALERT] - File deleted. Expected SHA256: d14a...
```

---

## 9. Running the Test Suite

The test suite validates edge cases, nested paths, and security constraints:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

### Verified Test Cases
1. `test_hashing_empty_file`: Validates standard SHA-256 calculation for zero-byte files.
2. `test_unmodified_files_integrity`: Confirms false-positive-free reporting when no tampering occurs.
3. `test_modified_file_detection`: Confirms immediate detection of altered file contents.
4. `test_created_file_detection`: Confirms detection of unauthorized new files.
5. `test_deleted_file_detection`: Confirms alert generation when tracked files are removed.
6. `test_nested_directories_and_multiple_files`: Tests recursive scanning through multi-level subdirectories.
7. `test_baseline_overwrite_safeguard`: Asserts that an existing baseline cannot be overwritten without explicit approval.
8. `test_baseline_preservation_during_integrity_check`: Confirms that running integrity checks will **never** alter or overwrite the baseline file.

---

## 10. Limitations & Future Enhancements

### Current Limitations
- **Polling vs. Kernel Events**: This FIM uses periodic filesystem polling. On directories containing millions of files, polling incurs repeated I/O overhead.
- **Local Baseline Trust**: In a real attack where the host is fully compromised (root/Administrator), an attacker could tamper with `baseline.json` itself.

### Future Cybersecurity Enhancements
1. **OS Kernel Hooks**: Integrate Linux `inotify` / `fanotify` or Windows `ReadDirectoryChangesW` for zero-overhead, real-time filesystem event hooks instead of polling.
2. **HMAC & Digital Signatures**: Sign `baseline.json` using an asymmetric private key or HMAC secret stored in a hardware security module (HSM / TPM) to prevent offline baseline tampering.
3. **SIEM / Syslog Forwarder**: Stream JSON-formatted log records over TLS/Syslog to Splunk, Wazuh, or an Elastic Stack SIEM.
4. **Automated Response Actions**: Trigger quarantine actions (e.g., isolate newly detected unknown binaries, revoke execute permissions).
