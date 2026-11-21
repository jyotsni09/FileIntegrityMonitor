"""
Module: monitor.py
Responsibility:
    - Core File Integrity Monitoring engine.
    - Recursive directory scanning with symlink traversal protection.
    - Differential comparison between current disk state and stored baseline.
    - Change detection: Modified, Created, Deleted, Unchanged.
    - Security event triggering and logging.
    - Continuous live monitoring loop.
"""

import time
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable

from src.hashing import calculate_sha256, get_file_metadata
from src.database import load_baseline, save_baseline
from src.logger import SecurityLogger


@dataclass
class IntegrityReport:
    """Encapsulates the differential comparison findings of a security scan."""
    timestamp: str
    monitored_dir: str
    modified_files: List[Dict[str, Any]] = field(default_factory=list)
    created_files: List[Dict[str, Any]] = field(default_factory=list)
    deleted_files: List[Dict[str, Any]] = field(default_factory=list)
    unchanged_files: List[str] = field(default_factory=list)
    error_files: List[Dict[str, str]] = field(default_factory=list)

    @property
    def has_anomalies(self) -> bool:
        """Returns True if any file changes (tampering/creation/deletion) were observed."""
        return bool(self.modified_files or self.created_files or self.deleted_files or self.error_files)


class FileIntegrityMonitor:
    """
    Main orchestration class for File Integrity Monitoring.
    Maintains security boundaries, baseline integrity, and comparison logic.
    """

    def __init__(self, monitored_dir: Path, baseline_path: Path, logger: Optional[SecurityLogger] = None):
        self.monitored_dir = Path(monitored_dir).resolve()
        self.baseline_path = Path(baseline_path).resolve()
        self.logger = logger or SecurityLogger()

    def _is_safe_symlink(self, file_path: Path) -> bool:
        """
        Cybersecurity Boundary Guard:
        Prevents Symlink Traversal Attacks (CWE-59 / CWE-61).
        Verifies that if a file is a symbolic link, its resolved target strictly
        resides inside the monitored directory boundary.
        """
        if not file_path.is_symlink():
            return True

        try:
            resolved_target = file_path.resolve()
            # Must start with monitored_dir root
            return resolved_target.is_relative_to(self.monitored_dir)
        except (ValueError, OSError, RuntimeError):
            return False

    def scan_directory(self) -> tuple[Dict[str, Dict[str, Any]], List[Dict[str, str]]]:
        """
        Scans all files within the monitored directory recursively.
        Uses relative paths for portability across environments.

        Returns:
            tuple: (dict_of_valid_files, list_of_errors_or_skipped)
        """
        current_state: Dict[str, Dict[str, Any]] = {}
        scan_errors: List[Dict[str, str]] = []

        if not self.monitored_dir.exists():
            error_msg = f"Monitored directory does not exist: {self.monitored_dir}"
            self.logger.log_event("SCAN_ERROR", str(self.monitored_dir), "FAILURE", error_msg, logging.ERROR)
            return current_state, [{"file": str(self.monitored_dir), "error": error_msg}]

        for item in self.monitored_dir.rglob("*"):
            # We monitor files, not pure directories
            if not item.is_file():
                continue

            # Check for symlink traversal vulnerabilities
            if item.is_symlink() and not self._is_safe_symlink(item):
                warn_msg = f"Symbolic link target outside monitored scope rejected: {item}"
                self.logger.log_event("SECURITY_WARNING", str(item), "ALERT", warn_msg, logging.WARNING)
                scan_errors.append({"file": str(item), "error": "External symlink target rejected"})
                continue

            try:
                # Relative path standardizes file references regardless of mounting point
                relative_path = str(item.relative_to(self.monitored_dir).as_posix())
            except ValueError:
                relative_path = str(item.name)

            file_hash = calculate_sha256(item)
            if file_hash is None:
                err_text = "Permission denied or file I/O error during hash generation"
                self.logger.log_event("FILE_ACCESS_ERROR", relative_path, "FAILURE", err_text, logging.ERROR)
                scan_errors.append({"file": relative_path, "error": err_text})
                continue

            metadata = get_file_metadata(item)
            current_state[relative_path] = {
                "sha256": file_hash,
                "size_bytes": metadata["size_bytes"],
                "last_modified_utc": metadata["last_modified_utc"],
                "is_empty": metadata["is_empty"]
            }

        return current_state, scan_errors

    def initialize_baseline(self, overwrite: bool = False) -> tuple[bool, str]:
        """
        Generates and saves the cryptographic baseline snapshot of the monitored directory.

        Security Safeguard:
            Refuses to overwrite an existing baseline without explicit confirmation.
        """
        if self.baseline_path.exists() and not overwrite:
            return False, f"Baseline already exists at {self.baseline_path}. Overwrite confirmation required."

        current_files, errors = self.scan_directory()

        baseline_payload = {
            "metadata": {
                "monitored_directory": str(self.monitored_dir),
                "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "hash_algorithm": "SHA-256",
                "total_files": len(current_files),
                "scan_errors_count": len(errors)
            },
            "files": current_files
        }

        success = save_baseline(self.baseline_path, baseline_payload, overwrite=overwrite)
        if success:
            log_msg = f"Baseline established with {len(current_files)} files at {self.baseline_path}"
            self.logger.log_event("BASELINE_INIT", str(self.baseline_path), "SUCCESS", log_msg, logging.INFO)
            return True, log_msg
        else:
            err_msg = f"Failed to persist baseline to disk: {self.baseline_path}"
            self.logger.log_event("BASELINE_ERROR", str(self.baseline_path), "FAILURE", err_msg, logging.ERROR)
            return False, err_msg

    def check_integrity(self) -> IntegrityReport:
        """
        Compares current file states against the saved baseline.
        Identifies:
            - Modified files (Cryptographic mismatch)
            - Newly created files (Untracked)
            - Deleted files (Missing from disk)
            - Unchanged files (Integrity intact)

        Security Invariant:
            This method strictly performs READ-ONLY verification and NEVER updates
            or modifies the baseline file.
        """
        baseline_data = load_baseline(self.baseline_path)
        scan_time = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        if not baseline_data:
            report = IntegrityReport(
                timestamp=scan_time,
                monitored_dir=str(self.monitored_dir),
                error_files=[{"file": str(self.baseline_path), "error": "Baseline file missing or corrupted"}]
            )
            self.logger.log_event("INTEGRITY_CHECK", "BASELINE", "FAILURE", "Baseline not found or corrupt", logging.ERROR)
            return report

        baseline_files: Dict[str, Dict[str, Any]] = baseline_data.get("files", {})
        current_files, scan_errors = self.scan_directory()

        report = IntegrityReport(
            timestamp=scan_time,
            monitored_dir=str(self.monitored_dir),
            error_files=scan_errors
        )

        # 1. Check for Deleted and Modified / Unchanged files
        for rel_path, b_info in baseline_files.items():
            if rel_path not in current_files:
                # File was present in baseline but missing on disk
                report.deleted_files.append({
                    "file": rel_path,
                    "expected_hash": b_info.get("sha256"),
                    "size_bytes": b_info.get("size_bytes")
                })
                self.logger.log_event(
                    "FILE_DELETED", rel_path, "ALERT",
                    f"File deleted. Expected SHA256: {b_info.get('sha256')}", logging.WARNING
                )
            else:
                curr_info = current_files[rel_path]
                if curr_info["sha256"] != b_info.get("sha256"):
                    # Tampering or modification detected
                    report.modified_files.append({
                        "file": rel_path,
                        "old_hash": b_info.get("sha256"),
                        "new_hash": curr_info["sha256"],
                        "old_size": b_info.get("size_bytes"),
                        "new_size": curr_info["size_bytes"]
                    })
                    self.logger.log_event(
                        "FILE_MODIFIED", rel_path, "ALERT",
                        f"Cryptographic hash mismatch. Old: {b_info.get('sha256')} | New: {curr_info['sha256']}",
                        logging.WARNING
                    )
                else:
                    report.unchanged_files.append(rel_path)
                    self.logger.log_event(
                        "INTEGRITY_OK", rel_path, "NORMAL",
                        f"Integrity verified. SHA256: {curr_info['sha256']}", logging.DEBUG
                    )

        # 2. Check for newly created files not in baseline
        for rel_path, c_info in current_files.items():
            if rel_path not in baseline_files:
                report.created_files.append({
                    "file": rel_path,
                    "new_hash": c_info["sha256"],
                    "size_bytes": c_info["size_bytes"]
                })
                self.logger.log_event(
                    "FILE_CREATED", rel_path, "ALERT",
                    f"Untracked new file detected. SHA256: {c_info['sha256']}", logging.WARNING
                )

        return report

    def start_monitoring(
        self,
        interval_seconds: int = 5,
        iteration_callback: Optional[Callable[[IntegrityReport, int], None]] = None
    ) -> None:
        """
        Continuous monitoring daemon loop.
        Periodically invokes check_integrity() until interrupted by user (Ctrl+C).
        """
        cycle = 0
        self.logger.log_event("MONITOR_START", str(self.monitored_dir), "NORMAL", f"Continuous loop started ({interval_seconds}s interval)")

        try:
            while True:
                cycle += 1
                report = self.check_integrity()
                if iteration_callback:
                    iteration_callback(report, cycle)
                time.sleep(interval_seconds)
        except KeyboardInterrupt:
            self.logger.log_event("MONITOR_STOP", str(self.monitored_dir), "NORMAL", "Continuous loop stopped by user")
            raise
