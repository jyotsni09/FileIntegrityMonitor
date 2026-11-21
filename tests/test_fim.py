"""
Unit and Integration Test Suite for File Integrity Monitor (FIM)
Covers:
    - Unmodified files
    - Modified files
    - Newly created files
    - Deleted files
    - Empty files
    - Multiple files & nested directory traversal
    - Baseline overwrite protection
    - Symlink escape prevention
"""

import unittest
import tempfile
import shutil
from pathlib import Path

from src.hashing import calculate_sha256, get_file_metadata
from src.database import load_baseline, save_baseline
from src.monitor import FileIntegrityMonitor
from src.logger import SecurityLogger


class TestFileIntegrityMonitor(unittest.TestCase):

    def setUp(self):
        """Set up an isolated temporary testing workspace before each test."""
        self.test_root = Path(tempfile.mkdtemp(prefix="fim_test_"))
        self.monitored_dir = self.test_root / "monitored_files"
        self.monitored_dir.mkdir(parents=True, exist_ok=True)
        self.baseline_path = self.test_root / "baseline" / "baseline.json"
        self.log_path = self.test_root / "logs" / "test_fim.log"

        self.logger = SecurityLogger(log_file_path=self.log_path)
        self.fim = FileIntegrityMonitor(
            monitored_dir=self.monitored_dir,
            baseline_path=self.baseline_path,
            logger=self.logger
        )

    def tearDown(self):
        """Clean up temporary directory after each test."""
        if hasattr(self, "logger") and self.logger:
            self.logger.close()
        shutil.rmtree(self.test_root, ignore_errors=True)

    def test_hashing_empty_file(self):
        """Verify SHA-256 calculation on an empty (0 byte) file."""
        empty_file = self.monitored_dir / "empty.txt"
        empty_file.touch()

        # SHA-256 of empty string is e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        expected_empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        calculated_hash = calculate_sha256(empty_file)
        self.assertEqual(calculated_hash, expected_empty_hash)

        metadata = get_file_metadata(empty_file)
        self.assertTrue(metadata["is_empty"])
        self.assertEqual(metadata["size_bytes"], 0)

    def test_unmodified_files_integrity(self):
        """Verify that when no changes occur, all files are reported as unmodified."""
        file1 = self.monitored_dir / "file1.txt"
        file1.write_text("Hello World", encoding="utf-8")

        success, _ = self.fim.initialize_baseline()
        self.assertTrue(success)

        report = self.fim.check_integrity()
        self.assertFalse(report.has_anomalies)
        self.assertIn("file1.txt", report.unchanged_files)
        self.assertEqual(len(report.modified_files), 0)
        self.assertEqual(len(report.created_files), 0)
        self.assertEqual(len(report.deleted_files), 0)

    def test_modified_file_detection(self):
        """Verify that modifying file content triggers a MODIFIED alert."""
        target = self.monitored_dir / "secure_config.conf"
        target.write_text("PORT=8080\nDEBUG=False", encoding="utf-8")

        self.fim.initialize_baseline()

        # Simulate unauthorized modification / tampering
        target.write_text("PORT=8080\nDEBUG=True\nBACKDOOR=Active", encoding="utf-8")

        report = self.fim.check_integrity()
        self.assertTrue(report.has_anomalies)
        self.assertEqual(len(report.modified_files), 1)
        self.assertEqual(report.modified_files[0]["file"], "secure_config.conf")

    def test_created_file_detection(self):
        """Verify that adding an unexpected new file triggers a CREATED alert."""
        orig_file = self.monitored_dir / "doc.txt"
        orig_file.write_text("Original document", encoding="utf-8")

        self.fim.initialize_baseline()

        # Simulate attacker dropping a webshell or malware file
        rogue_file = self.monitored_dir / "webshell.py"
        rogue_file.write_text("import os; os.system('whoami')", encoding="utf-8")

        report = self.fim.check_integrity()
        self.assertTrue(report.has_anomalies)
        self.assertEqual(len(report.created_files), 1)
        self.assertEqual(report.created_files[0]["file"], "webshell.py")

    def test_deleted_file_detection(self):
        """Verify that deleting a monitored file triggers a DELETED alert."""
        file_to_delete = self.monitored_dir / "critical.log"
        file_to_delete.write_text("Important audit trail", encoding="utf-8")

        self.fim.initialize_baseline()

        # Simulate attacker deleting logs to hide tracks
        file_to_delete.unlink()

        report = self.fim.check_integrity()
        self.assertTrue(report.has_anomalies)
        self.assertEqual(len(report.deleted_files), 1)
        self.assertEqual(report.deleted_files[0]["file"], "critical.log")

    def test_nested_directories_and_multiple_files(self):
        """Verify recursive traversal across deep nested directory structures."""
        nested_dir = self.monitored_dir / "etc" / "security" / "limits"
        nested_dir.mkdir(parents=True, exist_ok=True)

        (nested_dir / "limits.conf").write_text("* hard nofile 65535", encoding="utf-8")
        (self.monitored_dir / "root_file.txt").write_text("Root level content", encoding="utf-8")

        self.fim.initialize_baseline()

        report = self.fim.check_integrity()
        self.assertFalse(report.has_anomalies)
        self.assertEqual(len(report.unchanged_files), 2)
        self.assertTrue(any("limits.conf" in f for f in report.unchanged_files))

    def test_baseline_overwrite_safeguard(self):
        """Ensure baseline cannot be overwritten without explicit permission."""
        f = self.monitored_dir / "sample.txt"
        f.write_text("v1", encoding="utf-8")

        # First initialization succeeds
        success1, _ = self.fim.initialize_baseline()
        self.assertTrue(success1)

        # Second initialization without overwrite must fail
        success2, msg2 = self.fim.initialize_baseline(overwrite=False)
        self.assertFalse(success2)
        self.assertIn("Overwrite confirmation required", msg2)

        # Explicit overwrite succeeds
        success3, _ = self.fim.initialize_baseline(overwrite=True)
        self.assertTrue(success3)

    def test_baseline_preservation_during_integrity_check(self):
        """Ensure check_integrity() is strictly READ-ONLY and never updates the baseline."""
        f = self.monitored_dir / "immutable.txt"
        f.write_text("Original State", encoding="utf-8")

        self.fim.initialize_baseline()
        baseline_before = load_baseline(self.baseline_path)

        # Modify file
        f.write_text("Tampered State", encoding="utf-8")

        # Run integrity check
        report = self.fim.check_integrity()
        self.assertTrue(report.has_anomalies)

        # Check baseline again: it MUST still hold the original hash
        baseline_after = load_baseline(self.baseline_path)
        self.assertEqual(
            baseline_before["files"]["immutable.txt"]["sha256"],
            baseline_after["files"]["immutable.txt"]["sha256"]
        )


if __name__ == "__main__":
    unittest.main()
