"""
Module: logger.py
Responsibility:
    - Dedicated, audit-compliant security event logging using Python's logging module.
    - Dual logging: Persistent machine-readable logs to 'logs/fim.log' and clean alerts to console.
    - Standardized event classification (BASELINE_INIT, FILE_MODIFIED, FILE_CREATED, FILE_DELETED, INTEGRITY_OK).
"""

import logging
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional


class SecurityLogger:
    """
    Custom security logger for recording file integrity events.
    Logs structured audit trails for security investigations and SIEM ingestion.
    """

    def __init__(self, log_file_path: Optional[Path] = None):
        if log_file_path is None:
            log_dir = Path(__file__).resolve().parent.parent / "logs"
            log_file_path = log_dir / "fim.log"

        self.log_file_path = Path(log_file_path).resolve()
        self.log_file_path.parent.mkdir(parents=True, exist_ok=True)

        # Unique logger name per log file to prevent handler collision during testing
        logger_name = f"FileIntegrityMonitor_{abs(hash(str(self.log_file_path)))}"
        self.logger = logging.getLogger(logger_name)
        self.logger.setLevel(logging.INFO)

        # Avoid attaching duplicate handlers if initialized multiple times
        if not self.logger.handlers:
            self._setup_handlers()

    def _setup_handlers(self) -> None:
        # File Handler (Audit Log)
        file_formatter = logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] [EVENT: %(event_type)s] [FILE: %(file_target)s] [STATUS: %(status)s] - %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z"
        )
        file_handler = logging.FileHandler(self.log_file_path, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(file_formatter)
        self.logger.addHandler(file_handler)

    def close(self) -> None:
        """Flushes and closes all handlers associated with this logger."""
        for handler in list(self.logger.handlers):
            handler.flush()
            handler.close()
            self.logger.removeHandler(handler)

    def log_event(self, event_type: str, file_target: str, status: str, message: str, level: int = logging.INFO) -> None:
        """
        Emits a structured log record into fim.log.

        Args:
            event_type (str): Category (e.g., BASELINE_CREATED, MODIFIED, CREATED, DELETED, INTEGRITY_OK, ERROR).
            file_target (str): Relative or absolute path of the file involved.
            status (str): Outcome state (e.g., ALERT, NORMAL, SUCCESS, FAILURE).
            message (str): Human-readable descriptive text.
            level (int): Python logging level (INFO, WARNING, ERROR, CRITICAL).
        """
        extra_data = {
            "event_type": event_type,
            "file_target": file_target,
            "status": status
        }
        self.logger.log(level, message, extra=extra_data)

    def get_recent_logs(self, line_count: int = 25) -> list[str]:
        """Reads the most recent log entries for terminal inspection."""
        if not self.log_file_path.exists():
            return ["No log records found yet."]
        try:
            with open(self.log_file_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
                return lines[-line_count:] if lines else ["Log file is empty."]
        except OSError as e:
            return [f"Failed to read logs: {e}"]
