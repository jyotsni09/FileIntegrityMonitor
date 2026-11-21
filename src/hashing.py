"""
Module: hashing.py
Responsibility:
    - Cryptographic SHA-256 hash generation for files.
    - Safe streaming/chunked reading to prevent memory exhaustion on large files.
    - File metadata extraction (size, timestamps).
    - Exception handling for locked, inaccessible, or missing files.
"""

import hashlib
from pathlib import Path
from typing import Optional, Dict, Any
from datetime import datetime, timezone


# 64 KB chunk size: Optimal balance between I/O performance and memory consumption
CHUNK_SIZE_BYTES = 65536


def calculate_sha256(file_path: Path, chunk_size: int = CHUNK_SIZE_BYTES) -> Optional[str]:
    """
    Computes the SHA-256 cryptographic hash of a file using buffered streaming.

    Why Streaming?
        Loading an entire file into memory (e.g., file.read()) will cause an Out-Of-Memory
        (OOM) crash on large files (e.g., ISOs, databases, large log files). Chunked reading
        keeps the memory footprint constant (64 KB) regardless of file size.

    Args:
        file_path (Path): Path to the target file.
        chunk_size (int): Size of chunks to read into memory per iteration.

    Returns:
        Optional[str]: Hexadecimal SHA-256 digest string if successful, None if reading failed.
    """
    if not file_path.is_file():
        return None

    sha256_hasher = hashlib.sha256()

    try:
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                sha256_hasher.update(chunk)
        return sha256_hasher.hexdigest()
    except (PermissionError, FileNotFoundError, OSError) as exc:
        # File might be locked by another process, permission restricted, or removed mid-scan
        return None


def get_file_metadata(file_path: Path) -> Dict[str, Any]:
    """
    Extracts security-relevant metadata for a file.

    Args:
        file_path (Path): Path to the target file.

    Returns:
        Dict[str, Any]: Dictionary containing size in bytes and last modified timestamp in ISO 8601.
    """
    try:
        stat_info = file_path.stat()
        mtime_utc = datetime.fromtimestamp(stat_info.st_mtime, tz=timezone.utc).isoformat()
        return {
            "size_bytes": stat_info.st_size,
            "last_modified_utc": mtime_utc,
            "is_empty": (stat_info.st_size == 0)
        }
    except (PermissionError, FileNotFoundError, OSError):
        return {
            "size_bytes": -1,
            "last_modified_utc": "UNKNOWN",
            "is_empty": False
        }
