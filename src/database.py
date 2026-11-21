"""
Module: database.py
Responsibility:
    - Persistent baseline storage and retrieval using standard JSON.
    - Schema validation for baseline data.
    - Safe file writes: Guard against accidental overwrites of existing baselines.
    - Atomic writes to avoid file corruption if interrupted.
"""

import json
import os
import tempfile
from pathlib import Path
from typing import Dict, Any, Optional


def load_baseline(baseline_path: Path) -> Optional[Dict[str, Any]]:
    """
    Loads and validates the baseline JSON file.

    Args:
        baseline_path (Path): Path to the baseline.json file.

    Returns:
        Optional[Dict[str, Any]]: Baseline dictionary if valid, None if missing or corrupted.
    """
    if not baseline_path.exists():
        return None

    try:
        with open(baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Baseline schema verification
        if not isinstance(data, dict) or "metadata" not in data or "files" not in data:
            return None

        return data
    except (json.JSONDecodeError, OSError):
        return None


def save_baseline(baseline_path: Path, baseline_data: Dict[str, Any], overwrite: bool = False) -> bool:
    """
    Saves baseline data to a JSON file.

    Safety Guarantee:
        - If the file exists and overwrite=False, the operation is rejected.
        - Writes first to a temporary file, then replaces atomically. This prevents
          corrupted baseline files if the process is killed midway.

    Args:
        baseline_path (Path): Path where baseline.json should be saved.
        baseline_data (Dict[str, Any]): Structured baseline dictionary.
        overwrite (bool): Explicit user confirmation required to overwrite.

    Returns:
        bool: True if successfully saved, False otherwise.
    """
    if baseline_path.exists() and not overwrite:
        return False

    try:
        baseline_path.parent.mkdir(parents=True, exist_ok=True)

        # Atomic write pattern using tempfile in the same directory
        temp_dir = baseline_path.parent
        with tempfile.NamedTemporaryFile("w", dir=temp_dir, delete=False, encoding="utf-8") as tmp_file:
            json.dump(baseline_data, tmp_file, indent=4, sort_keys=True)
            temp_path = Path(tmp_file.name)

        # Atomic replacement of target file
        temp_path.replace(baseline_path)
        return True
    except (OSError, TypeError):
        if 'temp_path' in locals() and temp_path.exists():
            try:
                os.remove(temp_path)
            except OSError:
                pass
        return False
