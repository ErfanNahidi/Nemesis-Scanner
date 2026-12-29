# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Recurring scan schedules stored in the per-user data directory.

A schedule entry records target, level, and cadence. Execution is driven by
the interactive menu (or an external cron entry invoking ``cli.py --run-schedules``),
which keeps the scanner honest: no hidden background daemon is installed.
"""
import json
import logging
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from .paths import user_data_dir

logger = logging.getLogger("NemesisScanner")

SCHEDULES_PATH = user_data_dir() / "schedules.json"

VALID_LEVELS = ("quick", "standard", "deep")
VALID_CADENCES = ("hourly", "daily", "weekly", "monthly")


def _load() -> List[Dict]:
    try:
        data = json.loads(SCHEDULES_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    return data if isinstance(data, list) else []


def _save(schedules: List[Dict]) -> None:
    try:
        SCHEDULES_PATH.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix=".nemesis-schedules-", suffix=".tmp", dir=str(SCHEDULES_PATH.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(schedules, indent=2))
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, SCHEDULES_PATH)
        finally:
            if os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
    except OSError as error:
        logger.warning("Could not save schedules: %s", error)


def list_schedules() -> List[Dict]:
    return _load()


def add_schedule(target: str, level: str = "quick", cadence: str = "daily") -> Dict:
    """Add a recurring scan entry; replaces an existing entry for the same target."""
    if level not in VALID_LEVELS:
        raise ValueError(f"level must be one of {VALID_LEVELS}")
    if cadence not in VALID_CADENCES:
        raise ValueError(f"cadence must be one of {VALID_CADENCES}")
    target = str(target or "").strip()
    if not target:
        raise ValueError("target must not be empty")
    schedules = [s for s in _load() if s.get("target") != target]
    entry = {
        "target": target,
        "level": level,
        "cadence": cadence,
        "created": datetime.now().isoformat(),
        "last_run": None,
    }
    schedules.append(entry)
    _save(schedules)
    return entry


def remove_schedule(target: str) -> bool:
    schedules = _load()
    kept = [s for s in schedules if s.get("target") != target]
    if len(kept) == len(schedules):
        return False
    _save(kept)
    return True


def mark_run(target: str) -> None:
    schedules = _load()
    for entry in schedules:
        if entry.get("target") == target:
            entry["last_run"] = datetime.now().isoformat()
    _save(schedules)


def is_due(entry: Dict, now: Optional[datetime] = None) -> bool:
    """Return True when a schedule entry should run again."""
    now = now or datetime.now()
    last_run = entry.get("last_run")
    if not last_run:
        return True
    try:
        last = datetime.fromisoformat(last_run)
    except (ValueError, TypeError):
        return True
    cadence = entry.get("cadence", "daily")
    deltas = {
        "hourly": 3600,
        "daily": 86400,
        "weekly": 604800,
        "monthly": 2592000,
    }
    return (now - last).total_seconds() >= deltas.get(cadence, 86400)
