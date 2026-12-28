# =============================================================================
#  Nemesis Scanner 4.2.0 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Writable per-user data locations for Nemesis Scanner."""

import os
from pathlib import Path


def user_data_dir() -> Path:
    """Return the platform's standard per-user data directory."""
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    path = root / "nemesis-scanner"
    path.mkdir(parents=True, exist_ok=True)
    return path
