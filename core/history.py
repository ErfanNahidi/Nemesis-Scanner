# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .paths import user_data_dir


DEFAULT_HISTORY_PATH = user_data_dir() / "recent_targets.json"


class RecentTargetStore:
    """Track the last N targets scanned by the application."""

    def __init__(self, path: str | Path = DEFAULT_HISTORY_PATH, limit: int = 15):
        self.path = Path(path)
        self.limit = max(1, int(limit))
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load(self) -> Dict[str, Any]:
        if not self.path.exists():
            return {"targets": []}
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("targets", []), list):
                return data
        except (json.JSONDecodeError, OSError):
            pass
        return {"targets": []}

    def _save(self, data: Dict[str, Any]) -> None:
        """Write history atomically with owner-only permissions."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix=".nemesis-history-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass

    def add_target(
        self,
        target: str,
        scan_mode: str = "quick",
        status: str = "success",
        source: str = "scan",
    ) -> List[str]:
        cleaned = str(target or "").strip()
        if not cleaned:
            return self.get_recent()

        data = self._load()
        items: List[Dict[str, Any]] = data.get("targets", [])

        items = [item for item in items if str(item.get("target", "")).strip() != cleaned]
        record = {
            "target": cleaned,
            "scan_mode": str(scan_mode or "quick"),
            "status": str(status or "success"),
            "source": str(source or "scan"),
            "last_used": datetime.now(timezone.utc).isoformat(),
        }
        items.insert(0, record)
        data["targets"] = items[: self.limit]
        self._save(data)
        return self.get_recent()

    def get_recent(self) -> List[str]:
        data = self._load()
        items = data.get("targets", [])
        return [str(item.get("target", "")).strip() for item in items if str(item.get("target", "")).strip()]

    def clear(self) -> None:
        self._save({"targets": []})

    def __len__(self) -> int:
        return len(self.get_recent())


if __name__ == "__main__":
    store = RecentTargetStore()
    print(store.get_recent())
