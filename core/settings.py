# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Per-user settings and API key management.

Design goals:
- Work fully free out of the box: NVD, EPSS, and KEV need no key at all.
- Let the user optionally bring their own keys for higher rate limits
  (NVD) or extra features (Vulners exploit enrichment).
- Persist settings in the per-user data directory so they survive restarts.
"""
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Dict, Optional

from .paths import user_data_dir

logger = logging.getLogger("NemesisScanner")

SETTINGS_PATH = user_data_dir() / "settings.json"

ENV_KEY_MAP = {
    "nvd": "NEMESIS_NVD_KEY",
    "vulners": "NEMESIS_VULNERS_KEY",
}

_DEFAULTS = {
    "nvd_api_key": "",
    "vulners_api_key": "",
    "prefer_free_apis": True,
}


def _load() -> Dict:
    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return dict(_DEFAULTS)
    if not isinstance(data, dict):
        return dict(_DEFAULTS)
    merged = dict(_DEFAULTS)
    merged.update({k: v for k, v in data.items() if k in _DEFAULTS})
    return merged


def _save(settings: Dict) -> None:
    try:
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(
            prefix=".settings-", suffix=".json.tmp", dir=str(SETTINGS_PATH.parent)
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(settings, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, SETTINGS_PATH)
        finally:
            if os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
    except OSError as error:
        logger.warning("Could not save settings: %s", error)


def get_settings() -> Dict:
    """Current settings with environment variables taking precedence."""
    settings = _load()
    for setting_name, env_name in ENV_KEY_MAP.items():
        env_value = os.environ.get(env_name, "").strip()
        if env_value:
            settings[f"{setting_name}_api_key"] = env_value
    return settings


def get_api_key(service: str, override: Optional[str] = None) -> Optional[str]:
    """Return the API key for a service; explicit override wins over saved/env."""
    if override:
        return override.strip() or None
    settings = get_settings()
    return settings.get(f"{service}_api_key") or None


def set_api_key(service: str, key: Optional[str]) -> None:
    """Persist (or clear) the API key for a service."""
    settings = _load()
    settings[f"{service}_api_key"] = (key or "").strip()
    _save(settings)


def clear_api_key(service: str) -> None:
    set_api_key(service, "")


def has_api_key(service: str) -> bool:
    return bool(get_api_key(service))


def describe_api_setup() -> Dict[str, Dict[str, str]]:
    """Human-readable status of every online data source."""
    settings = get_settings()
    nvd_key = settings.get("nvd_api_key") or os.environ.get(ENV_KEY_MAP["nvd"], "")
    vulners_key = settings.get("vulners_api_key") or os.environ.get(ENV_KEY_MAP["vulners"], "")
    return {
        "NVD (NIST)": {
            "key": "optional",
            "status": "own key (higher rate limit)" if nvd_key else "free (rate-limited)",
            "source": "settings.json" if settings.get("nvd_api_key") else (
                "env" if os.environ.get(ENV_KEY_MAP["nvd"]) else "free tier"
            ),
        },
        "EPSS (FIRST)": {
            "key": "not required",
            "status": "free",
            "source": "public API",
        },
        "KEV (CISA)": {
            "key": "not required",
            "status": "free",
            "source": "public feed",
        },
        "Vulners": {
            "key": "optional",
            "status": "own key (exploit enrichment on)" if vulners_key else "disabled (no key)",
            "source": "settings.json" if settings.get("vulners_api_key") else (
                "env" if os.environ.get(ENV_KEY_MAP["vulners"]) else "not configured"
            ),
        },
    }
