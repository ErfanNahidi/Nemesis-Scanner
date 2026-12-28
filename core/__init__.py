# =============================================================================
#  Nemesis Scanner 4.2.0 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
__all__ = ["NemesisScanner", "Reporter", "VERSION", "AUTHOR", "RecentTargetStore", "configure_logging"]


def __getattr__(name):
	if name == "Reporter":
		from .reporting import Reporter
		return Reporter
	if name == "RecentTargetStore":
		from .history import RecentTargetStore
		return RecentTargetStore
	if name == "configure_logging":
		from .core import configure_logging
		return configure_logging
	if name in {"NemesisScanner", "VERSION", "AUTHOR"}:
		from .core import NemesisScanner, VERSION, AUTHOR
		return {"NemesisScanner": NemesisScanner, "VERSION": VERSION, "AUTHOR": AUTHOR}[name]
	raise AttributeError(f"module {__name__!r} has no attribute {name!r}")