# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
import asyncio
from datetime import datetime
from pathlib import Path
from typing import List

from core import NemesisScanner, Reporter
from core.history import RecentTargetStore


def auto_save_filename(target: str, extension: str) -> str:
    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)
    safe_target = target.replace("/", "_").replace(":", "_").replace("\\", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return str(reports_dir / f"{safe_target}_{timestamp}.{extension}")


def _validated_report_format(scan_args):
    """Return json/csv/html or None when the requested format is unusable."""
    report_format = str(getattr(scan_args, "format", "json") or "").lower()
    if report_format == "all":
        report_format = "json"
    return report_format if report_format in ("json", "csv", "html") else None


def _scanner_for(target: str, scan_args) -> "NemesisScanner":
    return NemesisScanner(
        target=target,
        scan_mode=scan_args.mode,
        threads=scan_args.threads,
        stealth=scan_args.stealth,
        vuln_check=scan_args.vuln_check,
        nmap_args_extra=scan_args.nmap_args or "",
        nvd_api_key=getattr(scan_args, "nvd_key", None),
        vulners_api_key=getattr(scan_args, "vulners_key", None),
        aggressive=getattr(scan_args, "aggressive", False),
        turbo=getattr(scan_args, "turbo", False),
        fragment=getattr(scan_args, "fragment", False),
        source_port=getattr(scan_args, "source_port", None),
        spoof_mac=getattr(scan_args, "spoof_mac", None),
        decoys=getattr(scan_args, "decoys", None),
        ttl=getattr(scan_args, "ttl", None),
        auth_check=getattr(scan_args, "auth_check", False),
        deep_inspect=getattr(scan_args, "deep_inspect", True),
        skip_ping=getattr(scan_args, "skip_ping", False),
        ipv6=getattr(scan_args, "ipv6", False),
        vuln_source=getattr(scan_args, "vuln_source", "offline"),
    )


async def run_scan(targets: List[str], scan_args, colors):
    if not targets:
        return
    print()
    print(
        f"  {colors.CYAN}{colors.BOLD}▸ Starting scan of {len(targets)} target(s) "
        f"(mode: {getattr(scan_args, 'mode', 'quick')}){colors.RESET}"
    )
    concurrent_limit = max(1, min(int(getattr(scan_args, "threads", 10) or 1), len(targets)))
    semaphore = asyncio.Semaphore(concurrent_limit)

    async def _scan_one(target: str):
        async with semaphore:
            return await _scanner_for(target, scan_args).full_analysis()

    results = await asyncio.gather(
        *(_scan_one(target) for target in targets),
        return_exceptions=True,
    )
    for target, result in zip(targets, results):
        if isinstance(result, Exception):
            print(f"  {colors.RED}✗ Scan error for {target}: {result}{colors.RESET}")
            RecentTargetStore().add_target(target, scan_mode=getattr(scan_args, "mode", "quick"), status="error", source="scan")
            continue
        if not result:
            print(f"  {colors.RED}✗ Host unreachable or scan failed: {target}{colors.RESET}")
            RecentTargetStore().add_target(target, scan_mode=getattr(scan_args, "mode", "quick"), status="error", source="scan")
            continue

        RecentTargetStore().add_target(
            result.get("target", target),
            scan_mode=getattr(scan_args, "mode", "quick"),
            status="success",
            source="scan",
        )
        Reporter.console_report(result, verbose=getattr(scan_args, "verbose", False))
        _write_requested_outputs(result, scan_args)
        if getattr(scan_args, "auto_save", False):
            report_format = _validated_report_format(scan_args)
            if report_format is None:
                print(
                    f"  {colors.YELLOW}⚠ Auto-save requested, but the report format "
                    f"{getattr(scan_args, 'format', None)!r} is not json/csv/html. "
                    f"No file was written.{colors.RESET}"
                )
            else:
                output_path = auto_save_filename(result["target"], report_format)
                _write_report(result, output_path, report_format)
                print(f"  {colors.GREEN}✓ Auto-saved report to {output_path}{colors.RESET}")
        _send_notifications(result, scan_args)


def run_scan_sync(targets: List[str], args, colors):
    asyncio.run(run_scan(targets, args, colors))


def _write_requested_outputs(result: dict, args) -> None:
    output_base = getattr(args, "output", None)
    if not output_base:
        return
    output_format = getattr(args, "format", "json")
    formats = ("json", "csv", "html") if output_format == "all" else (output_format,)
    for extension in formats:
        if extension not in ("json", "csv", "html"):
            print(f"  Unsupported report format {extension!r}; skipping file output.")
            return
        _write_report(result, f"{output_base}.{extension}", extension)


def _write_report(result: dict, output_path: str, extension: str) -> None:
    try:
        if extension == "json":
            Reporter.json_report(result, output_path)
        elif extension == "csv":
            Reporter.csv_report(result, output_path)
        elif extension == "html":
            Reporter.html_report(result, output_path)
        print(f"  Report written: {output_path}")
    except OSError as error:
        print(f"  Could not write report {output_path}: {error}")


def _send_notifications(result: dict, args) -> None:
    email = getattr(args, "email", None)
    webhook = getattr(args, "slack", None)
    if not email and not webhook:
        return
    smtp_config = getattr(args, "smtp_config", None)
    if email and not smtp_config:
        print(
            "Email requested, but no SMTP configuration was provided. "
            "Set [smtp] in the config file (server, port, user, password, from)."
        )
        return
    if email:
        Reporter.send_email(result, {**smtp_config, "to": email})
    if webhook:
        Reporter.slack_webhook(result, webhook)