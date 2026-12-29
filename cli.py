#!/usr/bin/env python3
# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
# =============================================================================
# cli.py – Nemesis Scanner | Interactive Menu + CLI + Auto-Save in reports/
# UI/UX inspired by Project Nemesis main dashboard
# Requires: core.py (NemesisScanner, Reporter, VERSION) – Nemesis Scanner v4.2.1
# =============================================================================
import sys
import os
import argparse
import json
import subprocess
from typing import List, Optional

from cli.ui import (
    Colors,
    banner,
    choose_option,
    clear_screen,
    confirm,
    input_prompt,
    parse_menu_input,
    pause,
    print_beginner_help,
    print_error,
    print_glossary,
    print_info,
    print_success,
    print_warning,
    render_logo,
    render_menu,
)
from cli.scan_runner import run_scan_sync

# ---------- Import core with fallback for various project structures ----------
try:
    from core import NemesisScanner, Reporter, VERSION as CORE_VERSION, configure_logging
    from core.history import RecentTargetStore
except ImportError:
    try:
        from core.core import NemesisScanner, Reporter, VERSION as CORE_VERSION, configure_logging
        from core.history import RecentTargetStore
    except ImportError:
        import core as core_mod
        NemesisScanner = core_mod.NemesisScanner
        Reporter = core_mod.Reporter
        CORE_VERSION = core_mod.VERSION
        configure_logging = core_mod.configure_logging
        from core.history import RecentTargetStore

CONFIG_SECTION_KEYS = {"smtp"}


def logo():
    clear_screen()
    render_logo(CORE_VERSION)
    print()


def _menu_footer() -> str:
    return "Enter a number • Ctrl+C to cancel • 0 to go back"


def _read_choice() -> str:
    return input(f"  {Colors.CYAN}▶{Colors.RESET} {Colors.BOLD}Select option:{Colors.RESET} ").strip()


def load_config(path: str) -> dict:
    """Load a JSON config file; unknown keys are ignored so configs stay forward-compatible."""
    try:
        with open(path, "r", encoding="utf-8") as config_file:
            data = json.load(config_file)
    except (OSError, json.JSONDecodeError) as error:
        print_error(f"Could not read config file {path}: {error}")
        return {}
    return data if isinstance(data, dict) else {}


def apply_config(args, config: dict) -> None:
    """Apply config defaults for options the user did not explicitly pass."""
    explicit = getattr(args, "explicit_options", set())
    for key, value in config.items():
        if key in CONFIG_SECTION_KEYS:
            continue
        dest = key.replace("-", "_")
        if dest in explicit or not hasattr(args, dest):
            continue
        setattr(args, dest, value)
    smtp_config = config.get("smtp")
    if isinstance(smtp_config, dict):
        args.smtp_config = smtp_config


def prompt_recent_target() -> str:
    recent = RecentTargetStore().get_recent()
    if not recent:
        print_warning("No previous targets yet - this is your first scan.")
        return ""
    print(f"{Colors.CYAN}Recent scanned targets:{Colors.RESET}")
    for idx, target in enumerate(recent, 1):
        print(f"  {Colors.CYAN}{Colors.BOLD}{idx}.{Colors.RESET} {target}")
    choice = input(f"{Colors.CYAN}Select recent target [1-{len(recent)} / press Enter to type a new one]: {Colors.RESET}").strip()
    if not choice:
        return ""
    if choice.isdigit() and 1 <= int(choice) <= len(recent):
        return recent[int(choice) - 1]
    print_warning("Invalid recent target selection; enter a new target.")
    return ""


# ---------------------------------------------------------------------------
# Helper to build args namespace
# ---------------------------------------------------------------------------
def build_scan_args(targets: List[str], mode="quick", threads=10, stealth=False,
                    vuln_check=False, nmap_args="", nvd_key=None, vulners_key=None,
                    aggressive=False, turbo=False, fragment=False, source_port=None,
                    spoof_mac=None, decoys=None, ttl=None, auth_check=False,
                    deep_inspect=True, skip_ping=False, ipv6=False,
                    auto_save=False, format="json", output=None,
                    vuln_source="offline"):
    args = argparse.Namespace()
    args.targets = targets
    args.mode = mode
    args.threads = threads
    args.stealth = stealth
    args.vuln_check = vuln_check
    args.vuln_source = vuln_source
    args.nmap_args = nmap_args
    args.nvd_key = nvd_key
    args.vulners_key = vulners_key
    args.aggressive = aggressive
    args.turbo = turbo
    args.fragment = fragment
    args.source_port = source_port
    args.spoof_mac = spoof_mac
    args.decoys = decoys
    args.ttl = ttl
    args.auth_check = auth_check
    args.deep_inspect = deep_inspect
    args.skip_ping = skip_ping
    args.ipv6 = ipv6
    args.auto_save = auto_save
    args.format = format
    args.output = output
    args.verbose = False
    args.email = None
    args.slack = None
    args.smtp_config = None
    args.explicit_options = set()
    return args


def _ask_report_save(args) -> None:
    """Ask about auto-save and a valid format; an invalid format disables saving."""
    if not confirm("Save a report automatically after the scan?"):
        return
    report_format = choose_option(
        "Report format (json/csv/html)",
        {"json", "csv", "html"},
        default="json",
    )
    if report_format is None:
        print_error("Invalid report format; auto-save disabled for this scan.")
        return
    args.auto_save = True
    args.format = report_format
    print(f"{Colors.MUTED}Reports will be saved in ./reports/.{Colors.RESET}")


def _ask_vuln_source() -> str:
    source_choice = choose_option(
        "CVE source: [1] Offline local DB (default), [2] Online NVD",
        {"1", "2"},
        default="1",
    )
    if source_choice is None:
        print_error("Invalid CVE source choice.")
        return ""
    return "online" if source_choice == "2" else "offline"


def _ask_api_keys(vuln_source: str):
    nvd = vulners = None
    if vuln_source == "online":
        nvd = input_prompt("NVD API key (optional)") or None
        vulners = input_prompt("Vulners API key (optional)") or None
    return nvd, vulners


# ---------------------------------------------------------------------------
# Scanner Menu – redesigned with clear categories
# ---------------------------------------------------------------------------
class ScannerMenu:
    """Interactive menu interface for Nemesis Scanner."""

    # --------------------------- main menu ---------------------------------
    @staticmethod
    def main_menu():
        while True:
            render_menu(f"Nemesis Scanner v{CORE_VERSION} | Main Menu", [
                ("1", "Scan a device or network",
                 "find open ports and running services",
                 "nmap TCP/UDP"),
                ("2", "Check for vulnerabilities",
                 "match found software against known CVEs",
                 "local DB or NVD"),
                ("3", "Full attack surface analysis",
                 "ports + vulnerabilities in one deep pass",
                 "all 65,535 ports"),
                ("4", "Quick check",
                 "one address, best flow picked automatically - start here",
                 "auto"),
                ("5", "Website & domain intel",
                 "whois, DNS, subdomains, web security audit",
                 "read-only probes"),
                ("6", "Reports & history",
                 "open saved reports, rescan a previous target",
                 "reports/*.json"),
                ("7", "API & data sources",
                 "works free; optionally add your own keys",
                 "NVD / EPSS / KEV"),
                ("8", "Update & maintenance",
                 "git pull, dependencies, installed packages",
                 "pip / git"),
                ("9", "About", "version and project information", ""),
                ("0", "Exit", "close the application", ""),
            ], brand="", tip="Type ? for help and shortcuts.")
            choice = input(f"{Colors.CYAN}Select option (or type a command): {Colors.RESET}").strip()
            kind = parse_menu_input(choice)
            action = kind[0]
            if action == "menu":
                number = kind[1]
                if number == "1":
                    ScannerMenu.network_scan_menu()
                elif number == "2":
                    ScannerMenu.vulnerability_lookup_menu()
                elif number == "3":
                    ScannerMenu.combined_scan_menu()
                elif number == "4":
                    ScannerMenu.quick_check_menu()
                elif number == "5":
                    ScannerMenu.web_intel_menu()
                elif number == "6":
                    ScannerMenu.reports_menu()
                elif number == "7":
                    ScannerMenu.api_settings_menu()
                elif number == "8":
                    ScannerMenu.update()
                elif number == "9":
                    ScannerMenu.about()
                elif number == "0":
                    return
                else:
                    print_error(f"Unknown option {number!r}; choose a listed number.")
                    pause()
            elif action == "direct":
                # "4 example.com" style: run quick check immediately
                ScannerMenu.quick_check_menu(preset_target=kind[2])
            elif action == "command":
                ScannerMenu.run_command(kind[1], kind[2])
            elif action == "help":
                print_beginner_help()
                pause()
            else:
                if choice.strip().lower() in ("glossary", "g"):
                    print_glossary()
                    pause()
                else:
                    print_error(f"Unknown option {choice!r}; choose a listed number or type ? for help.")
                    pause()

    # --------------------------- expert commands ---------------------------
    @staticmethod
    def run_command(name: str, argument: Optional[str]):
        """Dispatch expert commands typed on the main menu."""
        if name == "exit":
            return
        if name == "check":
            ScannerMenu.quick_check_menu(preset_target=argument)
        elif name == "scan":
            ScannerMenu.network_scan_menu(preset_target=argument)
        elif name == "web":
            ScannerMenu.web_intel_menu(preset_target=argument)
        elif name == "vuln":
            ScannerMenu.vulnerability_lookup_menu()
        elif name == "full":
            ScannerMenu.combined_scan_menu(preset_target=argument)
        elif name == "reports":
            ScannerMenu.reports_menu()
        elif name == "keys":
            ScannerMenu.api_settings_menu()
        elif name == "update":
            ScannerMenu.update()
        elif name == "about":
            ScannerMenu.about()

    # --------------------------- quick check (beginner) ---------------------
    @staticmethod
    def quick_check_menu(preset_target: Optional[str] = None):
        """One-address entry point: picks the best flow automatically."""
        import ipaddress
        from core.reporting import Reporter

        while True:
            target = preset_target
            preset_target = None  # only the first pass uses the preset
            if not target:
                render_menu("Quick Check", [
                    ("1", "Check an address now", "type an IP or a website; the right scan runs by itself", "auto"),
                    ("0", "Back", "return to main menu", ""),
                ], hint="Works for devices (192.168.1.1) and websites (example.com). Read-only probes.")
                choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
                if choice == "0":
                    return
                if choice != "1":
                    print_error(f"Invalid option {choice!r}.")
                    pause()
                    continue
                target = input(f"{Colors.CYAN}Address to check (IP, hostname, or website) or press Enter for recent: {Colors.RESET}").strip()
                if not target:
                    target = prompt_recent_target()
            if not target:
                print(f"{Colors.RED}Address required!{Colors.RESET}")
                pause()
                continue

            try:
                ipaddress.ip_address(target)
                is_address = True
            except ValueError:
                is_address = False
            looks_like_domain = "." in target and not is_address and not target.replace(".", "").isdigit()

            print(f"{Colors.CYAN}Checking {target}...{Colors.RESET}")
            last_result = None
            try:
                if looks_like_domain:
                    # Full domain pass: web intelligence AND the classic port/CVE scan
                    from core.webintel import profile_website
                    profile = profile_website(target, level="standard")
                    Reporter.console_report({
                        "web_intel": profile, "target": target,
                        "timestamp": profile.get("timestamp", ""),
                        "os": "Web", "services": [], "modules": {}, "vulnerabilities": {},
                    }, verbose=False)
                    ScannerMenu._plain_language_summary(profile.get("findings", []))
                    last_result = ("web", profile)
                    RecentTargetStore().add_target(
                        profile.get("domain", target), scan_mode="quick-check",
                        status="success", source="quick-check",
                    )

                    # Classic scan on the resolved IP so ports and CVEs still show up
                    resolved_ips = profile.get("dns", {}).get("A", [])
                    scan_target = resolved_ips[0] if resolved_ips else target
                    print(f"\n{Colors.CYAN}Now scanning {scan_target} for open ports and known weaknesses...{Colors.RESET}")
                    args = build_scan_args([scan_target], mode="quick", threads=12,
                                           vuln_check=True, deep_inspect=True,
                                           auto_save=False, vuln_source="offline")
                    run_scan_sync(args.targets, args, Colors)
                    last_result = ("combo", (profile, scan_target))
                else:
                    # Devices get a quick network scan with vulnerability checks
                    args = build_scan_args([target], mode="quick", threads=12,
                                           vuln_check=True, deep_inspect=True,
                                           auto_save=False, vuln_source="offline")
                    print(f"{Colors.MUTED}Scanning open ports and matching known weaknesses...{Colors.RESET}")
                    print(f"{Colors.MUTED}Tip: results are checked against a local database - no data leaves this machine.{Colors.RESET}")
                    run_scan_sync(args.targets, args, Colors)
                    last_result = ("network", target)
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}Interrupted.{Colors.RESET}")
                pause()
                continue
            except Exception as error:
                print_error(f"Check failed: {error}")
                pause()
                continue

            if confirm("Save this result as a report in ./reports/?", default=True):
                ScannerMenu._quick_save_last_result(last_result)
            pause()

    @staticmethod
    def _quick_save_last_result(last_result):
        """Persist the last quick-check result; web profiles save as JSON."""
        if not last_result:
            print_warning("Nothing to save from this check.")
            return
        kind, payload = last_result
        if kind == "web":
            from cli.scan_runner import auto_save_filename
            from core.reporting import Reporter
            output_path = auto_save_filename(str(payload.get("domain", "web")), "json")
            Reporter.json_report(payload, output_path)
            print_success(f"Profile saved to {output_path}")
        elif kind == "combo":
            from cli.scan_runner import auto_save_filename
            from core.reporting import Reporter
            profile, scan_target = payload
            output_path = auto_save_filename(str(profile.get("domain", "web")), "json")
            Reporter.json_report(profile, output_path)
            print_success(f"Web profile saved to {output_path}")
            print_info("Network-scan results save via the auto-save prompt inside the scan flow.")
        else:
            print_info("Network scans save via the auto-save prompt inside the scan flow.")

    # --------------------------- plain-language summary --------------------
    @staticmethod
    def _plain_language_summary(findings):
        """Render findings as plain sentences a non-expert can act on."""
        if not findings:
            print(f"\n  {Colors.GREEN}No security issues found at this level. Nothing urgent to fix.{Colors.RESET}")
            return
        explanations = {
            "headers": "the website does not send all recommended protective headers; browsers rely on these for basic safety",
            "cookies": "some login cookies can be read by malicious scripts or sent unencrypted",
            "methods": "the server accepts requests a normal visitor never needs, which sometimes allows file changes",
            "exposure": "a page or file that should stay private is reachable from the internet",
            "email": "email senders can be forged more easily; recipients may see spam as legitimate",
            "tls": "the encryption certificate has a problem visitors' browsers may warn about",
            "dns": "the domain's DNS setup leaks information or allows full record dumps",
        }
        print(f"\n  {Colors.BOLD}What this means in plain words{Colors.RESET}")
        by_category = {}
        for finding in findings:
            by_category.setdefault(finding.get("category", "web"), []).append(finding)
        for category, items in by_category.items():
            explanation = explanations.get(category, "a configuration weakness was found")
            print(f"  {Colors.YELLOW}• {len(items)} issue(s):{Colors.RESET} {explanation}")
        print(f"\n  {Colors.MUTED}Show verbose details in the report to see the exact fix for each item.{Colors.RESET}")

    # --------------------------- reports & history -------------------------
    @staticmethod
    def reports_menu():
        import json as json_module
        from pathlib import Path

        reports_dir = Path("reports")
        while True:
            saved = sorted(reports_dir.glob("*.json")) if reports_dir.exists() else []
            render_menu("Reports & History", [
                ("1", "Open the most recent report", "latest saved result", "reports/"),
                ("2", "Open a report by name", "pick from the list", f"{len(saved)} file(s)"),
                ("3", "Compare two reports", "see exactly what changed between scans", "scan diff"),
                ("4", "Attack-path summary", "turn findings into plain attack stories", "correlation"),
                ("5", "Rescan a previous target", "reuse an address from history", "recent_targets"),
                ("6", "Scan scheduler", "automate recurring checks with cron", "schedules.json"),
                ("0", "Back", "return to main menu", ""),
            ], hint="Reports live in ./reports/. JSON files open in any text editor.")
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice == "0":
                return
            if choice == "3":
                ScannerMenu.scan_diff_flow()
                continue
            if choice == "4":
                ScannerMenu.attack_chain_flow()
                continue
            if choice == "6":
                ScannerMenu.schedules_menu()
                continue
            if choice == "5":
                recent = prompt_recent_target()
                if recent:
                    print_info(f"Target selected: {recent}")
                    ScannerMenu.quick_check_menu(preset_target=recent)
                continue
            if choice not in ("1", "2"):
                print_error(f"Invalid option {choice!r}.")
                pause()
                continue
            if not saved:
                print_warning("No saved reports yet. Run a scan and save the result first.")
                pause()
                continue
            if choice == "1":
                chosen = saved[-1]
            else:
                for index, path in enumerate(saved, 1):
                    print(f"  {Colors.CYAN}{index}.{Colors.RESET} {path.name}")
                pick = input(f"{Colors.CYAN}Report number [1-{len(saved)}]: {Colors.RESET}").strip()
                if not pick.isdigit() or not (1 <= int(pick) <= len(saved)):
                    print_error("Invalid selection.")
                    pause()
                    continue
                chosen = saved[int(pick) - 1]
            try:
                data = json_module.loads(chosen.read_text(encoding="utf-8"))
            except (OSError, json_module.JSONDecodeError) as error:
                print_error(f"Could not read {chosen.name}: {error}")
                pause()
                continue
            from core.reporting import Reporter
            if data.get("findings") and not data.get("vulnerabilities"):
                Reporter.console_report({
                    "web_intel": data, "target": data.get("target", chosen.stem),
                    "timestamp": data.get("timestamp", ""), "os": "Web",
                    "services": [], "modules": {}, "vulnerabilities": {},
                }, verbose=False)
            else:
                Reporter.console_report(data, verbose=False)
            pause()

    # --------------------------- scan diff ---------------------------------
    @staticmethod
    def scan_diff_flow():
        """Pick two saved reports and show what changed between them."""
        import json as json_module
        from pathlib import Path
        from core.scan_diff import diff_reports, render_diff

        reports_dir = Path("reports")
        saved = sorted(reports_dir.glob("*.json")) if reports_dir.exists() else []
        saved = [p for p in saved if not p.name.endswith("_review.json")]
        if len(saved) < 2:
            print_warning("Scan diff needs at least two saved reports. Run and save two scans first.")
            pause()
            return
        print(f"{Colors.BOLD}Pick the OLDER report:{Colors.RESET}")
        for index, path in enumerate(saved, 1):
            print(f"  {Colors.CYAN}{index}.{Colors.RESET} {path.name}")
        older_pick = input(f"{Colors.CYAN}Older report number [1-{len(saved)}]: {Colors.RESET}").strip()
        print(f"{Colors.BOLD}Pick the NEWER report:{Colors.RESET}")
        newer_pick = input(f"{Colors.CYAN}Newer report number [1-{len(saved)}]: {Colors.RESET}").strip()
        if not (older_pick.isdigit() and newer_pick.isdigit()):
            print_error("Invalid selection.")
            pause()
            return
        older_index, newer_index = int(older_pick) - 1, int(newer_pick) - 1
        if not (0 <= older_index < len(saved) and 0 <= newer_index < len(saved)) or older_index == newer_index:
            print_error("Pick two different reports.")
            pause()
            return
        try:
            older = json_module.loads(saved[older_index].read_text(encoding="utf-8"))
            newer = json_module.loads(saved[newer_index].read_text(encoding="utf-8"))
        except (OSError, json_module.JSONDecodeError) as error:
            print_error(f"Could not read reports: {error}")
            pause()
            return
        result = diff_reports(older, newer)
        print()
        print(f"{Colors.CYAN}{render_diff(result)}{Colors.RESET}")
        chains = result.get("summary", {})
        if chains.get("new_findings"):
            print(f"\n{Colors.RED}{chains['new_findings']} new finding(s) appeared since the older scan.{Colors.RESET}")
        pause()

    # --------------------------- attack chains ------------------------------
    @staticmethod
    def attack_chain_flow():
        """Load one report and correlate its findings into attack narratives."""
        import json as json_module
        from pathlib import Path
        from core.attack_chain import correlate_attack_chains, render_attack_chains

        reports_dir = Path("reports")
        saved = sorted(reports_dir.glob("*.json")) if reports_dir.exists() else []
        saved = [p for p in saved if not p.name.endswith("_review.json")]
        if not saved:
            print_warning("No saved reports yet. Run and save a scan first.")
            pause()
            return
        for index, path in enumerate(saved, 1):
            print(f"  {Colors.CYAN}{index}.{Colors.RESET} {path.name}")
        pick = input(f"{Colors.CYAN}Report number [1-{len(saved)}]: {Colors.RESET}").strip()
        if not pick.isdigit() or not (1 <= int(pick) <= len(saved)):
            print_error("Invalid selection.")
            pause()
            return
        try:
            data = json_module.loads(saved[int(pick) - 1].read_text(encoding="utf-8"))
        except (OSError, json_module.JSONDecodeError) as error:
            print_error(f"Could not read report: {error}")
            pause()
            return
        findings = list(data.get("findings", []))
        for items in (data.get("vulnerabilities") or {}).values():
            findings.extend(items if isinstance(items, list) else [])
        if not findings:
            print_warning("This report has no findings to correlate.")
            pause()
            return
        print()
        print(f"{Colors.CYAN}{render_attack_chains(correlate_attack_chains(findings))}{Colors.RESET}")
        pause()

    # --------------------------- schedules ---------------------------------
    @staticmethod
    def schedules_menu():
        from core.schedules import (
            add_schedule,
            list_schedules,
            remove_schedule,
            VALID_CADENCES,
            VALID_LEVELS,
        )

        while True:
            schedules = list_schedules()
            rows = [
                ("1", "Add a scheduled scan", "target checked automatically on an interval", "cron-friendly"),
                ("2", "Remove a schedule", "stop recurring checks for a target", ""),
                ("0", "Back", "return to reports menu", ""),
            ]
            render_menu("Scan Scheduler", rows, hint=(
                "Schedules run when you call: cli.py --run-schedules (add it to cron/systemd-timer). "
                f"No background daemon is installed."
            ))
            if schedules:
                print(f"  {Colors.BOLD}Configured schedules:{Colors.RESET}")
                for entry in schedules:
                    last = entry.get("last_run") or "never"
                    print(
                        f"  {Colors.CYAN}*{Colors.RESET} {entry['target']} "
                        f"- {entry['level']} / {entry['cadence']} (last run: {last})"
                    )
                print()
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice == "0":
                return
            if choice == "1":
                target = input(f"{Colors.CYAN}Target to schedule (domain or IP): {Colors.RESET}").strip()
                if not target:
                    print_error("Target required.")
                    pause()
                    continue
                level = choose_option(
                    f"Depth {VALID_LEVELS}", set(VALID_LEVELS), default="standard"
                )
                cadence = choose_option(
                    f"How often {VALID_CADENCES}", set(VALID_CADENCES), default="daily"
                )
                if not level or not cadence:
                    print_error("Invalid selection.")
                    pause()
                    continue
                add_schedule(target, level=level, cadence=cadence)
                print_success(f"Scheduled {level} {cadence} scan of {target}.")
                pause()
            elif choice == "2":
                if not schedules:
                    print_warning("No schedules configured.")
                    pause()
                    continue
                for index, entry in enumerate(schedules, 1):
                    print(f"  {Colors.CYAN}{index}.{Colors.RESET} {entry['target']} ({entry['cadence']})")
                pick = input(f"{Colors.CYAN}Schedule number to remove [1-{len(schedules)}]: {Colors.RESET}").strip()
                if pick.isdigit() and 1 <= int(pick) <= len(schedules):
                    target = schedules[int(pick) - 1]["target"]
                    remove_schedule(target)
                    print_success(f"Removed schedule for {target}.")
                else:
                    print_error("Invalid selection.")
                pause()
            else:
                print_error(f"Invalid option {choice!r}.")
                pause()

    # --------------------------- website intelligence ----------------------
    @staticmethod
    def web_intel_menu(preset_target: Optional[str] = None):
        from core.webintel import profile_website
        from core.reporting import Reporter

        while True:
            if preset_target:
                target = preset_target
                preset_target = None
                level = "standard"
                choice_level = "2"
            else:
                render_menu("Website & Domain Intelligence", [
                    ("1", "Passive profile", "DNS, WHOIS, TLS, headers - single request", "read-only"),
                    ("2", "Standard audit", "tech fingerprint, headers, cookies, paths, SPF/DMARC", "recommended"),
                    ("3", "Deep reconnaissance", "subdomain discovery + zone transfer probe", "slower"),
                    ("0", "Back", "return to main menu", ""),
                ], hint="All levels are read-only probes for authorized targets only.")
                choice_level = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
                levels = {"1": "passive", "2": "standard", "3": "deep"}
                if choice_level == "0":
                    return
                if choice_level not in levels:
                    print_error(f"Invalid option {choice_level!r}.")
                    pause()
                    continue
                level = levels[choice_level]
                target = input(f"{Colors.CYAN}Website or domain (e.g. example.com) or press Enter for recent: {Colors.RESET}").strip()
                if not target:
                    target = prompt_recent_target()
            if not target:
                print(f"{Colors.RED}Target required!{Colors.RESET}")
                pause()
                continue

            print(f"{Colors.CYAN}Running {level} web intelligence on {target}...{Colors.RESET}")
            try:
                profile = profile_website(target, level=level)
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}Interrupted.{Colors.RESET}")
                pause()
                continue
            except Exception as error:
                print_error(f"Web intelligence failed: {error}")
                pause()
                continue

            RecentTargetStore().add_target(
                profile.get("domain", target), scan_mode=f"web-{level}",
                status="success", source="web-intel",
            )

            Reporter.console_report({"web_intel": profile, "target": target,
                                     "timestamp": profile.get("timestamp", ""),
                                     "os": "Web", "services": [], "modules": {},
                                     "vulnerabilities": {}},
                                    verbose=confirm("Show verbose finding details?", default=False))

            if confirm("Save this profile as a JSON report in ./reports/?"):
                from cli.scan_runner import auto_save_filename
                output_path = auto_save_filename(
                    profile.get("domain", target).replace("/", "_"), "json"
                )
                Reporter.json_report(profile, output_path)
                print_success(f"Profile saved to {output_path}")
            pause()

    # --------------------------- API & data sources ------------------------
    @staticmethod
    def api_settings_menu():
        from core.settings import (
            clear_api_key,
            describe_api_setup,
            has_api_key,
            set_api_key,
        )

        while True:
            status = describe_api_setup()
            rows = [
                ("1", "NVD API key", status["NVD (NIST)"]["status"]),
                ("2", "Vulners API key", status["Vulners"]["status"]),
                ("0", "Back", "return to main menu"),
            ]
            render_menu("API & Data Sources", rows, brand="", hint=(
                "Free by default: NVD, EPSS and CISA KEV need no key. "
                "Adding your own NVD key raises the rate limit; Vulners enables exploit enrichment."
            ))
            print(f"  {Colors.MUTED}EPSS (FIRST): free public API - no key needed{Colors.RESET}")
            print(f"  {Colors.MUTED}CISA KEV:    free public feed - no key needed{Colors.RESET}")
            print(f"  {Colors.MUTED}Keys are stored in the per-user data directory.{Colors.RESET}")
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice == "0":
                return
            service = {"1": "nvd", "2": "vulners"}.get(choice)
            if not service:
                print_error("Invalid option.")
                pause()
                continue
            print()
            if has_api_key(service):
                print_warning(f"A {service} key is already configured.")
                if confirm("Replace it?", default=False):
                    key = input(f"{Colors.CYAN}New {service} API key (blank to cancel): {Colors.RESET}").strip()
                    if key:
                        set_api_key(service, key)
                        print_success(f"{service} key updated.")
                elif confirm("Remove the saved key?", default=False):
                    clear_api_key(service)
                    print_success(f"{service} key removed.")
            else:
                key = input(f"{Colors.CYAN}{service} API key (blank to cancel): {Colors.RESET}").strip()
                if key:
                    set_api_key(service, key)
                    print_success(f"{service} key saved.")
                else:
                    print_info("No key entered; the free tier stays active.")
            pause()

    # --------------------------- about ------------------------------------
    ABOUT_ME = """
I'm Erfan Nahidi
Virtualization & Infrastructure Administrator

Focused on designing scalable, resilient, and high-performance datacenter
infrastructures. Passionate about virtualization, Linux systems, networking,
and low-level computing, with a strong interest in systems programming and
infrastructure engineering.
"""
    @staticmethod
    def about():
        clear_screen()
        render_logo(CORE_VERSION)
        print()
        banner("About Nemesis Scanner")
        print(f"{Colors.CYAN}{ScannerMenu.ABOUT_ME.strip()}{Colors.RESET}")
        print(f"\n{Colors.MUTED}Version: {CORE_VERSION}{Colors.RESET}")
        print(f"{Colors.MUTED}Author & copyright: Erfan Nahidi (c) 2026 - all rights reserved{Colors.RESET}")
        print(f"{Colors.MUTED}GitHub: https://github.com/ErfanNahidi/Nemesis-Scanner{Colors.RESET}")
        print(f"{Colors.MUTED}License: personal project; redistribution only with written permission{Colors.RESET}")
        print(f"{Colors.MUTED}Report stolen copies: open an issue on the official repository above{Colors.RESET}")
        pause()

    # --------------------------- update -----------------------------------
    @staticmethod
    def update():
        while True:
            render_menu(f"Update & Maintenance | v{CORE_VERSION}", [
                ("1", "Check for project updates", "git fetch/pull"),
                ("2", "Install or update dependencies", "requirements.txt"),
                ("3", "Reinstall dependencies", "reinstall listed packages"),
                ("4", "View installed packages", "pip list"),
                ("0", "Back", "return to main menu"),
            ], hint="Dependency changes affect the active Python environment.")
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()

            if choice == "0":
                break

            elif choice == "1":
                # Git pull update
                print()
                if os.path.isdir('.git'):
                    print(f"{Colors.CYAN}Local Git repository detected.{Colors.RESET}")
                    print(f"{Colors.CYAN}Fetching latest changes...{Colors.RESET}")
                    try:
                        result = subprocess.run(['git', 'fetch'], capture_output=True, text=True)
                        if result.returncode != 0:
                            print(f"{Colors.RED}Failed to fetch from remote.{Colors.RESET}")
                            print(result.stderr)
                            pause()
                            continue

                        status = subprocess.run(['git', 'status', '-uno'], capture_output=True, text=True)
                        if 'Your branch is behind' in status.stdout:
                            print(f"{Colors.YELLOW}Updates available!{Colors.RESET}")
                            if confirm("Run 'git pull' to update the project?"):
                                print(f"{Colors.CYAN}Running git pull...{Colors.RESET}")
                                result = subprocess.run(['git', 'pull'], capture_output=True, text=True)
                                if result.returncode == 0:
                                    print(f"{Colors.GREEN}[+] Update successful!{Colors.RESET}")
                                    print(result.stdout)
                                    print(f"\n{Colors.YELLOW}Please restart the tool to use the new version.{Colors.RESET}")
                                    if os.path.exists("requirements.txt"):
                                        if confirm("Update Python dependencies too?", default=True):
                                            print(f"{Colors.CYAN}Updating dependencies...{Colors.RESET}")
                                            ret = _run_pip(['install', '-r', 'requirements.txt'])
                                            if ret == 0:
                                                print(f"{Colors.GREEN}[+] Dependencies updated.{Colors.RESET}")
                                            else:
                                                print(f"{Colors.RED}Dependency update failed.{Colors.RESET}")
                                else:
                                    print(f"{Colors.RED}Update failed:{Colors.RESET}")
                                    print(result.stderr)
                            else:
                                print(f"{Colors.MUTED}Update skipped.{Colors.RESET}")
                        elif 'Your branch is up to date' in status.stdout:
                            print(f"{Colors.GREEN}[+] You are already up to date!{Colors.RESET}")
                        else:
                            print(f"{Colors.YELLOW}Unable to determine update status.{Colors.RESET}")
                            print(f"{Colors.MUTED}Try manual: git pull{Colors.RESET}")
                    except Exception as e:
                        print(f"{Colors.RED}Error running git: {e}{Colors.RESET}")
                else:
                    print(f"{Colors.MUTED}No .git folder found.{Colors.RESET}")
                    print(f"{Colors.CYAN}To get updates, clone the repository:{Colors.RESET}")
                    print(f"  {Colors.BOLD}git clone https://github.com/ErfanNahidi/Nemesis-Scanner.git{Colors.RESET}")
                    print(f"{Colors.MUTED}Or download the latest release from GitHub.{Colors.RESET}")
                pause()

            elif choice == "2":
                # Install/update dependencies
                print()
                if os.path.exists("requirements.txt"):
                    print(f"{Colors.CYAN}Installing/updating dependencies from requirements.txt...{Colors.RESET}")
                    ret = _run_pip(['install', '-r', 'requirements.txt'])
                    if ret == 0:
                        print(f"{Colors.GREEN}[+] Dependencies installed/updated successfully!{Colors.RESET}")
                    else:
                        print(f"{Colors.RED}Installation failed (exit code {ret}).{Colors.RESET}")
                        print(f"\n{Colors.YELLOW}Tip: You may need to run with sudo or use a virtual environment.{Colors.RESET}")
                else:
                    print(f"{Colors.RED}requirements.txt not found in current directory.{Colors.RESET}")
                    print(f"{Colors.MUTED}Make sure you're in the project root directory.{Colors.RESET}")
                pause()

            elif choice == "3":
                # Force reinstall
                print()
                if os.path.exists("requirements.txt"):
                    print(f"{Colors.YELLOW}Force reinstalling all dependencies...{Colors.RESET}")
                    if confirm("This will reinstall all packages. Continue?"):
                        ret = _run_pip(['install', '--force-reinstall', '-r', 'requirements.txt'])
                        if ret == 0:
                            print(f"{Colors.GREEN}[+] All dependencies reinstalled successfully!{Colors.RESET}")
                        else:
                            print(f"{Colors.RED}Reinstallation failed (exit code {ret}).{Colors.RESET}")
                    else:
                        print(f"{Colors.MUTED}Reinstall cancelled.{Colors.RESET}")
                else:
                    print(f"{Colors.RED}requirements.txt not found.{Colors.RESET}")
                pause()

            elif choice == "4":
                # View installed packages
                print()
                print(f"{Colors.CYAN}Installed Python packages:{Colors.RESET}")
                try:
                    result = subprocess.run(
                        [sys.executable, '-m', 'pip', 'list'],
                        capture_output=True, text=True
                    )
                    print(result.stdout)
                except Exception as e:
                    print(f"{Colors.RED}Error listing packages: {e}{Colors.RESET}")
                pause()

            else:
                print_error("Invalid option. Choose one of the listed numbers.")
                pause()

    # -------------------------------------------------------------------
    # Network scan presets
    # -------------------------------------------------------------------
    @staticmethod
    def network_scan_menu(preset_target: Optional[str] = None):
        while True:
            if preset_target:
                target = preset_target
                preset_target = None
                choice = "1"
            else:
                render_menu("Network Discovery & Port Scanning", [
                    ("1", "Quick TCP scan", "the ~40 doors most devices use", "~38 ports, fastest"),
                    ("2", "Full TCP scan", "every possible door on the device", "65,535 ports, slowest"),
                    ("3", "Turbo scan", "only the critical doors, maximum speed", "15 ports"),
                    ("4", "Stealth SYN scan", "quieter scan for authorized testing", "needs admin/root"),
                    ("5", "IPv6 scan", "scan a device reached over IPv6", "needs IPv6 route"),
                    ("6", "Custom scan", "type raw Nmap arguments yourself", "expert"),
                    ("0", "Back", "return to main menu", ""),
                ], hint="Choose a scan type. You will be asked for the target next.")
                choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice in ("1","2","3","4","5","6"):
                if not locals().get("target"):
                    target = input(f"{Colors.CYAN}Target (IP or CIDR) or press Enter for recent: {Colors.RESET}").strip()
                    if not target:
                        target = prompt_recent_target()
                if not target:
                    print(f"{Colors.RED}Target required!{Colors.RESET}")
                    pause()
                    continue
                args = None
                if choice == "1":
                    args = build_scan_args([target], mode="quick", threads=12,
                                           vuln_check=True, deep_inspect=False,
                                           auto_save=False)
                elif choice == "2":
                    args = build_scan_args([target], mode="full", threads=8,
                                           vuln_check=False, deep_inspect=False,
                                           auto_save=False)
                elif choice == "3":
                    args = build_scan_args([target], mode="turbo", turbo=True,
                                           vuln_check=False, deep_inspect=False,
                                           auto_save=False)
                elif choice == "4":
                    args = build_scan_args([target], mode="quick", stealth=True,
                                           fragment=True, vuln_check=False,
                                           deep_inspect=False, auto_save=False)
                elif choice == "5":
                    args = build_scan_args([target], mode="quick", ipv6=True,
                                           vuln_check=False, deep_inspect=False,
                                           auto_save=False)
                elif choice == "6":
                    extra = input(f"{Colors.CYAN}Extra Nmap arguments: {Colors.RESET}").strip()
                    args = build_scan_args([target], mode="custom", nmap_args=extra,
                                           vuln_check=False, deep_inspect=False,
                                           auto_save=False)
                _ask_report_save(args)
                run_scan_sync(args.targets, args, Colors)
                pause()
            elif choice == "0":
                break
            else:
                print(f"{Colors.RED}Invalid option.{Colors.RESET}")
                pause()

    # -------------------------------------------------------------------
    # Offline / online vulnerability lookup
    # -------------------------------------------------------------------
    @staticmethod
    def vulnerability_lookup_menu():
        from cli.report_review import review_saved_result

        while True:
            render_menu("Check for vulnerabilities", [
                ("1", "Review a saved report", "re-check an earlier result without rescanning", "offline"),
                ("2", "Scan a device for weaknesses", "find open doors and match known CVEs", "recommended"),
                ("0", "Back", "return to main menu", ""),
            ], hint="Vulnerability data comes from a local database or the free NVD API.")
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice == "0":
                return
            if choice == "2":
                ScannerMenu.vuln_scan_menu()
                continue
            if choice == "1":
                review_saved_result()
                continue
            else:
                print_error("Invalid option.")
                pause()
                continue

    # -------------------------------------------------------------------
    # Vulnerability scan presets
    # -------------------------------------------------------------------
    @staticmethod
    def vuln_scan_menu():
        while True:
            render_menu("Vulnerability Scan Presets", [
                ("1", "Quick", "~38 TCP + common UDP ports; vuln scripts; shortest wait"),
                ("2", "Medium", "Top 1,000 TCP + common UDP ports; vuln scripts"),
                ("3", "Deep", "Same ports as Medium; deeper checks; optional online CVEs"),
                ("4", "Web checks", "Quick ports; HTTP headers and TLS; no vuln scripts"),
                ("5", "Directory services", "Top 1,000 ports; add directory-focused Nmap args"),
                ("6", "Custom", "Choose port range, vuln scripts, and inspection"),
                ("0", "Back", "return to previous menu"),
            ], hint="Offline uses local data; Online queries NVD. Deep checks can take longer.")
            choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice in ("1","2","3","4","5","6"):
                target = input(f"{Colors.CYAN}Target (IP or hostname) or press Enter for recent: {Colors.RESET}").strip()
                if not target:
                    target = prompt_recent_target()
                if not target:
                    print(f"{Colors.RED}Target required!{Colors.RESET}")
                    pause()
                    continue
                vuln_source = "offline"
                if choice in ("1", "2", "3", "5", "6"):
                    source_choice = choose_option(
                        "CVE source: [1] Offline local DB (default), [2] Online NVD",
                        {"1", "2"},
                        default="1",
                    )
                    if source_choice is None:
                        pause()
                        continue
                    vuln_source = "online" if source_choice == "2" else "offline"
                args = None
                if choice == "1":
                    args = build_scan_args([target], mode="quick", vuln_check=True,
                                           threads=12, deep_inspect=False, auto_save=False,
                                           vuln_source=vuln_source)
                elif choice == "2":
                    args = build_scan_args([target], mode="common", vuln_check=True,
                                           threads=10, deep_inspect=False, auto_save=False,
                                           vuln_source=vuln_source)
                elif choice == "3":
                    args = build_scan_args([target], mode="common", vuln_check=True,
                                           deep_inspect=True, auto_save=False,
                                           vuln_source=vuln_source)
                elif choice == "4":
                    args = build_scan_args([target], mode="quick", vuln_check=False,
                                           deep_inspect=True, auto_save=False)
                elif choice == "5":
                    extra = input(f"{Colors.CYAN}Additional Nmap args (or Enter): {Colors.RESET}").strip()
                    args = build_scan_args([target], mode="common", vuln_check=True,
                                           nmap_args=extra, deep_inspect=False, auto_save=False,
                                           vuln_source=vuln_source)
                elif choice == "6":
                    mode = input(f"{Colors.CYAN}Mode (quick/common/full) [quick]: {Colors.RESET}").strip().lower() or "quick"
                    vuln = confirm("Enable Nmap vulnerability scripts?", default=True)
                    deep = confirm("Enable deep service inspection?", default=True)
                    args = build_scan_args([target], mode=mode, vuln_check=vuln,
                                           deep_inspect=deep, auto_save=False,
                                           vuln_source=vuln_source)
                _ask_report_save(args)
                run_scan_sync(args.targets, args, Colors)
                pause()
            elif choice == "0":
                break
            else:
                print(f"{Colors.RED}Invalid option.{Colors.RESET}")
                pause()

    # -------------------------------------------------------------------
    # Combined network + vulnerability scan
    # -------------------------------------------------------------------
    @staticmethod
    def combined_scan_menu(preset_target: Optional[str] = None):
        while True:
            if preset_target:
                target = preset_target
                preset_target = None
                choice = "1"
            else:
                render_menu("Full Attack Surface Analysis", [
                    ("1", "Standard", "every door + every known weakness in one pass", "65,535 ports, slowest"),
                    ("2", "Aggressive", "same coverage, faster timing, fresh online CVE data", "online NVD"),
                    ("3", "Stealth", "quieter timing for authorized testing", "needs admin/root"),
                    ("4", "Turbo", "critical doors only, fastest combined preset", "15 ports"),
                    ("0", "Back", "return to main menu", ""),
                ], hint="Choose a preset. You will be asked for a target next.")
                choice = input(f"{Colors.CYAN}Select option: {Colors.RESET}").strip()
            if choice in ("1","2","3","4"):
                if not locals().get("target"):
                    target = input(f"{Colors.CYAN}Target (IP or CIDR): {Colors.RESET}").strip()
                if not target:
                    print(f"{Colors.RED}Target required!{Colors.RESET}")
                    pause()
                    continue
                args = None
                if choice == "1":
                    args = build_scan_args([target], mode="full", vuln_check=True,
                                           deep_inspect=True, threads=10,
                                           auto_save=False)
                elif choice == "2":
                    args = build_scan_args([target], mode="full", vuln_check=True,
                                           aggressive=True, deep_inspect=True,
                                           auto_save=False, vuln_source="online")
                elif choice == "3":
                    args = build_scan_args([target], mode="full", vuln_check=True,
                                           stealth=True, fragment=True,
                                           deep_inspect=False, auto_save=False)
                elif choice == "4":
                    args = build_scan_args([target], mode="turbo", turbo=True,
                                           vuln_check=True, deep_inspect=True,
                                           auto_save=False)
                _ask_report_save(args)
                run_scan_sync(args.targets, args, Colors)
                pause()
            elif choice == "0":
                break
            else:
                print(f"{Colors.RED}Invalid option.{Colors.RESET}")
                pause()

    # -------------------------------------------------------------------
    # Advanced wizard (kept for raw arguments)
    # -------------------------------------------------------------------
    @staticmethod
    def raw_args():
        clear_screen()
        render_logo(CORE_VERSION)
        print()
        banner("Enter Raw Scanner Arguments")
        print(f"{Colors.MUTED}Type arguments as you would on command line.{Colors.RESET}")
        print(f"{Colors.MUTED}Example: 192.168.1.1 -m quick --vuln-check --auto-save{Colors.RESET}\n")
        raw = input(f"{Colors.CYAN}Arguments: {Colors.RESET}").strip()
        if not raw:
            return
        old_argv = sys.argv
        try:
            sys.argv = ["cli.py"] + raw.split()
            args = parse_args()
            if not args.targets:
                print(f"{Colors.RED}No targets specified.{Colors.RESET}")
                pause()
                return
            run_scan_sync(args.targets, args, Colors)
        except SystemExit:
            pass
        finally:
            sys.argv = old_argv
        pause()


# ---------------------------------------------------------------------------
def _run_pip(pip_arguments: List[str]) -> int:
    """Run pip in the current interpreter without a shell; safe for paths with spaces."""
    result = subprocess.run([sys.executable, "-m", "pip", *pip_arguments])
    return result.returncode


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser; the single source of truth for options."""
    parser = argparse.ArgumentParser(description="Nemesis Scanner", add_help=False)
    parser.add_argument("targets", nargs="*", help="Target(s)")
    parser.add_argument("-m", "--mode", default="quick")
    parser.add_argument("--stealth", action="store_true")
    parser.add_argument("--vuln-check", action="store_true")
    parser.add_argument("--vuln-source", choices=["offline", "online"], default="offline",
                        help="CVE lookup source: local database or live NVD (default: offline)")
    parser.add_argument("--nvd-key")
    parser.add_argument("--vulners-key")
    parser.add_argument("--nmap-args", default="")
    parser.add_argument("-t", "--threads", type=int, default=10)
    parser.add_argument("-o", "--output")
    parser.add_argument("--format", choices=["json", "csv", "html", "all"], default="json")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--email")
    parser.add_argument("--slack")
    parser.add_argument("--aggressive", action="store_true")
    parser.add_argument("--turbo", action="store_true")
    parser.add_argument("--fragment", action="store_true")
    parser.add_argument("--source-port", type=int)
    parser.add_argument("--spoof-mac")
    parser.add_argument("--decoys")
    parser.add_argument("--ttl", type=int)
    parser.add_argument("--auth-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--auto-save", action="store_true")
    parser.add_argument("--deep-inspect", action="store_true", default=True, help=argparse.SUPPRESS)
    parser.add_argument("--no-deep-inspect", action="store_false", dest="deep_inspect")
    parser.add_argument("--skip-ping", action="store_true", default=False)
    parser.add_argument("--ipv6", action="store_true", default=False)
    parser.add_argument("--config", help="JSON config file applied for options not passed explicitly")
    parser.add_argument("--interactive", action="store_true", help="Force interactive menu")
    parser.add_argument("--run-schedules", action="store_true",
                        help="Run due scheduled scans non-interactively (for cron) and exit")
    parser.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                        help="Compare two saved scan reports and exit")
    return parser


def parse_args(argv=None):
    parser = build_arg_parser()
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error(f"unrecognized arguments: {' '.join(unknown)}")
    args.explicit_options = _collect_explicit_options(args, parser)
    if getattr(args, "config", None):
        config = load_config(args.config)
        if config:
            apply_config(args, config)
    return args


def _collect_explicit_options(namespace, parser) -> set:
    """Return dest names the user actually passed, so config only fills the rest."""
    explicit = set()
    for option, value in vars(namespace).items():
        if option == "explicit_options":
            continue
        if value != parser.get_default(option):
            explicit.add(option)
    return explicit


def run_due_schedules():
    """Execute every due schedule entry; intended for cron/systemd-timer use."""
    from core.schedules import list_schedules, mark_run
    from core.webintel import profile_website
    from core.reporting import Reporter

    schedules = list_schedules()
    if not schedules:
        print("No scheduled scans configured. Add one from the menu: Scan Scheduler.")
        return 0
    from core.schedules import is_due
    due = [entry for entry in schedules if is_due(entry)]
    if not due:
        print(f"Checked {len(schedules)} schedule(s); none due.")
        return 0
    for entry in due:
        target = entry["target"]
        level = entry.get("level", "quick")
        print(f"Running scheduled {level} scan of {target}...")
        try:
            profile = profile_website(target, level=level if level != "quick" else "standard")
            Reporter.console_report({
                "web_intel": profile, "target": target,
                "timestamp": profile.get("timestamp", ""),
                "os": "Web", "services": [], "modules": {}, "vulnerabilities": {},
            }, verbose=False)
            from cli.scan_runner import auto_save_filename
            output_path = auto_save_filename(profile.get("domain", target), "json")
            Reporter.json_report(profile, output_path)
            print(f"Scheduled report saved to {output_path}")
            mark_run(target)
        except Exception as error:
            print(f"Scheduled scan failed for {target}: {error}")
    return 0


def run_diff(old_path: str, new_path: str) -> int:
    """CLI entry for comparing two saved reports."""
    from core.scan_diff import diff_reports, load_report, render_diff
    try:
        old = load_report(old_path)
        new = load_report(new_path)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Could not load reports: {error}")
        return 1
    print(render_diff(diff_reports(old, new)))
    return 0


def main():
    interactive = len(sys.argv) == 1 or "--interactive" in sys.argv
    configure_logging(verbose="--verbose" in sys.argv)
    if "--run-schedules" in sys.argv:
        sys.exit(run_due_schedules())
    if "--diff" in sys.argv:
        diff_index = sys.argv.index("--diff")
        diff_paths = sys.argv[diff_index + 1 : diff_index + 3]
        if len(diff_paths) == 2:
            sys.exit(run_diff(*diff_paths))
        print(f"{Colors.RED}--diff needs two report paths: --diff OLD.json NEW.json{Colors.RESET}")
        sys.exit(1)
    if interactive:
        try:
            ScannerMenu.main_menu()
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}Interrupted. Exiting...{Colors.RESET}")
    else:
        try:
            args = parse_args()
            if not args.targets:
                print(f"{Colors.RED}Error: No target specified. Use --interactive for menu.{Colors.RESET}")
                sys.exit(1)
            configure_logging(verbose=args.verbose)
            run_scan_sync(args.targets, args, Colors)
        except KeyboardInterrupt:
            print(f"\n{Colors.YELLOW}Scan interrupted by user.{Colors.RESET}")
        except Exception as e:
            print(f"{Colors.RED}Fatal error: {e}{Colors.RESET}")


if __name__ == "__main__":
    main()
