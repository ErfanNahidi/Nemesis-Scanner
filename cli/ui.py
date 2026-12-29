# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
import os
import re
import sys


class Colors:
    RED = "\033[1;31m"
    DARK_RED = "\033[0;31m"
    MUTED = "\033[0;37m"
    DIM = "\033[2;37m"
    GREY = "\033[38;5;245m"
    CYAN = "\033[1;36m"
    YELLOW = "\033[1;33m"
    GREEN = "\033[1;32m"
    WHITE = "\033[1;37m"
    MAGENTA = "\033[1;35m"
    LIGHTRED = "\033[1;91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"
    HLINE = "─"
    VLINE = "│"
    TOPL = "┌"
    TOPR = "┐"
    BOTL = "└"
    BOTR = "┘"


IS_TTY = sys.stdout.isatty()

if not IS_TTY:
    for attribute in dir(Colors):
        value = getattr(Colors, attribute)
        if not attribute.startswith("_") and isinstance(value, str):
            setattr(Colors, attribute, "")
    Colors.HLINE = "-"
    Colors.VLINE = "|"
    Colors.TOPL = "+"
    Colors.TOPR = "+"
    Colors.BOTL = "+"
    Colors.BOTR = "+"


def clear_screen():
    if os.name == "nt":
        os.system("cls")
    else:
        # ANSI clear avoids spawning a subprocess for a fixed command.
        import sys
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def _visible_len(text: str) -> int:
    return len(re.sub(r"\033\[[0-9;]*m", "", text))


def banner(title: str, width: int = None):
    """Centered boxed banner — the classic Nemesis style."""
    width = width or max(60, _visible_len(title) + 8)
    inner_width = width - 2
    padding = max(0, inner_width - _visible_len(title))
    left_padding = padding // 2
    right_padding = padding - left_padding
    print(f"{Colors.RED}{Colors.TOPL}{Colors.HLINE * inner_width}{Colors.TOPR}{Colors.RESET}")
    print(
        f"{Colors.VLINE}{' ' * left_padding}{Colors.BOLD}{title}{Colors.RESET}"
        f"{Colors.RED}{' ' * right_padding}{Colors.VLINE}{Colors.RESET}"
    )
    print(f"{Colors.BOTL}{Colors.HLINE * inner_width}{Colors.BOTR}{Colors.RESET}")


def render_logo(version: str = ""):
    print(f"""{Colors.RED}
 ███╗   ██╗███████╗███╗   ███╗███████╗███████╗██╗███████╗
 ████╗  ██║██╔════╝████╗ ████║██╔════╝██╔════╝██║╚════██║
 ██╔██╗ ██║█████╗  ██╔████╔██║█████╗  ███████╗██║███████║
 ██║╚██╗██║██╔══╝  ██║╚██╔╝██║██╔══╝  ╚════██║██║╚════██║
 ██║ ╚████║███████╗██║ ╚═╝ ██║███████╗███████║██║███████║
 ╚═╝  ╚═══╝╚══════╝╚═╝     ╚═╝╚══════╝╚══════╝╚═╝╚══════╝
{Colors.RESET}""", end="")
    if version:
        print(f"{Colors.MUTED}                 Nemesis Scanner v{version}{Colors.RESET}")


def render_menu(
    title: str,
    options,
    hint: str = "",
    clear: bool = True,
    brand: str = "",
    tip: str = "",
):
    """The classic Nemesis menu: logo, banner, then [n] Label - description rows.

    Options are ``(key, label, description)`` or ``(key, label, description, tech_note)``.
    The description stays in plain language for beginners; the optional tech note
    is rendered dim in parentheses for experts (ports, timing, tools).
    """
    if clear:
        clear_screen()
    render_logo(brand)
    if brand:
        print()
    banner(title)
    print()
    label_width = max(
        (_visible_len(item[1]) for item in options if str(item[0]) != "-"),
        default=0,
    )
    for item in options:
        key, label, description = item[0], item[1], item[2]
        tech_note = item[3] if len(item) > 3 else ""
        padding = " " * (label_width - _visible_len(label))
        if str(key) == "0":
            exit_row = f"  {Colors.RED}{Colors.BOLD}[{key}]{Colors.RESET} {Colors.RED}{label}{Colors.RESET}"
            if description:
                exit_row += f"{padding}{Colors.MUTED} - {description}{Colors.RESET}"
            print(exit_row)
            continue
        row = (
            f"  {Colors.CYAN}{Colors.BOLD}[{key}]{Colors.RESET} "
            f"{Colors.YELLOW}{label}{Colors.RESET}{padding}"
            f"{Colors.MUTED} - {description}{Colors.RESET}"
        )
        if tech_note:
            row += f"   {Colors.DIM}({tech_note}){Colors.RESET}"
        print(row)
    if hint:
        print(f"\n  {Colors.MUTED}{hint}{Colors.RESET}")
    if tip:
        print(f"  {Colors.DIM}{tip}{Colors.RESET}")


# Commands experts can type on the main menu instead of picking numbers.
DEFAULT_COMMANDS = {
    "scan": "scan", "network": "scan",
    "web": "web", "site": "web", "website": "web",
    "check": "check", "quick": "check",
    "vuln": "vuln", "vulns": "vuln",
    "full": "full", "everything": "full",
    "reports": "reports", "history": "reports",
    "keys": "keys", "api": "keys",
    "update": "update", "upgrade": "update",
    "about": "about", "info": "about",
    "exit": "exit", "quit": "exit", "q": "exit",
}


def parse_menu_input(
    choice: str,
    direct_numbers=("1", "2", "3", "4", "5"),
    commands=None,
):
    """Classify raw menu input so one prompt serves both audiences.

    Returns one of:
      ("menu", number)           a plain number opens that submenu
      ("direct", number, target) number + address runs that flow immediately
      ("command", name, target)  expert command such as ``scan 1.2.3.4``
      ("help",)                  the user typed ``?`` or ``help``
      ("invalid", raw)           anything else
    """
    raw = (choice or "").strip()
    if not raw:
        return ("invalid", raw)
    if raw in ("?", "h", "help"):
        return ("help",)
    parts = raw.split(None, 1)
    head = parts[0].lower()
    argument = parts[1].strip() if len(parts) > 1 else None
    if head.isdigit():
        if argument and head in direct_numbers:
            return ("direct", head, argument)
        return ("menu", head)
    command_map = commands if commands is not None else DEFAULT_COMMANDS
    if head in command_map:
        return ("command", command_map[head], argument)
    return ("invalid", raw)


def print_help_card(title: str, lines):
    """Print a help card: plain-language explanations plus a small glossary."""
    print()
    print(f"  {Colors.BOLD}{title}{Colors.RESET}")
    print(f"  {Colors.DIM}{'-' * 66}{Colors.RESET}")
    for line in lines:
        print(f"  {line}")
    print()


def choose_option(prompt: str, valid_options, default=None):
    valid = {str(option) for option in valid_options}
    suffix = f" {Colors.MUTED}[{default}]{Colors.RESET}" if default is not None else ""
    choice = input(f"{Colors.CYAN}{prompt}{suffix}: {Colors.RESET}").strip()
    if not choice and default is not None:
        return str(default)
    if choice not in valid:
        print(f"{Colors.RED}Choose one of: {', '.join(sorted(valid))}.{Colors.RESET}")
        return None
    return choice


def confirm(prompt: str, default: bool = False) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    answer = input(f"{Colors.CYAN}{prompt} {Colors.MUTED}{suffix}{Colors.RESET}: ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def input_prompt(text: str, default: str = "") -> str:
    """Read input with a styled prompt and optional inline default."""
    suffix = f" {Colors.MUTED}[{default}]{Colors.RESET}" if default else ""
    try:
        return input(f"{Colors.CYAN}{text}{suffix}: {Colors.RESET}").strip()
    except EOFError:
        return ""


def pause(message: str = "Press Enter to continue"):
    input(f"\n  {Colors.MUTED}{message}...{Colors.RESET}")


def print_error(message: str):
    print(f"  {Colors.RED}[!] {message}{Colors.RESET}")


def print_success(message: str):
    print(f"  {Colors.GREEN}[+] {message}{Colors.RESET}")


def print_warning(message: str):
    print(f"  {Colors.YELLOW}[*] {message}{Colors.RESET}")


def print_info(message: str):
    print(f"  {Colors.CYAN}[*] {message}{Colors.RESET}")


# ---------------------------------------------------------------------------
# Beginner-oriented help content
# ---------------------------------------------------------------------------
GLOSSARY = [
    ("Port", "A numbered door on a device. Web pages use 80/443, email 25, file transfer 21."),
    ("Open port", "A door that answered. Each one is something the outside world can reach."),
    ("Service", "The program behind a port: a website, mail server, database, printer."),
    ("Vulnerability", "A weakness that lets an attacker in. Found by matching software versions to public CVE lists."),
    ("CVE", "A public ID for a known weakness, e.g. CVE-2021-44228. Searchable at nvd.nist.gov."),
    ("CVSS", "A 0-10 severity score. 9+ = critical, 7-8.9 = high, 4-6.9 = medium, below 4 = low."),
    ("EPSS", "The probability a CVE is exploited in the wild within 30 days (0-100%)."),
    ("KEV", "CISA's list of vulnerabilities actually being exploited right now."),
    ("Firewall", "A filter between a device and the network. Open ports are doors the firewall lets through."),
    ("WHOIS", "The public registration record of a domain: owner, registrar, expiry date."),
    ("DNS", "The internet's phone book. Turns example.com into an IP address."),
    ("TLS/SSL", "The padlock in your browser. Certificates prove identity and encrypt traffic."),
    ("Subdomain", "mail.example.com and vpn.example.com are subdomains of example.com."),
    ("WAF", "A web application firewall. Filters malicious traffic before it reaches the site."),
]


def print_glossary():
    """Print the glossary in two aligned columns."""
    print()
    print(f"  {Colors.BOLD}Plain-language glossary{Colors.RESET}")
    print(f"  {Colors.DIM}{'-' * 66}{Colors.RESET}")
    term_width = max(len(term) for term, _ in GLOSSARY)
    for term, definition in GLOSSARY:
        print(f"  {Colors.CYAN}{term:<{term_width}}{Colors.RESET}  {definition}")
    print()


def print_beginner_help():
    """The full help card shown for ``?`` on the main menu."""
    print_help_card("New to scanning? Read this", [
        f"{Colors.BOLD}1.{Colors.RESET} Start with {Colors.YELLOW}Quick Check{Colors.RESET} (option 4). Type one address, press Enter, done.",
        f"{Colors.BOLD}2.{Colors.RESET} It shows what a device or website exposes to the world - open doors,",
        "     known weaknesses, and simple fixes, each with a plain-language explanation.",
        f"{Colors.BOLD}3.{Colors.RESET} Nothing here changes the target. All probes are read-only lookups.",
        f"{Colors.BOLD}4.{Colors.RESET} Only scan devices you own or have written permission to test.",
    ])
    print()
    print(f"  {Colors.BOLD}Shortcuts for everyone{Colors.RESET}")
    print(f"  {Colors.DIM}{'-' * 66}{Colors.RESET}")
    print(f"  {Colors.CYAN}4 example.com{Colors.RESET}   - run Quick Check on that address right away")
    print(f"  {Colors.CYAN}scan 192.168.1.20{Colors.RESET} - go straight to a network scan")
    print(f"  {Colors.CYAN}web example.com{Colors.RESET}  - go straight to website intelligence")
    print(f"  {Colors.CYAN}?{Colors.RESET}                - show this help   {Colors.CYAN}glossary{Colors.RESET} - explain the terms")
    print()


# ---------------------------------------------------------------------------
# Beginner-oriented help content
# ---------------------------------------------------------------------------
GLOSSARY = [
    ("Port", "A numbered door on a device. Web pages use 80/443, email 25, file transfer 21."),
    ("Open port", "A door that answered. Each one is something the outside world can reach."),
    ("Service", "The program behind a port: a website, mail server, database, printer."),
    ("Vulnerability", "A weakness that lets an attacker in. Found by matching software versions to public CVE lists."),
    ("CVE", "A public ID for a known weakness, e.g. CVE-2021-44228. Searchable at nvd.nist.gov."),
    ("CVSS", "A 0-10 severity score. 9+ = critical, 7-8.9 = high, 4-6.9 = medium, below 4 = low."),
    ("EPSS", "The probability a CVE is exploited in the wild within 30 days (0-100%)."),
    ("KEV", "CISA's list of vulnerabilities actually being exploited right now."),
    ("Firewall", "A filter between a device and the network. Open ports are doors the firewall lets through."),
    ("WHOIS", "The public registration record of a domain: owner, registrar, expiry date."),
    ("DNS", "The internet's phone book. Turns example.com into an IP address."),
    ("TLS/SSL", "The padlock in your browser. Certificates prove identity and encrypt traffic."),
    ("Subdomain", "mail.example.com and vpn.example.com are subdomains of example.com."),
    ("WAF", "A web application firewall. Filters malicious traffic before it reaches the site."),
]


def print_glossary():
    """Print the glossary in two aligned columns."""
    print()
    print(f"  {Colors.BOLD}Plain-language glossary{Colors.RESET}")
    print(f"  {Colors.DIM}{'-' * 66}{Colors.RESET}")
    term_width = max(len(term) for term, _ in GLOSSARY)
    for term, definition in GLOSSARY:
        print(f"  {Colors.CYAN}{term:<{term_width}}{Colors.RESET}  {definition}")
    print()


def print_beginner_help():
    """The full help card shown for ? on the main menu."""
    print_help_card("New to scanning? Read this", [
        f"{Colors.BOLD}1.{Colors.RESET} Start with {Colors.YELLOW}Quick Check{Colors.RESET} (option 4). Type one address, press Enter, done.",
        f"{Colors.BOLD}2.{Colors.RESET} It shows what a device or website exposes to the world - open doors,",
        "     known weaknesses, and simple fixes, each with a plain-language explanation.",
        f"{Colors.BOLD}3.{Colors.RESET} Nothing here changes the target. All probes are read-only lookups.",
        f"{Colors.BOLD}4.{Colors.RESET} Only scan devices you own or have written permission to test.",
    ])
    print()
    print(f"  {Colors.BOLD}Shortcuts for everyone{Colors.RESET}")
    print(f"  {Colors.DIM}{'-' * 66}{Colors.RESET}")
    print(f"  {Colors.CYAN}4 example.com{Colors.RESET}   - run Quick Check on that address right away")
    print(f"  {Colors.CYAN}scan 192.168.1.20{Colors.RESET} - go straight to a network scan")
    print(f"  {Colors.CYAN}web example.com{Colors.RESET}  - go straight to website intelligence")
    print(f"  {Colors.CYAN}?{Colors.RESET}                - show this help   {Colors.CYAN}glossary{Colors.RESET} - explain the terms")
    print()
