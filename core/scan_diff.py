# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Compare two scan reports and explain what changed.

Attack-surface drift is the signal that matters most in recurring scans:
a new open port or a fresh CVE is far more interesting than a static list.
"""
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("NemesisScanner")


def load_report(path) -> Dict:
    """Load a scan report (network scan or web-intel profile) from disk."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("report root must be a JSON object")
    return data


def _services_of(report: Dict) -> set:
    """Normalize the open services of a report into comparable strings."""
    services = report.get("services") or []
    normalized = set()
    for entry in services:
        normalized.add(" ".join(str(entry).split()))
    if not normalized:
        for service in report.get("raw_services", []):
            normalized.add(
                f"{service.get('proto')}/{service.get('port')} "
                f"{service.get('name')} {service.get('product')} {service.get('version')}".strip()
            )
    return {" ".join(s.split()) for s in normalized}


def _vulns_of(report: Dict) -> Dict[str, Dict]:
    """Index findings by a stable key: CVE id when present, else description."""
    indexed = {}
    unique = report.get("vulnerabilities_unique")
    if isinstance(unique, list):
        for finding in unique:
            key = finding.get("cve") or finding.get("description", "")
            if key:
                indexed[key] = finding
        return indexed
    vulnerabilities = report.get("vulnerabilities") or {}
    if isinstance(vulnerabilities, dict):
        for items in vulnerabilities.values():
            for finding in items if isinstance(items, list) else []:
                key = finding.get("cve") or finding.get("description", "")
                if key:
                    indexed[key] = finding
    for finding in report.get("findings", []):
        key = finding.get("cve") or finding.get("check") or finding.get("description", "")
        if key:
            indexed[key] = finding
    return indexed


def _web_findings_of(report: Dict) -> Dict[str, str]:
    """Index web-intel findings (headers, cookies, exposure) by check name."""
    indexed = {}
    for finding in report.get("findings", []):
        check = finding.get("check") or finding.get("description") or ""
        if check:
            indexed[check] = finding.get("severity", "")
    return indexed


def diff_reports(old: Dict, new: Dict) -> Dict:
    """Diff two reports into added/removed services, findings, and web checks."""
    old_services = _services_of(old)
    new_services = _services_of(new)
    old_vulns = _vulns_of(old)
    new_vulns = _vulns_of(new)
    old_web = _web_findings_of(old)
    new_web = _web_findings_of(new)

    added_services = sorted(new_services - old_services)
    removed_services = sorted(old_services - new_services)
    added_vulns = {k: new_vulns[k] for k in new_vulns if k not in old_vulns}
    removed_vulns = {k: old_vulns[k] for k in old_vulns if k not in new_vulns}
    added_web = {k: new_web[k] for k in new_web if k not in old_web}
    removed_web = {k: old_web[k] for k in old_web if k not in new_web}

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    new_severity_rank = {k: severity_rank.get(str(v.get("severity", "")).upper(), 5)
                         for k, v in new_vulns.items()}
    old_severity_rank = {k: severity_rank.get(str(v.get("severity", "")).upper(), 5)
                         for k, v in old_vulns.items()}
    worsened = {
        k for k in new_vulns
        if k in old_vulns and new_severity_rank.get(k, 5) < old_severity_rank.get(k, 5)
    }

    return {
        "old_target": old.get("target", ""),
        "new_target": new.get("target", ""),
        "old_timestamp": old.get("timestamp", ""),
        "new_timestamp": new.get("timestamp", ""),
        "services_added": added_services,
        "services_removed": removed_services,
        "vulnerabilities_new": list(added_vulns.values()),
        "vulnerabilities_resolved": list(removed_vulns.values()),
        "findings_new": [{"check": k, "severity": v} for k, v in added_web.items()],
        "findings_resolved": [{"check": k, "severity": v} for k, v in removed_web.items()],
        "worsened": sorted(worsened),
        "summary": {
            "services_added": len(added_services),
            "services_removed": len(removed_services),
            "new_findings": len(added_vulns) + len(added_web),
            "resolved_findings": len(removed_vulns) + len(removed_web),
            "worsened": len(worsened),
        },
    }


def render_diff(result: Dict) -> str:
    """Human-readable multi-line summary of a scan diff."""
    lines = []
    summary = result["summary"]
    lines.append(
        f"Comparing {result['new_target'] or result['old_target']}: "
        f"{result['old_timestamp'] or '?'} -> {result['new_timestamp'] or '?'}"
    )
    if not any(summary.values()):
        lines.append("No changes: same services, same findings.")
        return "\n".join(lines)

    if result["services_added"]:
        lines.append(f"\nNewly exposed services (+{len(result['services_added'])}):")
        for service in result["services_added"]:
            lines.append(f"  + {service}")
    if result["services_removed"]:
        lines.append(f"\nNo longer exposed (-{len(result['services_removed'])}):")
        for service in result["services_removed"]:
            lines.append(f"  - {service}")
    if result["vulnerabilities_new"]:
        lines.append(f"\nNew vulnerabilities (+{len(result['vulnerabilities_new'])}):")
        for finding in result["vulnerabilities_new"]:
            cve = finding.get("cve") or "finding"
            severity = finding.get("severity", "")
            desc = finding.get("description") or finding.get("check") or ""
            lines.append(f"  + [{severity}] {cve} {desc[:80]}")
    if result["findings_new"]:
        lines.append(f"\nNew web findings (+{len(result['findings_new'])}):")
        for finding in result["findings_new"]:
            lines.append(f"  + [{finding['severity']}] {finding['check']}")
    if result["vulnerabilities_resolved"] or result["findings_resolved"]:
        resolved = len(result["vulnerabilities_resolved"]) + len(result["findings_resolved"])
        lines.append(f"\nResolved since last scan (-{resolved}):")
        for finding in result["vulnerabilities_resolved"]:
            cve = finding.get("cve") or "finding"
            lines.append(f"  - {cve} {(finding.get('description') or '')[:80]}")
        for finding in result["findings_resolved"]:
            lines.append(f"  - {finding['check']}")
    if result["worsened"]:
        lines.append(f"\nSeverity increased: {', '.join(result['worsened'])}")
    return "\n".join(lines)


def find_previous_report(current_path, reports_dir="reports") -> Optional[Path]:
    """Locate the most recent prior report for the same target."""
    current = Path(current_path)
    try:
        current_data = load_report(current)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    target = str(current_data.get("target", "")).strip()
    if not target:
        return None
    candidates = []
    for candidate in Path(reports_dir).glob("*.json"):
        if candidate.name.endswith("_review.json") or candidate == current:
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if str(data.get("target", "")).strip() == target:
            candidates.append((candidate.stat().st_mtime, candidate))
    if not candidates:
        return None
    candidates.sort()
    previous = [path for _, path in candidates if path != current]
    return previous[-1] if previous else None
