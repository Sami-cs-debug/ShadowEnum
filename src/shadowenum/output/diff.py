"""Diff two ShadowEnum scan JSON documents (already loaded with json.load).

``diff_scans`` compares hosts, open ports, and findings between an old
and a new scan file.  ``format_diff`` renders the result as plain text
and ``has_new`` reports whether the newer scan adds anything (new hosts,
new open ports, new findings, or a severity escalation).
"""

from __future__ import annotations

from typing import Any

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CLOSED_STATES = {"closed", "filtered"}


def _as_dict(scan: Any) -> dict[str, Any]:
    return scan if isinstance(scan, dict) else {}


def _hosts(scan: Any) -> dict[str, dict[str, Any]]:
    hosts: dict[str, dict[str, Any]] = {}
    for host in _as_dict(scan).get("hosts") or []:
        if isinstance(host, dict):
            hosts[str(host.get("subdomain", ""))] = host
    return hosts


def _open_ports(host: dict[str, Any]) -> set[str]:
    ports: set[str] = set()
    for service in host.get("services") or []:
        if not isinstance(service, dict):
            continue
        state = str(service.get("state", "open")).strip().lower()
        if state in _CLOSED_STATES:
            continue
        proto = str(service.get("proto", "tcp"))
        ports.add(f"{proto}/{service.get('port', '?')}")
    return ports


def _findings(hosts: dict[str, dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, Any]]:
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for name, host in hosts.items():
        for finding in host.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            key = (name, str(finding.get("rule_id", "")), str(finding.get("title", "")))
            found[key] = {
                "host": name,
                "rule_id": key[1],
                "title": key[2],
                "severity": finding.get("severity"),
                "category": finding.get("category"),
                "confidence": finding.get("confidence"),
                "source": finding.get("source"),
            }
    return found


def diff_scans(old: dict, new: dict) -> dict:
    """Compare two loaded scan JSON documents.

    Returns a dict with new/removed hosts, per-host new/closed ports,
    new/resolved findings, severity changes, and a summary.
    """
    old_hosts = _hosts(old)
    new_hosts = _hosts(new)

    new_host_names = sorted(set(new_hosts) - set(old_hosts))
    removed_host_names = sorted(set(old_hosts) - set(new_hosts))

    ports: dict[str, dict[str, list[str]]] = {}
    for name in sorted(set(old_hosts) | set(new_hosts)):
        old_ports = _open_ports(old_hosts.get(name, {}))
        new_ports = _open_ports(new_hosts.get(name, {}))
        added = sorted(new_ports - old_ports)
        closed = sorted(old_ports - new_ports)
        if added or closed:
            ports[name] = {"new": added, "closed": closed}

    old_findings = _findings(old_hosts)
    new_findings = _findings(new_hosts)

    new_keys = sorted(set(new_findings) - set(old_findings))
    resolved_keys = sorted(set(old_findings) - set(new_findings))
    severity_changed: list[dict[str, Any]] = []
    for key in sorted(set(old_findings) & set(new_findings)):
        before = old_findings[key]
        after = new_findings[key]
        if before.get("severity") != after.get("severity"):
            severity_changed.append(
                {
                    "host": key[0],
                    "rule_id": key[1],
                    "title": key[2],
                    "old_severity": before.get("severity"),
                    "new_severity": after.get("severity"),
                }
            )

    findings_diff = {
        "new": [dict(new_findings[key]) for key in new_keys],
        "resolved": [dict(old_findings[key]) for key in resolved_keys],
        "severity_changed": severity_changed,
    }

    summary = {
        "new_hosts": len(new_host_names),
        "removed_hosts": len(removed_host_names),
        "new_ports": sum(len(entry["new"]) for entry in ports.values()),
        "closed_ports": sum(len(entry["closed"]) for entry in ports.values()),
        "new_findings": len(findings_diff["new"]),
        "resolved_findings": len(findings_diff["resolved"]),
        "severity_changed": len(severity_changed),
    }

    return {
        "old": {
            "target": _as_dict(old).get("target"),
            "started_at": _as_dict(old).get("started_at"),
        },
        "new": {
            "target": _as_dict(new).get("target"),
            "started_at": _as_dict(new).get("started_at"),
        },
        "new_hosts": new_host_names,
        "removed_hosts": removed_host_names,
        "ports": ports,
        "findings": findings_diff,
        "summary": summary,
    }


def has_new(d: dict) -> bool:
    """True when the newer scan adds hosts, open ports, findings, or escalates a severity."""
    if not isinstance(d, dict):
        return False
    if d.get("new_hosts"):
        return True
    ports = d.get("ports") or {}
    if any(entry.get("new") for entry in ports.values() if isinstance(entry, dict)):
        return True
    findings = d.get("findings") or {}
    if findings.get("new"):
        return True
    for change in findings.get("severity_changed") or []:
        if not isinstance(change, dict):
            continue
        old_rank = _SEVERITY_RANK.get(str(change.get("old_severity")), 99)
        new_rank = _SEVERITY_RANK.get(str(change.get("new_severity")), 99)
        if new_rank < old_rank:
            return True
    return False


def format_diff(d: dict) -> str:
    """Human-readable plain-text rendering of a diff produced by diff_scans."""
    if not isinstance(d, dict):
        return "No diff available.\n"
    lines: list[str] = []
    old_meta = d.get("old") or {}
    new_meta = d.get("new") or {}
    lines.append("ShadowEnum scan diff")
    lines.append(f"Old scan: {old_meta.get('target')} (started {old_meta.get('started_at')})")
    lines.append(f"New scan: {new_meta.get('target')} (started {new_meta.get('started_at')})")
    lines.append("")
    summary = d.get("summary") or {}
    if not any(v for v in summary.values() if isinstance(v, int)):
        lines.append("No differences between the two scans.")
        return "\n".join(lines) + "\n"

    new_hosts = d.get("new_hosts") or []
    removed_hosts = d.get("removed_hosts") or []
    ports = d.get("ports") or {}
    findings = d.get("findings") or {}

    if new_hosts:
        lines.append(f"New hosts ({len(new_hosts)}):")
        lines.extend(f"  + {name}" for name in new_hosts)
    if removed_hosts:
        lines.append(f"Removed hosts ({len(removed_hosts)}):")
        lines.extend(f"  - {name}" for name in removed_hosts)
    if ports:
        lines.append("Port changes:")
        for host in sorted(ports):
            entry = ports[host]
            for port in entry.get("new", []):
                lines.append(f"  + {host}: {port} now open")
            for port in entry.get("closed", []):
                lines.append(f"  - {host}: {port} closed")
    new_findings = findings.get("new") or []
    resolved = findings.get("resolved") or []
    changed = findings.get("severity_changed") or []
    if new_findings:
        lines.append(f"New findings ({len(new_findings)}):")
        for f in new_findings:
            lines.append(f"  + [{f.get('severity')}] {f.get('host')}: {f.get('title')} ({f.get('rule_id')})")
    if resolved:
        lines.append(f"Resolved findings ({len(resolved)}):")
        for f in resolved:
            lines.append(f"  - [{f.get('severity')}] {f.get('host')}: {f.get('title')} ({f.get('rule_id')})")
    if changed:
        lines.append(f"Severity changes ({len(changed)}):")
        for f in changed:
            lines.append(
                f"  ~ {f.get('host')}: {f.get('title')} ({f.get('rule_id')}): "
                f"{f.get('old_severity')} -> {f.get('new_severity')}"
            )
    lines.append("")
    lines.append(
        "Summary: "
        f"{summary.get('new_hosts', 0)} new hosts, "
        f"{summary.get('removed_hosts', 0)} removed hosts, "
        f"{summary.get('new_ports', 0)} new ports, "
        f"{summary.get('closed_ports', 0)} closed ports, "
        f"{summary.get('new_findings', 0)} new findings, "
        f"{summary.get('resolved_findings', 0)} resolved findings, "
        f"{summary.get('severity_changed', 0)} severity changes"
    )
    return "\n".join(lines) + "\n"
