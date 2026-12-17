"""Markdown report writer for ShadowEnum Analyzer.

Scanned values are escaped for Markdown: HTML is escaped with
``html.escape``, pipes become ``\\|``, and line breaks are collapsed to
single spaces so table rows stay on one line.  CVE matches are reported
as "potentially affected" only.
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from shadowenum.analyzer.attack_mapping import identifier_url
from shadowenum.guidance import md_lines, show_attacker
from shadowenum.models import SEVERITY_ORDER, ScanResult, Severity

LEGAL_NOTICE = (
    "Authorized use only: this report may be produced solely for systems "
    "you own or have explicit written permission to test. CVE entries are "
    "offline intelligence matches; a listed host is potentially affected, "
    "not confirmed vulnerable."
)


def _md(value: Any) -> str:
    """Escape a scanned value for safe inclusion in Markdown output."""
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = html.escape(str(value), quote=True)
    text = text.replace("|", "\\|")
    return " ".join(text.splitlines())


def _md_list(values: Any) -> str:
    if values is None:
        return "—"
    if isinstance(values, (list, tuple, set)):
        if not values:
            return "—"
        return ", ".join(_md(v) for v in values)
    return _md(values)


def _md_attack_id(value: Any) -> str:
    """Render one ATT&CK/CWE ID as a safe Markdown link only for validated IDs."""
    text = str(value)
    escaped = _md(text)
    url = identifier_url(text)
    if url is None:
        return escaped
    return f"[{escaped}]({_md(url)})"


def _md_attack_ids(values: Any) -> str:
    if values is None:
        return "—"
    if isinstance(values, (list, tuple, set)):
        if not values:
            return "—"
        return ", ".join(_md_attack_id(v) for v in values)
    return _md_attack_id(values)


def _md_float(value: Any, spec: str) -> str:
    if value is None or isinstance(value, bool):
        return "—"
    try:
        return format(float(value), spec)
    except (TypeError, ValueError):
        return _md(value)


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _ordered_severities() -> list[Severity]:
    return sorted(SEVERITY_ORDER, key=lambda s: SEVERITY_ORDER[s])


def render_markdown(result: ScanResult) -> str:
    """Render a ScanResult as a Markdown document with escaped values."""
    hosts = list(_field(result, "hosts", []) or [])
    services = [(h, s) for h in hosts for s in (_field(h, "services", []) or [])]
    findings = [(h, f) for h in hosts for f in (_field(h, "findings", []) or [])]
    cves = [(h, c) for h in hosts for c in (_field(h, "cves", []) or [])]

    sev_counts: dict[str, int] = {}
    for _h, f in findings:
        key = str(_enum_value(_field(f, "severity")))
        sev_counts[key] = sev_counts.get(key, 0) + 1

    lines: list[str] = []
    add = lines.append

    add("# ShadowEnum Analyzer Report")
    add("")
    add(f"- **Target:** {_md(_field(result, 'target'))}")
    add(f"- **Preset:** {_md(_field(result, 'preset'))}")
    add(f"- **Started:** {_md(_field(result, 'started_at'))}")
    add(f"- **Finished:** {_md(_field(result, 'finished_at'))}")
    add(f"- **Tool version:** {_md(_field(result, 'tool_version'))}")
    add(f"- **Schema version:** {_md(_field(result, 'schema_version'))}")
    add("")
    add("> **Legal notice:** " + _md(LEGAL_NOTICE))
    add("")
    add("## Summary")
    add("")
    add("| Metric | Count |")
    add("| --- | ---: |")
    cards = [
        ("Hosts", len(hosts)),
        ("Open ports", len(services)),
        ("Findings", len(findings)),
        ("Potentially affected CVEs", len(cves)),
        ("Skipped targets", len(_field(result, "skipped_targets", []) or [])),
    ]
    for label, num in cards:
        add(f"| {_md(label)} | {num} |")
    add("")
    add("## Severity counts")
    add("")
    add("| Severity | Findings |")
    add("| --- | ---: |")
    for sev in _ordered_severities():
        add(f"| {_md(sev.value)} | {sev_counts.get(sev.value, 0)} |")
    add("")
    add("## Hosts")
    add("")
    add("| Subdomain | IPs | CNAMEs | Exposure | Wildcard | Org | Country | Sources |")
    add("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for h in hosts:
        add("| " + " | ".join([
            _md(_field(h, "subdomain")),
            _md_list(_field(h, "ips")),
            _md_list(_field(h, "cnames")),
            _md(_field(h, "exposure")),
            _md(_field(h, "wildcard")),
            _md(_field(h, "org")),
            _md(_field(h, "country")),
            _md_list(_field(h, "sources")),
        ]) + " |")
    if not hosts:
        add("")
        add("_No hosts discovered._")
    add("")
    add("## Host / port table")
    add("")
    add("| Host | Proto | Port | Name | Product | Version | CPE | State | Confidence | Source | Banner |")
    add("| --- | --- | ---: | --- | --- | --- | --- | --- | --- | --- | --- |")
    for h, s in services:
        add("| " + " | ".join([
            _md(_field(h, "subdomain")),
            _md(_field(s, "proto")),
            _md(_field(s, "port")),
            _md(_field(s, "name")),
            _md(_field(s, "product")),
            _md(_field(s, "version")),
            _md_list(_field(s, "cpe")),
            _md(_field(s, "state")),
            _md(_field(s, "confidence")),
            _md(_field(s, "source")),
            _md(_field(s, "banner")),
        ]) + " |")
    if not services:
        add("")
        add("_No services found._")
    add("")
    add("## Findings by severity")
    groups: dict[str, list[tuple[Any, Any]]] = {}
    for h, f in findings:
        groups.setdefault(str(_enum_value(_field(f, "severity"))), []).append((h, f))
    if not findings:
        add("")
        add("_No findings._")
    for sev in _ordered_severities():
        items = groups.get(sev.value)
        if not items:
            continue
        add("")
        add(f"### {_md(sev.value)} ({len(items)})")
        for h, f in items:
            add("")
            add(f"#### {_md(_field(f, 'title'))}")
            add("")
            add(f"- **Host:** {_md(_field(h, 'subdomain'))}")
            add(f"- **Rule:** {_md(_field(f, 'rule_id'))}")
            add(f"- **Category:** {_md(_enum_value(_field(f, 'category')))}")
            add(f"- **Action:** {_md(_enum_value(_field(f, 'action_type')))}")
            add(f"- **Confidence:** {_md(_field(f, 'confidence'))} | **Source:** {_md(_field(f, 'source'))}")
            add(f"- **Why flagged:** {_md(_field(f, 'why_flagged'))}")
            add(f"- **Recommendation:** {_md(_field(f, 'recommendation'))}")
            add(f"- **Fix:** {_md(_field(f, 'fix'))}")
            evidence = _field(f, "evidence", []) or []
            if evidence:
                add("- **Evidence:**")
                for ev in evidence:
                    add(f"  - {_md(ev)}")
            refs = _field(f, "references", []) or []
            if refs:
                add(f"- **References:** {_md_list(refs)}")
            attack = _field(f, "attack_ids", []) or []
            if attack:
                add(f"- **Attack IDs:** {_md_attack_ids(attack)}")
            rule_id = _field(f, "rule_id")
            for line in md_lines(
                rule_id,
                include_attacker=show_attacker(rule_id, _field(f, "confidence")),
            ):
                add(line)
    add("")
    add("## Potentially affected CVEs")
    add("")
    add("> Offline intelligence only: a listed host is **potentially affected**, not confirmed vulnerable.")
    add("")
    add("| Host | CVE | Priority | Confidence | KEV | EPSS | CVSS | Matched CPE | Source |")
    add("| --- | --- | --- | --- | --- | ---: | ---: | --- | --- |")
    for h, c in cves:
        add("| " + " | ".join([
            _md(_field(h, "subdomain")),
            _md(_field(c, "id")),
            _md(_enum_value(_field(c, "priority"))),
            _md(_field(c, "confidence")),
            _md(_field(c, "kev")),
            _md_float(_field(c, "epss"), ".4f"),
            _md_float(_field(c, "cvss"), ".1f"),
            _md(_field(c, "matched_cpe")),
            _md(_field(c, "source")),
        ]) + " |")
    if not cves:
        add("")
        add("_No CVE intelligence matched._")
    add("")
    add("## Sources status")
    add("")
    sources_status = _field(result, "sources_status", {}) or {}
    add("| Source | Status | Message |")
    add("| --- | --- | --- |")
    for name in sorted(sources_status):
        st = sources_status[name]
        add("| " + " | ".join([
            _md(name),
            _md(_field(st, "status")),
            _md(_field(st, "message")),
        ]) + " |")
    if not sources_status:
        add("")
        add("_No source status recorded._")
    add("")
    add("## Skipped targets")
    add("")
    skipped = _field(result, "skipped_targets", []) or []
    add("| Target | Reason |")
    add("| --- | --- |")
    for s in skipped:
        add("| " + " | ".join([
            _md(_field(s, "target")),
            _md(_field(s, "reason")),
        ]) + " |")
    if not skipped:
        add("")
        add("_None._")
    zones = _field(result, "wildcard_zones", []) or []
    if zones:
        add("")
        add("## Wildcard zones")
        add("")
        for z in zones:
            add(f"- {_md(z)}")
    add("")
    add("---")
    add("")
    add(f"_Generated by ShadowEnum Analyzer {_md(_field(result, 'tool_version'))} "
        f"(schema {_md(_field(result, 'schema_version'))})._")
    add("")
    return "\n".join(lines)


def write_markdown(result: ScanResult, path: str | Path) -> Path:
    """Render the report and write it to path (parents are created)."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_markdown(result), encoding="utf-8")
    return out
