"""Defensive analyzer engine that turns raw hosts/services/CVEs into ranked Findings.

Design principles:
- Service findings are driven purely by YAML rules (`services.yaml`); removing a
  rule removes its finding without changing code.
- CVE findings and dangling-DNS takeover findings are generated directly from
  typed `CveRef` and `TakeoverResult` records on each host.
- Every finding includes plain-English defensive advice (`why_flagged`,
  `recommendation`, `fix`) and explicit evidence traceable to the scan data.
"""

from __future__ import annotations

import re

from shadowenum.analyzer.attack_mapping import (
    RuleMapping,
    load_attack_mapping,
    merge_attack_ids,
)
from shadowenum.analyzer.rules_loader import Rule, load_rules
from shadowenum.context import ScanContext
from shadowenum.models import (
    SEVERITY_ORDER,
    ActionType,
    Category,
    CveRef,
    Finding,
    Host,
    Service,
    Severity,
    SourceStatus,
)

_SOURCE_PRIORITY = {"nmap": 0, "shodan": 1, "internetdb": 2}
_PRIORITY_SEVERITY: dict[str, Severity] = {
    "P1": Severity.CRITICAL,
    "P2": Severity.HIGH,
    "P3": Severity.MEDIUM,
    "P4": Severity.LOW,
}


def _service_matches_rule(
    service: Service,
    rule: Rule,
    open_ports: set[int],
) -> tuple[bool, bool]:
    """Return `(matched, suppressed_by_missing_port)` for one service and one rule."""
    m = rule.match

    if m.proto is not None and service.proto.lower() != m.proto:
        return False, False

    if m.port is not None and service.port != m.port:
        return False, False

    if m.ports and service.port not in m.ports:
        return False, False

    if m.service_name is not None and service.name.lower() != m.service_name:
        return False, False

    if m.product_regex is not None:
        haystack = f"{service.product} {service.version} {service.banner}".strip()
        if not re.search(m.product_regex, haystack, re.IGNORECASE):
            return False, False

    # Rule criteria matched; check optional negative condition (e.g. HTTP without HTTPS).
    if m.missing_port is not None and m.missing_port in open_ports:
        return False, True

    return True, False


def _build_service_evidence(host: Host, service: Service) -> list[str]:
    """Construct concise, human-auditable evidence lines for a matched service."""
    ips_text = ", ".join(sorted(set(host.ips))) if host.ips else "none"
    evidence = [
        f"host={host.subdomain}",
        f"ips={ips_text}",
        f"exposure={host.exposure}",
        f"port={service.port}/{service.proto}",
        f"source={service.source}",
    ]
    if service.name:
        evidence.append(f"service={service.name}")
    product_ver = " ".join(p for p in (service.product, service.version) if p).strip()
    if product_ver:
        evidence.append(f"product_version={product_ver}")
    if service.banner:
        evidence.append(f"banner={service.banner}")
    return evidence


def _build_unknown_port_finding(host: Host, service: Service) -> Finding:
    """Create an informational finding for an open port not covered by any service rule."""
    svc_label = service.name or "unknown"
    return Finding(
        rule_id="SVC-UNKNOWN-PORT",
        title=f"Unclassified open port {service.port}/{service.proto} ({svc_label})",
        category=Category.EXPOSED_SERVICE,
        action_type=ActionType.VERIFY,
        severity=Severity.INFO,
        why_flagged=(
            f"Port {service.port}/{service.proto} is open on {host.subdomain} "
            "and does not match a specific service rule in services.yaml."
        ),
        recommendation=(
            "Verify which application owns this port, confirm whether exposure is intentional, "
            "and restrict access at the firewall if it is an internal service."
        ),
        fix=(
            "Identify the listening process on the host, close the port if unused, or document "
            "the service and add a custom rule in services.yaml if appropriate."
        ),
        evidence=_build_service_evidence(host, service),
        source=service.source,
        confidence=service.confidence,
        references=[],
        attack_ids=[],
    )


def _build_cve_finding(host: Host, cve: CveRef) -> Finding:
    """Generate a defensive finding for a potentially affected CVE reference."""
    severity = _PRIORITY_SEVERITY.get(cve.priority, Severity.LOW)
    action = ActionType.PATCH if cve.priority in ("P1", "P2") else ActionType.VERIFY
    if cve.priority == "P4":
        action = ActionType.MONITOR

    cvss_str = f"{cve.cvss:.1f}" if cve.cvss is not None else "n/a"
    epss_str = f"{cve.epss:.3f}" if cve.epss is not None else "n/a"
    kev_note = "Listed in CISA KEV." if cve.kev else "Not listed in CISA KEV."
    cpe_note = cve.matched_cpe or "unmapped"

    evidence = [
        f"host={host.subdomain}",
        f"exposure={host.exposure}",
        f"cve={cve.id}",
        f"priority={cve.priority}",
        f"cvss={cvss_str}",
        f"epss={epss_str}",
        f"kev={str(cve.kev).lower()}",
        f"matched_cpe={cpe_note}",
        f"confidence={cve.confidence}",
        f"source={cve.source}",
    ]

    return Finding(
        rule_id=f"CVE-{cve.priority}-{cve.id}",
        title=f"[{cve.priority}] Potentially affected by {cve.id}",
        category=Category.VULNERABLE_VERSION,
        action_type=action,
        severity=severity,
        why_flagged=(
            f"Version or CPE metadata suggests {host.subdomain} is potentially affected by "
            f"{cve.id} (priority {cve.priority}, CVSS {cvss_str}, EPSS {epss_str}). {kev_note} "
            "Version-based matching does not prove exploitability until OS package backports are verified."
        ),
        recommendation=(
            f"Verify the installed package version and security backports for {cpe_note}, "
            f"and patch or mitigate {cve.id} according to its {cve.priority} priority."
        ),
        fix=(
            f"Check package manager patch status on {host.subdomain} for {cpe_note}, apply the "
            "vendor security update, restart the affected service, and re-scan to confirm."
        ),
        evidence=evidence,
        source=cve.source,
        confidence=cve.confidence,
        references=[f"https://nvd.nist.gov/vuln/detail/{cve.id}"],
        attack_ids=[],
    )


def _build_takeover_finding(host: Host) -> Finding | None:
    """Generate a defensive finding when a host has a potential dangling DNS takeover."""
    if host.takeover is None or host.takeover.status != "potential":
        return None

    provider = host.takeover.service or "dangling CNAME target"
    if host.takeover.service:
        severity = Severity.HIGH
        why_flagged = (
            f"{host.subdomain} points to an unclaimed or unresolved target ({provider}), "
            "which can allow a third party to claim the destination resource."
        )
    else:
        severity = Severity.MEDIUM
        why_flagged = (
            f"{host.subdomain} has a dangling CNAME (target does not exist). No known provider "
            "matched, so whether someone else can claim the target must be checked manually."
        )
    cnames = [f"cnames={', '.join(host.cnames)}"] if host.cnames else []
    return Finding(
        rule_id="DNS-TAKEOVER-001",
        title=f"Potential dangling DNS / subdomain takeover ({provider})",
        category=Category.DNS_TAKEOVER,
        action_type=ActionType.HARDEN,
        severity=severity,
        why_flagged=why_flagged,
        recommendation=(
            "Verify whether the DNS record is still needed. Remove stale CNAME records "
            "immediately if decommissioned. Never register resources on unauthorized accounts."
        ),
        fix=(
            f"Delete the stale DNS record for {host.subdomain} in your authoritative DNS zone, "
            "or re-create the target service inside your own organization's cloud account."
        ),
        evidence=[
            f"host={host.subdomain}",
            f"exposure={host.exposure}",
            *cnames,
            f"service={provider}",
            f"detail={host.takeover.evidence}",
        ],
        source="takeover",
        confidence="high" if host.takeover.service else "medium",
        references=[
            "https://attack.mitre.org/techniques/T1584/001/",
            "https://github.com/EdOverflow/can-i-take-over-xyz",
        ],
        attack_ids=["T1584.001"],
    )


def _sort_key_finding(host_subdomain: str, finding: Finding) -> tuple[int, str, str, str]:
    return (
        SEVERITY_ORDER[finding.severity],
        finding.category.value,
        host_subdomain,
        finding.rule_id,
    )


def analyze(
    hosts: list[Host],
    rules: list[Rule],
    include_unknown_ports: bool = True,
    attack_mapping: dict[str, RuleMapping] | None = None,
) -> list[Host]:
    """Attach sorted defensive `Finding` records to every host using `rules`.

    Sorting order: severity (critical -> info), then category, then host, then rule_id.
    Verified ATT&CK/CWE IDs from ``attack_mapping.yaml`` are merged into each finding's
    ``attack_ids`` after a stable de-duplication.  Mutates `host.findings` in place and
    returns `hosts` for convenience.
    """
    if attack_mapping is None:
        attack_mapping = load_attack_mapping()

    for host in hosts:
        open_services = [s for s in host.services if s.state.lower() == "open"]
        # Prefer higher-fidelity Nmap detections before Shodan/InternetDB when deduplicating.
        open_services.sort(
            key=lambda s: (_SOURCE_PRIORITY.get(s.source, 9), s.port, s.proto)
        )
        open_ports = {s.port for s in open_services}

        findings: list[Finding] = []
        emitted_rule_ports: set[tuple[str, int, str]] = set()
        covered_ports: set[tuple[int, str]] = set()

        for service in open_services:
            port_key = (service.port, service.proto)
            matched_any = False

            for rule in rules:
                matched, suppressed = _service_matches_rule(service, rule, open_ports)
                if suppressed:
                    # For example port 80 when port 443 is also open: intentionally suppressed,
                    # so do not report port 80 as an "unclassified unknown port".
                    covered_ports.add(port_key)
                    continue
                if not matched:
                    continue

                matched_any = True
                covered_ports.add(port_key)
                dedupe_key = (rule.rule_id, service.port, service.proto)
                if dedupe_key in emitted_rule_ports:
                    continue
                emitted_rule_ports.add(dedupe_key)

                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        category=rule.category,
                        action_type=rule.action_type,
                        severity=rule.severity,
                        why_flagged=rule.why,
                        recommendation=rule.recommendation,
                        fix=rule.fix,
                        evidence=_build_service_evidence(host, service),
                        source=service.source,
                        confidence=service.confidence,
                        references=list(rule.references),
                        attack_ids=list(rule.attack_ids),
                    )
                )

            if include_unknown_ports and not matched_any and port_key not in covered_ports:
                covered_ports.add(port_key)
                findings.append(_build_unknown_port_finding(host, service))

        for cve in host.cves:
            findings.append(_build_cve_finding(host, cve))

        takeover_finding = _build_takeover_finding(host)
        if takeover_finding is not None:
            findings.append(takeover_finding)

        for finding in findings:
            finding.attack_ids = merge_attack_ids(
                finding.attack_ids, attack_mapping, finding.rule_id
            )

        findings.sort(key=lambda f: _sort_key_finding(host.subdomain, f))
        host.findings = findings

    return hosts


def collect_sorted_findings(hosts: list[Host]) -> list[tuple[str, Finding]]:
    """Return all `(subdomain, Finding)` pairs sorted by severity, category, then host."""
    items = [(host.subdomain, finding) for host in hosts for finding in host.findings]
    items.sort(key=lambda pair: _sort_key_finding(pair[0], pair[1]))
    return items


async def run(ctx: ScanContext) -> None:
    """Pipeline stage: load YAML rules and attach defensive findings to `ctx.hosts`."""
    if not ctx.config.use_analyzer:
        ctx.sources_status["analyzer"] = SourceStatus("skipped", "Disabled by preset.")
        return

    rules = load_rules(ctx.config.rules_file)
    host_list = list(ctx.hosts.values())
    analyze(host_list, rules)

    total_findings = sum(len(h.findings) for h in host_list)
    source_desc = ctx.config.rules_file or "bundled:rules/services.yaml"
    ctx.log.info(
        "Analyzer applied %d rule(s) from %s -> %d finding(s) across %d host(s)",
        len(rules),
        source_desc,
        total_findings,
        len(host_list),
    )
    ctx.sources_status["analyzer"] = SourceStatus(
        "ok",
        f"Applied {len(rules)} rule(s) ({source_desc}); generated {total_findings} finding(s).",
    )
