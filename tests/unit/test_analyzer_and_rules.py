"""Unit tests for YAML rules-as-data loader, analyzer golden fixture, and CLI rules commands."""

from __future__ import annotations

import json
from importlib import resources
from pathlib import Path

import pytest
import yaml
from rich.console import Console

from shadowenum.analyzer.engine import analyze, collect_sorted_findings
from shadowenum.analyzer.engine import run as run_analyzer
from shadowenum.analyzer.rules_loader import (
    RuleValidationError,
    load_rules,
    parse_rules_yaml,
)
from shadowenum.cli import EXIT_INVALID_INPUT, EXIT_OK, main
from shadowenum.context import ScanContext
from shadowenum.engine import ScanEngine
from shadowenum.models import (
    Category,
    CveRef,
    Host,
    Service,
    Severity,
    TakeoverResult,
)
from shadowenum.modules.nmap_scanner import parse_nmap_xml

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_bundled_services_yaml_has_at_least_21_valid_rules() -> None:
    rules = load_rules()
    assert len(rules) >= 21
    ids = [r.rule_id for r in rules]
    assert len(ids) == len(set(ids))
    # Spot check required starting severities from spec Section 11
    by_id = {r.rule_id: r for r in rules}
    assert by_id["SVC-DOCKER-001"].severity == Severity.CRITICAL
    assert by_id["SVC-TELNET-001"].severity == Severity.HIGH
    assert by_id["SVC-MYSQL-001"].severity == Severity.HIGH
    assert by_id["SVC-FTP-001"].severity == Severity.MEDIUM
    assert by_id["SVC-HTTP-ONLY-001"].severity == Severity.LOW
    assert by_id["SVC-HTTP-ONLY-001"].match.missing_port == 443
    assert by_id["SVC-SSH-001"].severity == Severity.INFO


def test_analyzer_golden_telnet_ftp_mysql_fixture() -> None:
    xml_bytes = (FIXTURES_DIR / "nmap_telnet_ftp_mysql.xml").read_bytes()
    services = parse_nmap_xml(xml_bytes)["127.0.1.99"]

    host = Host(
        subdomain="target.lab.test",
        ips=["127.0.1.99"],
        sources=["bruteforce"],
        exposure="loopback",
        services=services,
    )
    rules = load_rules()
    analyze([host], rules)

    golden = json.loads((FIXTURES_DIR / "golden_telnet_ftp_mysql.json").read_text(encoding="utf-8"))
    actual_summary = [
        {
            "rule_id": f.rule_id,
            "title": f.title,
            "category": f.category.value,
            "action_type": f.action_type.value,
            "severity": f.severity.value,
            "source": f.source,
            "confidence": f.confidence,
        }
        for f in host.findings
    ]
    assert actual_summary == golden

    # Every finding must include non-empty defensive guidance and traceable evidence.
    for finding in host.findings:
        assert finding.why_flagged.strip()
        assert finding.recommendation.strip()
        assert finding.fix.strip()
        assert any("host=target.lab.test" in e for e in finding.evidence)
        assert any("exposure=loopback" in e for e in finding.evidence)


def test_deleting_one_yaml_rule_removes_only_its_finding(tmp_path: Path) -> None:
    raw_yaml = (
        resources.files("shadowenum.data")
        .joinpath("rules")
        .joinpath("services.yaml")
        .read_text(encoding="utf-8")
    )
    rule_dicts = yaml.safe_load(raw_yaml)
    without_telnet = [r for r in rule_dicts if r["rule_id"] != "SVC-TELNET-001"]
    custom_file = tmp_path / "no_telnet.yaml"
    custom_file.write_text(yaml.safe_dump(without_telnet, sort_keys=False), encoding="utf-8")

    xml_bytes = (FIXTURES_DIR / "nmap_telnet_ftp_mysql.xml").read_bytes()
    services = parse_nmap_xml(xml_bytes)["127.0.1.99"]
    host = Host(
        subdomain="target.lab.test",
        ips=["127.0.1.99"],
        exposure="loopback",
        services=services,
    )

    reduced_rules = load_rules(custom_file)
    analyze([host], reduced_rules)

    rule_ids = [f.rule_id for f in host.findings]
    assert "SVC-TELNET-001" not in rule_ids
    assert "SVC-MYSQL-001" in rule_ids
    assert "SVC-FTP-001" in rule_ids
    # Unmatched port 23 falls back to informational unknown-port finding (no high Telnet finding).
    assert "SVC-UNKNOWN-PORT" in rule_ids
    unknown = next(f for f in host.findings if f.rule_id == "SVC-UNKNOWN-PORT")
    assert unknown.severity == Severity.INFO


def test_missing_port_http_rule_and_unknown_port_behavior() -> None:
    rules = load_rules()

    # Port 80 alone -> triggers SVC-HTTP-ONLY-001 (low).
    http_only = Host(
        subdomain="www.lab.test",
        ips=["127.0.1.11"],
        exposure="loopback",
        services=[Service(port=80, proto="tcp", name="http", source="nmap")],
    )
    # Port 80 + 443 -> SVC-HTTP-ONLY-001 suppressed; port 9999 gets SVC-UNKNOWN-PORT (info).
    http_and_https = Host(
        subdomain="secure.lab.test",
        ips=["127.0.1.12"],
        exposure="loopback",
        services=[
            Service(port=80, proto="tcp", name="http", source="nmap"),
            Service(port=443, proto="tcp", name="https", source="nmap"),
            Service(port=9999, proto="tcp", name="custom-daemon", source="nmap"),
        ],
    )

    analyze([http_only, http_and_https], rules)

    assert [f.rule_id for f in http_only.findings] == ["SVC-HTTP-ONLY-001"]
    assert all(f.rule_id != "SVC-HTTP-ONLY-001" for f in http_and_https.findings)
    assert any(
        f.rule_id == "SVC-UNKNOWN-PORT" and "9999" in f.title for f in http_and_https.findings
    )

    flat = collect_sorted_findings([http_only, http_and_https])
    assert flat[0][1].severity == Severity.LOW
    assert flat[-1][1].severity == Severity.INFO


def test_analyzer_generates_code_level_cve_and_takeover_findings() -> None:
    host = Host(
        subdomain="takeover.lab.test",
        ips=["127.0.1.15"],
        cnames=["claim-me.unclaimed-service.lab.test"],
        exposure="loopback",
        cves=[
            CveRef(
                id="CVE-2021-41773",
                cvss=7.5,
                epss=0.94,
                kev=True,
                priority="P1",
                confidence="high",
                source="cvedb",
                matched_cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
            )
        ],
        takeover=TakeoverResult(
            status="potential",
            service="Lab Unclaimed Service",
            evidence="Matched LAB-UNCLAIMED-RESOURCE",
        ),
    )

    analyze([host], rules=[])
    assert len(host.findings) == 2
    assert host.findings[0].severity == Severity.CRITICAL
    assert host.findings[0].category == Category.VULNERABLE_VERSION
    assert "potentially affected" in host.findings[0].why_flagged.lower()
    assert any("matched_cpe=cpe:2.3:a:apache" in e for e in host.findings[0].evidence)

    assert host.findings[1].rule_id == "DNS-TAKEOVER-001"
    assert host.findings[1].severity == Severity.HIGH
    assert host.findings[1].category == Category.DNS_TAKEOVER
    assert host.findings[1].attack_ids == ["T1584.001"]


@pytest.mark.parametrize(
    ("service", "severity"), [("Some Provider", Severity.HIGH), ("", Severity.MEDIUM)]
)
def test_takeover_severity_depends_on_known_provider(service: str, severity: Severity) -> None:
    host = Host(
        subdomain="a.lab.test",
        takeover=TakeoverResult(status="potential", service=service, evidence="e"),
    )
    analyze([host], rules=[])
    finding = host.findings[0]
    assert finding.severity == severity
    assert finding.attack_ids == ["T1584.001"]
    assert "https://attack.mitre.org/techniques/T1584/001/" in finding.references
    assert ("dangling CNAME (target does not exist)" in finding.why_flagged) == (not service)


@pytest.mark.parametrize(
    ("yaml_text", "expected_fragment"),
    [
        ("", "empty"),
        ("rule_id: NOT_A_LIST\n", "must be a list"),
        (
            "- rule_id: SVC-BAD-001\n"
            "  unknown_field: nope\n"
            "  match: {port: 23, proto: tcp}\n"
            "  title: T\n  category: legacy_protocol\n  action_type: harden\n"
            "  severity: high\n  why: W\n  recommendation: R\n  fix: F\n",
            "line 2: unknown rule key 'unknown_field'",
        ),
        (
            "- rule_id: SVC-BAD-002\n"
            "  match: {port: 23, bad_match_key: 1}\n"
            "  title: T\n  category: legacy_protocol\n  action_type: harden\n"
            "  severity: high\n  why: W\n  recommendation: R\n  fix: F\n",
            "unknown match key 'bad_match_key'",
        ),
        (
            "- rule_id: SVC-BAD-003\n"
            "  match: {port: 23}\n"
            "  title: T\n  category: legacy_protocol\n  action_type: harden\n"
            "  severity: catastrophic\n  why: W\n  recommendation: R\n  fix: F\n",
            "invalid severity 'catastrophic'",
        ),
        (
            "- rule_id: SVC-DUP-001\n"
            "  match: {port: 23}\n"
            "  title: T\n  category: legacy_protocol\n  action_type: harden\n"
            "  severity: high\n  why: W\n  recommendation: R\n  fix: F\n"
            "- rule_id: SVC-DUP-001\n"
            "  match: {port: 21}\n"
            "  title: T2\n  category: legacy_protocol\n  action_type: harden\n"
            "  severity: medium\n  why: W\n  recommendation: R\n  fix: F\n",
            "duplicate rule_id 'SVC-DUP-001'",
        ),
        (
            "- rule_id: SVC-BAD-RX\n"
            "  match: {product_regex: '[unclosed'}\n"
            "  title: T\n  category: exposed_service\n  action_type: verify\n"
            "  severity: info\n  why: W\n  recommendation: R\n  fix: F\n",
            "invalid 'match.product_regex'",
        ),
        (
            "- not_a_mapping\n",
            "must be a YAML mapping",
        ),
        (
            "- rule_id: bad_lower_id\n"
            "  match: []\n"
            "  title: ''\n"
            "  category: bad_cat\n"
            "  action_type: explode\n"
            "  severity: high\n"
            "  why: W\n  recommendation: R\n  fix: F\n"
            "  references: not-a-list\n",
            "invalid rule_id 'bad_lower_id'",
        ),
        (
            "- rule_id: SVC-EMPTY-MATCH\n"
            "  match: {proto: icmp, ports: [], service_name: ''}\n"
            "  title: T\n  category: exposed_service\n  action_type: verify\n"
            "  severity: info\n  why: W\n  recommendation: R\n  fix: F\n",
            "must be 'tcp' or 'udp'",
        ),
        (
            "- rule_id: SVC-SYNTAX\n  match: [unclosed\n",
            "YAML syntax error",
        ),
        (
            "- rule_id: SVC-MISSING-KEYS\n  match: {port: 80}\n",
            "missing required key(s)",
        ),
    ],
)
def test_parse_rules_yaml_reports_clear_line_numbered_errors(
    yaml_text: str, expected_fragment: str
) -> None:
    with pytest.raises(RuleValidationError) as exc_info:
        parse_rules_yaml(yaml_text, source="test.yaml")
    assert expected_fragment in str(exc_info.value)


def test_rules_loader_missing_file_and_product_regex_service_name_matching(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError, match="not found"):
        load_rules(tmp_path / "missing.yaml")

    custom_yaml = (
        "- rule_id: SVC-NGINX-MATCH\n"
        "  match:\n"
        "    proto: tcp\n"
        "    service_name: http\n"
        "    product_regex: 'nginx'\n"
        "  title: Nginx HTTP detected\n"
        "  category: web_exposure\n"
        "  action_type: verify\n"
        "  severity: info\n"
        "  why: Confirm Nginx security headers and version.\n"
        "  recommendation: Verify Nginx patch level and disable server_tokens.\n"
        "  fix: Set server_tokens off in nginx.conf.\n"
        "  references: ['https://nginx.org/']\n"
        "  attack_ids: []\n"
    )
    rules = parse_rules_yaml(custom_yaml, source="custom.yaml")
    host = Host(
        subdomain="web.lab.test",
        ips=["127.0.1.11"],
        exposure="loopback",
        services=[
            Service(
                port=80,
                proto="udp",
                name="http",
                product="nginx",
                version="1.24.0",
                source="nmap",
            ),
            Service(
                port=8080,
                proto="tcp",
                name="ssh",
                product="nginx",
                source="nmap",
            ),
            Service(
                port=8081,
                proto="tcp",
                name="http",
                product="Apache",
                source="nmap",
            ),
            Service(
                port=80,
                proto="tcp",
                name="http",
                product="nginx",
                version="1.24.0",
                source="nmap",
            ),
            # Duplicate port 80 from lower-priority Shodan source should deduplicate cleanly
            Service(
                port=80,
                proto="tcp",
                name="http",
                product="nginx",
                version="1.24.0",
                source="shodan",
            ),
        ],
        cves=[
            CveRef(id="CVE-2024-0002", priority="P4", source="cvedb"),
        ],
    )
    analyze([host], rules, include_unknown_ports=False)
    rule_ids = [f.rule_id for f in host.findings]
    assert rule_ids.count("SVC-NGINX-MATCH") == 1
    assert "CVE-P4-CVE-2024-0002" in rule_ids


async def test_analyzer_stage_skips_when_disabled_by_preset(sample_context: ScanContext) -> None:
    sample_context.config.use_analyzer = False
    await run_analyzer(sample_context)
    assert sample_context.sources_status["analyzer"].status == "skipped"


def test_cli_rules_validate_and_list(tmp_path: Path) -> None:
    out = Console(record=True)
    err = Console(record=True, stderr=True)

    # Default packaged rules validate cleanly (exit 0)
    assert main(["rules", "validate"], console=out, err_console=err) == EXIT_OK
    assert "valid rule(s)" in out.export_text()

    # Listing rules works cleanly (exit 0)
    out_list = Console(record=True, width=120)
    assert main(["rules", "list"], console=out_list, err_console=err) == EXIT_OK
    assert "SVC-TELNET-001" in out_list.export_text()

    # Bad rules file fails cleanly (exit 3) with line info
    bad_file = tmp_path / "bad_rules.yaml"
    bad_file.write_text(
        "- rule_id: SVC-BROKEN\n"
        "  match: {port: 99999}\n"
        "  title: Bad\n  category: exposed_service\n  action_type: verify\n"
        "  severity: high\n  why: W\n  recommendation: R\n  fix: F\n",
        encoding="utf-8",
    )
    err_bad = Console(record=True, stderr=True)
    assert main(["rules", "validate", str(bad_file)], console=out, err_console=err_bad) == EXIT_INVALID_INPUT
    assert "line 2" in err_bad.export_text()


async def test_analyzer_stage_and_engine_never_silently_ignore_stages(
    sample_context: ScanContext,
) -> None:
    # Direct analyzer stage test
    sample_context.merge_host("telnet.lab.test", ips=["127.0.1.13"], sources={"bruteforce"})
    sample_context.hosts["telnet.lab.test"].add_service(
        Service(port=23, proto="tcp", name="telnet", source="nmap")
    )
    await run_analyzer(sample_context)
    assert sample_context.sources_status["analyzer"].status == "ok"
    assert sample_context.hosts["telnet.lab.test"].findings[0].rule_id == "SVC-TELNET-001"

    # Full ScanEngine stage status test (Correction #3):
    # Every enabled stage must report an explicit status, never be silently ignored.
    cfg = sample_context.config
    cfg.use_bruteforce = False
    cfg.use_osint = False
    cfg.use_shodan = False
    cfg.use_internetdb = False
    cfg.use_nmap = False
    cfg.use_takeover = True
    cfg.intel_providers = ["kev"]

    engine = ScanEngine(cfg)
    # Run default stages except mock wildcard to avoid real UDP socket in unit tests.
    stages = [
        (name, fn)
        for name, fn in engine._default_stages()
        if name != "wildcard"
    ]
    result = await engine.run(stages=stages)

    for expected_key in (
        "dns_brute",
        "osint",
        "shodan",
        "internetdb",
        "nmap",
        "takeover",
        "cve_intel",
        "analyzer",
    ):
        assert expected_key in result.sources_status

    assert result.sources_status["takeover"].status == "ok"
    assert "Checked 0 hosts" in result.sources_status["takeover"].message
    assert "HTTP probes: off" in result.sources_status["takeover"].message
    # Live KEV is now implemented; this scan has no hosts, so nothing needs fetching.
    assert result.sources_status["cve_intel"].status == "ok"
    assert result.sources_status["cve_intel_kev"].status == "ok"
    assert "not implemented" not in result.sources_status["cve_intel"].message
    assert result.sources_status["analyzer"].status == "ok"
