"""Tests for verified ATT&CK/CWE mapping loading, merging, schema, and report links."""

from __future__ import annotations

import json
import re
from importlib import resources

import jsonschema
import pytest
import yaml

from shadowenum.analyzer.attack_mapping import (
    AttackMappingError,
    attack_url,
    cwe_url,
    identifier_url,
    load_attack_mapping,
    merge_attack_ids,
    parse_attack_mapping,
)
from shadowenum.analyzer.engine import analyze
from shadowenum.analyzer.rules_loader import load_rules
from shadowenum.models import (
    ActionType,
    Category,
    CveRef,
    Finding,
    Host,
    ScanResult,
    Service,
    Severity,
    TakeoverResult,
)
from shadowenum.output.html_report import render_html
from shadowenum.output.markdown_report import render_markdown


def test_bundled_mapping_loads_and_validates() -> None:
    mapping = load_attack_mapping()
    assert mapping
    for rule_mapping in mapping.values():
        assert rule_mapping.attack or rule_mapping.cwe or rule_mapping.rule_id in {
            "DNS-TAKEOVER-001",
            "CVE",
            "SVC-UNKNOWN-PORT",
        }


def test_every_service_rule_has_an_entry() -> None:
    mapping = load_attack_mapping()
    service_rule_ids = {rule.rule_id for rule in load_rules()}
    assert len(service_rule_ids) == 21
    missing = sorted(service_rule_ids - set(mapping))
    assert missing == []


def test_every_mapped_id_has_name_and_source_url() -> None:
    mapping = load_attack_mapping()
    for rule_id, rule_mapping in mapping.items():
        for item in (*rule_mapping.attack, *rule_mapping.cwe):
            assert item.name.strip(), (rule_id, item.id)
            assert item.source_url.startswith("https://"), (rule_id, item.id)
            assert len(item.id) <= 40


def test_mapped_ids_match_their_strict_regex_and_url_shape() -> None:
    mapping = load_attack_mapping()
    for rule_mapping in mapping.values():
        for item in rule_mapping.attack:
            assert attack_url(item.id) is not None, item.id
            assert item.source_url == attack_url(item.id), item.id
        for item in rule_mapping.cwe:
            assert cwe_url(item.id) is not None, item.id
            assert item.source_url == cwe_url(item.id), item.id


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("", "empty"),
        ("- not_a_mapping\n", "YAML root must be a mapping"),
        ("SVC-UNKNOWN-RULE:\n  attack: []\n  cwe: []\n", "unknown rule_id 'SVC-UNKNOWN-RULE'"),
        (
            "SVC-TEST-001:\n  attack:\n    - id: BAD-1\n"
            "      name: \"Bad\"\n      source_url: https://attack.mitre.org/x/\n  cwe: []\n",
            "invalid ATT&CK ID 'BAD-1'",
        ),
        (
            "SVC-TEST-001:\n  attack: []\n  cwe:\n    - id: CWE-ABC\n"
            "      name: \"Bad\"\n      source_url: https://cwe.mitre.org/data/definitions/1.html\n",
            "invalid CWE ID 'CWE-ABC'",
        ),
        (
            "SVC-TEST-001:\n  attack:\n    - id: T1190\n"
            "      source_url: https://attack.mitre.org/techniques/T1190/\n  cwe: []\n",
            "missing required key(s): name",
        ),
        (
            "SVC-TEST-001:\n  attack:\n    - id: T1190\n"
            "      name: \"Exploit Public-Facing Application\"\n  cwe: []\n",
            "missing required key(s): source_url",
        ),
        (
            "SVC-TEST-001:\n  attack: []\n  cwe: []\nSVC-TEST-001:\n  attack: []\n  cwe: []\n",
            "duplicate rule_id 'SVC-TEST-001'",
        ),
        (
            "SVC-TEST-001:\n  attack:\n"
            "    - id: T1190\n      name: \"A\"\n"
            "      source_url: https://attack.mitre.org/techniques/T1190/\n"
            "    - id: T1190\n      name: \"A\"\n"
            "      source_url: https://attack.mitre.org/techniques/T1190/\n"
            "  cwe: []\n",
            "duplicate ID 'T1190'",
        ),
        (
            "SVC-TEST-001:\n  attack: []\n",
            "missing required key(s): cwe",
        ),
    ],
)
def test_parse_attack_mapping_reports_clear_errors(text: str, fragment: str) -> None:
    with pytest.raises(AttackMappingError, match=re.escape(fragment)):
        parse_attack_mapping(
            text, source="test.yaml", known_rule_ids={"SVC-TEST-001"}
        )


def test_parse_valid_mapping_succeeds() -> None:
    parsed = parse_attack_mapping(
        "SVC-TEST-001:\n  attack:\n"
        "    - id: T1190\n"
        "      name: \"Exploit Public-Facing Application\"\n"
        "      source_url: https://attack.mitre.org/techniques/T1190/\n"
        "  cwe:\n"
        "    - id: CWE-319\n"
        "      name: \"Cleartext Transmission of Sensitive Information\"\n"
        "      source_url: https://cwe.mitre.org/data/definitions/319.html\n",
        source="test.yaml",
        known_rule_ids={"SVC-TEST-001"},
    )
    assert parsed["SVC-TEST-001"].ids() == ("T1190", "CWE-319")


def test_merge_keeps_order_and_deduplicates() -> None:
    mapping = parse_attack_mapping(
        "SVC-TEST-001:\n  attack:\n"
        "    - id: T1190\n"
        "      name: \"Exploit Public-Facing Application\"\n"
        "      source_url: https://attack.mitre.org/techniques/T1190/\n"
        "  cwe:\n"
        "    - id: CWE-319\n"
        "      name: \"Cleartext Transmission of Sensitive Information\"\n"
        "      source_url: https://cwe.mitre.org/data/definitions/319.html\n",
        source="test.yaml",
        known_rule_ids={"SVC-TEST-001"},
    )
    assert merge_attack_ids(["T1584.001", "T1190"], mapping, "SVC-TEST-001") == [
        "T1584.001",
        "T1190",
        "CWE-319",
    ]
    assert merge_attack_ids(["T1584.001"], mapping, "DNS-TAKEOVER-001") == ["T1584.001"]
    assert merge_attack_ids([], load_attack_mapping(), "CVE-P2-CVE-2099-0001") == ["T1190"]


def test_engine_merges_mapping_and_deduplicates() -> None:
    host = Host(
        subdomain="takeover.lab.test",
        services=[Service(port=23, proto="tcp", name="telnet", source="nmap")],
        cves=[CveRef(id="CVE-2099-0001", priority="P2", source="offline")],
        takeover=TakeoverResult(status="potential", service="Lab", evidence="e"),
    )
    analyze([host], load_rules())
    by_rule = {finding.rule_id: finding for finding in host.findings}
    assert by_rule["SVC-TELNET-001"].attack_ids == ["T1021", "T1110", "T1040", "CWE-319"]
    assert by_rule["CVE-P2-CVE-2099-0001"].attack_ids == ["T1190"]
    assert by_rule["DNS-TAKEOVER-001"].attack_ids == ["T1584.001"]


def test_scan_with_tags_validates_against_schema() -> None:
    host = Host(
        subdomain="tags.lab.test",
        takeover=TakeoverResult(status="potential", service="", evidence="e"),
    )
    analyze([host], load_rules())
    result = ScanResult(
        target="lab.test",
        started_at="2099-01-01T00:00:00+00:00",
        finished_at="2099-01-01T00:00:00+00:00",
        hosts=[host],
    )
    schema_file = (
        resources.files("shadowenum.data")
        .joinpath("schema")
        .joinpath("scan_result.schema.json")
    )
    schema = json.loads(schema_file.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    )
    validator.validate(result.to_dict())
    payload = result.to_dict()
    assert payload["hosts"][0]["findings"][0]["attack_ids"] == ["T1584.001"]


def _tagged_result(attack_ids: list[str]) -> ScanResult:
    host = Host(subdomain="tagged.example.com")
    host.findings.append(
        Finding(
            rule_id="DNS-TAKEOVER-001",
            title="Potential dangling DNS / subdomain takeover",
            category=Category.DNS_TAKEOVER,
            action_type=ActionType.HARDEN,
            severity=Severity.HIGH,
            why_flagged="dangling",
            recommendation="fix",
            fix="fix",
            confidence="high",
            attack_ids=attack_ids,
        )
    )
    return ScanResult(
        target="example.com",
        started_at="2099-01-01T00:00:00+00:00",
        finished_at="2099-01-01T00:00:00+00:00",
        hosts=[host],
    )


def test_reports_link_only_strictly_valid_ids() -> None:
    ids = ["T1021.004", "CWE-319", "<script>alert(1)</script>"]
    html_doc = render_html(_tagged_result(ids))
    assert '<a href="https://attack.mitre.org/techniques/T1021/004/"' in html_doc
    assert '<a href="https://cwe.mitre.org/data/definitions/319.html"' in html_doc
    assert "T1021.004" in html_doc
    assert "CWE-319" in html_doc
    assert "<script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    md = render_markdown(_tagged_result(ids))
    assert "[T1021.004](https://attack.mitre.org/techniques/T1021/004/)" in md
    assert "[CWE-319](https://cwe.mitre.org/data/definitions/319.html)" in md
    assert "<script>" not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in md


def test_url_helpers_reject_non_matching_ids() -> None:
    assert identifier_url("T1190") == "https://attack.mitre.org/techniques/T1190/"
    assert identifier_url("CWE-319") == "https://cwe.mitre.org/data/definitions/319.html"
    assert identifier_url("T119") is None
    assert identifier_url("CWE-123456") is None
    assert identifier_url("javascript:alert(1)") is None
    assert identifier_url("<script>") is None


def test_mapping_yaml_has_no_duplicate_yaml_keys() -> None:
    raw_text = (
        resources.files("shadowenum.data")
        .joinpath("rules")
        .joinpath("attack_mapping.yaml")
        .read_text(encoding="utf-8")
    )
    loaded = yaml.safe_load(raw_text)
    assert isinstance(loaded, dict)
    assert len(loaded) == 24
