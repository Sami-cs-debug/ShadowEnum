"""Tests for the attacker/defender guidance module."""

from __future__ import annotations

import yaml

from shadowenum.guidance import guidance_for, html_block, md_lines

_SERVICE_RULE_IDS = [
    r["rule_id"]
    for r in yaml.safe_load(
        __import__("importlib.resources", fromlist=["files"])
        .files("shadowenum.data.rules")
        .joinpath("services.yaml")
        .read_text(encoding="utf-8")
    )
]


def test_every_service_rule_has_guidance():
    for rule_id in _SERVICE_RULE_IDS:
        entry = guidance_for(rule_id)
        assert entry is not None, rule_id
        attacks = entry["attacks"]
        assert attacks, rule_id
        for attack in attacks:
            assert "name" in attack and attack["name"]
            assert 5 <= len(attack["stages"]) <= 7, (rule_id, len(attack["stages"]))
        assert 1 <= len(entry["defend"]) <= 2, rule_id


def test_cve_fallback():
    entry = guidance_for("CVE-P1-CVE-2099-0001")
    assert entry is guidance_for("CVE")


def test_unknown_rule_falls_back_to_unknown_port():
    entry = guidance_for("something-not-in-the-file")
    assert entry is guidance_for("SVC-UNKNOWN-PORT")


def test_html_block_escapes_and_has_both_headings():
    lines = html_block("SVC-TELNET-001")
    text = "\n".join(lines)
    assert "Attacker's perspective" in text
    assert "Defender's perspective" in text
    assert "<script>" not in text


def test_md_lines_has_both_headings():
    lines = md_lines("SVC-TELNET-001")
    text = "\n".join(lines)
    assert "Attacker's perspective" in text
    assert "Defender's perspective" in text


def test_no_guidance_rule_id_returns_empty_sections():
    assert html_block("") == []
    assert md_lines(None) == []


def test_html_block_renders_each_stage_as_a_collapsible_phase():
    lines = html_block("SVC-TELNET-001")
    text = "\n".join(lines)
    assert text.count("<details>") == text.count("</details>")
    assert "<summary>Reconnaissance</summary>" in text
    assert "<summary>Weaponization</summary>" in text
    # The phase label is not duplicated inside the revealed description.
    assert "<p>Reconnaissance" not in text
