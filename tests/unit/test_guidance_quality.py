"""Content-quality and report-integration checks for guidance.yaml."""

from __future__ import annotations

import re

from shadowenum.guidance import _load, guidance_for, html_block, md_lines, show_attacker
from shadowenum.models import (
    ActionType,
    Category,
    CveRef,
    Finding,
    Host,
    ScanResult,
    Severity,
)
from shadowenum.output.html_report import render_html
from shadowenum.output.markdown_report import render_markdown

PHASES = [
    "Reconnaissance", "Weaponization", "Delivery", "Exploitation",
    "Installation", "Command & Control", "Actions on Objectives",
]
COAS = ("Detect", "Deny", "Disrupt", "Degrade", "Destroy")
FORBIDDEN = [
    r"`", r"--\w", r"://", r"\bsudo\b", r"\bcurl\b", r"\bwget\b", r"\bnmap\b",
    r"\bnetcat\b", r"\bmetasploit\b", r"\bpayload:", r"\bSELECT\b", r"\bDROP\b", r"\$ ",
]


def test_phase_prefix_and_order():
    for rid, entry in _load().items():
        for attack in entry["attacks"]:
            idx = []
            for st in attack["stages"]:
                head = st.split(" - ", 1)[0]
                assert head in PHASES, (rid, st[:40])
                idx.append(PHASES.index(head))
            assert idx == sorted(set(idx)), (rid, attack["name"])


def test_defend_prefix_and_no_runnable_content():
    for rid, entry in _load().items():
        for d in entry["defend"]:
            assert d.split(":", 1)[0] in COAS, (rid, d[:30])
        for attack in entry["attacks"]:
            for st in attack["stages"]:
                for pat in FORBIDDEN:
                    assert not re.search(pat, st), (rid, pat)


def test_service_entries_are_distinct():
    stages = [st for e in _load().values() for a in e["attacks"] for st in a["stages"]]
    assert len(stages) == len(set(stages))


def test_non_service_check_renders_nothing():
    assert guidance_for("DNS-TAKEOVER-001") is guidance_for("SVC-UNKNOWN-PORT")
    assert html_block("DNS-TAKEOVER-001") == []
    assert md_lines("DNS-TAKEOVER-001") == []


def test_low_confidence_cve_omits_attacker_only():
    assert show_attacker("CVE-P2-CVE-2099-1", "low") is False
    assert show_attacker("CVE-P2-CVE-2099-1", "high") is True
    assert show_attacker("SVC-SSH-001", "low") is True
    text = "\n".join(html_block("CVE-P2-CVE-2099-1", include_attacker=False))
    assert "Attacker's perspective" not in text and "Defender's perspective" in text


def _result(conf: str) -> ScanResult:
    f = Finding(
        rule_id="CVE-P2-CVE-2099-1", title="t", category=Category.VULNERABLE_VERSION,
        action_type=ActionType.PATCH, severity=Severity.HIGH, why_flagged="w",
        recommendation="r", fix="f", confidence=conf,
    )
    g = Finding(
        rule_id="SVC-TELNET-001", title="telnet", category=Category.LEGACY_PROTOCOL,
        action_type=ActionType.HARDEN, severity=Severity.HIGH, why_flagged="w",
        recommendation="r", fix="f",
    )
    h = Host(subdomain="a.example.com", findings=[f, g], cves=[CveRef(id="CVE-2099-1")])
    return ScanResult(target="example.com", started_at="x", finished_at="y", hosts=[h])


def test_reports_confidence_policy():
    for render in (render_html, render_markdown):
        low = render(_result("low"))
        high = render(_result("high"))
        assert low.count("Attacker's perspective") == 1  # telnet only
        assert high.count("Attacker's perspective") == 2
        assert low.count("Defender's perspective") == 2
