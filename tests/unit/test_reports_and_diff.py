from __future__ import annotations

import html
import json

from shadowenum.cli import main
from shadowenum.models import (
    ActionType,
    Category,
    CveRef,
    Finding,
    Host,
    ScanResult,
    Service,
    Severity,
    SkippedTarget,
    SourceStatus,
)
from shadowenum.output.diff import diff_scans, format_diff, has_new
from shadowenum.output.html_report import render_html, write_html
from shadowenum.output.markdown_report import render_markdown, write_markdown
from shadowenum.output.reporter import write_reports

EVIL_BANNER = "<script>alert(1)</script>"
CPE = "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*"


def make_result() -> ScanResult:
    host = Host(
        subdomain="demo.example.com",
        ips=["203.0.113.10"],
        cnames=["edge.example.net"],
        sources=["nmap"],
        wildcard=False,
        exposure="public",
        org="Example Org",
        country="US",
    )
    host.services.append(
        Service(
            port=443,
            proto="tcp",
            name="https",
            product="ExampleWidget",
            version="1.0",
            cpe=[CPE],
            banner=EVIL_BANNER,
            source="nmap",
            state="open",
            confidence="high",
        )
    )
    host.services.append(
        Service(
            port=22,
            proto="tcp",
            name="ssh",
            product="OpenSSH",
            version="8.9",
            banner="OpenSSH_8.9",
            source="shodan",
        )
    )
    host.cves.append(
        CveRef(
            id="CVE-2099-0001",
            cvss=9.8,
            epss=0.75,
            kev=True,
            priority="P1",
            confidence="high",
            source="nmap",
            matched_cpe=CPE,
        )
    )
    host.findings.append(
        Finding(
            rule_id="cve_intel.potentially_affected",
            title="CVE-2099-0001: potentially affected",
            category=Category.VULNERABLE_VERSION,
            action_type=ActionType.VERIFY,
            severity=Severity.CRITICAL,
            why_flagged="Service potentially affected by CVE-2099-0001 (fake demo data)",
            recommendation="Verify product version and CVE applicability",
            fix="Apply vendor remediation if applicable",
            evidence=[EVIL_BANNER, "tcp/443 exact CPE match"],
            source="cve_intel",
            confidence="high",
            references=["CVE-2099-0001"],
        )
    )
    host.findings.append(
        Finding(
            rule_id="legacy.ftp",
            title="FTP exposed",
            category=Category.LEGACY_PROTOCOL,
            action_type=ActionType.HARDEN,
            severity=Severity.MEDIUM,
            why_flagged="FTP is a legacy protocol",
            recommendation="Disable FTP",
            fix="Use SFTP/SCP instead",
            evidence=["tcp/21"],
            source="analyzer",
            confidence="medium",
        )
    )
    result = ScanResult(
        target="example.com",
        started_at="2099-01-01T00:00:00+00:00",
        finished_at="2099-01-01T00:05:00+00:00",
        preset="standard",
    )
    result.hosts.append(host)
    result.sources_status["nmap"] = SourceStatus(status="ok", message="1 host scanned")
    result.sources_status["shodan"] = SourceStatus(status="error", message="quota exceeded")
    result.skipped_targets.append(SkippedTarget(target="admin.example.com", reason="out of scope"))
    result.wildcard_zones.append("*.example.com")
    return result


def test_html_escapes_every_scanned_value():
    doc = render_html(make_result())
    assert EVIL_BANNER not in doc
    assert html.escape(EVIL_BANNER, quote=True) in doc
    assert "<script" not in doc
    assert "demo.example.com" in doc
    assert "CVE-2099-0001" in doc
    assert "potentially affected" in doc
    assert "Legal notice" in doc
    assert "admin.example.com" in doc
    assert "quota exceeded" in doc


def test_html_csp_and_no_external_resources():
    doc = render_html(make_result())
    assert "default-src 'none'; style-src 'unsafe-inline'" in doc
    assert "<script" not in doc
    assert "<link" not in doc
    assert "<img" not in doc
    assert "http://" not in doc
    assert "https://" not in doc
    assert "@import" not in doc
    assert "prefers-color-scheme: dark" in doc


def test_html_sections_and_counts():
    doc = render_html(make_result())
    assert 'class="num">1</span>' in doc
    assert 'class="num">2</span>' in doc
    assert "sev-critical" in doc
    assert "sev-medium" in doc
    assert "pri-P1" in doc
    assert "Why flagged:" in doc
    assert "Recommendation:" in doc
    assert "Fix:" in doc
    assert "Evidence:" in doc
    assert "Host / port table" in doc
    assert "Sources status" in doc
    assert "Skipped targets" in doc


def test_write_html_roundtrip(tmp_path):
    result = make_result()
    out = write_html(result, tmp_path / "reports" / "report.html")
    assert out.read_text(encoding="utf-8") == render_html(result)


def test_markdown_escapes_banner_html():
    md = render_markdown(make_result())
    assert EVIL_BANNER not in md
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in md
    assert "potentially affected" in md
    assert "# ShadowEnum Analyzer Report" in md


def test_markdown_escapes_pipes_and_linebreaks():
    result = ScanResult(target="a|b", started_at="t1", finished_at="t2")
    host = Host(subdomain="x.example.com", org="Acme | Inc\nline2<tag>")
    result.hosts.append(host)
    md = render_markdown(result)
    assert "a\\|b" in md
    assert "Acme \\| Inc line2" in md
    assert "Inc\nline2" not in md
    assert "<tag>" not in md
    assert "&lt;tag&gt;" in md


def test_write_markdown_roundtrip(tmp_path):
    result = make_result()
    out = write_markdown(result, tmp_path / "report.md")
    assert out.read_text(encoding="utf-8") == render_markdown(result)


def scan_dict(hosts, target="example.com", started="2099-01-01T00:00:00+00:00"):
    return {"target": target, "started_at": started, "finished_at": started, "hosts": hosts}


def host_dict(subdomain, ports=(), findings=()):
    return {
        "subdomain": subdomain,
        "services": [
            {"port": port, "proto": proto, "state": "open"} for proto, port in ports
        ],
        "findings": list(findings),
    }


def finding_dict(rule_id, title, severity):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "category": "x",
        "confidence": "high",
        "source": "analyzer",
    }


def test_diff_scans_full():
    old = scan_dict([
        host_dict(
            "a.example.com",
            [("tcp", 22), ("tcp", 80)],
            [finding_dict("r1", "Finding A", "high"), finding_dict("r2", "Finding B", "low")],
        ),
        host_dict("gone.example.com", [("tcp", 443)]),
    ])
    new = scan_dict(
        [
            host_dict(
                "a.example.com",
                [("tcp", 80), ("tcp", 443)],
                [finding_dict("r1", "Finding A", "critical"), finding_dict("r3", "Finding C", "medium")],
            ),
            host_dict("new.example.com", [("udp", 53)]),
        ],
        started="2099-01-02T00:00:00+00:00",
    )

    d = diff_scans(old, new)
    assert d["new_hosts"] == ["new.example.com"]
    assert d["removed_hosts"] == ["gone.example.com"]
    assert d["ports"]["a.example.com"] == {"new": ["tcp/443"], "closed": ["tcp/22"]}
    assert d["ports"]["gone.example.com"] == {"new": [], "closed": ["tcp/443"]}
    assert d["ports"]["new.example.com"] == {"new": ["udp/53"], "closed": []}
    assert [f["rule_id"] for f in d["findings"]["new"]] == ["r3"]
    assert [f["rule_id"] for f in d["findings"]["resolved"]] == ["r2"]
    assert d["findings"]["severity_changed"] == [
        {
            "host": "a.example.com",
            "rule_id": "r1",
            "title": "Finding A",
            "old_severity": "high",
            "new_severity": "critical",
        }
    ]
    assert d["summary"] == {
        "new_hosts": 1,
        "removed_hosts": 1,
        "new_ports": 2,
        "closed_ports": 2,
        "new_findings": 1,
        "resolved_findings": 1,
        "severity_changed": 1,
    }
    text = format_diff(d)
    assert "new.example.com" in text
    assert "gone.example.com" in text
    assert "tcp/443" in text
    assert "high -> critical" in text
    assert "1 new hosts" in text
    assert has_new(d) is True


def test_diff_identical_scans():
    scan = scan_dict([
        host_dict("a.example.com", [("tcp", 80)], [finding_dict("r1", "A", "low")])
    ])
    d = diff_scans(scan, json.loads(json.dumps(scan)))
    assert d["new_hosts"] == []
    assert d["removed_hosts"] == []
    assert d["ports"] == {}
    assert d["findings"] == {"new": [], "resolved": [], "severity_changed": []}
    assert "No differences" in format_diff(d)
    assert has_new(d) is False


def test_diff_empty_inputs():
    d = diff_scans({}, {})
    assert d["summary"]["new_hosts"] == 0
    assert has_new(d) is False
    assert isinstance(format_diff(d), str)


def test_diff_ignores_closed_services():
    old = scan_dict([
        {"subdomain": "a", "services": [{"port": 80, "proto": "tcp", "state": "closed"}], "findings": []}
    ])
    new = scan_dict([{"subdomain": "a", "services": [], "findings": []}])
    assert diff_scans(old, new)["ports"] == {}


def test_has_new_requires_new_or_escalation():
    old = scan_dict([host_dict("a", [], [finding_dict("r", "t", "high")])])
    resolved_only = diff_scans(old, scan_dict([host_dict("a", [], [])]))
    assert resolved_only["findings"]["resolved"]
    assert has_new(resolved_only) is False

    deescalated = diff_scans(
        scan_dict([host_dict("a", [], [finding_dict("r", "t", "critical")])]),
        scan_dict([host_dict("a", [], [finding_dict("r", "t", "low")])]),
    )
    assert len(deescalated["findings"]["severity_changed"]) == 1
    assert has_new(deescalated) is False


def test_cli_diff_exit_codes(tmp_path):
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(json.dumps(scan_dict([host_dict("a", [("tcp", 80)])])), encoding="utf-8")
    new.write_text(
        json.dumps(scan_dict([host_dict("a", [("tcp", 80), ("tcp", 23)])])), encoding="utf-8"
    )
    assert main(["diff", str(old), str(new)]) == 0
    assert main(["diff", str(old), str(new), "--fail-on-new"]) == 1
    assert main(["diff", str(old), str(old), "--fail-on-new"]) == 0
    other = tmp_path / "other.json"
    other.write_text("{}", encoding="utf-8")
    assert main(["diff", str(old), str(other)]) == 3


def test_zero_host_scan_still_writes_reports(tmp_path):
    result = ScanResult(target="example.com", started_at="t1", finished_at="t2")
    written = write_reports(result, tmp_path, ["json", "csv", "html", "md"])
    assert sorted(written) == ["csv", "html", "json", "md"]
    assert all(path.exists() for path in written.values())
