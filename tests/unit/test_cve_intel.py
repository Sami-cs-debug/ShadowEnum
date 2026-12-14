import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from shadowenum.analyzer.engine import analyze
from shadowenum.models import Host, Service, Severity
from shadowenum.modules.cve_intel import _priority, run

CPE = "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*"


def write_intel(path):
    files = {
        "kev.json": {"cve_ids": ["CVE-2099-0001"]},
        "epss.json": {
            "scores": {
                "CVE-2099-0001": 0.0,
                "CVE-2099-0002": 0.1,
                "CVE-2099-0003": 0.01,
                "CVE-2099-0004": 0.0,
            }
        },
        "cves.json": {
            "cves": {
                "CVE-2099-0001": {
                    "cvss": 5.0,
                    "banner_signatures": ["ExampleWidget/1.0"],
                },
                "CVE-2099-0002": {"cvss": 6.0},
                "CVE-2099-0003": {"cvss": 7.0},
                "CVE-2099-0004": {"cvss": 3.0},
            }
        },
        "cves_by_cpe.json": {
            "matches": {CPE: [f"CVE-2099-000{i}" for i in range(1, 5)]}
        },
    }
    for name, data in files.items():
        (path / name).write_text(json.dumps(data), encoding="utf-8")


def context(host, directory=None):
    return SimpleNamespace(
        config=SimpleNamespace(offline_dir=directory),
        hosts={host.subdomain: host},
    )


@pytest.mark.parametrize(
    "kev,epss,cvss,expected",
    [
        (True, None, None, "P1"),
        (False, 0.5, None, "P1"),
        (False, 0.1, None, "P2"),
        (False, 0.01, 9.0, "P2"),
        (False, 0.009, 9.0, "P3"),
        (False, None, 7.0, "P3"),
        (False, 0.01, None, "P3"),
        (False, None, None, "P4"),
    ],
)
def test_priority_boundaries(kev, epss, cvss, expected):
    assert _priority(kev, epss, cvss) == expected


def test_exact_nmap_match_and_idempotence(tmp_path):
    write_intel(tmp_path)
    host = Host(
        subdomain="example.test",
        services=[Service(port=443, source="nmap", version="1.0", cpe=[CPE])],
    )
    ctx = context(host, tmp_path)
    asyncio.run(run(ctx))
    asyncio.run(run(ctx))
    analyze([host], rules=[], include_unknown_ports=False)

    assert [ref.priority for ref in host.cves] == ["P1", "P2", "P3", "P4"]
    assert all(ref.confidence == "high" for ref in host.cves)
    assert [f.severity for f in host.findings] == [
        Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW
    ]
    assert all("potentially affected" in f.title.lower() for f in host.findings)
    assert len(host.findings) == 4


@pytest.mark.parametrize(
    "source,version,confidence",
    [("shodan", "1.0", "medium"), ("nmap", "", "medium"),
     ("nmap", "2.0", "medium")],
)
def test_cpe_confidence(tmp_path, source, version, confidence):
    write_intel(tmp_path)
    host = Host(
        subdomain="example.test",
        services=[Service(port=80, source=source, version=version, cpe=[CPE])],
    )
    asyncio.run(run(context(host), offline_dir=tmp_path))
    assert all(ref.confidence == confidence for ref in host.cves)


def test_banner_only_is_low(tmp_path):
    write_intel(tmp_path)
    host = Host(
        subdomain="example.test",
        services=[Service(port=80, banner="EXAMPLEWIDGET/1.0", source="nmap")],
    )
    asyncio.run(run(context(host, tmp_path)))
    assert len(host.cves) == 1
    assert host.cves[0].confidence == "low"
    assert host.cves[0].matched_cpe == ""


def test_missing_directory_and_invalid_data(tmp_path):
    host = Host(subdomain="example.test")
    with pytest.raises(ValueError, match="offline_dir"):
        asyncio.run(run(context(host)))

    write_intel(tmp_path)
    (tmp_path / "epss.json").write_text(
        '{"scores": {"CVE-2099-0001": 2}}', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="EPSS"):
        asyncio.run(run(context(host, tmp_path)))
    assert host.cves == []
    assert host.findings == []


def test_shipped_lab_data_matches_real_nmap_cpe(tmp_path):
    """CPE and version strings copied from a real Nmap 7.94 scan of the lab."""
    lab = Path(__file__).resolve().parents[2] / "lab" / "intel"
    host = Host(
        subdomain="ssh.lab.test",
        services=[Service(port=22, source="nmap", version="9.2p1 Debian 2+deb12u3",
                          cpe=["cpe:/a:openbsd:openssh:9.2p1"])],
    )
    asyncio.run(run(context(host, lab)))
    assert [(r.id, r.priority, r.confidence) for r in host.cves] == [
        ("CVE-2099-0002", "P2", "high")
    ]
