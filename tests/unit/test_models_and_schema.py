"""Unit tests for typed models, banner sanitization, and JSON Schema Draft 2020-12 validation."""

from __future__ import annotations

import json
from importlib import resources

import jsonschema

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
    TakeoverResult,
    classify_exposure,
    sanitize_banner,
    utc_now_iso,
)


def _load_packaged_schema() -> dict[str, object]:
    schema_file = (
        resources.files("shadowenum.data")
        .joinpath("schema")
        .joinpath("scan_result.schema.json")
    )
    return json.loads(schema_file.read_text(encoding="utf-8"))


def test_sanitize_banner_caps_length_and_strips_control_chars() -> None:
    raw = "SSH-2.0-OpenSSH\x00\r\n\t" + ("A" * 300)
    sanitized = sanitize_banner(raw)
    assert len(sanitized) == 200
    assert sanitized.endswith("...")
    assert "\x00" not in sanitized
    assert "\n" not in sanitized


def test_classify_exposure_handles_public_private_loopback_and_other() -> None:
    assert classify_exposure(["127.0.1.10"]) == "loopback"
    assert classify_exposure(["10.1.2.3"]) == "private"
    assert classify_exposure(["93.184.216.34"]) == "public"
    # Mixed private + public is treated as public because external access exists.
    assert classify_exposure(["10.0.0.5", "93.184.216.34"]) == "public"
    assert classify_exposure([]) == "other"


def test_scan_result_round_trip_and_jsonschema_validation() -> None:
    host = Host(
        subdomain="db.lab.test",
        ips=["127.0.1.14"],
        cnames=[],
        sources=["bruteforce"],
        wildcard=False,
        exposure="loopback",
        org="Local Lab",
        country="LOCAL",
        takeover=TakeoverResult(status="not_vulnerable", service="", evidence="Direct A record"),
    )
    host.add_service(
        Service(
            port=3306,
            proto="tcp",
            name="mysql",
            product="MariaDB",
            version="10.11.6",
            cpe=["cpe:2.3:a:mariadb:mariadb:10.11.6:*:*:*:*:*:*:*"],
            banner="5.5.5-10.11.6-MariaDB\r\n<script>alert(1)</script>",
            source="nmap",
            state="open",
            confidence="high",
        )
    )
    # Merging same (port, proto, source) should not duplicate the service.
    host.add_service(
        Service(port=3306, proto="tcp", source="nmap", state="open", confidence="high")
    )
    assert len(host.services) == 1

    host.add_cve(
        CveRef(
            id="CVE-2024-12345",
            cvss=8.1,
            epss=0.25,
            kev=False,
            priority="P2",
            confidence="high",
            source="internetdb",
            matched_cpe="cpe:2.3:a:mariadb:mariadb:10.11.6:*:*:*:*:*:*:*",
        )
    )
    host.findings.append(
        Finding(
            rule_id="SVC-MYSQL-001",
            title="MySQL / MariaDB database exposed",
            category=Category.EXPOSED_SERVICE,
            action_type=ActionType.HARDEN,
            severity=Severity.HIGH,
            why_flagged="Direct database port exposure widens credential and data risk.",
            recommendation="Bind MariaDB to localhost or a private subnet.",
            fix="Set bind-address=127.0.0.1 and restrict TCP/3306 at the firewall.",
            evidence=["Host db.lab.test (127.0.1.14, loopback)", "Open TCP/3306 (mysql)"],
            source="nmap",
            confidence="high",
            references=[],
            attack_ids=["CWE-306"],
        )
    )

    now = utc_now_iso()
    result = ScanResult(
        target="lab.test",
        started_at=now,
        finished_at=now,
        preset="standard",
        config_snapshot={"domain": "lab.test", "offline": True},
        hosts=[host],
        sources_status={"dns_brute": SourceStatus("ok", "Resolved 1 host.")},
        skipped_targets=[SkippedTarget(target="8.8.8.8", reason="Public IP outside scope.")],
        wildcard_zones=["wild.lab.test"],
    )

    payload = result.to_dict()
    schema = _load_packaged_schema()
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    )
    validator.validate(payload)

    restored = ScanResult.from_dict(payload)
    assert restored.to_dict() == payload


def test_host_merge_service_and_cve_fill_missing_fields() -> None:
    assert sanitize_banner("abcdef", max_length=3) == "abc"
    assert classify_exposure(["not-an-ip"]) == "other"
    assert classify_exposure(["0.0.0.0"]) == "private"

    host = Host(subdomain="app.example.com")
    host.add_service(Service(port=443, proto="tcp", source="nmap"))
    host.add_service(
        Service(
            port=443,
            proto="tcp",
            name="https",
            product="nginx",
            version="1.24.0",
            cpe=["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"],
            banner="Server: nginx",
            source="nmap",
        )
    )
    assert len(host.services) == 1
    svc = host.services[0]
    assert svc.name == "https"
    assert svc.product == "nginx"
    assert svc.version == "1.24.0"
    assert svc.banner == "Server: nginx"
    assert len(svc.cpe) == 1

    host.add_cve(CveRef(id="CVE-2024-0001", source="shodan"))
    host.add_cve(
        CveRef(
            id="CVE-2024-0001",
            cvss=9.1,
            epss=0.45,
            kev=True,
            matched_cpe="cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
            source="cvedb",
        )
    )
    assert len(host.cves) == 1
    assert host.cves[0].cvss == 9.1
    assert host.cves[0].epss == 0.45
    assert host.cves[0].kev is True
    assert host.cves[0].matched_cpe.startswith("cpe:2.3:a:f5:nginx")
