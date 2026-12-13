"""Unit tests for CLI exit codes, CSV formula neutralization, JSON/CSV exports, and Rich output."""

from __future__ import annotations

import csv
import json
from importlib import resources
from pathlib import Path

import jsonschema
import pytest
from rich.console import Console

from shadowenum import __version__
from shadowenum.cli import EXIT_INVALID_INPUT, EXIT_OK, main
from shadowenum.models import Host, ScanResult, Service, SourceStatus, utc_now_iso
from shadowenum.output.csv_export import export_csv, neutralize_csv_cell
from shadowenum.output.reporter import build_output_filename, print_summary, write_reports


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+1+2", "'+1+2"),
        ("-2+3", "'-2+3"),
        ("@SUM(A1:A2)", "'@SUM(A1:A2)"),
        ("  =1+1", "'  =1+1"),
        ("normal text", "normal text"),
        ("", ""),
    ],
)
def test_neutralize_csv_cell(raw: str, expected: str) -> None:
    assert neutralize_csv_cell(raw) == expected


def test_csv_and_json_reports_export_sanitized_banners_and_validate_schema(
    tmp_path: Path,
) -> None:
    now = utc_now_iso()
    host = Host(
        subdomain="www.example.com",
        ips=["93.184.216.34"],
        sources=["bruteforce"],
        exposure="public",
        services=[
            Service(
                port=80,
                proto="tcp",
                name="http",
                product="nginx",
                version="1.24.0",
                banner="=HYPERLINK(\"http://evil.invalid\") <script>alert(1)</script>",
                source="shodan",
                state="open",
                confidence="medium",
            )
        ],
    )
    result = ScanResult(
        target="example.com",
        started_at=now,
        finished_at=now,
        preset="standard",
        config_snapshot={"domain": "example.com"},
        hosts=[host],
        sources_status={"dns_brute": SourceStatus("ok", "Done")},
    )

    written = write_reports(result, tmp_path, ["json", "csv"], console=Console(record=True))
    assert "json" in written and written["json"].is_file()
    assert "csv" in written and written["csv"].is_file()
    assert written["json"].name.startswith("scan_example_com_")

    # Validate JSON report against packaged Draft 2020-12 JSON Schema
    schema = json.loads(
        resources.files("shadowenum.data")
        .joinpath("schema")
        .joinpath("scan_result.schema.json")
        .read_text(encoding="utf-8")
    )
    payload = json.loads(written["json"].read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(
        payload
    )

    # Validate CSV exports banner column and neutralizes formulas
    csv_path = export_csv(result, tmp_path / "explicit.csv")
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert "banners" in rows[0]
    assert "HYPERLINK" in rows[0]["banners"]

    # Also test cell starting directly with '=' in org column
    host.org = "=SUM(A1:A5)"
    csv_path_2 = export_csv(result, tmp_path / "formula_org.csv")
    with csv_path_2.open("r", encoding="utf-8", newline="") as handle:
        rows2 = list(csv.DictReader(handle))
    assert rows2[0]["org"].startswith("'=")


def test_build_output_filename_format() -> None:
    name = build_output_filename("lab.test", "2026-03-01T10:15:30Z", "json")
    assert name == "scan_lab_test_20260301T101530Z.json"


def test_print_summary_renders_rich_table_and_sources() -> None:
    now = utc_now_iso()
    result = ScanResult(
        target="lab.test",
        started_at=now,
        finished_at=now,
        hosts=[
            Host(
                subdomain="ssh.lab.test",
                ips=["127.0.1.10"],
                sources=["bruteforce"],
                exposure="loopback",
                services=[Service(port=22, proto="tcp", name="ssh", source="nmap")],
            )
        ],
        sources_status={"dns_brute": SourceStatus("ok", "Resolved 1 host.")},
    )
    console = Console(record=True, width=120)
    print_summary(result, elapsed=0.42, console=console)
    rendered = console.export_text()
    assert "ssh.lab.test" in rendered
    assert "Sources Status" in rendered


def test_cli_bad_domain_exits_3_and_version_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    err = Console(record=True, stderr=True)
    code = main(["-d", "bad domain!"], console=Console(record=True), err_console=err)
    assert code == EXIT_INVALID_INPUT
    assert "Invalid input" in err.export_text()

    ver_code = main(["--version"], console=Console(record=True), err_console=err)
    assert ver_code == EXIT_OK
    captured = capsys.readouterr()
    assert __version__ in captured.out
