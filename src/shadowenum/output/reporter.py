"""Rich terminal summary table, JSON exporter, and report orchestration."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from rich import box
from rich.console import Console
from rich.table import Table

from shadowenum.models import SEVERITY_ORDER, Host, ScanResult
from shadowenum.output.csv_export import export_csv
from shadowenum.output.html_report import write_html
from shadowenum.output.markdown_report import write_markdown

_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def build_output_filename(target: str, finished_at: str, ext: str) -> str:
    """Build standardized report filename: `scan_<target>_<UTC timestamp>.<ext>`."""
    slug = _SAFE_SLUG_RE.sub("_", target.replace(".", "_")).strip("_") or "target"
    try:
        dt = datetime.fromisoformat(finished_at.replace("Z", "+00:00")).astimezone(timezone.utc)
        stamp = dt.strftime("%Y%m%dT%H%M%SZ")
    except ValueError:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    clean_ext = ext.lstrip(".").lower()
    return f"scan_{slug}_{stamp}.{clean_ext}"


def export_json(result: ScanResult, path: str | Path) -> Path:
    """Write schema-compliant JSON report for `result`."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")
    return out_path


def _host_top_risk(host: Host) -> str:
    if not host.findings:
        return "-"
    top = min(host.findings, key=lambda f: SEVERITY_ORDER[f.severity])
    return top.severity.value.upper()


def _host_top_cve(host: Host) -> str:
    if not host.cves:
        return "-"
    top = min(host.cves, key=lambda c: (_PRIORITY_ORDER.get(c.priority, 9), c.id))
    return f"{top.priority} ({len(host.cves)})"


def print_summary(result: ScanResult, elapsed: float, console: Console) -> None:
    """Render the Rich host results table and source status summary."""
    if not result.hosts:
        console.print("\n[bold yellow]No live subdomains found.[/bold yellow]")
    else:
        table = Table(
            title=f"ShadowEnum Analyzer Results -- {result.target}",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
        )
        table.add_column("Subdomain", style="cyan", min_width=28)
        table.add_column("IP(s) / CNAME", style="yellow", min_width=16)
        table.add_column("Exposure", style="white", min_width=9)
        table.add_column("Ports", style="magenta", min_width=14)
        table.add_column("Risk", style="bold red", min_width=8)
        table.add_column("Top CVE", style="red", min_width=10)
        table.add_column("Sources", style="green", min_width=14)

        for host in sorted(result.hosts, key=lambda h: h.subdomain):
            addr_str = ", ".join(host.ips[:2]) or ", ".join(host.cnames[:1]) or "-"
            ports = sorted({svc.port for svc in host.services})
            ports_str = ", ".join(str(p) for p in ports[:6]) if ports else "-"
            if len(ports) > 6:
                ports_str += f" (+{len(ports) - 6})"
            sources_str = ", ".join(sorted(set(host.sources))) or "-"
            table.add_row(
                host.subdomain,
                addr_str,
                host.exposure,
                ports_str,
                _host_top_risk(host),
                _host_top_cve(host),
                sources_str,
            )

        console.print(table)

    with_ips = sum(1 for h in result.hosts if h.ips)
    with_ports = sum(1 for h in result.hosts if h.services)
    with_cves = sum(1 for h in result.hosts if h.cves)
    console.print(
        f"\n  [bold]Hosts:[/bold] {len(result.hosts)}  "
        f"[bold]Resolved:[/bold] {with_ips}  "
        f"[bold]With Services:[/bold] {with_ports}  "
        f"[bold]With CVEs:[/bold] {with_cves}  "
        f"[bold]Wildcard Zones:[/bold] {len(result.wildcard_zones)}  "
        f"[bold]Elapsed:[/bold] {elapsed:.2f}s"
    )

    ranked_findings = sorted(
        [(h.subdomain, f) for h in result.hosts for f in h.findings],
        key=lambda pair: (SEVERITY_ORDER[pair[1].severity], pair[1].category.value, pair[0], pair[1].rule_id),
    )
    if ranked_findings:
        findings_table = Table(
            title="Defensive Action List (Ranked Findings)",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold yellow",
            border_style="yellow",
        )
        findings_table.add_column("Severity", style="bold")
        findings_table.add_column("Action", style="green")
        findings_table.add_column("Host", style="cyan")
        findings_table.add_column("Rule ID", style="magenta")
        findings_table.add_column("Finding & Next Step")

        sev_colors = {
            "critical": "bold red",
            "high": "red",
            "medium": "yellow",
            "low": "blue",
            "info": "dim",
        }
        for subdomain, finding in ranked_findings:
            color = sev_colors.get(finding.severity.value, "white")
            findings_table.add_row(
                f"[{color}]{finding.severity.value.upper()}[/{color}]",
                finding.action_type.value,
                subdomain,
                finding.rule_id,
                f"[bold]{finding.title}[/bold] -- {finding.recommendation}",
            )
        console.print(findings_table)

    if result.sources_status:
        status_table = Table(
            title="Sources Status",
            box=box.SIMPLE,
            show_header=True,
            header_style="bold white",
        )
        status_table.add_column("Source", style="cyan")
        status_table.add_column("Status", style="bold")
        status_table.add_column("Message", style="dim")
        for name, st in sorted(result.sources_status.items()):
            color = {"ok": "green", "failed": "red", "skipped": "yellow"}.get(st.status, "white")
            status_table.add_row(name, f"[{color}]{st.status}[/{color}]", st.message)
        console.print(status_table)


def write_reports(
    result: ScanResult,
    output_dir: str | Path,
    formats: list[str],
    console: Console | None = None,
) -> dict[str, Path]:
    """Write all requested output formats into `output_dir` and return `{format: path}`."""
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    for fmt in formats:
        normalized = fmt.strip().lower()
        if normalized == "json":
            target_path = out_root / build_output_filename(
                result.target, result.finished_at, "json"
            )
            written["json"] = export_json(result, target_path)
            if console is not None:
                console.print(f"  [green]Saved JSON:[/green] {target_path}")
        elif normalized == "csv":
            target_path = out_root / build_output_filename(
                result.target, result.finished_at, "csv"
            )
            written["csv"] = export_csv(result, target_path)
            if console is not None:
                console.print(f"  [green]Saved CSV:[/green] {target_path}")
        elif normalized in ("html", "md", "markdown"):
            ext = "html" if normalized == "html" else "md"
            writer = write_html if ext == "html" else write_markdown
            target_path = out_root / build_output_filename(result.target, result.finished_at, ext)
            written[ext] = writer(result, target_path)
            if console is not None:
                console.print(f"  [green]Saved {ext.upper()}:[/green] {target_path}")

    return written
