"""
Reporter - prints summary table and saves JSON/CSV output
"""
import json
import csv
import os
from datetime import datetime
from pathlib import Path
from typing import Dict
from rich.console import Console
from rich.table import Table
from rich import box

from core.config import Config
from modules.resolver import SubdomainResult


class Reporter:
    def __init__(self, config: Config, console: Console):
        self.config = config
        self.console = console

    def print_summary(self, results: Dict[str, SubdomainResult], elapsed: float):
        if not results:
            self.console.print("\n[bold red]No subdomains found.[/bold red]")
            return

        table = Table(
            title=f"\n[bold]ShadowEnum Results — {self.config.domain}[/bold]",
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            border_style="blue",
        )

        table.add_column("Subdomain", style="cyan", min_width=35)
        table.add_column("IP(s)", style="yellow", min_width=18)
        table.add_column("Ports", style="magenta", min_width=20)
        table.add_column("Sources", style="green", min_width=16)
        table.add_column("CVEs", style="bold red", min_width=6)
        table.add_column("Org", style="dim", min_width=20)

        for subdomain, r in sorted(results.items()):
            ips = ", ".join(r.ips[:2]) or ", ".join(r.cnames[:1]) or "?"
            ports = str(sorted(r.ports)[:6]) if r.ports else "-"
            sources = ", ".join(sorted(r.sources))
            vulns = str(len(r.vulns)) if r.vulns else "-"
            org = (r.org or "-")[:28]

            table.add_row(subdomain, ips, ports, sources, vulns, org)

        self.console.print(table)

        # Stats footer
        with_ips = sum(1 for r in results.values() if r.ips)
        with_ports = sum(1 for r in results.values() if r.ports)
        with_vulns = sum(1 for r in results.values() if r.vulns)

        self.console.print(
            f"\n  [bold]Total:[/bold] {len(results)}  "
            f"[bold]Resolved:[/bold] {with_ips}  "
            f"[bold]With Ports:[/bold] {with_ports}  "
            f"[bold red]With CVEs:[/bold red] {with_vulns}  "
            f"[bold]Time:[/bold] {elapsed:.1f}s"
        )

    def save(self, results: Dict[str, SubdomainResult], json: bool = True, csv: bool = False):
        out_dir = Path(self.config.output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain_slug = self.config.domain.replace(".", "_")

        if json:
            self._save_json(results, out_dir / f"{domain_slug}_{timestamp}.json")
        if csv:
            self._save_csv(results, out_dir / f"{domain_slug}_{timestamp}.csv")

    def _save_json(self, results: Dict[str, SubdomainResult], path: Path):
        data = {
            "meta": {
                "domain": self.config.domain,
                "timestamp": datetime.now().isoformat(),
                "total": len(results),
            },
            "results": {k: v.to_dict() for k, v in results.items()}
        }
        path.write_text(json.dumps(data, indent=2))
        self.console.print(f"  [green]✓[/green] JSON saved → [bold]{path}[/bold]")

    def _save_csv(self, results: Dict[str, SubdomainResult], path: Path):
        with open(path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["subdomain", "ips", "cnames", "ports", "org", "country", "vulns", "sources"])
            for subdomain, r in sorted(results.items()):
                writer.writerow([
                    subdomain,
                    "|".join(r.ips),
                    "|".join(r.cnames),
                    "|".join(map(str, r.ports)),
                    r.org or "",
                    r.country or "",
                    "|".join(r.vulns),
                    "|".join(r.sources),
                ])
        self.console.print(f"  [green]✓[/green] CSV saved → [bold]{path}[/bold]")
