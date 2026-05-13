"""
Core Enumeration Engine - orchestrates all modules
"""
import asyncio
from typing import Set, Dict, List
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.live import Live
from rich.table import Table

from core.config import Config
from modules.dns_brute import DNSBruteForcer
from modules.osint import OSINTCollector
from modules.shodan_enricher import ShodanEnricher
from modules.resolver import SubdomainResult


class EnumerationEngine:
    def __init__(self, config: Config, console: Console):
        self.config = config
        self.console = console
        self.results: Dict[str, SubdomainResult] = {}

    async def run(self) -> Dict[str, SubdomainResult]:
        tasks = []

        # Phase 1: DNS Brute Force
        self.console.print("\n[bold cyan][*] Phase 1: DNS Brute Force[/bold cyan]")
        brute = DNSBruteForcer(self.config, self.console)
        brute_results = await brute.run()
        self._merge(brute_results)
        self.console.print(f"    [green]✓[/green] Brute force found [bold]{len(brute_results)}[/bold] subdomains")

        # Phase 2: OSINT Collection
        if self.config.use_osint:
            self.console.print("\n[bold cyan][*] Phase 2: OSINT Collection[/bold cyan]")
            osint = OSINTCollector(self.config, self.console)
            osint_results = await osint.run()
            self._merge(osint_results)
            self.console.print(f"    [green]✓[/green] OSINT found [bold]{len(osint_results)}[/bold] additional subdomains")

        # Phase 3: Shodan Enrichment
        if self.config.use_shodan and self.config.shodan_key:
            self.console.print("\n[bold cyan][*] Phase 3: Shodan Enrichment[/bold cyan]")
            enricher = ShodanEnricher(self.config, self.console)
            await enricher.enrich(self.results)
            self.console.print(f"    [green]✓[/green] Shodan enrichment complete")

        return self.results

    def _merge(self, new_results: Dict[str, SubdomainResult]):
        for subdomain, result in new_results.items():
            if subdomain not in self.results:
                self.results[subdomain] = result
            else:
                # Merge sources
                self.results[subdomain].sources.update(result.sources)
