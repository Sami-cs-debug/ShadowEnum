"""
Shodan Enrichment Module
Takes resolved subdomains and enriches them with:
- Open ports
- Service banners
- Organization / ISP
- Country
- Known CVEs
"""
import asyncio
import aiohttp
from typing import Dict
from rich.console import Console

from core.config import Config
from modules.resolver import SubdomainResult


class ShodanEnricher:
    def __init__(self, config: Config, console: Console):
        self.config = config
        self.console = console
        self.api_key = config.shodan_key
        self.base_url = "https://api.shodan.io"

    async def enrich(self, results: Dict[str, SubdomainResult]):
        """Enrich all resolved subdomains that have IPs with Shodan data."""
        if not self.api_key:
            self.console.print("    [yellow]No Shodan API key provided, skipping enrichment[/yellow]")
            return

        # Collect unique IPs and map back to subdomains
        ip_to_subdomains: Dict[str, list] = {}
        for subdomain, result in results.items():
            for ip in result.ips:
                if ip not in ip_to_subdomains:
                    ip_to_subdomains[ip] = []
                ip_to_subdomains[ip].append(subdomain)

        if not ip_to_subdomains:
            self.console.print("    [yellow]No IPs to enrich[/yellow]")
            return

        self.console.print(f"    [dim]Enriching {len(ip_to_subdomains)} unique IPs via Shodan...[/dim]")

        semaphore = asyncio.Semaphore(5)  # Shodan rate limit: be respectful

        async with aiohttp.ClientSession() as session:
            tasks = [
                self._fetch_ip(session, semaphore, ip, subdomains, results)
                for ip, subdomains in ip_to_subdomains.items()
            ]
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _fetch_ip(
        self,
        session: aiohttp.ClientSession,
        semaphore: asyncio.Semaphore,
        ip: str,
        subdomains: list,
        results: Dict[str, SubdomainResult]
    ):
        async with semaphore:
            try:
                url = f"{self.base_url}/shodan/host/{ip}?key={self.api_key}"
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        ports = data.get("ports", [])
                        org = data.get("org", "")
                        country = data.get("country_name", "")
                        vulns = list(data.get("vulns", {}).keys())

                        # Collect banners from services
                        banners = []
                        for svc in data.get("data", [])[:3]:  # Top 3 services
                            banner = svc.get("data", "").strip()[:100]
                            if banner:
                                banners.append(banner)

                        # Apply to all subdomains with this IP
                        for subdomain in subdomains:
                            if subdomain in results:
                                r = results[subdomain]
                                r.ports = ports
                                r.org = org
                                r.country = country
                                r.vulns = vulns
                                r.banners = banners

                        if not self.config.silent and ports:
                            self.console.print(
                                f"  [bold magenta][S][/bold magenta] "
                                f"[cyan]{ip:<18}[/cyan] "
                                f"ports=[yellow]{ports[:8]}[/yellow] "
                                f"org=[dim]{org}[/dim]"
                                + (f" [bold red]CVEs: {len(vulns)}[/bold red]" if vulns else "")
                            )

                    elif resp.status == 404:
                        pass  # IP not in Shodan, normal
                    elif resp.status == 401:
                        self.console.print("    [red]Shodan: Invalid API key[/red]")

            except asyncio.TimeoutError:
                pass
            except Exception as e:
                self.console.print(f"    [yellow]Shodan error for {ip}: {e}[/yellow]")

            # Rate limit pause between requests
            await asyncio.sleep(1.0)
