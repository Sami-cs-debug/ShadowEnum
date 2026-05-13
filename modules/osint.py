"""
OSINT Collection Module
Sources: crt.sh, AlienVault OTX, HackerTarget, VirusTotal, SecurityTrails
All free/public APIs — no auth required except VT and ST
"""
import asyncio
import aiohttp
import json
import re
from typing import Dict, Set
from rich.console import Console

from core.config import Config
from modules.resolver import SubdomainResult, resolve_subdomain, build_resolver


class OSINTCollector:
    def __init__(self, config: Config, console: Console):
        self.config = config
        self.console = console
        self.domain = config.domain
        self.found: Set[str] = set()

    async def run(self) -> Dict[str, SubdomainResult]:
        results: Dict[str, SubdomainResult] = {}

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            headers={"User-Agent": "ShadowEnum/1.0 (Security Research)"}
        ) as session:

            # Run all OSINT sources concurrently
            tasks = [
                self._crtsh(session),
                self._alienvault(session),
                self._hackertarget(session),
                self._rapiddns(session),
            ]

            if self.config.vt_key:
                tasks.append(self._virustotal(session))
            if self.config.st_key:
                tasks.append(self._securitytrails(session))

            source_results = await asyncio.gather(*tasks, return_exceptions=True)

        # Merge all found subdomains
        all_subdomains: Dict[str, Set[str]] = {}  # subdomain -> set of sources
        for source_data in source_results:
            if isinstance(source_data, Exception):
                continue
            for subdomain, source in source_data.items():
                if subdomain not in all_subdomains:
                    all_subdomains[subdomain] = set()
                all_subdomains[subdomain].add(source)

        # Resolve all discovered subdomains
        resolver = build_resolver(self.config.get_resolvers()[:3], self.config.timeout)
        semaphore = asyncio.Semaphore(50)

        async def resolve_and_store(subdomain: str, sources: Set[str]):
            async with semaphore:
                result = await resolve_subdomain(subdomain, resolver, self.config.timeout)
            if result:
                result.sources = sources
                results[subdomain] = result
                if not self.config.silent:
                    ip_str = result.ips[0] if result.ips else result.cnames[0] if result.cnames else "?"
                    self.console.print(
                        f"  [bold green][+][/bold green] [cyan]{subdomain:<45}[/cyan]  "
                        f"[yellow]{ip_str}[/yellow]  [dim]({', '.join(sources)})[/dim]"
                    )

        await asyncio.gather(*[
            resolve_and_store(sub, srcs)
            for sub, srcs in all_subdomains.items()
        ])

        return results

    # ─── Source: crt.sh (Certificate Transparency) ───────────────────────────

    async def _crtsh(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ crt.sh (Certificate Transparency)...[/dim]")
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    for entry in data:
                        names = entry.get("name_value", "")
                        for name in names.split("\n"):
                            name = name.strip().lower().lstrip("*.")
                            if name.endswith(f".{self.domain}") or name == self.domain:
                                found[name] = "crt.sh"
                    self.console.print(f"    [green]✓ crt.sh:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ crt.sh error: {e}[/yellow]")
        return found

    # ─── Source: AlienVault OTX ───────────────────────────────────────────────

    async def _alienvault(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ AlienVault OTX...[/dim]")
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns"
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for record in data.get("passive_dns", []):
                        hostname = record.get("hostname", "").lower()
                        if hostname.endswith(f".{self.domain}"):
                            found[hostname] = "alienvault"
                    self.console.print(f"    [green]✓ AlienVault:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ AlienVault error: {e}[/yellow]")
        return found

    # ─── Source: HackerTarget ─────────────────────────────────────────────────

    async def _hackertarget(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ HackerTarget...[/dim]")
        try:
            url = f"https://api.hackertarget.com/hostsearch/?q={self.domain}"
            async with session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    if "error" not in text.lower() and "API count" not in text:
                        for line in text.strip().splitlines():
                            parts = line.split(",")
                            if parts:
                                hostname = parts[0].strip().lower()
                                if hostname.endswith(f".{self.domain}"):
                                    found[hostname] = "hackertarget"
                    self.console.print(f"    [green]✓ HackerTarget:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ HackerTarget error: {e}[/yellow]")
        return found

    # ─── Source: RapidDNS ─────────────────────────────────────────────────────

    async def _rapiddns(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ RapidDNS...[/dim]")
        try:
            url = f"https://rapiddns.io/subdomain/{self.domain}?full=1"
            async with session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # Parse subdomains from HTML table
                    pattern = re.compile(
                        r'<td><a[^>]+>([a-zA-Z0-9\-\.]+\.' + re.escape(self.domain) + r')</a></td>'
                    )
                    for match in pattern.finditer(text):
                        found[match.group(1).lower()] = "rapiddns"
                    self.console.print(f"    [green]✓ RapidDNS:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ RapidDNS error: {e}[/yellow]")
        return found

    # ─── Source: VirusTotal (requires API key) ────────────────────────────────

    async def _virustotal(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ VirusTotal...[/dim]")
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{self.domain}/subdomains"
            headers = {"x-apikey": self.config.vt_key}
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data.get("data", []):
                        hostname = item.get("id", "").lower()
                        if hostname.endswith(f".{self.domain}"):
                            found[hostname] = "virustotal"
                    self.console.print(f"    [green]✓ VirusTotal:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ VirusTotal error: {e}[/yellow]")
        return found

    # ─── Source: SecurityTrails (requires API key) ────────────────────────────

    async def _securitytrails(self, session: aiohttp.ClientSession) -> Dict[str, str]:
        found = {}
        self.console.print(f"    [dim]→ SecurityTrails...[/dim]")
        try:
            url = f"https://api.securitytrails.com/v1/domain/{self.domain}/subdomains"
            headers = {"APIKEY": self.config.st_key}
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for sub in data.get("subdomains", []):
                        hostname = f"{sub}.{self.domain}".lower()
                        found[hostname] = "securitytrails"
                    self.console.print(f"    [green]✓ SecurityTrails:[/green] {len(found)} entries")
        except Exception as e:
            self.console.print(f"    [yellow]✗ SecurityTrails error: {e}[/yellow]")
        return found
