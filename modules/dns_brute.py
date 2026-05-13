"""
DNS Brute Force Module - async concurrent subdomain brute forcing
Uses semaphore-controlled concurrency with rotating resolvers
"""
import asyncio
import itertools
from pathlib import Path
from typing import Dict, List
import dns.asyncresolver

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn, TaskProgressColumn

from core.config import Config
from modules.resolver import SubdomainResult, resolve_subdomain, build_resolver


DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "webdisk", "ns", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap",
    "test", "ns3", "vpn", "mail2", "new", "mysql", "old", "lists", "support",
    "mobile", "mx", "static", "docs", "beta", "shop", "sql", "secure", "demo",
    "cp", "calendar", "wiki", "web", "media", "email", "images", "img", "www2",
    "intranet", "admin", "portal", "video", "sip", "api", "cdn", "app", "dev",
    "staging", "prod", "uat", "blog", "news", "forum", "help", "kb", "status",
    "monitor", "git", "gitlab", "jenkins", "jira", "confluence", "sso", "auth",
    "login", "register", "assets", "download", "upload", "files", "backup",
    "db", "database", "redis", "elastic", "kibana", "grafana", "prometheus",
    "internal", "corp", "office", "remote", "vpn2", "citrix", "exchange",
]


class DNSBruteForcer:
    def __init__(self, config: Config, console: Console):
        self.config = config
        self.console = console
        self.resolvers: List[dns.asyncresolver.Resolver] = []
        self._resolver_cycle = None

    def _init_resolvers(self):
        """Build a pool of resolvers (one per nameserver group)."""
        nameservers = self.config.get_resolvers()
        # Create resolvers in groups of 3 for redundancy
        chunk_size = 3
        for i in range(0, len(nameservers), chunk_size):
            chunk = nameservers[i:i + chunk_size]
            self.resolvers.append(build_resolver(chunk, self.config.timeout))

        if not self.resolvers:
            # Fallback: single default resolver
            self.resolvers.append(build_resolver(["8.8.8.8", "1.1.1.1"], self.config.timeout))

        self._resolver_cycle = itertools.cycle(self.resolvers)

    def _next_resolver(self) -> dns.asyncresolver.Resolver:
        return next(self._resolver_cycle)

    def _load_wordlist(self) -> List[str]:
        """Load wordlist from file, fall back to built-in defaults."""
        try:
            wl_path = Path(self.config.wordlist)
            if wl_path.exists():
                words = [
                    line.strip().lower()
                    for line in wl_path.read_text().splitlines()
                    if line.strip() and not line.startswith("#")
                ]
                self.console.print(f"    [dim]Loaded {len(words):,} words from {wl_path}[/dim]")
                return words
        except Exception as e:
            self.console.print(f"    [yellow]Warning: Could not load wordlist ({e}), using built-in[/yellow]")

        self.console.print(f"    [dim]Using built-in wordlist ({len(DEFAULT_WORDLIST)} words)[/dim]")
        return DEFAULT_WORDLIST

    async def run(self) -> Dict[str, SubdomainResult]:
        self._init_resolvers()
        words = self._load_wordlist()
        domain = self.config.domain
        semaphore = asyncio.Semaphore(self.config.max_concurrency)
        results: Dict[str, SubdomainResult] = {}
        found_count = 0

        async def check(word: str):
            nonlocal found_count
            subdomain = f"{word}.{domain}"
            resolver = self._next_resolver()

            async with semaphore:
                result = await resolve_subdomain(subdomain, resolver, self.config.timeout)

            if result:
                result.sources.add("bruteforce")
                results[subdomain] = result
                found_count += 1
                if not self.config.silent:
                    ip_str = result.ips[0] if result.ips else result.cnames[0] if result.cnames else "?"
                    progress.console.print(
                        f"  [bold green][+][/bold green] [cyan]{subdomain:<45}[/cyan]  [yellow]{ip_str}[/yellow]"
                    )
                progress.advance(task)

        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[dim]{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=self.console,
            transient=False,
        ) as progress:
            task = progress.add_task(f"Brute forcing {domain}", total=len(words))
            await asyncio.gather(*[check(word) for word in words])

        return results
