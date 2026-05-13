#!/usr/bin/env python3
"""
ShadowEnum - Async Subdomain Enumeration & Recon Tool
Author: Your Name
Version: 1.0.0

Usage:
    python shadowenum.py -d example.com
    python shadowenum.py -d example.com --wordlist wordlists/subdomains.txt
    python shadowenum.py -d example.com --osint --shodan --output results/
    python shadowenum.py -d example.com --all --threads 200
"""

import asyncio
import argparse
import sys
import time
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from core.engine import EnumerationEngine
from core.config import Config
from output.reporter import Reporter

console = Console()

BANNER = """
███████╗██╗  ██╗ █████╗ ██████╗  ██████╗ ██╗    ██╗
██╔════╝██║  ██║██╔══██╗██╔══██╗██╔═══██╗██║    ██║
███████╗███████║███████║██║  ██║██║   ██║██║ █╗ ██║
╚════██║██╔══██║██╔══██║██║  ██║██║   ██║██║███╗██║
███████║██║  ██║██║  ██║██████╔╝╚██████╔╝╚███╔███╔╝
╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝  ╚══╝╚══╝
         E N U M E R A T I O N   E N G I N E
              Subdomain Recon & OSINT Tool
"""

def parse_args():
    parser = argparse.ArgumentParser(
        description="ShadowEnum - Fast async subdomain enumeration tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python shadowenum.py -d example.com
  python shadowenum.py -d example.com --wordlist wordlists/subdomains.txt --threads 300
  python shadowenum.py -d example.com --osint --shodan --output ./results
  python shadowenum.py -d example.com --all
        """
    )

    # Target
    parser.add_argument("-d", "--domain", required=True, help="Target domain (e.g. example.com)")

    # Enumeration modes
    modes = parser.add_argument_group("Enumeration Modes")
    modes.add_argument("--bruteforce", action="store_true", default=True,
                        help="DNS brute force (default: enabled)")
    modes.add_argument("--osint", action="store_true",
                        help="OSINT sources: crt.sh, AlienVault, HackerTarget")
    modes.add_argument("--shodan", action="store_true",
                        help="Shodan enrichment (requires API key)")
    modes.add_argument("--all", action="store_true",
                        help="Enable all enumeration modules")

    # Wordlist / DNS config
    dns = parser.add_argument_group("DNS / Brute Force Config")
    dns.add_argument("-w", "--wordlist", default="wordlists/subdomains.txt",
                     help="Wordlist path (default: wordlists/subdomains.txt)")
    dns.add_argument("-t", "--threads", type=int, default=150,
                     help="Concurrent DNS tasks (default: 150)")
    dns.add_argument("-r", "--resolvers", default="wordlists/resolvers.txt",
                     help="Custom DNS resolvers file")
    dns.add_argument("--timeout", type=float, default=3.0,
                     help="DNS query timeout in seconds (default: 3.0)")

    # API Keys
    api = parser.add_argument_group("API Keys")
    api.add_argument("--shodan-key", help="Shodan API key")
    api.add_argument("--vt-key", help="VirusTotal API key")
    api.add_argument("--st-key", help="SecurityTrails API key")

    # Output
    out = parser.add_argument_group("Output")
    out.add_argument("-o", "--output", default="output",
                     help="Output directory (default: ./output)")
    out.add_argument("--json", action="store_true", help="Save JSON report")
    out.add_argument("--csv", action="store_true", help="Save CSV report")
    out.add_argument("--silent", action="store_true", help="Suppress live output")

    return parser.parse_args()


async def main():
    args = parse_args()

    # Print banner
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(Panel(
        f"[bold]Target:[/bold] [green]{args.domain}[/green]\n"
        f"[bold]Threads:[/bold] {args.threads}  "
        f"[bold]Timeout:[/bold] {args.timeout}s  "
        f"[bold]OSINT:[/bold] {'✓' if args.osint or args.all else '✗'}  "
        f"[bold]Shodan:[/bold] {'✓' if args.shodan or args.all else '✗'}",
        title="[bold yellow]ShadowEnum Configuration[/bold yellow]",
        border_style="yellow"
    ))

    # Build config
    config = Config(
        domain=args.domain,
        wordlist=args.wordlist,
        resolvers_file=args.resolvers,
        max_concurrency=args.threads,
        timeout=args.timeout,
        use_osint=args.osint or args.all,
        use_shodan=args.shodan or args.all,
        shodan_key=args.shodan_key,
        vt_key=args.vt_key,
        st_key=args.st_key,
        output_dir=args.output,
        silent=args.silent,
    )

    # Run engine
    start = time.time()
    engine = EnumerationEngine(config, console)
    results = await engine.run()
    elapsed = time.time() - start

    # Report
    reporter = Reporter(config, console)
    reporter.print_summary(results, elapsed)

    if args.json or args.csv or args.all:
        reporter.save(results, json=args.json or args.all, csv=args.csv or args.all)

    console.print(f"\n[bold green]Done![/bold green] Found [bold]{len(results)}[/bold] subdomains in [bold]{elapsed:.1f}s[/bold]")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold red]Interrupted by user.[/bold red]")
        sys.exit(0)
