"""Command-line interface for ShadowEnum Analyzer.

Exit codes:
- 0: success
- 1: runtime error (or `diff --fail-on-new` found changes)
- 2: consent or scope error (zero packets sent)
- 3: invalid user input
- 4: DNS resolver unreachable during brute force (reports are still written)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from shadowenum import __version__
from shadowenum.analyzer.rules_loader import Rule, validate_rules_file
from shadowenum.config import VALID_PRESETS, Config, load_api_keys, load_preset
from shadowenum.engine import ScanEngine
from shadowenum.output.diff import diff_scans, format_diff, has_new
from shadowenum.output.reporter import print_summary, write_reports
from shadowenum.scope import ScopeError
from shadowenum.validation import InvalidInput

EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_SCOPE_ERROR = 2
EXIT_INVALID_INPUT = 3
EXIT_RESOLVER_UNREACHABLE = 4

_SUBCOMMANDS = frozenset({"scan", "diff", "watch", "rules"})
_VALID_FORMATS = frozenset({"json", "csv", "html", "md", "markdown"})

LEGAL_NOTICE = (
    "Authorized defensive testing only. Obtain written permission before scanning any target. "
    "Online OSINT/Shodan modes send target names/IPs to third-party services "
    "(crt.sh, AlienVault, HackerTarget, RapidDNS, Shodan/InternetDB). "
    "Shodan InternetDB is free for non-commercial use only."
)


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    """Insert `scan` when the user invokes legacy syntax like `shadowenum -d example.com`."""
    args = list(argv)
    if not args:
        return args
    first = args[0]
    if first in _SUBCOMMANDS or first in ("-h", "--help", "--version"):
        return args
    return ["scan", *args]


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level argparse parser with `scan` and future subcommand hooks."""
    parser = argparse.ArgumentParser(
        prog="shadowenum",
        description="ShadowEnum Analyzer -- defensive subdomain recon and posture analysis",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"shadowenum {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # ── scan subcommand (default) ─────────────────────────────────────────────
    scan = subparsers.add_parser(
        "scan",
        help="Run a subdomain reconnaissance and analysis scan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("-d", "--domain", required=True, help="Target domain (e.g. example.com)")
    scan.add_argument(
        "--preset",
        choices=VALID_PRESETS,
        default=None,
        help="Scan preset: quick, standard, or deep (default: legacy/explicit flags or standard)",
    )

    modes = scan.add_argument_group("Enumeration & Analysis Modes")
    modes.add_argument(
        "--bruteforce",
        action="store_true",
        default=None,
        help="Enable DNS brute force (enabled by default unless --no-brute or --preset quick)",
    )
    modes.add_argument(
        "--no-brute",
        action="store_true",
        help="Disable DNS brute force",
    )
    modes.add_argument(
        "--osint",
        action="store_true",
        default=None,
        help="Enable OSINT sources (crt.sh, AlienVault, HackerTarget, RapidDNS, VT, ST)",
    )
    modes.add_argument(
        "--no-osint",
        action="store_true",
        help="Offline/local mode: disable OSINT, Shodan, and InternetDB third-party requests",
    )
    modes.add_argument(
        "--shodan",
        action="store_true",
        default=None,
        help="Enable Shodan Host API enrichment (reads SHODAN_API_KEY env var or config.toml)",
    )
    modes.add_argument(
        "--internetdb",
        action="store_true",
        default=None,
        help="Enable keyless Shodan InternetDB enrichment (non-commercial use only)",
    )
    modes.add_argument(
        "--all",
        action="store_true",
        help="Legacy flag: enable DNS brute force, OSINT, and Shodan enrichment",
    )
    modes.add_argument(
        "--verify",
        action="store_true",
        help="Re-resolve discovered subdomains against 2 resolvers to reduce false positives",
    )
    modes.add_argument(
        "--nmap",
        action="store_true",
        default=None,
        help="Enable active Nmap service detection (requires --confirm-authorized and --scope)",
    )
    modes.add_argument(
        "--top-ports",
        type=int,
        default=100,
        help="Number of top Nmap ports to scan (default: 100, max: 1000)",
    )
    modes.add_argument(
        "--takeover",
        action="store_true",
        default=None,
        help=(
            "Check for dangling CNAMEs / subdomain takeover (passive DNS only; "
            "add --takeover-http for provider page fingerprints)"
        ),
    )
    modes.add_argument(
        "--takeover-http",
        action="store_true",
        default=None,
        help=(
            "Implies --takeover and sends a read-only GET / to matching hosts "
            "(requires --confirm-authorized and --scope)"
        ),
    )
    modes.add_argument(
        "--intel",
        default="",
        help="Comma-separated CVE intel providers (nvd,kev,epss)",
    )
    modes.add_argument(
        "--intel-offline",
        default=None,
        help="Directory with offline CVE fixtures (kev.json, epss.json, cves.json)",
    )

    dns_group = scan.add_argument_group("DNS / Brute Force Config")
    dns_group.add_argument(
        "-w",
        "--wordlist",
        default=None,
        help="Path to custom subdomain wordlist (defaults to packaged subdomains.txt)",
    )
    dns_group.add_argument(
        "-t",
        "--threads",
        type=int,
        default=150,
        help="Concurrent DNS tasks (default: 150)",
    )
    dns_group.add_argument(
        "--resolver",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="Custom DNS resolver IP or IP:PORT (repeatable, e.g. --resolver 127.0.0.1:5353)",
    )
    dns_group.add_argument(
        "-r",
        "--resolvers",
        default=None,
        help="Legacy custom resolvers file path",
    )
    dns_group.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="DNS query timeout in seconds (default: 3.0)",
    )

    safety = scan.add_argument_group("Scope & Authorization (Required for Active Scans)")
    safety.add_argument(
        "--scope",
        default=None,
        metavar="FILE",
        help="Scope file listing authorized domains, IPs, and CIDRs (one per line)",
    )
    safety.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Confirm you have written authorization to actively scan targets in --scope",
    )

    deprecated = scan.add_argument_group(
        "Deprecated API Key Flags (use env vars or config.toml instead)"
    )
    deprecated.add_argument("--shodan-key", default=None, help="Deprecated: use SHODAN_API_KEY")
    deprecated.add_argument("--vt-key", default=None, help="Deprecated: use VT_API_KEY")
    deprecated.add_argument("--st-key", default=None, help="Deprecated: use ST_API_KEY")

    out_group = scan.add_argument_group("Output, Caching & Diagnostics")
    out_group.add_argument(
        "-o", "--output", default="output", help="Output directory (default: ./output)"
    )
    out_group.add_argument(
        "--format",
        default=None,
        help="Comma-separated output formats: json,csv,html,md (default: json,csv,html)",
    )
    out_group.add_argument("--json", action="store_true", help="Legacy flag: save JSON report")
    out_group.add_argument("--csv", action="store_true", help="Legacy flag: save CSV report")
    out_group.add_argument("--silent", action="store_true", help="Suppress live console output")
    out_group.add_argument("--cache-dir", default=None, help="Optional response cache directory")
    out_group.add_argument("--no-cache", action="store_true", help="Disable response caching")
    out_group.add_argument("--plugins-dir", default=None, help="Explicit plugins directory")
    out_group.add_argument("--rules", default=None, help="Custom YAML rules file")
    out_group.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    out_group.add_argument("--log-file", default=None, help="Write diagnostic logs to FILE")

    # ── Other subcommands (watch is not implemented yet) ─
    diff_cmd = subparsers.add_parser("diff", help="Compare two ScanResult JSON files")
    diff_cmd.add_argument("baseline", help="Baseline ScanResult JSON file")
    diff_cmd.add_argument("current", help="Current ScanResult JSON file")
    diff_cmd.add_argument("--format", choices=("text", "json"), default="text")
    diff_cmd.add_argument("--fail-on-new", action="store_true")

    watch_cmd = subparsers.add_parser("watch", help="Run periodic drift checks (Phase 4)")
    watch_cmd.add_argument("-d", "--domain", required=True)
    watch_cmd.add_argument("--interval", default="24h")
    watch_cmd.add_argument("--once", action="store_true")
    watch_cmd.add_argument("--state-dir", default=".shadowenum-state")
    watch_cmd.add_argument("--alert-file", default=None)
    watch_cmd.add_argument("--webhook", default=None)

    rules_cmd = subparsers.add_parser("rules", help="Validate or list YAML analyzer rules")
    rules_sub = rules_cmd.add_subparsers(dest="rules_action")
    val_cmd = rules_sub.add_parser("validate", help="Validate a YAML rules file")
    val_cmd.add_argument("file", nargs="?", default=None, help="Path to YAML rules file (default: packaged)")
    list_cmd = rules_sub.add_parser("list", help="List loaded analyzer rules")
    list_cmd.add_argument("--rules", default=None, dest="file", help="Optional custom YAML rules file")

    return parser


def _parse_formats(args: argparse.Namespace) -> list[str]:
    if args.format is not None:
        raw_parts = [p.strip().lower() for p in args.format.split(",") if p.strip()]
        if not raw_parts:
            raise InvalidInput("--format requires at least one format (json, csv, html, md).")
        invalid = [p for p in raw_parts if p not in _VALID_FORMATS]
        if invalid:
            raise InvalidInput(
                f"Unsupported output format(s): {', '.join(invalid)}. "
                "Supported: json, csv, html, md."
            )
        return raw_parts

    formats: list[str] = []
    if args.json or args.all:
        formats.append("json")
    if args.csv or args.all:
        formats.append("csv")
    # No format flag at all: write the three standard reports.
    return formats or ["json", "csv", "html"]


def _build_scan_config(args: argparse.Namespace, err_console: Console) -> Config:
    # Warn clearly when deprecated CLI API-key flags are used (they leak into shell history).
    for flag_name, env_name, attr in (
        ("--shodan-key", "SHODAN_API_KEY", "shodan_key"),
        ("--vt-key", "VT_API_KEY", "vt_key"),
        ("--st-key", "ST_API_KEY", "st_key"),
    ):
        if getattr(args, attr):
            err_console.print(
                f"[bold yellow]DeprecationWarning:[/bold yellow] {flag_name} leaks secrets "
                f"into shell history and process listings. Set {env_name} or use "
                "~/.config/shadowenum/config.toml instead."
            )

    keys = load_api_keys(
        cli_shodan=args.shodan_key,
        cli_vt=args.vt_key,
        cli_st=args.st_key,
    )

    if args.preset is not None:
        preset_data = load_preset(args.preset)
        preset_name = args.preset
        use_brute = bool(preset_data.get("bruteforce", True))
        use_osint = bool(preset_data.get("osint", False))
        use_shodan = bool(preset_data.get("shodan", False))
        use_internetdb = bool(preset_data.get("internetdb", False))
        use_nmap = bool(preset_data.get("nmap", False))
        use_takeover = bool(preset_data.get("takeover", False))
        use_takeover_http = bool(preset_data.get("takeover_http", False))
        use_analyzer = bool(preset_data.get("analyzer", True))
    else:
        preset_name = "standard"
        # Preserve original CLI defaults when --preset is not passed explicitly.
        use_brute = True
        use_osint = False
        use_shodan = False
        use_internetdb = False
        use_nmap = False
        use_takeover = False
        use_takeover_http = False
        use_analyzer = True

    if args.all:
        use_brute = True
        use_osint = True
        use_shodan = True

    if args.bruteforce is True:
        use_brute = True
    if args.no_brute:
        use_brute = False
    if args.osint is True:
        use_osint = True
    if args.shodan is True:
        use_shodan = True
    if args.internetdb is True:
        use_internetdb = True
    if args.nmap is True:
        use_nmap = True
    if args.takeover is True:
        use_takeover = True
    if args.takeover_http is True:
        use_takeover = True
        use_takeover_http = True
    if args.no_osint:
        use_osint = False
        use_shodan = False
        use_internetdb = False

    intel_providers = [p.strip().lower() for p in args.intel.split(",") if p.strip()]
    formats = _parse_formats(args)

    return Config(
        domain=args.domain,
        preset=preset_name,
        use_bruteforce=use_brute,
        use_osint=use_osint,
        use_shodan=use_shodan,
        use_internetdb=use_internetdb,
        use_nmap=use_nmap,
        use_takeover=use_takeover,
        use_takeover_http=use_takeover_http,
        use_analyzer=use_analyzer,
        verify_dns=bool(args.verify),
        offline=bool(args.no_osint),
        wordlist=args.wordlist,
        resolvers=list(args.resolver or []),
        resolvers_file=args.resolvers,
        max_concurrency=args.threads,
        timeout=args.timeout,
        top_ports=args.top_ports,
        scope_file=args.scope,
        confirm_authorized=bool(args.confirm_authorized),
        shodan_key=keys["shodan_key"],
        vt_key=keys["vt_key"],
        st_key=keys["st_key"],
        nvd_key=keys["nvd_key"],
        output_dir=args.output,
        output_formats=formats,
        silent=bool(args.silent),
        verbose=bool(args.verbose),
        log_file=args.log_file,
        cache_dir=args.cache_dir,
        no_cache=bool(args.no_cache),
        plugins_dir=args.plugins_dir,
        rules_file=args.rules,
        intel_providers=intel_providers,
        intel_offline_dir=args.intel_offline,
    )


def _format_rule_match(rule: Rule) -> str:
    parts: list[str] = []
    if rule.match.port is not None:
        parts.append(f"port={rule.match.port}")
    if rule.match.ports:
        parts.append(f"ports={list(rule.match.ports)}")
    if rule.match.proto is not None:
        parts.append(f"proto={rule.match.proto}")
    if rule.match.service_name is not None:
        parts.append(f"service={rule.match.service_name}")
    if rule.match.product_regex is not None:
        parts.append(f"product~/{rule.match.product_regex}/")
    if rule.match.missing_port is not None:
        parts.append(f"missing_port={rule.match.missing_port}")
    return ", ".join(parts)


def _handle_rules_command(
    args: argparse.Namespace,
    out_console: Console,
    error_console: Console,
) -> int:
    action = getattr(args, "rules_action", None)
    if action not in ("validate", "list"):
        error_console.print("[bold red]Usage:[/bold red] shadowenum rules {validate [FILE] | list}")
        return EXIT_INVALID_INPUT

    rules_file = getattr(args, "file", None)
    rules, errors = validate_rules_file(rules_file)
    label = rules_file or "bundled:rules/services.yaml"

    if errors:
        error_console.print(f"[bold red]Rules validation failed ({label}):[/bold red]")
        for err in errors:
            error_console.print(f"  - {err}")
        return EXIT_INVALID_INPUT

    if action == "validate":
        out_console.print(f"[bold green]OK:[/bold green] {len(rules)} valid rule(s) in {label}.")
        return EXIT_OK

    table = Table(
        title=f"ShadowEnum Analyzer Rules ({label})",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Rule ID", style="cyan")
    table.add_column("Severity", style="bold")
    table.add_column("Action", style="green")
    table.add_column("Category", style="dim")
    table.add_column("Match", style="yellow")
    table.add_column("Title")

    for rule in rules:
        table.add_row(
            rule.rule_id,
            rule.severity.value.upper(),
            rule.action_type.value,
            rule.category.value,
            _format_rule_match(rule),
            rule.title,
        )
    out_console.print(table)
    return EXIT_OK


def _load_scan(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InvalidInput(f"Cannot read scan file {path}: {exc}") from exc
    # A wrong file must not be reported as "no differences".
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise InvalidInput(f"{path} is not a ShadowEnum scan JSON file.")
    return data


def _handle_diff_command(
    args: argparse.Namespace,
    out_console: Console,
    error_console: Console,
) -> int:
    try:
        changes = diff_scans(_load_scan(args.baseline), _load_scan(args.current))
    except InvalidInput as exc:
        error_console.print(str(exc), style="red", markup=False)
        return EXIT_INVALID_INPUT

    text = json.dumps(changes, indent=2) if args.format == "json" else format_diff(changes)
    # markup/highlight off: scanned text must be printed as it is.
    out_console.print(text, markup=False, highlight=False, soft_wrap=True)
    return EXIT_RUNTIME_ERROR if args.fail_on_new and has_new(changes) else EXIT_OK


def main(
    argv: Sequence[str] | None = None,
    console: Console | None = None,
    err_console: Console | None = None,
) -> int:
    """Entry point for the `shadowenum` console script. Returns process exit code."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    normalized = _normalize_argv(raw_argv)

    out_console = console or Console()
    error_console = err_console or Console(stderr=True)

    parser = build_parser()
    if not normalized:
        parser.print_help()
        return EXIT_INVALID_INPUT

    try:
        args = parser.parse_args(normalized)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID_INPUT
        if code == 0:
            return EXIT_OK
        return EXIT_INVALID_INPUT

    if args.command == "rules":
        return _handle_rules_command(args, out_console, error_console)

    if args.command == "diff":
        return _handle_diff_command(args, out_console, error_console)

    if args.command == "watch":
        error_console.print(
            f"[yellow]Subcommand '{args.command}' is wired in CLI and will be implemented in upcoming phases.[/yellow]"
        )
        return EXIT_RUNTIME_ERROR

    try:
        config = _build_scan_config(args, error_console)
        engine = ScanEngine(config=config, console=out_console)
        # Validate inputs and enforce consent/scope BEFORE printing banner or running async loop.
        engine.prepare()
    except InvalidInput as exc:
        error_console.print(f"[bold red]Invalid input:[/bold red] {exc}")
        return EXIT_INVALID_INPUT
    except ScopeError as exc:
        error_console.print(f"[bold red]Authorization / Scope Error:[/bold red] {exc}")
        return EXIT_SCOPE_ERROR

    if not config.silent:
        out_console.print(
            Panel(
                LEGAL_NOTICE,
                title=f"[bold yellow]ShadowEnum Analyzer v{__version__} -- Legal Notice[/bold yellow]",
                border_style="yellow",
            )
        )

    start = time.monotonic()
    try:
        result = asyncio.run(engine.run())
    except KeyboardInterrupt:
        error_console.print("\n[bold red]Interrupted by user.[/bold red]")
        return EXIT_RUNTIME_ERROR
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[bold red]Runtime error:[/bold red] {config.redact_secrets(str(exc))}")
        return EXIT_RUNTIME_ERROR

    elapsed = time.monotonic() - start

    if not config.silent:
        print_summary(result, elapsed, out_console)

    if engine.resolver_unreachable:
        # Printed even with --silent: 0 hosts here does not mean there are none.
        error_console.print(
            f"Error: {result.sources_status['dns_brute'].message}",
            style="bold red",
            markup=False,
            highlight=False,
            soft_wrap=True,
        )

    if config.output_formats:
        write_reports(
            result=result,
            output_dir=config.output_dir,
            formats=config.output_formats,
            console=None if config.silent else out_console,
        )

    return EXIT_RESOLVER_UNREACHABLE if engine.resolver_unreachable else EXIT_OK
