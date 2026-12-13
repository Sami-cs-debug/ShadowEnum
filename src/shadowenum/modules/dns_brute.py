"""Async DNS brute-force module using rotating resolver pools and semaphore concurrency."""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import Awaitable, Callable
from importlib import resources
from pathlib import Path

import dns.asyncresolver
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

from shadowenum.context import ScanContext
from shadowenum.models import Host, SourceStatus
from shadowenum.modules.resolver import build_resolver, resolve_subdomain
from shadowenum.validation import InvalidInput

ResolveFn = Callable[[str, dns.asyncresolver.Resolver, float], Awaitable[Host | None]]


def load_wordlist(wordlist_path: str | None) -> list[str]:
    """Load subdomain wordlist from disk or the packaged default via importlib.resources."""
    if wordlist_path is not None:
        path = Path(wordlist_path)
        if not path.is_file():
            raise InvalidInput(f"Wordlist file not found: {path}")
        raw_text = path.read_text(encoding="utf-8")
    else:
        bundled = (
            resources.files("shadowenum.data")
            .joinpath("wordlists")
            .joinpath("subdomains.txt")
        )
        raw_text = bundled.read_text(encoding="utf-8")

    words: list[str] = []
    seen: set[str] = set()
    for raw_line in raw_text.splitlines():
        word = raw_line.split("#", 1)[0].strip().lower().strip(".")
        if not word or word in seen:
            continue
        seen.add(word)
        words.append(word)
    return words


def _build_resolver_pool(nameservers: list[str], timeout: float) -> list[dns.asyncresolver.Resolver]:
    """Create rotating resolvers in chunks of 3 for redundancy (preserving original design)."""
    pool: list[dns.asyncresolver.Resolver] = []
    chunk_size = 3
    for idx in range(0, len(nameservers), chunk_size):
        chunk = nameservers[idx : idx + chunk_size]
        pool.append(build_resolver(chunk, timeout))
    return pool


async def run(
    ctx: ScanContext,
    console: Console | None = None,
    resolve_fn: ResolveFn = resolve_subdomain,
) -> None:
    """Brute-force subdomains from the configured wordlist and merge hits into `ctx.hosts`."""
    if not ctx.config.use_bruteforce:
        ctx.sources_status["dns_brute"] = SourceStatus("skipped", "Disabled by preset or --no-brute.")
        return

    words = load_wordlist(ctx.config.wordlist)
    if not words:
        ctx.sources_status["dns_brute"] = SourceStatus("skipped", "Wordlist is empty.")
        return

    nameservers = ctx.config.get_resolvers()
    resolver_pool = _build_resolver_pool(nameservers, ctx.config.timeout)
    resolver_cycle = itertools.cycle(resolver_pool)

    semaphore = asyncio.Semaphore(ctx.config.max_concurrency)
    domain = ctx.config.domain
    found_count = 0

    show_progress = console is not None and not ctx.config.silent

    async def _check_word(word: str, progress: Progress | None, task_id: int | None) -> None:
        nonlocal found_count
        subdomain = f"{word}.{domain}"
        resolver = next(resolver_cycle)

        try:
            async with semaphore:
                host = await resolve_fn(subdomain, resolver, ctx.config.timeout)
            if host is not None:
                ctx.merge_host(
                    subdomain=host.subdomain,
                    ips=host.ips,
                    cnames=host.cnames,
                    sources={"bruteforce"},
                )
                found_count += 1
        finally:
            # Always advance progress per candidate word (fixes original indentation bug).
            if progress is not None and task_id is not None:
                progress.advance(task_id)

    if show_progress and console is not None:
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[dim]{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task_id = progress.add_task(f"DNS brute force ({domain})", total=len(words))
            await asyncio.gather(*[_check_word(w, progress, task_id) for w in words])
    else:
        await asyncio.gather(*[_check_word(w, None, None) for w in words])

    ctx.log.info("DNS brute force tried %d words, resolved %d hosts", len(words), found_count)
    ctx.sources_status["dns_brute"] = SourceStatus(
        "ok",
        f"Tried {len(words)} words across {len(nameservers)} resolver(s); resolved {found_count} host(s).",
    )
