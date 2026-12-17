"""Async DNS brute-force module using rotating resolver pools and semaphore concurrency."""

from __future__ import annotations

import asyncio
import itertools
from collections import Counter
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
from shadowenum.modules.resolver import (
    ResolveOutcome,
    build_resolver,
    resolve_with_status,
)
from shadowenum.validation import InvalidInput

ResolveFn = Callable[[str, dns.asyncresolver.Resolver, float], Awaitable[Host | None]]

# If this many first queries all fail, the rest of the wordlist is not sent.
FAIL_FAST_QUERIES = 10
_MAX_NAMED_RESOLVERS = 5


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


def _unreachable_message(
    nameservers: list[str], sent: int, skipped: int, reasons: Counter[str]
) -> str:
    """Explain a total resolver failure (kept under the 500 character schema limit)."""
    names = ", ".join(nameservers[:_MAX_NAMED_RESOLVERS])
    if len(nameservers) > _MAX_NAMED_RESOLVERS:
        names += f" (+{len(nameservers) - _MAX_NAMED_RESOLVERS} more)"
    label = "Resolver" if len(nameservers) == 1 else "Resolvers"
    reason = reasons.most_common(1)[0][0]
    message = f"{label} {names} unreachable: all {sent} queries failed ({reason})."
    if skipped:
        message += f" Skipped the remaining {skipped}."
    return f"{message} Check --resolver and that it is running."


async def run(
    ctx: ScanContext,
    console: Console | None = None,
    resolve_fn: ResolveFn | None = None,
) -> None:
    """Brute-force subdomains from the configured wordlist and merge hits into `ctx.hosts`.

    A custom `resolve_fn` returns only `Host | None`, so its results all count as
    normal answers; resolver failures are detected with the default resolver path.
    """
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

    # Fail fast: the first queries run at once, the rest wait until the resolver
    # answers one of them (or until all of them have failed).
    probe_count = min(FAIL_FAST_QUERIES, len(words))
    gate = asyncio.Event()
    probes_done = 0
    sent = 0
    skipped = 0
    answered = False
    reasons: Counter[str] = Counter()

    show_progress = console is not None and not ctx.config.silent

    async def _lookup(subdomain: str, resolver: dns.asyncresolver.Resolver) -> ResolveOutcome:
        if resolve_fn is None:
            return await resolve_with_status(subdomain, resolver, ctx.config.timeout)
        return ResolveOutcome(host=await resolve_fn(subdomain, resolver, ctx.config.timeout))

    async def _check_word(
        index: int, word: str, progress: Progress | None, task_id: int | None
    ) -> None:
        nonlocal found_count, probes_done, sent, skipped, answered
        subdomain = f"{word}.{domain}"
        resolver = next(resolver_cycle)
        is_probe = index < probe_count

        try:
            if not is_probe:
                await gate.wait()
                if not answered:
                    skipped += 1
                    return
            async with semaphore:
                outcome = await _lookup(subdomain, resolver)
            sent += 1
            if outcome.error is not None:
                reasons[outcome.error] += 1
            if outcome.answered:
                answered = True
                gate.set()
            host = outcome.host
            if host is not None:
                ctx.merge_host(
                    subdomain=host.subdomain,
                    ips=host.ips,
                    cnames=host.cnames,
                    sources={"bruteforce"},
                )
                found_count += 1
        finally:
            if is_probe:
                probes_done += 1
                if probes_done == probe_count:
                    gate.set()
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
            await asyncio.gather(
                *[_check_word(i, w, progress, task_id) for i, w in enumerate(words)]
            )
    else:
        await asyncio.gather(*[_check_word(i, w, None, None) for i, w in enumerate(words)])

    failed = sum(reasons.values())
    if sent and failed == sent and not answered:
        ctx.resolver_unreachable = True
        message = _unreachable_message(nameservers, sent, skipped, reasons)
        ctx.log.info("DNS brute force failed: %s", message)
        ctx.sources_status["dns_brute"] = SourceStatus("failed", message)
        return

    ctx.log.info("DNS brute force tried %d words, resolved %d hosts", len(words), found_count)
    message = (
        f"Tried {len(words)} words across {len(nameservers)} resolver(s); "
        f"resolved {found_count} host(s)."
    )
    if failed:
        message += f" {failed} of {sent} queries failed."
    ctx.sources_status["dns_brute"] = SourceStatus("ok", message)
