"""Wildcard DNS detection, brute-force noise filtering, and optional --verify."""

from __future__ import annotations

import asyncio
import secrets
import string
from collections.abc import Awaitable, Callable

import dns.asyncresolver

from shadowenum.context import ScanContext
from shadowenum.models import Host, SkippedTarget, SourceStatus
from shadowenum.modules.resolver import build_resolver, resolve_subdomain

_LABEL_ALPHABET = string.ascii_lowercase + string.digits
ResolveFn = Callable[[str, dns.asyncresolver.Resolver, float], Awaitable[Host | None]]


def _random_canary_label(length: int = 12) -> str:
    """Generate a random lowercase alphanumeric label unlikely to exist in DNS."""
    return "".join(secrets.choice(_LABEL_ALPHABET) for _ in range(length))


async def detect_wildcard_ips(
    zone: str,
    resolver: dns.asyncresolver.Resolver,
    timeout: float = 3.0,
    probes: int = 3,
    resolve_fn: ResolveFn = resolve_subdomain,
) -> set[str]:
    """Query `probes` random 12-char labels under `zone` and return the union of resolved IPs.

    If none of the random labels resolve, returns an empty set (no wildcard detected).
    """
    wildcard_ips: set[str] = set()
    clean_zone = zone.strip().lower().rstrip(".")

    for _ in range(probes):
        canary = f"{_random_canary_label(12)}.{clean_zone}"
        result = await resolve_fn(canary, resolver, timeout)
        if result and result.ips:
            wildcard_ips.update(result.ips)

    return wildcard_ips


async def verify_host_with_resolvers(
    subdomain: str,
    resolvers: list[dns.asyncresolver.Resolver],
    timeout: float = 3.0,
    required_matches: int = 2,
    resolve_fn: ResolveFn = resolve_subdomain,
) -> bool:
    """Re-resolve `subdomain` through up to `required_matches` independent resolvers."""
    if not resolvers:
        return True
    target_matches = min(required_matches, len(resolvers))
    matches = 0
    for resolver in resolvers[:target_matches]:
        res = await resolve_fn(subdomain, resolver, timeout)
        if res is not None and (res.ips or res.cnames):
            matches += 1
    return matches >= target_matches


async def run(
    ctx: ScanContext,
    resolve_fn: ResolveFn = resolve_subdomain,
) -> None:
    """Detect wildcard zones, filter wildcard brute-force false positives, and optionally verify."""
    if ctx.resolver_unreachable:
        # Canaries would only time out, and --verify would drop every host.
        ctx.sources_status["wildcard"] = SourceStatus("skipped", "Resolver unreachable.")
        return

    resolvers_raw = ctx.config.get_resolvers()
    primary_resolver = build_resolver(resolvers_raw[:3], ctx.config.timeout)
    zone = ctx.config.domain

    wildcard_ips = await detect_wildcard_ips(
        zone=zone,
        resolver=primary_resolver,
        timeout=ctx.config.timeout,
        probes=3,
        resolve_fn=resolve_fn,
    )

    dropped_count = 0
    flagged_count = 0

    if wildcard_ips:
        if zone not in ctx.wildcard_zones:
            ctx.wildcard_zones.append(zone)
        ctx.log.info(
            "Wildcard DNS detected for %s -> IPs=%s",
            zone,
            sorted(wildcard_ips),
        )

        to_remove: list[str] = []
        for fqdn, host in ctx.hosts.items():
            if not host.ips:
                continue
            host_ip_set = set(host.ips)
            # Only answers whose IPs are a subset of the wildcard pool are wildcard matches.
            if host_ip_set.issubset(wildcard_ips):
                host.wildcard = True
                if set(host.sources) == {"bruteforce"}:
                    to_remove.append(fqdn)
                else:
                    flagged_count += 1

        for fqdn in to_remove:
            del ctx.hosts[fqdn]
            dropped_count += 1

        if dropped_count:
            ctx.skipped_targets.append(
                SkippedTarget(
                    target=f"*.{zone} ({dropped_count} brute-force match(es))",
                    reason=(
                        "Filtered by wildcard DNS detector "
                        f"(IPs subset of {sorted(wildcard_ips)})."
                    ),
                )
            )

    verified_dropped = 0
    if ctx.config.verify_dns and ctx.hosts:
        verify_resolvers = [
            build_resolver([ns], ctx.config.timeout)
            for ns in resolvers_raw[:2]
        ]
        sem = asyncio.Semaphore(min(50, ctx.config.max_concurrency))

        async def _verify_one(fqdn: str) -> tuple[str, bool]:
            async with sem:
                ok = await verify_host_with_resolvers(
                    fqdn,
                    verify_resolvers,
                    timeout=ctx.config.timeout,
                    required_matches=min(2, len(verify_resolvers)),
                    resolve_fn=resolve_fn,
                )
                return fqdn, ok

        checks = await asyncio.gather(*[_verify_one(fqdn) for fqdn in list(ctx.hosts.keys())])
        for fqdn, ok in checks:
            if not ok:
                del ctx.hosts[fqdn]
                verified_dropped += 1
                ctx.skipped_targets.append(
                    SkippedTarget(
                        target=fqdn,
                        reason="Failed --verify cross-resolver confirmation.",
                    )
                )

    summary_parts: list[str] = []
    if wildcard_ips:
        summary_parts.append(
            f"wildcard active on {zone} ({len(wildcard_ips)} IP(s)); "
            f"dropped {dropped_count}, flagged {flagged_count}"
        )
    else:
        summary_parts.append(f"no wildcard detected on {zone}")
    if ctx.config.verify_dns:
        summary_parts.append(f"verify dropped {verified_dropped}")

    ctx.sources_status["wildcard"] = SourceStatus("ok", "; ".join(summary_parts))
