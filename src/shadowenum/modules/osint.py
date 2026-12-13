"""Passive OSINT subdomain collection module with retry and per-source status tracking.

Sources: crt.sh, AlienVault OTX, HackerTarget, RapidDNS, plus VirusTotal and
SecurityTrails when API keys are configured via env vars or config.toml.
Target domain names are transmitted to these third-party services when enabled.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable

import aiohttp
import dns.asyncresolver

from shadowenum.context import ScanContext
from shadowenum.models import Host, SourceStatus
from shadowenum.modules.resolver import build_resolver, resolve_subdomain
from shadowenum.retry import RateLimiter, RetryableHTTPError, with_retry

ResolveFn = Callable[[str, dns.asyncresolver.Resolver, float], Awaitable[Host | None]]
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})


def _normalize_candidate(raw_name: str, target_domain: str) -> str | None:
    """Normalize an OSINT hostname and confirm it belongs to `target_domain`."""
    cleaned = raw_name.strip().lower().rstrip(".")
    # Use removeprefix instead of lstrip("*.") so leading dots/asterisks are stripped safely.
    while cleaned.startswith("*."):
        cleaned = cleaned.removeprefix("*.")
    if not cleaned or "*" in cleaned or " " in cleaned:
        return None
    if cleaned == target_domain or cleaned.endswith(f".{target_domain}"):
        return cleaned
    return None


async def _get_text_with_retry(
    session: aiohttp.ClientSession,
    url: str,
    limiter: RateLimiter,
    headers: dict[str, str] | None = None,
    attempts: int = 3,
    retry_base: float = 0.5,
) -> tuple[int, str]:
    """Perform an HTTP GET with rate limiting and exponential backoff on transient failures."""

    async def _do_request() -> tuple[int, str]:
        await limiter.acquire()
        async with session.get(url, headers=headers) as resp:
            body = await resp.text()
            if resp.status in _RETRYABLE_STATUSES:
                raise RetryableHTTPError(resp.status, f"HTTP {resp.status} from {url}")
            return resp.status, body

    return await with_retry(
        _do_request,
        attempts=attempts,
        base=retry_base,
        retry_on=(RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError),
    )


async def _get_json_with_retry(
    session: aiohttp.ClientSession,
    url: str,
    limiter: RateLimiter,
    headers: dict[str, str] | None = None,
    attempts: int = 3,
    retry_base: float = 0.5,
) -> tuple[int, object]:
    """Perform an HTTP GET expecting JSON with rate limiting and retry on 429/5xx."""

    async def _do_request() -> tuple[int, object]:
        await limiter.acquire()
        async with session.get(url, headers=headers) as resp:
            if resp.status in _RETRYABLE_STATUSES:
                raise RetryableHTTPError(resp.status, f"HTTP {resp.status} from {url}")
            if resp.status != 200:
                return resp.status, None
            data = await resp.json(content_type=None)
            return resp.status, data

    return await with_retry(
        _do_request,
        attempts=attempts,
        base=retry_base,
        retry_on=(RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError),
    )


async def _fetch_crtsh(
    session: aiohttp.ClientSession, domain: str, limiter: RateLimiter, retry_base: float
) -> set[str]:
    # VERIFY: crt.sh JSON array items expose `name_value` (newline-separated SANs).
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    status, data = await _get_json_with_retry(session, url, limiter, retry_base=retry_base)
    if status != 200 or not isinstance(data, list):
        raise RuntimeError(f"crt.sh returned HTTP {status}")

    found: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for line in str(entry.get("name_value", "")).splitlines():
            candidate = _normalize_candidate(line, domain)
            if candidate:
                found.add(candidate)
    return found


async def _fetch_alienvault(
    session: aiohttp.ClientSession, domain: str, limiter: RateLimiter, retry_base: float
) -> set[str]:
    # VERIFY: AlienVault OTX passive_dns endpoint returns `passive_dns[].hostname`.
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    status, data = await _get_json_with_retry(session, url, limiter, retry_base=retry_base)
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"AlienVault OTX returned HTTP {status}")

    found: set[str] = set()
    for record in data.get("passive_dns", []):
        if not isinstance(record, dict):
            continue
        candidate = _normalize_candidate(str(record.get("hostname", "")), domain)
        if candidate:
            found.add(candidate)
    return found


async def _fetch_hackertarget(
    session: aiohttp.ClientSession, domain: str, limiter: RateLimiter, retry_base: float
) -> set[str]:
    # VERIFY: HackerTarget hostsearch returns CSV lines `hostname,ip`.
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    status, text = await _get_text_with_retry(session, url, limiter, retry_base=retry_base)
    if status != 200:
        raise RuntimeError(f"HackerTarget returned HTTP {status}")
    if "error" in text.lower() or "api count" in text.lower():
        raise RuntimeError("HackerTarget returned rate-limit or error message.")

    found: set[str] = set()
    for line in text.splitlines():
        parts = line.split(",")
        if parts:
            candidate = _normalize_candidate(parts[0], domain)
            if candidate:
                found.add(candidate)
    return found


async def _fetch_rapiddns(
    session: aiohttp.ClientSession, domain: str, limiter: RateLimiter, retry_base: float
) -> set[str]:
    # VERIFY: RapidDNS renders subdomains inside HTML `<td>` cells (markup may change).
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    status, text = await _get_text_with_retry(session, url, limiter, retry_base=retry_base)
    if status != 200:
        raise RuntimeError(f"RapidDNS returned HTTP {status}")

    pattern = re.compile(
        r"<td[^>]*>\s*([a-zA-Z0-9._-]+\." + re.escape(domain) + r")\s*</td>",
        re.IGNORECASE,
    )
    found: set[str] = set()
    for match in pattern.finditer(text):
        candidate = _normalize_candidate(match.group(1), domain)
        if candidate:
            found.add(candidate)
    return found


async def _fetch_virustotal(
    session: aiohttp.ClientSession,
    domain: str,
    api_key: str,
    limiter: RateLimiter,
    retry_base: float,
) -> set[str]:
    # VERIFY: VirusTotal v3 `/domains/{domain}/subdomains` returns `data[].id`.
    url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains"
    headers = {"x-apikey": api_key}
    status, data = await _get_json_with_retry(
        session, url, limiter, headers=headers, retry_base=retry_base
    )
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"VirusTotal returned HTTP {status}")

    found: set[str] = set()
    for item in data.get("data", []):
        if not isinstance(item, dict):
            continue
        candidate = _normalize_candidate(str(item.get("id", "")), domain)
        if candidate:
            found.add(candidate)
    return found


async def _fetch_securitytrails(
    session: aiohttp.ClientSession,
    domain: str,
    api_key: str,
    limiter: RateLimiter,
    retry_base: float,
) -> set[str]:
    # VERIFY: SecurityTrails v1 `/domain/{domain}/subdomains` returns `subdomains[]` labels.
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    headers = {"APIKEY": api_key}
    status, data = await _get_json_with_retry(
        session, url, limiter, headers=headers, retry_base=retry_base
    )
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"SecurityTrails returned HTTP {status}")

    found: set[str] = set()
    for label in data.get("subdomains", []):
        candidate = _normalize_candidate(f"{label}.{domain}", domain)
        if candidate:
            found.add(candidate)
    return found


async def run(
    ctx: ScanContext,
    session: aiohttp.ClientSession | None = None,
    resolve_fn: ResolveFn = resolve_subdomain,
    retry_base: float = 0.5,
) -> None:
    """Collect passive OSINT subdomains, resolve them via DNS, and record per-source status."""
    if ctx.config.offline or not ctx.config.use_osint:
        reason = "Offline mode enabled (--no-osint)." if ctx.config.offline else "OSINT not enabled."
        ctx.sources_status["osint"] = SourceStatus("skipped", reason)
        return

    domain = ctx.config.domain
    owns_session = session is None
    if session is None:
        session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=30),
            headers={"User-Agent": "ShadowEnum/1.0 (Defensive Security Research)"},
        )

    candidates: dict[str, set[str]] = {}

    async def _run_source(
        name: str,
        coro: Awaitable[set[str]],
    ) -> None:
        try:
            names = await coro
        except Exception as exc:  # noqa: BLE001 - isolate individual OSINT source failures
            safe_msg = ctx.config.redact_secrets(str(exc))
            ctx.log.warning("OSINT source %s failed: %s", name, safe_msg)
            ctx.sources_status[f"osint:{name}"] = SourceStatus("failed", safe_msg)
            return

        ctx.sources_status[f"osint:{name}"] = SourceStatus(
            "ok", f"Collected {len(names)} candidate(s)."
        )
        for fqdn in names:
            candidates.setdefault(fqdn, set()).add(name)

    try:
        tasks: list[Awaitable[None]] = [
            _run_source("crt.sh", _fetch_crtsh(session, domain, RateLimiter(2.0, 2), retry_base)),
            _run_source(
                "alienvault",
                _fetch_alienvault(session, domain, RateLimiter(2.0, 2), retry_base),
            ),
            _run_source(
                "hackertarget",
                _fetch_hackertarget(session, domain, RateLimiter(1.0, 1), retry_base),
            ),
            _run_source(
                "rapiddns",
                _fetch_rapiddns(session, domain, RateLimiter(1.0, 1), retry_base),
            ),
        ]

        if ctx.config.vt_key:
            tasks.append(
                _run_source(
                    "virustotal",
                    _fetch_virustotal(
                        session, domain, ctx.config.vt_key, RateLimiter(1.0, 1), retry_base
                    ),
                )
            )
        else:
            ctx.sources_status["osint:virustotal"] = SourceStatus(
                "skipped", "VT_API_KEY not configured."
            )

        if ctx.config.st_key:
            tasks.append(
                _run_source(
                    "securitytrails",
                    _fetch_securitytrails(
                        session, domain, ctx.config.st_key, RateLimiter(1.0, 1), retry_base
                    ),
                )
            )
        else:
            ctx.sources_status["osint:securitytrails"] = SourceStatus(
                "skipped", "ST_API_KEY not configured."
            )

        await asyncio.gather(*tasks)
    finally:
        if owns_session:
            await session.close()

    # Resolve all OSINT candidates via DNS before adding them to ctx.hosts.
    if not candidates:
        ctx.sources_status["osint"] = SourceStatus("ok", "No OSINT candidates discovered.")
        return

    resolver = build_resolver(ctx.config.get_resolvers()[:3], ctx.config.timeout)
    sem = asyncio.Semaphore(min(50, ctx.config.max_concurrency))
    resolved_count = 0

    async def _resolve_candidate(fqdn: str, srcs: set[str]) -> None:
        nonlocal resolved_count
        async with sem:
            host = await resolve_fn(fqdn, resolver, ctx.config.timeout)
        if host is not None:
            ctx.merge_host(
                subdomain=host.subdomain,
                ips=host.ips,
                cnames=host.cnames,
                sources=srcs,
            )
            resolved_count += 1

    await asyncio.gather(*[_resolve_candidate(fqdn, srcs) for fqdn, srcs in candidates.items()])
    ctx.sources_status["osint"] = SourceStatus(
        "ok",
        f"Discovered {len(candidates)} candidate(s); resolved {resolved_count} live host(s).",
    )
