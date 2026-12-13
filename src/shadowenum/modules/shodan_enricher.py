"""Shodan Host API and Shodan InternetDB passive enrichment module.

Notes:
- Shodan Host API requires `SHODAN_API_KEY` (env var or config.toml).
- Shodan InternetDB (`https://internetdb.shodan.io/{ip}`) is keyless and free
  for NON-COMMERCIAL use only.
- Private and loopback IPs are skipped automatically because public Shodan
  databases do not index local/private ranges.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re

import aiohttp

from shadowenum.context import ScanContext
from shadowenum.models import CveRef, Service, SourceStatus, sanitize_banner
from shadowenum.retry import RateLimiter, RetryableHTTPError, with_retry

_SHODAN_BASE = "https://api.shodan.io"
_INTERNETDB_BASE = "https://internetdb.shodan.io"
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504})
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _is_public_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(addr.is_global and not addr.is_private and not addr.is_loopback)


def _collect_public_ip_map(ctx: ScanContext) -> dict[str, list[str]]:
    """Map each unique globally routable IP to the list of host FQDNs resolving to it."""
    ip_map: dict[str, list[str]] = {}
    for fqdn, host in ctx.hosts.items():
        for ip_str in host.ips:
            if _is_public_ip(ip_str):
                ip_map.setdefault(ip_str, []).append(fqdn)
    return ip_map


def _apply_shodan_host_data(ctx: ScanContext, fqdns: list[str], data: dict[str, object]) -> None:
    """Merge Shodan Host API fields into every host sharing this IP without overwriting others."""
    # VERIFY: Shodan `/shodan/host/{ip}` response keys (`ports`, `org`, `country_name`, `vulns`, `data`).
    org = str(data.get("org", "")).strip() or None
    country = str(data.get("country_name", "")).strip() or None

    raw_vulns = data.get("vulns", {})
    cve_ids: list[str] = []
    if isinstance(raw_vulns, (dict, list)):
        cve_ids = [str(k).upper() for k in raw_vulns]

    services: list[Service] = []
    seen_ports: set[tuple[int, str]] = set()
    raw_services = data.get("data", [])
    if isinstance(raw_services, list):
        for idx, item in enumerate(raw_services):
            if not isinstance(item, dict):
                continue
            port = item.get("port")
            if not isinstance(port, int) or port < 1 or port > 65535:
                continue
            proto = str(item.get("transport", "tcp")).lower()
            if proto not in ("tcp", "udp"):
                proto = "tcp"
            seen_ports.add((port, proto))

            # Keep up to 3 banners per IP (sanitized and capped at 200 chars).
            raw_banner = str(item.get("data", "")) if idx < 3 else ""
            raw_cpes = item.get("cpe23") or item.get("cpe") or []
            cpe_list = [str(c) for c in raw_cpes] if isinstance(raw_cpes, list) else []

            services.append(
                Service(
                    port=port,
                    proto=proto,
                    name=str(item.get("_shodan", {}).get("module", ""))
                    if isinstance(item.get("_shodan"), dict)
                    else "",
                    product=str(item.get("product", "")),
                    version=str(item.get("version", "")),
                    cpe=cpe_list,
                    banner=sanitize_banner(raw_banner),
                    source="shodan",
                    state="open",
                    confidence="medium",
                )
            )

    raw_ports = data.get("ports", [])
    if isinstance(raw_ports, list):
        for port in raw_ports:
            if isinstance(port, int) and 1 <= port <= 65535 and (port, "tcp") not in seen_ports:
                services.append(
                    Service(
                        port=port,
                        proto="tcp",
                        source="shodan",
                        state="open",
                        confidence="medium",
                    )
                )

    for fqdn in fqdns:
        host = ctx.hosts.get(fqdn)
        if host is None:
            continue
        if org and not host.org:
            host.org = org
        if country and not host.country:
            host.country = country
        for svc in services:
            host.add_service(svc)
        for cve_id in cve_ids:
            if _CVE_RE.match(cve_id):
                host.add_cve(
                    CveRef(
                        id=cve_id,
                        confidence="medium",
                        source="shodan",
                        matched_cpe="",
                    )
                )


def _apply_internetdb_data(ctx: ScanContext, fqdns: list[str], data: dict[str, object]) -> None:
    """Merge Shodan InternetDB response into every host sharing this IP."""
    # VERIFY: InternetDB `/<ip>` returns `ip`, `ports`, `cpes`, `hostnames`, `tags`, `vulns`.
    raw_ports = data.get("ports", [])
    raw_cpes = data.get("cpes", [])
    raw_vulns = data.get("vulns", [])

    cpes = [str(c) for c in raw_cpes] if isinstance(raw_cpes, list) else []
    first_cpe = cpes[0] if cpes else ""

    for fqdn in fqdns:
        host = ctx.hosts.get(fqdn)
        if host is None:
            continue
        if isinstance(raw_ports, list):
            for port in raw_ports:
                if isinstance(port, int) and 1 <= port <= 65535:
                    host.add_service(
                        Service(
                            port=port,
                            proto="tcp",
                            cpe=list(cpes),
                            source="internetdb",
                            state="open",
                            confidence="medium",
                        )
                    )
        if isinstance(raw_vulns, list):
            for cve_raw in raw_vulns:
                cve_id = str(cve_raw).upper()
                if _CVE_RE.match(cve_id):
                    host.add_cve(
                        CveRef(
                            id=cve_id,
                            confidence="medium",
                            source="internetdb",
                            matched_cpe=first_cpe,
                        )
                    )


async def run(
    ctx: ScanContext,
    session: aiohttp.ClientSession | None = None,
    rate_limit_rps: float = 1.0,
    retry_base: float = 0.5,
) -> None:
    """Enrich resolved public IPs via Shodan Host API and/or keyless InternetDB."""
    if ctx.config.offline:
        ctx.sources_status["shodan"] = SourceStatus("skipped", "Offline mode enabled.")
        ctx.sources_status["internetdb"] = SourceStatus("skipped", "Offline mode enabled.")
        return

    want_shodan = ctx.config.use_shodan and bool(ctx.config.shodan_key)
    want_internetdb = ctx.config.use_internetdb

    if ctx.config.use_shodan and not ctx.config.shodan_key:
        ctx.sources_status["shodan"] = SourceStatus(
            "skipped", "SHODAN_API_KEY not configured (env var or config.toml)."
        )
    elif not ctx.config.use_shodan:
        ctx.sources_status["shodan"] = SourceStatus("skipped", "Shodan Host API not enabled.")

    if not want_internetdb:
        ctx.sources_status["internetdb"] = SourceStatus("skipped", "InternetDB not enabled.")

    if not want_shodan and not want_internetdb:
        return

    ip_map = _collect_public_ip_map(ctx)
    if not ip_map:
        msg = "No globally routable public IPs to enrich (loopback/private IPs are skipped)."
        if want_shodan:
            ctx.sources_status["shodan"] = SourceStatus("skipped", msg)
        if want_internetdb:
            ctx.sources_status["internetdb"] = SourceStatus("skipped", msg)
        return

    owns_session = session is None
    if session is None:
        session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=15),
            headers={"User-Agent": "ShadowEnum/1.0 (Defensive Security Research)"},
        )

    try:
        if want_shodan and ctx.config.shodan_key:
            await _run_shodan_host(
                ctx, session, ip_map, ctx.config.shodan_key, rate_limit_rps, retry_base
            )
        if want_internetdb:
            await _run_internetdb(ctx, session, ip_map, rate_limit_rps, retry_base)
    finally:
        if owns_session:
            await session.close()


async def _run_shodan_host(
    ctx: ScanContext,
    session: aiohttp.ClientSession,
    ip_map: dict[str, list[str]],
    api_key: str,
    rate_limit_rps: float,
    retry_base: float,
) -> None:
    sem = asyncio.Semaphore(5)
    limiter = RateLimiter(rate_per_second=rate_limit_rps, burst=1)
    enriched = 0
    errors: list[str] = []

    async def _fetch_one(ip_str: str, fqdns: list[str]) -> None:
        nonlocal enriched

        async def _req() -> tuple[int, object]:
            await limiter.acquire()
            url = f"{_SHODAN_BASE}/shodan/host/{ip_str}"
            async with session.get(url, params={"key": api_key}) as resp:
                if resp.status in _RETRYABLE_STATUSES:
                    raise RetryableHTTPError(resp.status, f"Shodan HTTP {resp.status} for {ip_str}")
                if resp.status in (401, 403):
                    return resp.status, None
                if resp.status == 404:
                    return 404, None
                if resp.status != 200:
                    raise RuntimeError(f"Shodan HTTP {resp.status} for {ip_str}")
                return 200, await resp.json(content_type=None)

        async with sem:
            try:
                status, data = await with_retry(
                    _req,
                    attempts=3,
                    base=retry_base,
                    retry_on=(RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError),
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(ctx.config.redact_secrets(str(exc)))
                return

            if status in (401, 403):
                errors.append("Invalid or unauthorized Shodan API key.")
                return
            if status == 200 and isinstance(data, dict):
                _apply_shodan_host_data(ctx, fqdns, data)
                enriched += 1

    await asyncio.gather(*[_fetch_one(ip, fqdns) for ip, fqdns in ip_map.items()])

    if errors and enriched == 0:
        ctx.sources_status["shodan"] = SourceStatus("failed", "; ".join(sorted(set(errors))))
    else:
        note = f"Enriched {enriched}/{len(ip_map)} public IP(s)."
        if errors:
            note += f" Warnings: {len(errors)} lookup(s) failed."
        ctx.sources_status["shodan"] = SourceStatus("ok", note)


async def _run_internetdb(
    ctx: ScanContext,
    session: aiohttp.ClientSession,
    ip_map: dict[str, list[str]],
    rate_limit_rps: float,
    retry_base: float,
) -> None:
    sem = asyncio.Semaphore(5)
    limiter = RateLimiter(rate_per_second=max(rate_limit_rps, 2.0), burst=2)
    enriched = 0
    errors: list[str] = []

    async def _fetch_one(ip_str: str, fqdns: list[str]) -> None:
        nonlocal enriched

        async def _req() -> tuple[int, object]:
            await limiter.acquire()
            url = f"{_INTERNETDB_BASE}/{ip_str}"
            async with session.get(url) as resp:
                if resp.status in _RETRYABLE_STATUSES:
                    raise RetryableHTTPError(
                        resp.status, f"InternetDB HTTP {resp.status} for {ip_str}"
                    )
                if resp.status == 404:
                    return 404, None
                if resp.status != 200:
                    raise RuntimeError(f"InternetDB HTTP {resp.status} for {ip_str}")
                return 200, await resp.json(content_type=None)

        async with sem:
            try:
                status, data = await with_retry(
                    _req,
                    attempts=3,
                    base=retry_base,
                    retry_on=(RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError),
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(ctx.config.redact_secrets(str(exc)))
                return

            if status == 200 and isinstance(data, dict):
                _apply_internetdb_data(ctx, fqdns, data)
                enriched += 1

    await asyncio.gather(*[_fetch_one(ip, fqdns) for ip, fqdns in ip_map.items()])

    if errors and enriched == 0:
        ctx.sources_status["internetdb"] = SourceStatus("failed", "; ".join(sorted(set(errors))))
    else:
        note = f"Enriched {enriched}/{len(ip_map)} public IP(s) via InternetDB (non-commercial use only)."
        if errors:
            note += f" Warnings: {len(errors)} lookup(s) failed."
        ctx.sources_status["internetdb"] = SourceStatus("ok", note)
