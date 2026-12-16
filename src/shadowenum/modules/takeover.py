"""Read-only dangling DNS / subdomain takeover detection.

This module only DETECTS. It never registers, claims, or modifies anything, and it
only sets `host.takeover` (the analyzer builds the Finding).

Safety guarantees:
- CNAME following is passive DNS and needs no consent.
- HTTP probes require `--confirm-authorized` and `--scope FILE`, and the host name
  must be inside a scope domain.
- Only `GET /`, no redirects, 5 second timeout, at most 64 KB of body read.
- Response bodies are never copied into evidence.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import socket
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import aiohttp
import dns.asyncresolver
import dns.exception
import dns.resolver
import yaml

from shadowenum import __version__
from shadowenum.context import ScanContext
from shadowenum.models import (
    Host,
    SkippedTarget,
    SourceStatus,
    TakeoverResult,
    sanitize_banner,
)
from shadowenum.modules.resolver import build_resolver
from shadowenum.retry import RateLimiter, RetryableHTTPError, with_retry
from shadowenum.scope import ScopeError, enforce_scope_and_consent

MAX_CNAME_HOPS = 10
MAX_BODY_BYTES = 64 * 1024
HTTP_TIMEOUT_SECONDS = 5.0
MAX_DNS_CONCURRENCY = 50
MAX_HTTP_CONCURRENCY = 10
HTTP_REQUESTS_PER_SECOND = 10.0
MAX_EVIDENCE = 500
USER_AGENT = f"ShadowEnum-takeover-check/{__version__} (authorized read-only check)"

_LAB_SUFFIX = ".lab.test"
_KINDS = frozenset({"vulnerable", "edge_case"})
_STATUS_ONLY_RE = re.compile(r"HTTP_STATUS=(\d{3})")
_RETRY_STATUSES = frozenset({429, 502, 503, 504})
# Without a fingerprint match, these statuses say nothing about the resource.
_INCONCLUSIVE_STATUSES = frozenset({401, 403, 407, 408, 429, 451})
_ENTRY_KEYS = frozenset(
    {
        "id",
        "service",
        "cname_suffixes",
        "match",
        "http_status",
        "nxdomain",
        "kind",
        "source_url",
        "lab_only",
        "literal_match",
    }
)


class FingerprintError(ValueError):
    """Raised when the takeover fingerprint file is invalid."""


@dataclass(frozen=True)
class Fingerprint:
    """One provider fingerprint."""

    id: str
    service: str
    cname_suffixes: tuple[str, ...]
    match: str
    http_status: int | None
    nxdomain: bool
    kind: str
    source_url: str
    lab_only: bool
    literal_match: bool = True

    def matches_name(self, name: str) -> bool:
        """Suffix match on a label boundary."""
        return any(name == s or name.endswith("." + s) for s in self.cname_suffixes)

    def matches_response(self, status: int, body: str) -> bool:
        """Return True if an HTTP response carries this fingerprint."""
        if not self.match:
            return False
        status_only = _STATUS_ONLY_RE.fullmatch(self.match)
        if status_only:
            return status == int(status_only.group(1))
        if self.http_status is not None and status != self.http_status:
            return False
        return self.match in body


# ── Fingerprint loading ──────────────────────────────────────────────────────


def parse_fingerprints(text: str) -> list[Fingerprint]:
    """Parse and validate fingerprint YAML."""
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise FingerprintError(f"Takeover fingerprints are not valid YAML: {exc}") from exc
    if not isinstance(raw, list) or not raw:
        raise FingerprintError("Takeover fingerprints must be a non-empty list.")

    entries: list[Fingerprint] = []
    seen: set[str] = set()
    for index, item in enumerate(raw, start=1):
        where = f"fingerprint #{index}"
        if not isinstance(item, dict):
            raise FingerprintError(f"{where} must be a mapping.")
        unknown = set(item) - _ENTRY_KEYS
        if unknown:
            raise FingerprintError(f"{where} has unknown field(s): {sorted(map(str, unknown))}.")
        for key in ("id", "service", "source_url"):
            if not isinstance(item.get(key), str) or not item[key].strip():
                raise FingerprintError(f"{where} needs a non-empty string '{key}'.")
        ident = item["id"]
        where = f"fingerprint '{ident}'"
        if ident in seen:
            raise FingerprintError(f"Duplicate fingerprint id '{ident}'.")
        seen.add(ident)

        suffixes = item.get("cname_suffixes")
        if not isinstance(suffixes, list) or not suffixes:
            raise FingerprintError(f"{where} has an empty 'cname_suffixes' list.")
        if not all(isinstance(s, str) and s.strip(" .") for s in suffixes):
            raise FingerprintError(f"{where} has an empty CNAME suffix.")

        kind = item.get("kind")
        if kind not in _KINDS:
            raise FingerprintError(f"{where} has invalid kind '{kind}'.")
        match = item.get("match")
        if match is not None and not isinstance(match, str):
            raise FingerprintError(f"{where}: 'match' must be a string.")
        for key in ("nxdomain", "lab_only", "literal_match"):
            if key in item and not isinstance(item[key], bool):
                raise FingerprintError(f"{where}: '{key}' must be true or false.")
        status = item.get("http_status")
        if status is not None and not (type(status) is int and 100 <= status <= 599):
            raise FingerprintError(f"{where}: 'http_status' must be an HTTP status code.")
        nxdomain = item.get("nxdomain", False)
        if kind == "vulnerable" and not match and not nxdomain:
            raise FingerprintError(f"{where} is vulnerable but has neither 'match' nor 'nxdomain'.")

        entries.append(
            Fingerprint(
                id=ident,
                service=item["service"],
                cname_suffixes=tuple(s.strip().lower().strip(".") for s in suffixes),
                match=match or "",
                http_status=status,
                nxdomain=nxdomain,
                kind=kind,
                source_url=item["source_url"],
                lab_only=item.get("lab_only", False),
                literal_match=item.get("literal_match", True),
            )
        )
    return entries


def load_fingerprints(path: str | Path | None = None) -> list[Fingerprint]:
    """Load the packaged fingerprints, or `path` if given."""
    try:
        if path is None:
            resource = (
                resources.files("shadowenum.data")
                .joinpath("rules")
                .joinpath("takeover_fingerprints.yaml")
            )
            text = resource.read_text(encoding="utf-8")
        else:
            text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise FingerprintError(f"Cannot read takeover fingerprints: {exc}") from exc
    return parse_fingerprints(text)


def matching_fingerprints(
    hostname: str, chain: list[str], fingerprints: list[Fingerprint]
) -> list[Fingerprint]:
    """Return fingerprints whose suffix matches any CNAME target in `chain`."""
    in_lab = hostname.endswith(_LAB_SUFFIX)
    return [
        fp
        for fp in fingerprints
        if (in_lab or not fp.lab_only) and any(fp.matches_name(name) for name in chain)
    ]


# ── DNS ──────────────────────────────────────────────────────────────────────


class ChainError(Exception):
    """The CNAME chain could not be followed to a conclusion."""


async def follow_cname_chain(name: str, resolver: dns.asyncresolver.Resolver) -> list[str]:
    """Return the CNAME targets of `name`, one hop at a time (empty if no CNAME)."""
    chain: list[str] = []
    seen = {name}
    current = name
    while True:
        try:
            answer = await resolver.resolve(current, "CNAME")
        except dns.resolver.NoAnswer:
            return chain
        except dns.resolver.NXDOMAIN as exc:
            if chain:
                return chain  # the last target does not exist; the A query confirms it
            raise ChainError("Name no longer exists in DNS.") from exc
        except (dns.exception.DNSException, OSError, TimeoutError) as exc:
            raise ChainError(f"CNAME lookup failed ({type(exc).__name__}).") from exc

        target = next(iter(answer)).target.to_text().rstrip(".").lower()
        if target in seen:
            raise ChainError("CNAME loop detected.")
        chain.append(target)
        if len(chain) > MAX_CNAME_HOPS:
            raise ChainError(f"CNAME chain is longer than {MAX_CNAME_HOPS} hops.")
        seen.add(target)
        current = target


async def target_state(name: str, resolver: dns.asyncresolver.Resolver) -> str:
    """Return 'resolves' or 'nxdomain' for the A record of `name`."""
    try:
        await resolver.resolve(name, "A")
    except dns.resolver.NXDOMAIN:
        return "nxdomain"
    except dns.resolver.NoAnswer as exc:
        raise ChainError("CNAME target exists but has no A record.") from exc
    except (dns.exception.DNSException, OSError, asyncio.TimeoutError) as exc:
        raise ChainError(f"A lookup failed ({type(exc).__name__}).") from exc
    return "resolves"


class DnspythonResolver(aiohttp.abc.AbstractResolver):
    """Make aiohttp resolve names through the configured resolvers (needed for the lab).

    aiohttp still sends the real hostname in the Host header and TLS SNI.
    """

    def __init__(self, resolver: dns.asyncresolver.Resolver) -> None:
        self._resolver = resolver

    async def resolve(self, host: str, port: int = 0, family: int = socket.AF_INET) -> list:
        try:
            answer = await self._resolver.resolve(host, "A")
        except dns.exception.DNSException as exc:
            raise OSError(f"DNS lookup failed for {host}") from exc
        return [
            {
                "hostname": host,
                "host": rdata.address,
                "port": port,
                "family": socket.AF_INET,
                "proto": 0,
                "flags": socket.AI_NUMERICHOST,
            }
            for rdata in answer
        ]

    async def close(self) -> None:
        return None


# ── HTTP ─────────────────────────────────────────────────────────────────────


def _open_session(resolver: dns.asyncresolver.Resolver) -> aiohttp.ClientSession:
    connector = aiohttp.TCPConnector(
        resolver=DnspythonResolver(resolver),
        family=socket.AF_INET,
        force_close=True,
    )
    return aiohttp.ClientSession(
        connector=connector,
        cookie_jar=aiohttp.DummyCookieJar(),
        headers={"User-Agent": USER_AGENT},
        timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS),
    )


def _probe_url(scheme: str, hostname: str) -> str:
    return f"{scheme}://{hostname}/"


async def _read_capped(content: aiohttp.StreamReader) -> bytes:
    """Read at most MAX_BODY_BYTES (one `read()` may return only the first chunk)."""
    chunks: list[bytes] = []
    remaining = MAX_BODY_BYTES
    while remaining > 0:
        chunk = await content.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


async def _get_once(
    session: aiohttp.ClientSession,
    url: str,
    candidates: list[Fingerprint],
    limiter: RateLimiter,
    responses: dict[str, tuple[int, str]],
) -> None:
    await limiter.acquire()
    kwargs: dict = {"allow_redirects": False}
    if url.startswith("https://"):
        # Unclaimed services often serve a mismatching certificate. Certificate
        # checks are off because nothing sensitive is sent: a bare GET / only.
        kwargs["ssl"] = False
    async with session.get(url, **kwargs) as resp:
        body = (await _read_capped(resp.content)).decode("utf-8", errors="replace")
        responses[url] = (resp.status, body)
        matched = any(fp.matches_response(resp.status, body) for fp in candidates)
        if resp.status in _RETRY_STATUSES and not matched:
            raise RetryableHTTPError(resp.status)


async def probe_host(
    session: aiohttp.ClientSession,
    hostname: str,
    candidates: list[Fingerprint],
    limiter: RateLimiter,
) -> tuple[Fingerprint | None, str, int | None, list[int]]:
    """GET http:// then https://.

    Returns `(matched_fingerprint, scheme, status, statuses_seen)`. A vulnerable
    match wins over an edge-case match.
    """
    responses: dict[str, tuple[int, str]] = {}
    edge: tuple[Fingerprint, str, int] | None = None
    statuses: list[int] = []
    for scheme in ("http", "https"):
        url = _probe_url(scheme, hostname)
        # A failure means this scheme had no usable answer (for example port 443 closed).
        with contextlib.suppress(
            RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError, OSError
        ):
            await with_retry(
                lambda url=url: _get_once(session, url, candidates, limiter, responses),
                attempts=2,
                retry_on=(
                    RetryableHTTPError,
                    asyncio.TimeoutError,
                    aiohttp.ServerDisconnectedError,
                ),
            )
        if url not in responses:
            continue
        status, body = responses[url]
        statuses.append(status)
        matches = [fp for fp in candidates if fp.matches_response(status, body)]
        for fp in matches:
            if fp.kind == "vulnerable":
                return fp, scheme, status, statuses
        if matches and edge is None:
            edge = (matches[0], scheme, status)
    if edge:
        return (*edge, statuses)
    return None, "", None, statuses


def _is_conclusive(status: int) -> bool:
    return status < 500 and not 300 <= status < 400 and status not in _INCONCLUSIVE_STATUSES


# ── Per-host logic ───────────────────────────────────────────────────────────


def _result(status: str, evidence: str, service: str = "") -> TakeoverResult:
    return TakeoverResult(
        status=status,
        service=service[:120],
        evidence=sanitize_banner(evidence, max_length=MAX_EVIDENCE),
    )


async def check_host(
    ctx: ScanContext,
    host: Host,
    fingerprints: list[Fingerprint],
    resolver: dns.asyncresolver.Resolver,
    session: aiohttp.ClientSession | None,
    dns_sem: asyncio.Semaphore,
    http_sem: asyncio.Semaphore,
    limiter: RateLimiter,
) -> TakeoverResult:
    """Classify one host. `session` is None when HTTP probes are disabled."""
    name = host.subdomain
    try:
        async with dns_sem:
            chain = await follow_cname_chain(name, resolver)
            if not chain:
                return _result("not_vulnerable", "Direct A record, no CNAME")
            state = await target_state(chain[-1], resolver)
    except ChainError as exc:
        return _result("unknown", str(exc))

    chain_text = "CNAME chain: " + " -> ".join(chain)
    matches = matching_fingerprints(name, chain, fingerprints)

    if state == "nxdomain":
        providers = [fp for fp in matches if fp.nxdomain]
        for fp in providers:
            if fp.kind == "vulnerable":
                return _result(
                    "potential",
                    f"Target is NXDOMAIN and matches the {fp.service} fingerprint. {chain_text}",
                    fp.service,
                )
        if providers:
            return _result(
                "unknown",
                f"Target is NXDOMAIN and matches edge-case fingerprint for "
                f"{providers[0].service}; verify manually. {chain_text}",
                providers[0].service,
            )
        return _result("potential", f"Dangling CNAME: target is NXDOMAIN. {chain_text}")

    candidates = [fp for fp in matches if fp.match and not fp.nxdomain]
    if not candidates:
        return _result("not_vulnerable", f"Target resolves; no provider body fingerprint. {chain_text}")

    services = ", ".join(fp.service for fp in candidates)
    if session is None:
        return _result(
            "unknown",
            "HTTP fingerprint probe not run (needs --takeover-http, --confirm-authorized, "
            f"--scope). Provider: {services}. {chain_text}",
        )
    if ctx.scope is None or not ctx.scope.domain_in_scope(name):
        ctx.skipped_targets.append(
            SkippedTarget(target=name, reason="Takeover HTTP probe: outside authorized scope.")
        )
        return _result("unknown", f"HTTP probe not run: outside authorized scope. {chain_text}")

    async with http_sem:
        fp, scheme, status, statuses = await probe_host(session, name, candidates, limiter)

    if fp is not None:
        detail = f'GET {scheme}:// returned HTTP {status}, fingerprint "{fp.match[:150]}"'
        if fp.kind == "vulnerable":
            return _result("potential", f"{detail}. {chain_text}", fp.service)
        return _result(
            "unknown",
            f"Response matches edge-case fingerprint for {fp.service}; verify manually. "
            f"{detail}. {chain_text}",
            fp.service,
        )

    seen = ", ".join(str(s) for s in statuses) or "none"
    if not any(_is_conclusive(s) for s in statuses):
        return _result(
            "unknown",
            f"No conclusive HTTP answer (statuses: {seen}) for {services}. {chain_text}",
        )
    if not all(c.literal_match for c in candidates):
        return _result(
            "unknown",
            f"No literal match, but the upstream {services} fingerprint looks like a pattern; "
            f"verify manually (HTTP {seen}). {chain_text}",
        )
    return _result("not_vulnerable", f"No {services} fingerprint in response (HTTP {seen}). {chain_text}")


async def run(ctx: ScanContext) -> None:
    """Pipeline stage: set `host.takeover` on every non-wildcard host."""
    config = ctx.config
    if not (config.use_takeover or config.use_takeover_http):
        ctx.sources_status["takeover"] = SourceStatus("skipped", "Takeover check not enabled.")
        return

    # Defense in depth: check consent and scope before any HTTP probe can be sent.
    http_enabled = config.use_takeover_http
    gate_error = ""
    if http_enabled:
        try:
            enforce_scope_and_consent(
                target_domain=config.domain,
                requires_active=True,
                confirm_authorized=config.confirm_authorized,
                scope=ctx.scope,
            )
        except ScopeError as exc:
            http_enabled = False
            gate_error = str(exc)

    try:
        fingerprints = load_fingerprints()
    except FingerprintError as exc:
        ctx.sources_status["takeover"] = SourceStatus("failed", str(exc))
        return

    resolver = build_resolver(config.get_resolvers(), config.timeout)
    dns_sem = asyncio.Semaphore(max(1, min(MAX_DNS_CONCURRENCY, config.max_concurrency)))
    http_sem = asyncio.Semaphore(max(1, min(MAX_HTTP_CONCURRENCY, config.max_concurrency)))
    limiter = RateLimiter(rate_per_second=HTTP_REQUESTS_PER_SECOND, burst=5)

    hosts = [h for _, h in sorted(ctx.hosts.items()) if not h.wildcard]
    wildcard_count = len(ctx.hosts) - len(hosts)

    async def _check(host: Host, session: aiohttp.ClientSession | None) -> None:
        try:
            host.takeover = await check_host(
                ctx, host, fingerprints, resolver, session, dns_sem, http_sem, limiter
            )
        except Exception as exc:  # noqa: BLE001 - one host must never crash the scan
            ctx.log.warning("Takeover check failed for %s: %s", host.subdomain, type(exc).__name__)
            host.takeover = _result("unknown", f"Check failed ({type(exc).__name__}).")

    session = _open_session(resolver) if http_enabled else None
    try:
        await asyncio.gather(*[_check(h, session) for h in hosts])
    finally:
        if session is not None:
            await session.close()

    counts = {"potential": 0, "unknown": 0, "not_vulnerable": 0}
    for host in hosts:
        if host.takeover is not None:
            counts[host.takeover.status] += 1
    message = (
        f"Checked {len(hosts)} hosts: {counts['potential']} potential, "
        f"{counts['unknown']} unknown, {counts['not_vulnerable']} not vulnerable; "
        f"HTTP probes: {'on' if http_enabled else 'off'}."
    )
    if wildcard_count:
        message += f" Skipped {wildcard_count} wildcard host(s)."
    if gate_error:
        ctx.sources_status["takeover"] = SourceStatus("failed", f"{gate_error} {message}")
    else:
        ctx.sources_status["takeover"] = SourceStatus("ok", message)
