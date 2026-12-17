"""Async DNS resolver helpers and nameserver host[:port] parsing."""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

from shadowenum.models import Host
from shadowenum.validation import InvalidInput


def parse_nameserver(entry: str) -> tuple[str, int]:
    """Parse a resolver string like `127.0.0.1:5353`, `8.8.8.8`, or `[::1]:5353`.

    Returns `(host_ip, port)` and raises `InvalidInput` if malformed.
    """
    value = entry.strip()
    if not value:
        raise InvalidInput("Resolver entry cannot be empty.")

    host = value
    port = 53

    if value.startswith("["):
        if "]" not in value:
            raise InvalidInput(f"Malformed IPv6 resolver '{entry}'.")
        bracket_end = value.index("]")
        host = value[1:bracket_end]
        rest = value[bracket_end + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise InvalidInput(f"Malformed resolver port in '{entry}'.")
            port = _parse_port(rest[1:], entry)
    elif value.count(":") == 1:
        host_part, port_part = value.rsplit(":", 1)
        host = host_part
        port = _parse_port(port_part, entry)
    else:
        # Either plain IPv4 or bare IPv6 without port.
        host = value

    try:
        ipaddress.ip_address(host)
    except ValueError as exc:
        raise InvalidInput(
            f"Resolver '{entry}' must be a valid IPv4 or IPv6 address (optional :port)."
        ) from exc

    return host, port


def _parse_port(port_str: str, original: str) -> int:
    try:
        port = int(port_str)
    except ValueError as exc:
        raise InvalidInput(f"Invalid port in resolver '{original}'.") from exc
    if port < 1 or port > 65535:
        raise InvalidInput(f"Resolver port out of range (1-65535) in '{original}'.")
    return port


def validate_nameservers(entries: Sequence[str]) -> list[tuple[str, int]]:
    """Validate a sequence of resolver entries and return parsed `(host, port)` pairs."""
    if not entries:
        raise InvalidInput("At least one DNS resolver is required.")
    return [parse_nameserver(item) for item in entries]


def build_resolver(
    nameservers: Sequence[str],
    timeout: float = 3.0,
) -> dns.asyncresolver.Resolver:
    """Create a configured dnspython async resolver supporting custom ports.

    Configures `configure=False` so local system `/etc/resolv.conf` files are
    never silently mixed with explicit resolvers (critical for Windows and lab runs).
    """
    parsed = validate_nameservers(nameservers)
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = [host for host, _ in parsed]
    # Support per-nameserver custom ports (for example 127.0.0.1:5353 in the local lab).
    resolver.nameserver_ports = {host: port for host, port in parsed}
    if len({port for _, port in parsed}) == 1:
        resolver.port = parsed[0][1]
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    return resolver


def _cnames_from_nxdomain(exc: dns.resolver.NXDOMAIN) -> list[str]:
    """Return CNAME targets carried inside an NXDOMAIN answer (empty if none).

    A real recursive resolver answers NXDOMAIN for a name whose CNAME points to a
    target that does not exist (RFC 6604), but it still includes the CNAME record
    in the answer section. That is exactly a dangling CNAME, so it must not be
    dropped. No extra DNS query is needed: the records are already in the response.
    """
    try:
        responses = exc.responses()
    except KeyError:  # bare NXDOMAIN() without response data
        return []
    targets: set[str] = set()
    for response in responses.values():
        for rrset in response.answer:
            if rrset.rdtype == dns.rdatatype.CNAME:
                targets.update(rdata.target.to_text().rstrip(".").lower() for rdata in rrset)
    return sorted(targets)


@dataclass(frozen=True)
class ResolveOutcome:
    """Result of resolving one name, keeping "does not exist" apart from "lookup failed".

    `error` is None for a normal outcome (answer, NXDOMAIN, NoAnswer) and a short
    reason when the resolver failed. `answered` is True if the resolver gave a normal
    reply to at least one query for this name, even if a later query failed.
    """

    host: Host | None = None
    error: str | None = None
    answered: bool = True
    exception: BaseException | None = None


def _failure(exc: BaseException, answered: bool) -> ResolveOutcome:
    """Build the outcome for a failed query."""
    # Timeouts first: on Python 3.11+ the built-in TimeoutError is an OSError.
    if isinstance(exc, (asyncio.TimeoutError, dns.exception.Timeout)):
        reason = "timeout"
    elif isinstance(exc, dns.resolver.NoNameservers):
        reason = "SERVFAIL, refused or no usable nameserver"
    elif isinstance(exc, OSError):
        reason = "connection error"
    else:
        reason = f"DNS error: {type(exc).__name__}"
    return ResolveOutcome(error=reason, answered=answered, exception=exc)


def _host_outcome(fqdn: str, ips: list[str], cnames: list[str]) -> ResolveOutcome:
    host = Host(subdomain=fqdn, ips=ips, cnames=cnames)
    host.refresh_exposure()
    return ResolveOutcome(host=host)


# Names that cannot be encoded are never sent, so they say nothing about the resolver.
_BAD_NAME_ERRORS = (
    dns.name.EmptyLabel,
    dns.name.LabelTooLong,
    dns.name.NameTooLong,
    dns.name.IDNAException,
)


async def resolve_with_status(
    subdomain: str,
    resolver: dns.asyncresolver.Resolver,
    timeout: float = 3.0,
) -> ResolveOutcome:
    """Resolve `subdomain` via A records first, then CNAME fallback, and classify it."""
    fqdn = subdomain.strip().lower().rstrip(".")

    try:
        answers = await asyncio.wait_for(resolver.resolve(fqdn, "A"), timeout=timeout)
        ips = sorted({rdata.address for rdata in answers})
    except dns.resolver.NXDOMAIN as exc:
        # NXDOMAIN with a CNAME inside = dangling CNAME (target missing). Keep the host.
        dangling = _cnames_from_nxdomain(exc)
        return _host_outcome(fqdn, [], dangling) if dangling else ResolveOutcome()
    except dns.resolver.NoAnswer:
        ips = []
    except _BAD_NAME_ERRORS:
        return ResolveOutcome()
    except (asyncio.TimeoutError, OSError, dns.exception.DNSException) as exc:
        return _failure(exc, answered=False)

    if ips:
        return _host_outcome(fqdn, ips, [])

    # No A record answered; fall back to CNAME (important for dangling DNS detection).
    try:
        cname_answers = await asyncio.wait_for(
            resolver.resolve(fqdn, "CNAME"), timeout=timeout
        )
        cnames = sorted({rdata.target.to_text().rstrip(".").lower() for rdata in cname_answers})
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return ResolveOutcome()
    except (asyncio.TimeoutError, OSError, dns.exception.DNSException) as exc:
        # The resolver did answer the A query, so it is reachable.
        return _failure(exc, answered=True)

    return _host_outcome(fqdn, [], cnames) if cnames else ResolveOutcome()


async def resolve_subdomain(
    subdomain: str,
    resolver: dns.asyncresolver.Resolver,
    timeout: float = 3.0,
) -> Host | None:
    """Resolve `subdomain` via A records first, then CNAME fallback.

    Returns a populated `Host` if either A or CNAME records resolve, else `None`.
    Use `resolve_with_status` to tell a missing name from a resolver failure.
    """
    outcome = await resolve_with_status(subdomain, resolver, timeout)
    exc = outcome.exception
    # Socket errors have always propagated to the caller; timeouts have not.
    if isinstance(exc, OSError) and not isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        raise exc
    return outcome.host
