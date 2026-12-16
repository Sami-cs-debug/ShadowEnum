"""Pure-Python UDP DNS server for the ShadowEnum local lab.

Built directly on `dnspython` message classes (no Docker, no dnsmasq, no root
needed on port 5353). Always refuses to bind to any non-loopback address.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

LOGGER = logging.getLogger("shadowenum.lab.dns")
DEFAULT_ZONE_PATH = Path(__file__).resolve().parent / "zone.json"


@dataclass(frozen=True)
class ZoneData:
    """In-memory DNS zone records loaded from `lab/zone.json`."""

    ttl: int = 60
    a_records: dict[str, list[str]] = field(default_factory=dict)
    cname_records: dict[str, str] = field(default_factory=dict)
    wildcards: dict[str, list[str]] = field(default_factory=dict)


def assert_loopback_host(host: str) -> str:
    """Ensure the lab DNS server binds strictly to a loopback IP address."""
    try:
        addr = ipaddress.ip_address(host.strip())
    except ValueError as exc:
        raise ValueError(f"Lab DNS bind host '{host}' is not a valid IP address.") from exc
    if not addr.is_loopback:
        raise ValueError(
            f"Safety guard: lab DNS refuses to bind to non-loopback address '{host}'."
        )
    return str(addr)


def load_zone(path: str | Path = DEFAULT_ZONE_PATH) -> ZoneData:
    """Load zone records from JSON and normalize hostnames to lowercase without trailing dots."""
    zone_path = Path(path)
    raw = json.loads(zone_path.read_text(encoding="utf-8"))

    a_records = {
        k.strip().lower().rstrip("."): [str(ip).strip() for ip in v]
        for k, v in raw.get("a_records", {}).items()
    }
    cname_records = {
        k.strip().lower().rstrip("."): str(v).strip().lower().rstrip(".") + "."
        for k, v in raw.get("cname_records", {}).items()
    }
    wildcards = {
        k.strip().lower().rstrip("."): [str(ip).strip() for ip in v]
        for k, v in raw.get("wildcards", {}).items()
    }
    ttl = int(raw.get("ttl", 60))
    return ZoneData(
        ttl=ttl,
        a_records=a_records,
        cname_records=cname_records,
        wildcards=wildcards,
    )


def _match_wildcard(qname: str, wildcards: dict[str, list[str]]) -> list[str] | None:
    """Match RFC 1034 wildcard entries such as `*.wild.lab.test` against `qname`."""
    labels = qname.split(".")
    for idx in range(1, len(labels)):
        candidate = "*." + ".".join(labels[idx:])
        if candidate in wildcards:
            return wildcards[candidate]
    return None


def build_dns_response(query_wire: bytes, zone: ZoneData) -> bytes:
    """Process one DNS wire query against `zone` and return the DNS wire response."""
    query = dns.message.from_wire(query_wire)
    response = dns.message.make_response(query)
    response.flags |= dns.flags.AA

    if not query.question:
        response.set_rcode(dns.rcode.FORMERR)
        return response.to_wire()

    question = query.question[0]
    qname = question.name.to_text().strip().lower().rstrip(".")
    qtype = question.rdtype
    owner_fqdn = f"{qname}."

    # 1. Exact A record takes precedence over wildcards.
    if qname in zone.a_records:
        if qtype in (dns.rdatatype.A, dns.rdatatype.ANY):
            rrset = dns.rrset.from_text(
                owner_fqdn,
                zone.ttl,
                dns.rdataclass.IN,
                dns.rdatatype.A,
                *zone.a_records[qname],
            )
            response.answer.append(rrset)
        return response.to_wire()

    # 2. Exact CNAME record (follows chain up to 10 hops for A queries).
    if qname in zone.cname_records:
        if qtype in (dns.rdatatype.CNAME, dns.rdatatype.A, dns.rdatatype.ANY):
            current = qname
            visited: set[str] = set()
            for _ in range(10):
                if current in visited or current not in zone.cname_records:
                    break
                visited.add(current)
                target_fqdn = zone.cname_records[current]
                cname_rr = dns.rrset.from_text(
                    f"{current}.",
                    zone.ttl,
                    dns.rdataclass.IN,
                    dns.rdatatype.CNAME,
                    target_fqdn,
                )
                response.answer.append(cname_rr)
                current = target_fqdn.rstrip(".")
                if qtype == dns.rdatatype.CNAME:
                    return response.to_wire()

            if current in zone.a_records:
                a_rr = dns.rrset.from_text(
                    f"{current}.",
                    zone.ttl,
                    dns.rdataclass.IN,
                    dns.rdatatype.A,
                    *zone.a_records[current],
                )
                response.answer.append(a_rr)
            elif qtype == dns.rdatatype.A and current not in zone.cname_records:
                # Dangling record: like a real recursive resolver (RFC 6604), answer
                # NXDOMAIN for the final target but keep the CNAME RRset(s) in the
                # answer section. A direct CNAME query still returns NOERROR.
                response.set_rcode(dns.rcode.NXDOMAIN)
        return response.to_wire()

    # 3. Wildcard fallback (for example *.wild.lab.test -> 127.0.1.99).
    wildcard_ips = _match_wildcard(qname, zone.wildcards)
    if wildcard_ips is not None:
        if qtype in (dns.rdatatype.A, dns.rdatatype.ANY):
            rrset = dns.rrset.from_text(
                owner_fqdn,
                zone.ttl,
                dns.rdataclass.IN,
                dns.rdatatype.A,
                *wildcard_ips,
            )
            response.answer.append(rrset)
        return response.to_wire()

    # 4. Name does not exist in zone.
    response.set_rcode(dns.rcode.NXDOMAIN)
    return response.to_wire()


class _LabDNSProtocol(asyncio.DatagramProtocol):
    """UDP DatagramProtocol dispatching queries to `build_dns_response`."""

    def __init__(self, zone: ZoneData) -> None:
        self._zone = zone
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        # CPython's _SelectorDatagramTransport does not always pass isinstance(..., DatagramTransport).
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self._transport is None:
            return
        try:
            reply = build_dns_response(data, self._zone)
        except Exception as exc:  # noqa: BLE001 - ignore malformed UDP packets safely
            LOGGER.debug("Ignoring malformed DNS datagram from %s: %s", addr, exc)
            return
        self._transport.sendto(reply, addr)


class LabDNSServer:
    """Managed loopback UDP DNS server for the ShadowEnum local lab."""

    def __init__(
        self,
        zone: ZoneData,
        host: str = "127.0.0.1",
        port: int = 5353,
    ) -> None:
        self.host = assert_loopback_host(host)
        self.port = port
        self.zone = zone
        self._transport: asyncio.DatagramTransport | None = None

    @property
    def bound_port(self) -> int:
        """Return the actual UDP port bound (useful when port=0 is used in tests)."""
        if self._transport is None:
            return self.port
        sockname = self._transport.get_extra_info("sockname")
        return int(sockname[1]) if sockname else self.port

    async def start(self) -> None:
        """Bind the UDP socket on loopback and start serving queries."""
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _LabDNSProtocol(self.zone),
            local_addr=(self.host, self.port),
        )
        self._transport = transport
        LOGGER.info("Lab DNS listening on %s:%d (UDP)", self.host, self.bound_port)

    async def stop(self) -> None:
        """Close the UDP transport cleanly."""
        if self._transport is not None:
            self._transport.close()
            self._transport = None
