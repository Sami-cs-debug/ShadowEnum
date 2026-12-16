"""Unit tests for custom-port nameserver parsing and wildcard DNS filtering."""

from __future__ import annotations

import pytest

from shadowenum.context import ScanContext
from shadowenum.models import Host
from shadowenum.modules import wildcard
from shadowenum.modules.resolver import build_resolver, parse_nameserver
from shadowenum.validation import InvalidInput


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.8.8.8", ("8.8.8.8", 53)),
        ("127.0.0.1:5353", ("127.0.0.1", 5353)),
        ("[::1]:5353", ("::1", 5353)),
        ("::1", ("::1", 53)),
    ],
)
def test_parse_nameserver_valid(raw: str, expected: tuple[str, int]) -> None:
    assert parse_nameserver(raw) == expected


@pytest.mark.parametrize("bad", ["", "not-an-ip", "127.0.0.1:0", "127.0.0.1:70000", "127.0.0.1:abc"])
def test_parse_nameserver_invalid(bad: str) -> None:
    with pytest.raises(InvalidInput):
        parse_nameserver(bad)


def test_build_resolver_sets_custom_port() -> None:
    resolver = build_resolver(["127.0.0.1:5353"], timeout=2.0)
    assert resolver.nameservers == ["127.0.0.1"]
    assert resolver.nameserver_ports["127.0.0.1"] == 5353
    assert resolver.port == 5353


async def test_wildcard_filter_drops_false_positives_and_keeps_real_host(
    sample_context: ScanContext,
) -> None:
    sample_context.config.domain = "wild.lab.test"
    # Pre-populate brute force discoveries: two wildcard hits + one real distinct IP.
    sample_context.merge_host("fake1.wild.lab.test", ips=["127.0.1.99"], sources={"bruteforce"})
    sample_context.merge_host("fake2.wild.lab.test", ips=["127.0.1.99"], sources={"bruteforce"})
    sample_context.merge_host("real.wild.lab.test", ips=["127.0.1.77"], sources={"bruteforce"})
    # An OSINT hit resolving to wildcard IP is kept but flagged wildcard=True.
    sample_context.merge_host("osint.wild.lab.test", ips=["127.0.1.99"], sources={"crt.sh"})

    async def fake_resolve(subdomain: str, _resolver: object, _timeout: float) -> Host | None:
        if subdomain == "real.wild.lab.test":
            return Host(subdomain=subdomain, ips=["127.0.1.77"], exposure="loopback")
        # Every random canary resolves to the wildcard IP 127.0.1.99.
        return Host(subdomain=subdomain, ips=["127.0.1.99"], exposure="loopback")

    await wildcard.run(sample_context, resolve_fn=fake_resolve)

    assert "wild.lab.test" in sample_context.wildcard_zones
    assert "fake1.wild.lab.test" not in sample_context.hosts
    assert "fake2.wild.lab.test" not in sample_context.hosts
    assert "real.wild.lab.test" in sample_context.hosts
    assert sample_context.hosts["real.wild.lab.test"].wildcard is False
    assert sample_context.hosts["osint.wild.lab.test"].wildcard is True
    assert sample_context.sources_status["wildcard"].status == "ok"


async def test_wildcard_verify_drops_unconfirmed_hosts(sample_context: ScanContext) -> None:
    sample_context.config.domain = "example.com"
    sample_context.config.resolvers = ["127.0.0.1:5353", "127.0.0.2:5353"]
    sample_context.config.verify_dns = True

    sample_context.merge_host("stable.example.com", ips=["93.184.216.34"], sources={"bruteforce"})
    sample_context.merge_host("flaky.example.com", ips=["93.184.216.35"], sources={"bruteforce"})

    async def fake_resolve(subdomain: str, resolver: object, _timeout: float) -> Host | None:
        # Random canary probes return None (no wildcard).
        if subdomain == "stable.example.com":
            return Host(subdomain=subdomain, ips=["93.184.216.34"], exposure="public")
        if subdomain == "flaky.example.com":
            # Only answers on the first resolver, fails on the second.
            nameservers = getattr(resolver, "nameservers", [])
            if nameservers == ["127.0.0.1"]:
                return Host(subdomain=subdomain, ips=["93.184.216.35"], exposure="public")
            return None
        return None

    await wildcard.run(sample_context, resolve_fn=fake_resolve)

    assert "stable.example.com" in sample_context.hosts
    assert "flaky.example.com" not in sample_context.hosts
    assert any(s.target == "flaky.example.com" for s in sample_context.skipped_targets)


async def test_resolve_subdomain_a_cname_and_nxdomain() -> None:
    import dns.resolver

    from shadowenum.modules.resolver import resolve_subdomain

    class _AObj:
        def __init__(self, address: str) -> None:
            self.address = address

    class _Target:
        def __init__(self, text: str) -> None:
            self._text = text

        def to_text(self) -> str:
            return self._text

    class _CnameObj:
        def __init__(self, target: str) -> None:
            self.target = _Target(target)

    class _FakeResolver:
        async def resolve(self, qname: str, rdtype: str) -> list[object]:
            if qname == "web.lab.test" and rdtype == "A":
                return [_AObj("127.0.1.11")]
            if qname == "dangling.lab.test" and rdtype == "A":
                raise dns.resolver.NoAnswer()
            if qname == "dangling.lab.test" and rdtype == "CNAME":
                return [_CnameObj("unclaimed.lab.test.")]
            raise dns.resolver.NXDOMAIN()

    fake = _FakeResolver()
    web = await resolve_subdomain("web.lab.test", fake, timeout=1.0)  # type: ignore[arg-type]
    assert web is not None and web.ips == ["127.0.1.11"]

    dangling = await resolve_subdomain("dangling.lab.test", fake, timeout=1.0)  # type: ignore[arg-type]
    assert dangling is not None and dangling.cnames == ["unclaimed.lab.test"]

    missing = await resolve_subdomain("nope.lab.test", fake, timeout=1.0)  # type: ignore[arg-type]
    assert missing is None


async def test_resolve_subdomain_keeps_dangling_cname_from_nxdomain_answer() -> None:
    """Real resolvers answer NXDOMAIN for a dangling CNAME but keep the CNAME in the answer.

    The host must NOT be dropped (it is exactly what takeover detection looks for),
    while a plain NXDOMAIN with no CNAME must still return None.
    """
    import dns.message
    import dns.name
    import dns.rcode
    import dns.resolver
    import dns.rrset

    from shadowenum.modules.resolver import resolve_subdomain

    qname = dns.name.from_text("dangling.example.com")
    query = dns.message.make_query(qname, "A")
    response = dns.message.make_response(query)
    response.answer.append(
        dns.rrset.from_text(
            "dangling.example.com.", 60, "IN", "CNAME", "Gone.Unclaimed.Example.NET."
        )
    )
    response.set_rcode(dns.rcode.NXDOMAIN)

    class _FakeResolver:
        async def resolve(self, name: str, rdtype: str) -> list[object]:
            if name == "dangling.example.com" and rdtype == "A":
                raise dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: response})
            raise dns.resolver.NXDOMAIN()  # bare: no response data at all

    fake = _FakeResolver()
    dangling = await resolve_subdomain("dangling.example.com", fake, timeout=1.0)  # type: ignore[arg-type]
    assert dangling is not None
    assert dangling.cnames == ["gone.unclaimed.example.net"]
    assert dangling.ips == []

    missing = await resolve_subdomain("nope.example.com", fake, timeout=1.0)  # type: ignore[arg-type]
    assert missing is None


def test_context_merge_host_combines_ips_cnames_and_sources(sample_context: ScanContext) -> None:
    sample_context.merge_host("api.example.com", ips=["93.184.216.34"], sources={"bruteforce"})
    merged = sample_context.merge_host(
        "api.example.com",
        ips=["93.184.216.35"],
        cnames=["edge.example.net"],
        sources={"crt.sh"},
        wildcard=True,
    )
    assert merged.ips == ["93.184.216.34", "93.184.216.35"]
    assert merged.cnames == ["edge.example.net"]
    assert merged.sources == ["bruteforce", "crt.sh"]
    assert merged.wildcard is True
