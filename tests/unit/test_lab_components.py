"""Pure unit tests (no sockets) for lab DNS response builder and fake service helpers."""

from __future__ import annotations

import dns.message
import dns.rcode
import dns.rdatatype
import pytest

from lab.fake_services import (
    assert_loopback_address,
    build_mysql_handshake_packet,
    default_lab_services,
)
from lab.lab_dns import assert_loopback_host, build_dns_response, load_zone


def _query(name: str, rdtype: str = "A") -> dns.message.Message:
    q = dns.message.make_query(name, rdtype)
    zone = load_zone()
    reply_wire = build_dns_response(q.to_wire(), zone)
    return dns.message.from_wire(reply_wire)


def test_lab_dns_exact_a_records_and_nxdomain() -> None:
    ssh_resp = _query("ssh.lab.test", "A")
    assert ssh_resp.rcode() == dns.rcode.NOERROR
    assert [r.address for r in ssh_resp.answer[0]] == ["127.0.1.10"]

    missing_resp = _query("does-not-exist.lab.test", "A")
    assert missing_resp.rcode() == dns.rcode.NXDOMAIN


def test_lab_dns_wildcard_and_exact_override() -> None:
    # Random label under wild.lab.test resolves to wildcard IP 127.0.1.99
    wild_resp = _query("randomxyz123.wild.lab.test", "A")
    assert wild_resp.rcode() == dns.rcode.NOERROR
    assert [r.address for r in wild_resp.answer[0]] == ["127.0.1.99"]

    # Exact record real.wild.lab.test overrides the wildcard -> 127.0.1.77
    real_resp = _query("real.wild.lab.test", "A")
    assert real_resp.rcode() == dns.rcode.NOERROR
    assert [r.address for r in real_resp.answer[0]] == ["127.0.1.77"]


def test_lab_dns_dangling_and_takeover_cnames() -> None:
    # Dangling CNAME returns CNAME RRset, while its target returns NXDOMAIN.
    dangling_cname = _query("dangling.lab.test", "CNAME")
    assert dangling_cname.rcode() == dns.rcode.NOERROR
    assert dangling_cname.answer[0][0].target.to_text() == "missing-target.unclaimed.lab.test."

    dangling_target = _query("missing-target.unclaimed.lab.test", "A")
    assert dangling_target.rcode() == dns.rcode.NXDOMAIN

    # Like a real recursive resolver: an A query for the dangling name is NXDOMAIN
    # but the CNAME record stays in the answer section.
    dangling_a = _query("dangling.lab.test", "A")
    assert dangling_a.rcode() == dns.rcode.NXDOMAIN
    assert [rr.rdtype for rr in dangling_a.answer] == [dns.rdatatype.CNAME]

    # Takeover CNAME chains cleanly to 127.0.1.15 on an A query.
    takeover_a = _query("takeover.lab.test", "A")
    assert takeover_a.rcode() == dns.rcode.NOERROR
    rdtypes = [rr.rdtype for rr in takeover_a.answer]
    assert dns.rdatatype.CNAME in rdtypes
    assert dns.rdatatype.A in rdtypes


def test_lab_refuses_non_loopback_bind_addresses() -> None:
    assert assert_loopback_host("127.0.0.1") == "127.0.0.1"
    assert assert_loopback_address("127.0.1.10") == "127.0.1.10"

    for unsafe in ("0.0.0.0", "192.168.1.10", "8.8.8.8", "::"):
        with pytest.raises(ValueError, match="non-loopback"):
            assert_loopback_host(unsafe)
        with pytest.raises(ValueError, match="non-loopback"):
            assert_loopback_address(unsafe)


def test_fake_services_mysql_handshake_and_default_specs() -> None:
    pkt = build_mysql_handshake_packet()
    # 4-byte header + protocol version byte 0x0a + MariaDB version string
    assert pkt[3] == 0x00
    assert pkt[4] == 0x0A
    assert b"MariaDB" in pkt

    specs = default_lab_services()
    assert len(specs) == 6
    assert all(s.host.startswith("127.0.1.") for s in specs)
