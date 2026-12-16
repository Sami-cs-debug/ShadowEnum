"""Local loopback integration tests for the pure-Python ShadowEnum lab.

Marked `@pytest.mark.lab` so they are skipped by default and in CI.
Run explicitly with: `pytest -m lab -v`
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from lab.fake_services import FakeServicesCluster, default_lab_services
from lab.lab_dns import LabDNSServer, load_zone
from shadowenum.config import Config
from shadowenum.engine import ScanEngine

LAB_DIR = Path(__file__).resolve().parents[2] / "lab"


@pytest.mark.lab
async def test_lab_dns_and_wildcard_filtering_end_to_end() -> None:
    """Start the real loopback LabDNSServer on an ephemeral UDP port and run ShadowEnum DNS + wildcard stages."""
    dns_server = LabDNSServer(zone=load_zone(), host="127.0.0.1", port=0)
    await dns_server.start()
    try:
        resolver_addr = f"127.0.0.1:{dns_server.bound_port}"

        # 1. Enumerate lab.test against the real local UDP DNS server.
        cfg = Config(
            domain="lab.test",
            use_bruteforce=True,
            use_osint=False,
            use_shodan=False,
            use_internetdb=False,
            use_nmap=False,
            offline=True,
            wordlist=str(LAB_DIR / "lab_wordlist.txt"),
            resolvers=[resolver_addr],
            silent=True,
        )
        result = await ScanEngine(cfg).run()
        found = {h.subdomain: h for h in result.hosts}
        assert "ssh.lab.test" in found and found["ssh.lab.test"].ips == ["127.0.1.10"]
        assert "www.lab.test" in found and found["www.lab.test"].ips == ["127.0.1.11"]
        assert "ftp.lab.test" in found and found["ftp.lab.test"].ips == ["127.0.1.12"]
        assert "telnet.lab.test" in found and found["telnet.lab.test"].ips == ["127.0.1.13"]
        assert "db.lab.test" in found and found["db.lab.test"].ips == ["127.0.1.14"]
        assert "dangling.lab.test" in found
        assert found["dangling.lab.test"].cnames == ["missing-target.unclaimed.lab.test"]
        assert "takeover.lab.test" in found and found["takeover.lab.test"].ips == ["127.0.1.15"]

        # 2. Wildcard zone wild.lab.test must keep ONLY real.wild.lab.test.
        wild_cfg = Config(
            domain="wild.lab.test",
            use_bruteforce=True,
            use_osint=False,
            offline=True,
            wordlist=str(LAB_DIR / "lab_wordlist.txt"),
            resolvers=[resolver_addr],
            silent=True,
        )
        wild_result = await ScanEngine(wild_cfg).run()
        assert [h.subdomain for h in wild_result.hosts] == ["real.wild.lab.test"]
        assert "wild.lab.test" in wild_result.wildcard_zones
    finally:
        await dns_server.stop()


@pytest.mark.lab
async def test_lab_fake_services_banners_and_clean_teardown() -> None:
    """Start all 6 emulated loopback services on unprivileged high ports, verify banners, and confirm teardown."""
    cluster = FakeServicesCluster(default_lab_services(port_offset=20000))
    await cluster.start()
    try:
        endpoints = {spec.name: (spec.host, port) for spec, port in cluster.bound_endpoints}

        # SSH banner
        r, w = await asyncio.open_connection(*endpoints["ssh"])
        banner = await asyncio.wait_for(r.readline(), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"OpenSSH_9.2p1" in banner

        # FTP banner
        r, w = await asyncio.open_connection(*endpoints["ftp"])
        banner = await asyncio.wait_for(r.readline(), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"vsFTPd 3.0.5" in banner

        # Telnet banner
        r, w = await asyncio.open_connection(*endpoints["telnet"])
        banner = await asyncio.wait_for(r.read(256), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"login:" in banner

        # MySQL/MariaDB greeting
        r, w = await asyncio.open_connection(*endpoints["mysql"])
        banner = await asyncio.wait_for(r.read(256), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"MariaDB" in banner

        # HTTP (nginx)
        r, w = await asyncio.open_connection(*endpoints["http"])
        w.write(b"GET / HTTP/1.0\r\nHost: www.lab.test\r\n\r\n")
        await w.drain()
        resp = await asyncio.wait_for(r.read(1024), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"nginx/1.24.0" in resp

        # Takeover HTTP fingerprint
        r, w = await asyncio.open_connection(*endpoints["takeover-http"])
        w.write(b"GET / HTTP/1.0\r\nHost: takeover.lab.test\r\n\r\n")
        await w.drain()
        resp = await asyncio.wait_for(r.read(1024), timeout=2.0)
        w.close()
        await w.wait_closed()
        assert b"LAB-UNCLAIMED-RESOURCE" in resp
    finally:
        await cluster.stop()

    # Teardown must leave zero listeners accepting connections.
    with pytest.raises(OSError):
        await asyncio.open_connection(*endpoints["ssh"])


@pytest.mark.lab
async def test_lab_takeover_detection_end_to_end() -> None:
    """Needs loopback port 80 on 127.0.1.15 (root/administrator on most systems)."""
    dns_server = LabDNSServer(zone=load_zone(), host="127.0.0.1", port=0)
    web = [s for s in default_lab_services() if s.name == "takeover-http"]
    cluster = FakeServicesCluster(web)
    await dns_server.start()
    try:
        await cluster.start()
    except OSError:
        await dns_server.stop()
        pytest.skip("Cannot bind 127.0.1.15:80")
    try:
        cfg = Config(
            domain="lab.test",
            wordlist=str(LAB_DIR / "lab_wordlist.txt"),
            resolvers=[f"127.0.0.1:{dns_server.bound_port}"],
            offline=True,
            use_takeover=True,
            use_takeover_http=True,
            confirm_authorized=True,
            scope_file=str(LAB_DIR / "scope.txt"),
            silent=True,
        )
        result = await ScanEngine(cfg).run()
        found = {h.subdomain: h.takeover for h in result.hosts}
        assert found["takeover.lab.test"].status == "potential"
        assert found["takeover.lab.test"].service == "Lab Unclaimed Service"
        assert found["dangling.lab.test"].status == "potential"
        assert found["dangling.lab.test"].service == ""
        assert found["www.lab.test"].status == "not_vulnerable"
    finally:
        await cluster.stop()
        await dns_server.stop()
