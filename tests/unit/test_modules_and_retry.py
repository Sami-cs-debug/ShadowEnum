"""Unit tests for retry/backoff, DNS brute force, OSINT, Shodan/InternetDB, and ScanEngine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from shadowenum.context import ScanContext
from shadowenum.engine import ScanEngine
from shadowenum.models import Host
from shadowenum.modules import dns_brute, osint, shodan_enricher
from shadowenum.retry import RateLimiter, RetryableHTTPError, with_retry


class _FakeResponse:
    """Minimal async context manager emulating aiohttp.ClientResponse."""

    def __init__(self, status: int, json_data: Any = None, text_data: str = "") -> None:
        self.status = status
        self._json = json_data
        self._text = text_data

    async def __aenter__(self) -> _FakeResponse:
        return self

    async def __aexit__(self, *args: Any) -> None:
        return None

    async def json(self, content_type: Any = None) -> Any:
        return self._json

    async def text(self) -> str:
        return self._text


class _FakeSession:
    """Minimal mocked aiohttp.ClientSession returning canned per-URL response queues."""

    def __init__(self, routes: dict[str, list[_FakeResponse]]) -> None:
        self._routes = {k: list(v) for k, v in routes.items()}
        self.calls: list[str] = []

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append(url)
        for prefix, responses in self._routes.items():
            if url.startswith(prefix):
                if len(responses) > 1:
                    return responses.pop(0)
                return responses[0]
        return _FakeResponse(404, json_data={}, text_data="")

    async def close(self) -> None:
        return None


async def test_with_retry_retries_429_then_succeeds() -> None:
    attempts = 0

    async def flaky_call() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RetryableHTTPError(429, "rate limited")
        return "ok"

    result = await with_retry(flaky_call, attempts=3, base=0.001, jitter=False)
    assert result == "ok"
    assert attempts == 2


async def test_rate_limiter_acquires_without_error() -> None:
    limiter = RateLimiter(rate_per_second=1000.0, burst=2)
    await limiter.acquire()
    await limiter.acquire()


async def test_dns_brute_resolves_custom_wordlist(
    sample_context: ScanContext, tmp_path: Path
) -> None:
    wl = tmp_path / "words.txt"
    wl.write_text("# comment\nwww\napi\nmissing\n", encoding="utf-8")
    sample_context.config.wordlist = str(wl)

    async def fake_resolve(subdomain: str, _resolver: object, _timeout: float) -> Host | None:
        if subdomain == "www.example.com":
            return Host(subdomain=subdomain, ips=["93.184.216.34"], exposure="public")
        if subdomain == "api.example.com":
            return Host(subdomain=subdomain, cnames=["api-lb.example.net"], exposure="other")
        return None

    await dns_brute.run(sample_context, resolve_fn=fake_resolve)

    assert set(sample_context.hosts.keys()) == {"www.example.com", "api.example.com"}
    assert sample_context.hosts["www.example.com"].sources == ["bruteforce"]
    assert sample_context.hosts["api.example.com"].cnames == ["api-lb.example.net"]
    assert sample_context.sources_status["dns_brute"].status == "ok"


async def test_osint_retries_429_and_records_failed_source(sample_context: ScanContext) -> None:
    sample_context.config.use_osint = True
    sample_context.config.vt_key = "vt-test-key"
    sample_context.config.st_key = "st-test-key"

    fake_session = _FakeSession(
        {
            # crt.sh returns 429 first, then 200 with wildcard prefix `*.api.example.com`
            "https://crt.sh/": [
                _FakeResponse(429, text_data="Too Many Requests"),
                _FakeResponse(200, json_data=[{"name_value": "*.api.example.com\nwww.example.com"}]),
            ],
            # AlienVault fails cleanly -> must appear as failed in sources_status
            "https://otx.alienvault.com/": [_FakeResponse(500, text_data="server error")],
            "https://api.hackertarget.com/": [
                _FakeResponse(200, text_data="mail.example.com,93.184.216.36\n")
            ],
            "https://rapiddns.io/": [
                _FakeResponse(200, text_data="<table><tr><td>dev.example.com</td></tr></table>")
            ],
            "https://www.virustotal.com/": [
                _FakeResponse(200, json_data={"data": [{"id": "vt.example.com"}]})
            ],
            "https://api.securitytrails.com/": [
                _FakeResponse(200, json_data={"subdomains": ["st"]})
            ],
        }
    )

    async def fake_resolve(subdomain: str, _resolver: object, _timeout: float) -> Host | None:
        return Host(subdomain=subdomain, ips=["93.184.216.34"], exposure="public")

    await osint.run(
        sample_context,
        session=fake_session,  # type: ignore[arg-type]
        resolve_fn=fake_resolve,
        retry_base=0.001,
    )

    assert sample_context.sources_status["osint:crt.sh"].status == "ok"
    assert sample_context.sources_status["osint:alienvault"].status == "failed"
    assert sample_context.sources_status["osint:hackertarget"].status == "ok"
    assert sample_context.sources_status["osint:rapiddns"].status == "ok"
    assert sample_context.sources_status["osint:virustotal"].status == "ok"
    assert sample_context.sources_status["osint:securitytrails"].status == "ok"
    assert "api.example.com" in sample_context.hosts
    assert "st.example.com" in sample_context.hosts
    assert "vt.example.com" in sample_context.hosts


async def test_shodan_and_internetdb_merge_services_banners_and_cves(
    sample_context: ScanContext,
) -> None:
    sample_context.config.use_shodan = True
    sample_context.config.use_internetdb = True
    sample_context.config.shodan_key = "shodan-secret-token"
    sample_context.merge_host("web.example.com", ips=["93.184.216.34"], sources={"bruteforce"})
    # Loopback IP should be ignored by public Shodan lookups.
    sample_context.merge_host("local.example.com", ips=["127.0.0.1"], sources={"bruteforce"})

    fake_session = _FakeSession(
        {
            "https://api.shodan.io/shodan/host/93.184.216.34": [
                _FakeResponse(
                    200,
                    json_data={
                        "ports": [22, 80],
                        "org": "Example Hosting",
                        "country_name": "United States",
                        "vulns": {"CVE-2023-12345": {}},
                        "data": [
                            {
                                "port": 22,
                                "transport": "tcp",
                                "product": "OpenSSH",
                                "version": "9.2p1",
                                "data": "SSH-2.0-OpenSSH_9.2p1\r\n",
                                "cpe23": ["cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"],
                            }
                        ],
                    },
                )
            ],
            "https://internetdb.shodan.io/93.184.216.34": [
                _FakeResponse(
                    200,
                    json_data={
                        "ip": "93.184.216.34",
                        "ports": [443],
                        "cpes": ["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"],
                        "vulns": ["CVE-2024-99999"],
                    },
                )
            ],
        }
    )

    await shodan_enricher.run(
        sample_context,
        session=fake_session,  # type: ignore[arg-type]
        rate_limit_rps=1000.0,
        retry_base=0.001,
    )

    host = sample_context.hosts["web.example.com"]
    ports = sorted({s.port for s in host.services})
    assert ports == [22, 80, 443]
    assert host.org == "Example Hosting"
    assert any("OpenSSH_9.2p1" in s.banner for s in host.services)
    cve_ids = sorted(c.id for c in host.cves)
    assert cve_ids == ["CVE-2023-12345", "CVE-2024-99999"]
    assert sample_context.sources_status["shodan"].status == "ok"
    assert sample_context.sources_status["internetdb"].status == "ok"


async def test_engine_isolates_stage_exception_and_redacts_secret(
    sample_config: Any,
) -> None:
    sample_config.shodan_key = "TOP_SECRET_999"
    engine = ScanEngine(sample_config)

    async def crashing_stage(_ctx: ScanContext) -> None:
        raise RuntimeError("Upstream boom with key=TOP_SECRET_999")

    async def healthy_stage(ctx: ScanContext) -> None:
        ctx.merge_host("ok.example.com", ips=["127.0.1.1"], sources={"test"})

    result = await engine.run(
        stages=[("broken_source", crashing_stage), ("healthy", healthy_stage)]
    )

    assert "ok.example.com" in [h.subdomain for h in result.hosts]
    assert result.sources_status["broken_source"].status == "failed"
    assert "TOP_SECRET_999" not in result.sources_status["broken_source"].message
    assert "[REDACTED]" in result.sources_status["broken_source"].message
