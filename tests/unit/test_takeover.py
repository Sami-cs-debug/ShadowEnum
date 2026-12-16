"""Offline unit tests for takeover detection (fake DNS; HTTP fake or loopback only)."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import dns.exception
import dns.resolver
import pytest
from aiohttp import web

from shadowenum.analyzer.engine import analyze
from shadowenum.cli import build_parser
from shadowenum.context import ScanContext
from shadowenum.models import Severity
from shadowenum.modules import takeover
from shadowenum.scope import Scope

VULN = takeover.Fingerprint(
    "vuln", "Vuln Host", ("vuln.example",), "NO-SUCH-SITE", None, False, "vulnerable", "t", False
)
EDGE = takeover.Fingerprint(
    "edge", "Edge Host", ("edge.example",), "MAYBE-GONE", None, False, "edge_case", "t", False
)


class FakeDNS:
    """`records[name]` is ("CNAME", target), ("A", ip) or an exception class. Missing = NXDOMAIN."""

    def __init__(self, records: dict) -> None:
        self.records = records

    async def resolve(self, name: str, rdtype: str):
        record = self.records.get(name)
        if record is None:
            raise dns.resolver.NXDOMAIN
        if isinstance(record, type):
            raise record
        kind, value = record
        if kind == "CNAME":
            if rdtype == "CNAME":
                return [SimpleNamespace(target=SimpleNamespace(to_text=lambda: value + "."))]
            # Recursive behaviour for an A query: follow the chain.
            return await self.resolve(value, rdtype)
        if rdtype == "CNAME":
            raise dns.resolver.NoAnswer
        return [SimpleNamespace(address=value)]


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.content = self

    async def read(self, n: int) -> bytes:
        chunk, self._body = self._body[:n], self._body[n:]
        return chunk

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """Only `get` exists, so any other HTTP method would raise AttributeError."""

    def __init__(self, replies: dict) -> None:
        self.replies = replies
        self.calls: list[tuple[str, dict]] = []

    def get(self, url: str, **kwargs):
        self.calls.append((url, kwargs))
        reply = self.replies.get(url.split(":")[0], OSError("refused"))
        if isinstance(reply, BaseException):
            raise reply
        return FakeResponse(*reply)

    async def close(self) -> None:
        return None


def _setup(
    monkeypatch: pytest.MonkeyPatch,
    ctx: ScanContext,
    records: dict,
    replies: dict | None = None,
    fingerprints: list | None = None,
) -> FakeSession:
    session = FakeSession(replies or {})
    monkeypatch.setattr(takeover, "build_resolver", lambda *a, **k: FakeDNS(records))
    monkeypatch.setattr(takeover, "_open_session", lambda resolver: session)
    monkeypatch.setattr(takeover, "load_fingerprints", lambda: fingerprints or [VULN, EDGE])
    ctx.config.use_takeover = True
    return session


def _enable_http(ctx: ScanContext, domains: tuple[str, ...] = ("example.com",)) -> None:
    ctx.config.use_takeover_http = True
    ctx.config.confirm_authorized = True
    ctx.scope = Scope(domains=list(domains))


def _chain_to(target: str, host: str = "a.example.com") -> dict:
    return {host: ("CNAME", target), target: ("A", "127.0.0.1")}


async def _check_one(ctx: ScanContext, name: str = "a.example.com"):
    ctx.merge_host(name, ips=["127.0.0.1"])
    await takeover.run(ctx)
    return ctx.hosts[name].takeover


# ── DNS behaviour ────────────────────────────────────────────────────────────


async def test_chain_is_followed_hop_by_hop() -> None:
    resolver = FakeDNS(
        {"a": ("CNAME", "b"), "b": ("CNAME", "c"), "c": ("A", "127.0.0.1")}
    )
    assert await takeover.follow_cname_chain("a", resolver) == ["b", "c"]


async def test_ten_hops_allowed_eleven_rejected() -> None:
    def records(hops: int) -> dict:
        data: dict = {f"n{i}": ("CNAME", f"n{i + 1}") for i in range(hops)}
        data[f"n{hops}"] = ("A", "127.0.0.1")
        return data

    assert len(await takeover.follow_cname_chain("n0", FakeDNS(records(10)))) == 10
    with pytest.raises(takeover.ChainError, match="longer than 10"):
        await takeover.follow_cname_chain("n0", FakeDNS(records(11)))


async def test_loop_is_unknown(sample_context: ScanContext, monkeypatch) -> None:
    _setup(
        monkeypatch,
        sample_context,
        {"a.example.com": ("CNAME", "b.example"), "b.example": ("CNAME", "a.example.com")},
    )
    result = await _check_one(sample_context)
    assert result.status == "unknown"
    assert "loop" in result.evidence


async def test_nxdomain_is_dangling_and_medium(sample_context: ScanContext, monkeypatch) -> None:
    _setup(monkeypatch, sample_context, {"a.example.com": ("CNAME", "gone.example")})
    result = await _check_one(sample_context)
    assert (result.status, result.service) == ("potential", "")
    analyze([sample_context.hosts["a.example.com"]], rules=[])
    finding = sample_context.hosts["a.example.com"].findings[0]
    assert finding.severity == Severity.MEDIUM
    assert finding.attack_ids == ["T1584.001"]
    assert "dangling CNAME (target does not exist)" in finding.why_flagged


@pytest.mark.parametrize("error", [dns.resolver.NoNameservers, dns.exception.Timeout])
async def test_servfail_and_timeout_are_never_dangling(
    sample_context: ScanContext, monkeypatch, error
) -> None:
    _setup(
        monkeypatch,
        sample_context,
        {"a.example.com": ("CNAME", "t.example"), "t.example": error},
    )
    assert (await _check_one(sample_context)).status == "unknown"


async def test_no_cname_is_not_vulnerable(sample_context: ScanContext, monkeypatch) -> None:
    _setup(monkeypatch, sample_context, {"a.example.com": ("A", "127.0.0.1")})
    result = await _check_one(sample_context)
    assert (result.status, result.evidence) == ("not_vulnerable", "Direct A record, no CNAME")


async def test_nxdomain_provider_match_names_the_service(
    sample_context: ScanContext, monkeypatch
) -> None:
    _setup(
        monkeypatch,
        sample_context,
        {"a.example.com": ("CNAME", "x.azurewebsites.net")},
        fingerprints=takeover.load_fingerprints(),
    )
    result = await _check_one(sample_context)
    assert (result.status, result.service) == ("potential", "Microsoft Azure")


# ── HTTP fingerprints ────────────────────────────────────────────────────────


async def test_fingerprint_match_is_high_and_get_only(
    sample_context: ScanContext, monkeypatch
) -> None:
    session = _setup(
        monkeypatch,
        sample_context,
        _chain_to("x.vuln.example"),
        {"http": (404, b"<h1>NO-SUCH-SITE</h1> secret-token-123")},
    )
    _enable_http(sample_context)
    result = await _check_one(sample_context)
    assert (result.status, result.service) == ("potential", "Vuln Host")
    assert "secret-token" not in result.evidence
    assert session.calls == [("http://a.example.com/", {"allow_redirects": False})]
    analyze([sample_context.hosts["a.example.com"]], rules=[])
    assert sample_context.hosts["a.example.com"].findings[0].severity == Severity.HIGH


async def test_https_is_tried_second_without_cert_check(
    sample_context: ScanContext, monkeypatch
) -> None:
    session = _setup(
        monkeypatch,
        sample_context,
        _chain_to("x.vuln.example"),
        {"https": (404, b"NO-SUCH-SITE")},
    )
    _enable_http(sample_context)
    assert (await _check_one(sample_context)).status == "potential"
    assert session.calls[-1] == (
        "https://a.example.com/",
        {"allow_redirects": False, "ssl": False},
    )


async def test_edge_case_match_is_unknown(sample_context: ScanContext, monkeypatch) -> None:
    _setup(
        monkeypatch,
        sample_context,
        _chain_to("x.edge.example"),
        {"http": (404, b"MAYBE-GONE")},
    )
    _enable_http(sample_context)
    result = await _check_one(sample_context)
    assert result.status == "unknown"
    assert "verify manually" in result.evidence


@pytest.mark.parametrize(
    ("replies", "expected"),
    [
        ({"http": (200, b"a normal page")}, "not_vulnerable"),
        ({"http": (404, b"other 404")}, "not_vulnerable"),
        ({}, "unknown"),
        ({"http": (429, b""), "https": (429, b"")}, "unknown"),
        ({"http": (403, b"blocked")}, "unknown"),
        ({"http": (301, b"")}, "unknown"),
        ({"http": asyncio.TimeoutError(), "https": asyncio.TimeoutError()}, "unknown"),
    ],
)
async def test_non_matching_responses(
    sample_context: ScanContext, monkeypatch, replies, expected
) -> None:
    _setup(monkeypatch, sample_context, _chain_to("x.vuln.example"), replies)
    _enable_http(sample_context)
    assert (await _check_one(sample_context)).status == expected


async def test_pattern_fingerprint_non_match_is_unknown(
    sample_context: ScanContext, monkeypatch
) -> None:
    _setup(
        monkeypatch,
        sample_context,
        _chain_to("x.ngrok.io"),
        {"http": (404, b"Tunnel abc.ngrok.io not found")},
        fingerprints=takeover.load_fingerprints(),
    )
    _enable_http(sample_context)
    result = await _check_one(sample_context)
    assert result.status == "unknown"
    assert "pattern" in result.evidence


def test_status_only_fingerprint() -> None:
    helprace = next(f for f in takeover.load_fingerprints() if f.id == "helprace")
    assert helprace.matches_response(301, "")
    assert not helprace.matches_response(200, "HTTP_STATUS=301")


async def test_probe_disabled_is_unknown(sample_context: ScanContext, monkeypatch) -> None:
    session = _setup(monkeypatch, sample_context, _chain_to("x.vuln.example"))
    result = await _check_one(sample_context)
    assert result.status == "unknown"
    assert "--takeover-http" in result.evidence
    assert session.calls == []


async def test_no_consent_sends_nothing(sample_context: ScanContext, monkeypatch) -> None:
    session = _setup(monkeypatch, sample_context, _chain_to("x.vuln.example"))
    sample_context.config.use_takeover_http = True
    result = await _check_one(sample_context)
    assert result.status == "unknown"
    assert session.calls == []
    assert sample_context.sources_status["takeover"].status == "failed"


async def test_out_of_scope_host_is_not_probed(sample_context: ScanContext, monkeypatch) -> None:
    session = _setup(monkeypatch, sample_context, _chain_to("x.vuln.example"))
    _enable_http(sample_context, ("a.example.com",))
    sample_context.config.domain = "a.example.com"
    sample_context.merge_host("other.example.com", ips=["127.0.0.1"])
    takeover.build_resolver().records["other.example.com"] = ("CNAME", "x.vuln.example")
    await takeover.run(sample_context)
    result = sample_context.hosts["other.example.com"].takeover
    assert result.status == "unknown"
    assert "outside authorized scope" in result.evidence
    assert [s.target for s in sample_context.skipped_targets] == ["other.example.com"]
    assert session.calls == []


async def test_wildcard_host_is_skipped(sample_context: ScanContext, monkeypatch) -> None:
    _setup(monkeypatch, sample_context, {})
    sample_context.merge_host("w.example.com", ips=["127.0.0.1"], wildcard=True)
    await takeover.run(sample_context)
    assert sample_context.hosts["w.example.com"].takeover is None
    assert "Skipped 1 wildcard" in sample_context.sources_status["takeover"].message


async def test_one_broken_host_does_not_crash(sample_context: ScanContext, monkeypatch) -> None:
    _setup(monkeypatch, sample_context, {"a.example.com": RuntimeError})
    assert (await _check_one(sample_context)).status == "unknown"
    assert sample_context.sources_status["takeover"].status == "ok"


async def test_stage_skipped_when_disabled(sample_context: ScanContext) -> None:
    await takeover.run(sample_context)
    assert sample_context.sources_status["takeover"].status == "skipped"


# ── Matching rules ───────────────────────────────────────────────────────────


def test_suffix_match_uses_label_boundary() -> None:
    fp = takeover.Fingerprint(
        "g", "G", ("github.io",), "x", None, False, "vulnerable", "t", False
    )
    assert fp.matches_name("github.io")
    assert fp.matches_name("me.github.io")
    assert not fp.matches_name("evilgithub.io")


def test_lab_only_entry_needs_lab_host() -> None:
    entries = takeover.load_fingerprints()
    chain = ["claim-me.unclaimed-service.lab.test"]
    assert takeover.matching_fingerprints("takeover.example.com", chain, entries) == []
    assert [f.id for f in takeover.matching_fingerprints("takeover.lab.test", chain, entries)] == [
        "lab-unclaimed"
    ]


def test_bundled_fingerprints_load() -> None:
    entries = takeover.load_fingerprints()
    assert len(entries) == 26
    assert sum(f.lab_only for f in entries) == 1
    assert "Fastly" not in {f.service for f in entries}


_OK = "- {id: a, service: A, cname_suffixes: [a.test], match: x, kind: vulnerable, source_url: u}\n"


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("- [unclosed", "not valid YAML"),
        ("", "non-empty list"),
        (_OK + _OK, "Duplicate"),
        (_OK.replace("[a.test]", "[]"), "empty 'cname_suffixes'"),
        (_OK.replace("match: x, ", ""), "neither"),
        (_OK.replace("vulnerable", "bad"), "invalid kind"),
        (_OK.replace("match: x", "matc: x"), "unknown field"),
    ],
)
def test_yaml_validator_errors(text: str, fragment: str) -> None:
    with pytest.raises(takeover.FingerprintError, match=fragment):
        takeover.parse_fingerprints(text)


async def test_invalid_fingerprint_file_fails_stage(
    sample_context: ScanContext, monkeypatch
) -> None:
    def _broken():
        raise takeover.FingerprintError("broken file")

    monkeypatch.setattr(takeover, "load_fingerprints", _broken)
    sample_context.config.use_takeover = True
    await takeover.run(sample_context)
    assert sample_context.sources_status["takeover"].status == "failed"


def test_cli_takeover_http_flag_exists() -> None:
    args = build_parser().parse_args(["scan", "-d", "example.com", "--takeover-http"])
    assert args.takeover_http is True


# ── Real aiohttp client against a loopback server ────────────────────────────


@pytest.mark.parametrize(
    ("body_offset", "expected"), [(0, "potential"), (takeover.MAX_BODY_BYTES, "not_vulnerable")]
)
async def test_real_client_body_cap_and_request_shape(
    sample_context: ScanContext, monkeypatch, body_offset, expected
) -> None:
    requests: list[tuple[str, str, str, str]] = []

    async def handler(request: web.Request) -> web.Response:
        requests.append(
            (request.method, request.path, request.host, request.headers["User-Agent"])
        )
        return web.Response(status=404, body=b"." * body_offset + b"NO-SUCH-SITE")

    await _serve_and_check(sample_context, monkeypatch, handler, expected)
    method, path, host, agent = requests[0]
    assert (method, path) == ("GET", "/")
    assert host.startswith("a.example.com:")
    assert agent.startswith("ShadowEnum-takeover-check/")


async def test_real_client_does_not_follow_redirects(
    sample_context: ScanContext, monkeypatch
) -> None:
    paths: list[str] = []

    async def handler(request: web.Request) -> web.Response:
        paths.append(request.path)
        raise web.HTTPFound("/next")

    await _serve_and_check(sample_context, monkeypatch, handler, "unknown")
    assert paths == ["/", "/"]  # one per scheme probe; "/next" is never requested


async def _serve_and_check(ctx: ScanContext, monkeypatch, handler, expected: str) -> None:
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0).start()
    port = runner.addresses[0][1]
    try:
        records = _chain_to("x.vuln.example")
        monkeypatch.setattr(takeover, "build_resolver", lambda *a, **k: FakeDNS(records))
        monkeypatch.setattr(takeover, "load_fingerprints", lambda: [VULN])
        monkeypatch.setattr(takeover, "_probe_url", lambda scheme, host: f"http://{host}:{port}/")
        ctx.config.use_takeover = True
        _enable_http(ctx)
        assert (await _check_one(ctx)).status == expected
    finally:
        await runner.cleanup()
