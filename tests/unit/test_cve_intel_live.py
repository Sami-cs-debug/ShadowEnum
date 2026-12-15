"""Tests for the live NVD / CISA KEV / FIRST EPSS providers in modules/cve_intel.py.

Unit tests never touch the network: aiohttp.ClientSession is replaced by a scripted
fake. The JSON fixtures below are built from the field names documented by (or, for
KEV, downloaded from) the real services; they are not captured production responses.

Tests marked ``@pytest.mark.lab`` talk to the real APIs, are deselected by default
(``-m 'not lab'``), and run with ``pytest -m lab tests/unit/test_cve_intel_live.py``.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest

from shadowenum.models import Host, Service
from shadowenum.modules import cve_intel
from shadowenum.modules.cve_intel import (
    _Cache,
    _epss_batches,
    _epss_lookup,
    _kev_lookup,
    _nvd_cvss,
    _nvd_query,
    _to_cpe23,
    default_cache_dir,
    run,
)
from shadowenum.retry import RateLimiter

CVE = "CVE-2021-41773"
CPE22 = "cpe:/a:apache:http_server:2.4.49"
CPE23 = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"

NVD_OK = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "format": "NVD_CVE",
    "version": "2.0",
    "timestamp": "2024-04-23T17:40:15.370",
    "vulnerabilities": [
        {
            "cve": {
                "id": CVE,
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {"version": "3.1", "baseScore": 7.5},
                        }
                    ]
                },
            }
        }
    ],
}
KEV_OK = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.11",
    "count": 2,
    "vulnerabilities": [
        {"cveID": CVE, "vendorProject": "Apache", "product": "HTTP Server"},
        {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2"},
    ],
}
EPSS_OK = {
    "status": "OK",
    "status-code": 200,
    "version": "1.0",
    "access": "public",
    "total": 1,
    "offset": 0,
    "limit": 100,
    "data": [{"cve": CVE, "epss": "0.972240000", "percentile": "0.999", "date": "2026-12-15"}],
}


# --------------------------------------------------------------------------- fakes


class Reply:
    def __init__(self, status: int = 200, body: Any = None, headers: dict | None = None) -> None:
        self.status = status
        self.body = body
        self.headers = headers or {}

    async def text(self) -> str:
        return self.body if isinstance(self.body, str) else json.dumps(self.body)


class _Ctx:
    def __init__(self, reply: Any) -> None:
        self.reply = reply

    async def __aenter__(self) -> Reply:
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply

    async def __aexit__(self, *exc: Any) -> None:
        return None


class FakeSession:
    """Scripted aiohttp.ClientSession: routes map a URL substring to a reply queue.

    The last reply in a queue repeats forever, so ``[Reply(429), Reply(200, ...)]``
    means "429 once, then success" and a single reply means "always this".
    """

    def __init__(self, routes: dict[str, list[Any]]) -> None:
        self.routes = {k: list(v) for k, v in routes.items()}
        self.calls: list[tuple[str, dict | None, dict | None]] = []
        self.closed = False

    def get(self, url: str, params: dict | None = None, headers: dict | None = None) -> _Ctx:
        self.calls.append((url, params, headers))
        for needle, queue in self.routes.items():
            if needle in url:
                return _Ctx(queue.pop(0) if len(queue) > 1 else queue[0])
        raise AssertionError(f"unexpected request to {url}")

    async def close(self) -> None:
        self.closed = True

    def to(self, needle: str) -> list[tuple[str, dict | None, dict | None]]:
        return [c for c in self.calls if needle in c[0]]


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cve_intel, "RETRY_BASE", 0.0)
    monkeypatch.setattr(cve_intel, "NVD_INTERVAL_NO_KEY", 0.0)
    monkeypatch.setattr(cve_intel, "NVD_INTERVAL_WITH_KEY", 0.0)
    monkeypatch.delenv("NVD_API_KEY", raising=False)


def install(monkeypatch: pytest.MonkeyPatch, routes: dict[str, list[Any]]) -> FakeSession:
    session = FakeSession(routes)
    monkeypatch.setattr(cve_intel.aiohttp, "ClientSession", lambda **kwargs: session)
    return session


def make_ctx(
    tmp_path: Path,
    providers: list[str],
    cpes: list[str] | None = None,
    version: str = "2.4.49",
    **config: Any,
) -> SimpleNamespace:
    host = Host(subdomain="www.example.test")
    host.services.append(Service(
        port=80, name="http", product="Apache httpd", version=version,
        cpe=[CPE22] if cpes is None else cpes, source="nmap",
    ))
    cfg = SimpleNamespace(
        intel_providers=providers, nvd_key=None,
        cache_dir=str(tmp_path / "cache"), no_cache=False,
    )
    for key, value in config.items():
        setattr(cfg, key, value)
    return SimpleNamespace(
        config=cfg, hosts={host.subdomain: host}, sources_status={},
        log=logging.getLogger("test"),
    )


def write_offline(path: Path, *, epss: dict | None = None, kev: list | None = None) -> Path:
    path.mkdir(exist_ok=True)
    files = {
        "kev.json": {"cve_ids": kev or []},
        "epss.json": {"scores": epss or {}},
        "cves.json": {"cves": {CVE: {"cvss": 7.5}}},
        "cves_by_cpe.json": {"matches": {CPE22: [CVE]}},
    }
    for name, data in files.items():
        (path / name).write_text(json.dumps(data), encoding="utf-8")
    return path


def cves(ctx: SimpleNamespace) -> list:
    return next(iter(ctx.hosts.values())).cves


def status(ctx: SimpleNamespace, provider: str):
    return ctx.sources_status[f"cve_intel_{provider}"]


NVD = "services.nvd.nist.gov"
KEV = "cisa.gov"  # matches both www.cisa.gov and raw.githubusercontent.com/cisagov/...
EPSS = "api.first.org"


# --------------------------------------------------------------------------- NVD


async def test_nvd_success(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)

    ref = cves(ctx)[0]
    assert (ref.id, ref.cvss, ref.confidence, ref.matched_cpe) == (CVE, 7.5, "high", CPE22)
    assert ref.source == "nmap"
    assert status(ctx, "nvd").status == "ok"
    _, params, headers = session.calls[0]
    assert params["cpeName"] == CPE23
    assert headers == {}  # no key configured: no apiKey header
    assert session.closed


async def test_nvd_key_from_config_and_env(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})
    await run(make_ctx(tmp_path, ["nvd"], nvd_key="cfg-key", no_cache=True))
    assert session.calls[0][2] == {"apiKey": "cfg-key"}

    monkeypatch.setenv("NVD_API_KEY", "env-key")
    session = install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})
    await run(make_ctx(tmp_path, ["nvd"], no_cache=True))
    assert session.calls[0][2] == {"apiKey": "env-key"}


async def test_nvd_404_fails_without_raising_and_hides_key(tmp_path, monkeypatch):
    install(monkeypatch, {NVD: [Reply(404, "", {"message": "Invalid apiKey"})]})
    ctx = make_ctx(tmp_path, ["nvd"], nvd_key="SECRETKEY123")
    await run(ctx)

    assert cves(ctx) == []
    assert status(ctx, "nvd").status == "failed"
    assert "404" in status(ctx, "nvd").message
    assert "SECRETKEY123" not in status(ctx, "nvd").message


async def test_nvd_429_then_success(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [Reply(429), Reply(200, NVD_OK)]})
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)

    assert len(session.calls) == 2
    assert status(ctx, "nvd").status == "ok"
    assert cves(ctx)[0].id == CVE


async def test_nvd_timeout(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [asyncio.TimeoutError()]})
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)

    assert len(session.calls) == cve_intel.RETRY_ATTEMPTS
    assert status(ctx, "nvd").status == "failed"
    assert "timed out" in status(ctx, "nvd").message


@pytest.mark.parametrize("body", ["{not json", {"unexpected": True}, {"vulnerabilities": "x",
                                                                      "totalResults": 1}])
async def test_nvd_malformed(tmp_path, monkeypatch, body):
    install(monkeypatch, {NVD: [Reply(200, body)]})
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)

    assert cves(ctx) == []
    assert status(ctx, "nvd").status == "failed"
    assert "malformed" in status(ctx, "nvd").message


async def test_nvd_network_error(tmp_path, monkeypatch):
    install(monkeypatch, {NVD: [aiohttp.ClientConnectionError("boom")]})
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)
    assert status(ctx, "nvd").status == "failed"
    assert "network error" in status(ctx, "nvd").message


async def test_nvd_skips_cpe_without_exact_version(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})
    ctx = make_ctx(tmp_path, ["nvd"], cpes=["cpe:/a:apache:http_server"], version="")
    await run(ctx)

    assert session.calls == []
    assert status(ctx, "nvd").status == "skipped"


async def test_nvd_pagination(tmp_path, monkeypatch):
    def page(ids, start):
        return {
            "resultsPerPage": len(ids), "startIndex": start, "totalResults": 3,
            "vulnerabilities": [{"cve": {"id": i}} for i in ids],
        }
    session = install(monkeypatch, {NVD: [
        Reply(200, page(["CVE-2020-0001", "CVE-2020-0002"], 0)),
        Reply(200, page(["CVE-2020-0003"], 2)),
    ]})
    found = await _nvd_query(session, CPE23, {}, RateLimiter(1e9, 1))

    assert sorted(found) == ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003"]
    assert [c[1]["startIndex"] for c in session.calls] == [0, 2]


async def test_nvd_circuit_breaker_stops_hammering_a_dead_api(tmp_path, monkeypatch):
    session = install(monkeypatch, {NVD: [asyncio.TimeoutError()]})
    cpes = [f"cpe:/a:vendor:product{i}:1.0" for i in range(6)]
    ctx = make_ctx(tmp_path, ["nvd"], cpes=cpes, version="1.0")
    await run(ctx)

    assert len(session.calls) == cve_intel.MAX_CONSECUTIVE_NVD_FAILURES * cve_intel.RETRY_ATTEMPTS
    assert status(ctx, "nvd").status == "failed"
    assert "aborted" in status(ctx, "nvd").message


def test_nvd_cvss_selection():
    def metric(version_key, score, kind="Primary"):
        return {version_key: [{"type": kind, "cvssData": {"baseScore": score}}]}

    both = {"metrics": {**metric("cvssMetricV31", 9.8), **metric("cvssMetricV30", 5.0)}}
    assert _nvd_cvss(both) == 9.8
    assert _nvd_cvss({"metrics": metric("cvssMetricV30", 5.0)}) == 5.0
    assert _nvd_cvss({"metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 7.0}}]}}) is None
    assert _nvd_cvss({}) is None
    two = {"metrics": {"cvssMetricV31": [
        {"type": "Secondary", "cvssData": {"baseScore": 4.0}},
        {"type": "Primary", "cvssData": {"baseScore": 6.0}},
    ]}}
    assert _nvd_cvss(two) == 6.0
    with pytest.raises(ValueError):
        _nvd_cvss({"metrics": metric("cvssMetricV31", 11.0)})


@pytest.mark.parametrize("cpe,expected", [
    (CPE22, CPE23),
    ("cpe:/a:openbsd:openssh:9.2p1", "cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*"),
    ("cpe:/o:linux:linux_kernel", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"),
    (CPE23, CPE23),
    ("cpe:/a:vendor:prod:1.0::~~~x~~", None),  # packed edition: not converted
    ("cpe:/a:vendor:pr%2fod:1.0", None),       # percent-encoding: not converted
    ("cpe:2.3:a:vendor:pr\\:od:1.0:*:*:*:*:*:*:*", None),
    ("not-a-cpe", None),
    ("cpe:/a:vendor", None),
])
def test_to_cpe23(cpe, expected):
    assert _to_cpe23(cpe) == expected


# --------------------------------------------------------------------------- KEV


async def test_kev_success_marks_p1_and_caches(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    session = install(monkeypatch, {KEV: [Reply(200, KEV_OK)]})
    ctx = make_ctx(tmp_path, ["kev"])
    await run(ctx, offline_dir=offline)

    ref = cves(ctx)[0]
    assert ref.kev is True and ref.priority == "P1"
    assert "KEV entries" in status(ctx, "kev").message
    assert len(session.calls) == 1
    assert (tmp_path / "cache" / "kev.json").is_file()

    # Second run: served from the 24h cache, no request at all.
    session2 = install(monkeypatch, {KEV: [Reply(500)]})
    ctx2 = make_ctx(tmp_path, ["kev"])
    await run(ctx2, offline_dir=offline)
    assert session2.calls == []
    assert cves(ctx2)[0].kev is True
    assert "cached" in status(ctx2, "kev").message


async def test_kev_cache_expiry_and_no_cache(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    install(monkeypatch, {KEV: [Reply(200, KEV_OK)]})
    await run(make_ctx(tmp_path, ["kev"]), offline_dir=offline)

    # --no-cache ignores a fresh cache entry and does not write one.
    session = install(monkeypatch, {KEV: [Reply(200, KEV_OK)]})
    await run(make_ctx(tmp_path, ["kev"], no_cache=True), offline_dir=offline)
    assert len(session.calls) == 1

    # An entry older than the TTL is refetched.
    cache_file = tmp_path / "cache" / "kev.json"
    stale = json.loads(cache_file.read_text())
    stale["ids"]["ts"] -= cve_intel.CACHE_TTL + 5
    cache_file.write_text(json.dumps(stale))
    session = install(monkeypatch, {KEV: [Reply(200, KEV_OK)]})
    await run(make_ctx(tmp_path, ["kev"]), offline_dir=offline)
    assert len(session.calls) == 1


async def test_kev_not_fetched_when_no_cves_found(tmp_path, monkeypatch):
    session = install(monkeypatch, {KEV: [Reply(200, KEV_OK)]})
    ctx = make_ctx(tmp_path, ["kev"], cpes=[])
    await run(ctx)
    assert session.calls == []
    assert status(ctx, "kev").status == "ok"


async def test_kev_falls_back_to_github_mirror(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    session = install(monkeypatch, {
        "www.cisa.gov": [Reply(404)],
        "raw.githubusercontent.com": [Reply(200, KEV_OK)],
    })
    ctx = make_ctx(tmp_path, ["kev"])
    await run(ctx, offline_dir=offline)

    assert status(ctx, "kev").status == "ok"
    assert "raw.githubusercontent.com" in status(ctx, "kev").message
    assert cves(ctx)[0].kev is True
    assert len(session.calls) == 2


@pytest.mark.parametrize("reply,needle", [
    (Reply(404), "404"),
    (asyncio.TimeoutError(), "timed out"),
    (Reply(200, "<html>not json</html>"), "malformed"),
    (Reply(200, {"vulnerabilities": "nope"}), "malformed"),
    (Reply(200, {"vulnerabilities": [{"cveID": "bogus"}]}), "malformed"),
])
async def test_kev_failures_keep_offline_results(tmp_path, monkeypatch, reply, needle):
    offline = write_offline(tmp_path / "offline", kev=[CVE])
    install(monkeypatch, {KEV: [reply]})
    ctx = make_ctx(tmp_path, ["kev"])
    await run(ctx, offline_dir=offline)

    assert status(ctx, "kev").status == "failed"
    assert needle in status(ctx, "kev").message
    assert cves(ctx)[0].kev is True  # offline KEV data still applied


async def test_kev_429_then_success(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    session = install(monkeypatch, {KEV: [Reply(429), Reply(200, KEV_OK)]})
    ctx = make_ctx(tmp_path, ["kev"])
    await run(ctx, offline_dir=offline)
    assert len(session.calls) == 2
    assert status(ctx, "kev").status == "ok"


# --------------------------------------------------------------------------- EPSS


async def test_epss_success(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    session = install(monkeypatch, {EPSS: [Reply(200, EPSS_OK)]})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)

    ref = cves(ctx)[0]
    assert ref.epss == pytest.approx(0.97224)
    assert ref.priority == "P1"
    assert status(ctx, "epss").status == "ok"
    assert session.calls[0][1] == {"cve": CVE}


async def test_epss_accepts_numeric_scores(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    body = {"data": [{"cve": CVE, "epss": 0.25}]}
    install(monkeypatch, {EPSS: [Reply(200, body)]})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)
    assert cves(ctx)[0].epss == 0.25


@pytest.mark.parametrize("replies,needle", [
    ([Reply(404)], "404"),
    ([asyncio.TimeoutError()], "timed out"),
    ([Reply(200, "{broken")], "malformed"),
    ([Reply(200, {"status": "OK"})], "malformed"),
    ([Reply(200, {"data": [{"cve": CVE, "epss": "abc"}]})], "malformed"),
    ([Reply(200, {"data": [{"cve": CVE, "epss": "7"}]})], "malformed"),
])
async def test_epss_failures(tmp_path, monkeypatch, replies, needle):
    offline = write_offline(tmp_path / "offline")
    install(monkeypatch, {EPSS: replies})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)

    assert status(ctx, "epss").status == "failed"
    assert needle in status(ctx, "epss").message
    assert cves(ctx)[0].epss is None  # no score invented


async def test_epss_429_then_success(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    session = install(monkeypatch, {EPSS: [Reply(429), Reply(200, EPSS_OK)]})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)
    assert len(session.calls) == 2
    assert cves(ctx)[0].epss == pytest.approx(0.97224)


async def test_epss_skips_cves_with_offline_score(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline", epss={CVE: 0.2})
    session = install(monkeypatch, {EPSS: [Reply(200, EPSS_OK)]})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)

    assert session.calls == []
    assert cves(ctx)[0].epss == 0.2  # offline value wins


def test_epss_batches_respect_documented_limits():
    ids = [f"CVE-2024-{n:06d}" for n in range(1, 251)]
    batches = _epss_batches(ids)
    assert [i for b in batches for i in b] == ids
    for batch in batches:
        assert len(batch) <= cve_intel.EPSS_MAX_IDS
        assert len(",".join(batch)) <= cve_intel.EPSS_MAX_CHARS < 2000
    assert _epss_batches([]) == []


async def test_epss_cache_serves_repeat_lookups(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    install(monkeypatch, {EPSS: [Reply(200, EPSS_OK)]})
    await run(make_ctx(tmp_path, ["epss"]), offline_dir=offline)
    session = install(monkeypatch, {EPSS: [Reply(500)]})
    ctx = make_ctx(tmp_path, ["epss"])
    await run(ctx, offline_dir=offline)
    assert session.calls == []
    assert cves(ctx)[0].epss == pytest.approx(0.97224)


# --------------------------------------------------------------------------- combined


async def test_all_three_providers_together(tmp_path, monkeypatch):
    session = install(monkeypatch, {
        NVD: [Reply(200, NVD_OK)], KEV: [Reply(200, KEV_OK)], EPSS: [Reply(200, EPSS_OK)],
    })
    ctx = make_ctx(tmp_path, ["nvd", "kev", "epss"])
    await run(ctx)

    ref = cves(ctx)[0]
    assert (ref.id, ref.cvss, ref.kev, ref.priority) == (CVE, 7.5, True, "P1")
    assert ref.epss == pytest.approx(0.97224)
    assert all(status(ctx, p).status == "ok" for p in ("nvd", "kev", "epss"))
    assert len(session.calls) == 3


async def test_offline_and_live_share_one_scan_and_offline_values_win(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")  # offline cvss 7.5, no EPSS, no KEV
    nvd_other = json.loads(json.dumps(NVD_OK))
    nvd_other["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "baseScore"
    ] = 9.9
    install(monkeypatch, {NVD: [Reply(200, nvd_other)], KEV: [Reply(200, KEV_OK)]})
    ctx = make_ctx(tmp_path, ["nvd", "kev"])
    await run(ctx, offline_dir=offline)

    ref = cves(ctx)[0]
    assert ref.cvss == 7.5      # offline wins over live
    assert ref.kev is True      # live KEV augments offline


async def test_one_provider_down_does_not_stop_the_others(tmp_path, monkeypatch):
    install(monkeypatch, {
        NVD: [Reply(503)], KEV: [Reply(200, KEV_OK)], EPSS: [Reply(200, EPSS_OK)],
    })
    offline = write_offline(tmp_path / "offline")
    ctx = make_ctx(tmp_path, ["nvd", "kev", "epss"])
    await run(ctx, offline_dir=offline)

    assert status(ctx, "nvd").status == "failed"
    assert "503" in status(ctx, "nvd").message
    assert status(ctx, "kev").status == "ok" and status(ctx, "epss").status == "ok"
    assert cves(ctx)[0].kev is True


async def test_unexpected_exception_never_escapes_run(tmp_path, monkeypatch):
    install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})

    async def boom(*args, **kwargs):
        raise RuntimeError("internal bug")

    monkeypatch.setattr(cve_intel, "_nvd_lookup", boom)
    ctx = make_ctx(tmp_path, ["nvd"])
    await run(ctx)  # must not raise
    assert status(ctx, "nvd").status == "failed"


async def test_session_creation_failure_is_reported(tmp_path, monkeypatch):
    def broken(**kwargs):
        raise RuntimeError("no session")

    monkeypatch.setattr(cve_intel.aiohttp, "ClientSession", broken)
    ctx = make_ctx(tmp_path, ["nvd", "kev"])
    await run(ctx)
    assert status(ctx, "nvd").status == "failed"
    assert status(ctx, "kev").status == "failed"


async def test_unknown_provider_is_reported_not_raised(tmp_path):
    ctx = make_ctx(tmp_path, ["cvedb"])
    await run(ctx)
    assert status(ctx, "cvedb").status == "failed"
    assert "not implemented" in status(ctx, "cvedb").message


async def test_no_offline_and_no_providers_still_raises(tmp_path):
    ctx = make_ctx(tmp_path, [])
    with pytest.raises(ValueError, match="offline_dir"):
        await run(ctx)


async def test_invalid_offline_data_still_raises_before_any_request(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    (offline / "epss.json").write_text('{"scores": {"CVE-2099-0001": 2}}', encoding="utf-8")
    session = install(monkeypatch, {NVD: [Reply(200, NVD_OK)]})
    with pytest.raises(ValueError, match="EPSS"):
        await run(make_ctx(tmp_path, ["nvd"]), offline_dir=offline)
    assert session.calls == []


# --------------------------------------------------------------------------- engine wiring


async def _engine_cve_stage(tmp_path, providers, offline=None):
    from shadowenum.config import Config
    from shadowenum.context import ScanContext
    from shadowenum.engine import ScanEngine

    cfg = Config(
        domain="example.test", intel_providers=providers, cache_dir=str(tmp_path / "cache"),
        intel_offline_dir=str(offline) if offline else None, silent=True,
    )
    engine = ScanEngine(cfg)
    stage = dict(engine._default_stages())["cve_intel"]
    ctx = ScanContext(config=cfg, scope=None)
    host = ctx.merge_host("www.example.test", ips=["93.184.216.34"])
    host.services.append(Service(port=80, version="2.4.49", cpe=[CPE22], source="nmap"))
    await stage(ctx)
    return ctx


async def test_engine_reports_stage_failed_when_every_live_provider_is_down(
    tmp_path, monkeypatch
):
    install(monkeypatch, {NVD: [Reply(503)]})
    ctx = await _engine_cve_stage(tmp_path, ["nvd"])
    assert ctx.sources_status["cve_intel"].status == "failed"
    assert "HTTP 503" in ctx.sources_status["cve_intel"].message
    assert ctx.sources_status["cve_intel_nvd"].status == "failed"


async def test_engine_live_success_and_offline_together(tmp_path, monkeypatch):
    offline = write_offline(tmp_path / "offline")
    install(monkeypatch, {NVD: [Reply(200, NVD_OK)], KEV: [Reply(200, KEV_OK)]})
    ctx = await _engine_cve_stage(tmp_path, ["nvd", "kev"], offline=offline)

    assert ctx.sources_status["cve_intel"].status == "ok"
    ref = ctx.hosts["www.example.test"].cves[0]
    assert (ref.id, ref.kev) == (CVE, True)


# --------------------------------------------------------------------------- cache paths


def test_default_cache_dir_linux(monkeypatch):
    monkeypatch.setattr(cve_intel.sys, "platform", "linux")
    monkeypatch.setattr(cve_intel.Path, "home", classmethod(lambda cls: Path("/home/u")))
    assert default_cache_dir() == Path("/home/u/.cache/shadowenum")


def test_default_cache_dir_windows(monkeypatch):
    monkeypatch.setattr(cve_intel.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", "/appdata/Local")
    assert default_cache_dir() == Path("/appdata/Local/shadowenum/cache")


def test_cache_survives_corrupt_file_and_unwritable_dir(tmp_path):
    corrupt = tmp_path / "c"
    corrupt.mkdir()
    (corrupt / "kev.json").write_text("{garbage", encoding="utf-8")
    cache = _Cache(corrupt)
    assert cache.get("kev", "ids") is None
    cache.put("kev", "ids", ["CVE-2020-0001"])
    assert _Cache(corrupt).get("kev", "ids") == ["CVE-2020-0001"]

    blocker = tmp_path / "file"
    blocker.write_text("x")
    _Cache(blocker / "sub").put("x", "k", 1)  # mkdir fails: swallowed, no exception


# --------------------------------------------------------------------------- live (lab)
# These call the real services. They are deselected by default; run them with
#   pytest -m lab tests/unit/test_cve_intel_live.py
# They fail (not skip) if the API is unreachable, so a lab run never hides an outage.


@pytest.mark.lab
async def test_live_nvd_real_api():
    timeout = aiohttp.ClientTimeout(total=cve_intel.REQUEST_TIMEOUT)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        found = await _nvd_query(session, CPE23, {}, RateLimiter(1.0 / 6.5, 1))
    assert CVE in found
    assert found[CVE] is None or 0 <= found[CVE] <= 10


@pytest.mark.lab
async def test_live_kev_real_feed():
    timeout = aiohttp.ClientTimeout(total=cve_intel.REQUEST_TIMEOUT)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        ids, result = await _kev_lookup(session, _Cache(None))
    assert result.status == "ok", result.message
    assert "CVE-2021-44228" in ids and len(ids) > 1000


@pytest.mark.lab
async def test_live_epss_real_api():
    timeout = aiohttp.ClientTimeout(total=cve_intel.REQUEST_TIMEOUT)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        scores, result = await _epss_lookup(session, ["CVE-2021-44228"], _Cache(None))
    assert result.status == "ok", result.message
    assert 0 < scores["CVE-2021-44228"] <= 1
