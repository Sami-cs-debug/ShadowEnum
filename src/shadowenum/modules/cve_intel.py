"""CVE intelligence: offline demo files plus optional live NVD, CISA KEV and FIRST EPSS.

Offline mode (unchanged) uses the ShadowEnum demo interchange format. All four
files are required:

* kev.json: {"cve_ids": ["CVE-2099-0001"]}
* epss.json: {"scores": {"CVE-2099-0001": 0.5}}
* cves.json: {"cves": {"CVE-2099-0001": {"cvss": 9.0,
  "banner_signatures": ["example signature"]}}}
* cves_by_cpe.json: {"matches": {"cpe:...": ["CVE-2099-0001"]}}

These are local interchange formats, not representations of upstream APIs.
CPE matching is exact; banner signatures are case-insensitive substrings.
Neither match establishes that a host is actually affected.

Live mode is enabled by ``ctx.config.intel_providers`` (any of "nvd", "kev",
"epss") and supplements offline data; both may be used in the same scan:

* nvd: NVD CVE API 2.0, one query per service CPE that has an exact version.
* kev: CISA Known Exploited Vulnerabilities JSON feed, once per run.
* epss: FIRST EPSS API, batched, only for CVEs that have no offline EPSS score.

Merge rule: offline values win where present (so offline results never change
when live providers are added); live data fills gaps and KEV membership is the
union of both. A failing provider never raises out of ``run()``: it records
``ctx.sources_status["cve_intel_<provider>"] = SourceStatus("failed", ...)`` and
the scan continues with whatever else succeeded. Invalid offline files still
raise before any host is changed, exactly as before.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
import yaml

from shadowenum import __version__
from shadowenum.context import ScanContext
from shadowenum.models import CveRef, SourceStatus
from shadowenum.retry import RateLimiter, RetryableHTTPError, with_retry

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_THRESHOLDS = yaml.safe_load(
    (Path(__file__).parent.parent / "data" / "rules" / "cve_thresholds.yaml").read_text(
        encoding="utf-8"
    )
)

# ---------------------------------------------------------------------------
# Live provider constants
# ---------------------------------------------------------------------------

LIVE_PROVIDERS: tuple[str, ...] = ("nvd", "kev", "epss")

# VERIFY: endpoint, `cpeName`, `apiKey` header, `vulnerabilities[].cve.id` and the
# `metrics.cvssMetricV31/V30[].cvssData.baseScore` path come from NVD's developer
# docs and third-party samples; they were NOT confirmed with a real response.
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD documents 5 requests / rolling 30 s without a key and 50 / 30 s with one.
# Intervals include a safety margin (6.0 s and 0.6 s would be the exact limits).
NVD_INTERVAL_NO_KEY = 6.5
NVD_INTERVAL_WITH_KEY = 0.7
NVD_PAGE_SIZE = 2000  # documented default and maximum resultsPerPage
NVD_MAX_PAGES = 3

# VERIFY: the cisa.gov URL is from memory and could not be fetched here. The
# second URL is CISA's own kev-data repository; the JSON structure
# (`vulnerabilities[].cveID`) was confirmed from a real download of that file.
KEV_URLS: tuple[str, ...] = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)

# Confirmed from the FIRST docs: `cve` takes comma-separated IDs, max 2000
# characters including commas; `epss` and `percentile` are returned as strings.
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_MAX_CHARS = 1900  # documented limit is 2000; keep a margin
EPSS_MAX_IDS = 100  # default response `limit` is 100

REQUEST_TIMEOUT = 10.0
RETRY_ATTEMPTS = 3
RETRY_BASE = 0.5
CACHE_TTL = 24 * 3600.0
MAX_CONSECUTIVE_NVD_FAILURES = 2

_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
_RETRY_ON = (RetryableHTTPError, aiohttp.ClientError, asyncio.TimeoutError)


class _ProviderError(Exception):
    """Non-retryable provider failure with a short, secret-free reason."""


# ---------------------------------------------------------------------------
# Offline loading (unchanged behaviour)
# ---------------------------------------------------------------------------


def _read_object(directory: Path, name: str, key: str, expected: type) -> Any:
    with (directory / name).open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get(key), expected):
        raise ValueError(f"{name} must contain {key!r} as {expected.__name__}")
    return data[key]


def _score(value: Any, maximum: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or not 0 <= result <= maximum:
        raise ValueError(f"{label} must be between 0 and {maximum:g}")
    return result


def _id(value: Any) -> str:
    if not isinstance(value, str) or not _CVE_ID.fullmatch(value):
        raise ValueError(f"invalid CVE ID: {value!r}")
    return value


def _load(directory: Path) -> tuple[set[str], dict[str, float], dict, dict]:
    kev_raw = _read_object(directory, "kev.json", "cve_ids", list)
    epss_raw = _read_object(directory, "epss.json", "scores", dict)
    cves = _read_object(directory, "cves.json", "cves", dict)
    matches = _read_object(directory, "cves_by_cpe.json", "matches", dict)

    kev = {_id(item) for item in kev_raw}
    epss = {_id(key): _score(value, 1, f"EPSS for {key}")
            for key, value in epss_raw.items()}

    for cve_id, record in cves.items():
        _id(cve_id)
        if not isinstance(record, dict):
            raise ValueError(f"record for {cve_id} must be an object")
        if record.get("cvss") is not None:
            _score(record["cvss"], 10, f"CVSS for {cve_id}")
        signatures = record.get("banner_signatures", [])
        if not isinstance(signatures, list) or any(
            not isinstance(s, str) or not s.strip() for s in signatures
        ):
            raise ValueError(f"banner signatures for {cve_id} must be nonempty strings")

    for cpe, ids in matches.items():
        if not isinstance(cpe, str) or not cpe or not isinstance(ids, list):
            raise ValueError("CPE matches must map nonempty strings to lists")
        for cve_id in ids:
            _id(cve_id)
            if cve_id not in cves:
                raise ValueError(f"CPE match references missing record {cve_id}")

    return kev, epss, cves, matches


def _priority(kev: bool, epss: float | None, cvss: float | None) -> str:
    t = _THRESHOLDS
    # A missing score never raises the priority.
    likely = -1.0 if epss is None else epss
    score = -1.0 if cvss is None else cvss
    if kev or likely >= t["p1_epss"]:
        return "P1"
    if likely >= t["p2_epss"] or (score >= t["p2_cvss"] and likely >= t["p2_cvss_epss"]):
        return "P2"
    if score >= t["p3_cvss"] or likely >= t["p3_epss"]:
        return "P3"
    return "P4"


def _exact_version(cpe: str, version: str) -> bool:
    """Conservatively recognize an unescaped, exact CPE version."""
    if not version or "\\" in cpe or "\\" in version:
        return False
    parts = cpe.split(":")
    if cpe.startswith("cpe:2.3:") and len(parts) == 13:
        cpe_version = parts[5]
    elif cpe.startswith("cpe:/") and 5 <= len(parts) <= 9:
        cpe_version = parts[4]
    else:
        return False
    # Nmap appends distro text to the version ("9.2p1 Debian 2+deb12u3").
    return cpe_version not in ("", "*", "-") and cpe_version == version.split()[0]


# ---------------------------------------------------------------------------
# Cache (stdlib only)
# ---------------------------------------------------------------------------


def default_cache_dir() -> Path:
    """Return ~/.cache/shadowenum (Linux/macOS) or %LOCALAPPDATA%\\shadowenum\\cache."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        if base:
            return Path(base) / "shadowenum" / "cache"
    return Path.home() / ".cache" / "shadowenum"


class _Cache:
    """Tiny JSON file cache: one file per namespace, entries expire after a TTL.

    Every failure (unwritable directory, corrupt file) is swallowed: a broken
    cache must never affect a scan. ``directory=None`` disables caching.
    """

    def __init__(self, directory: Path | None, ttl: float = CACHE_TTL) -> None:
        self._dir = directory
        self._ttl = ttl
        self._data: dict[str, dict[str, Any]] = {}

    def _load_ns(self, ns: str) -> dict[str, Any]:
        if ns not in self._data:
            entries: dict[str, Any] = {}
            if self._dir is not None:
                try:
                    raw = json.loads((self._dir / f"{ns}.json").read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        entries = raw
                except (OSError, ValueError):
                    entries = {}
            self._data[ns] = entries
        return self._data[ns]

    def get(self, ns: str, key: str) -> Any | None:
        if self._dir is None:
            return None
        entry = self._load_ns(ns).get(key)
        if not isinstance(entry, dict) or not isinstance(entry.get("ts"), (int, float)):
            return None
        if time.time() - entry["ts"] > self._ttl or entry["ts"] > time.time() + 60:
            return None
        return entry.get("value")

    def put_many(self, ns: str, items: dict[str, Any]) -> None:
        if self._dir is None or not items:
            return
        entries = self._load_ns(ns)
        now = time.time()
        for key, value in items.items():
            entries[key] = {"ts": now, "value": value}
        try:
            self._dir.mkdir(parents=True, exist_ok=True)
            tmp = self._dir / f"{ns}.json.{os.getpid()}.tmp"
            tmp.write_text(json.dumps(entries), encoding="utf-8")
            os.replace(tmp, self._dir / f"{ns}.json")
        except OSError:
            pass

    def put(self, ns: str, key: str, value: Any) -> None:
        self.put_many(ns, {key: value})


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------


async def _get_json(
    session: aiohttp.ClientSession,
    url: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    before: Any = None,
) -> Any:
    """GET `url` and return parsed JSON, retrying transient failures with backoff.

    Raises RetryableHTTPError / TimeoutError / aiohttp.ClientError after the last
    attempt, _ProviderError for non-retryable HTTP statuses, ValueError for bad JSON.
    """

    async def attempt() -> Any:
        if before is not None:
            await before()
        async with session.get(url, params=params, headers=headers) as resp:
            status = resp.status
            if status in _RETRYABLE_STATUS:
                raise RetryableHTTPError(status)
            if status != 200:
                # NVD documents a `message` response header on client errors.
                note = str(resp.headers.get("message", "")).strip()[:80]
                raise _ProviderError(f"HTTP {status}" + (f" ({note})" if note else ""))
            text = await resp.text()
        return json.loads(text)

    return await with_retry(attempt, attempts=RETRY_ATTEMPTS, base=RETRY_BASE, retry_on=_RETRY_ON)


def _reason(exc: BaseException) -> str:
    """Short, secret-free description of a provider failure."""
    if isinstance(exc, RetryableHTTPError):
        return f"HTTP {exc.status} after {RETRY_ATTEMPTS} attempts"
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return f"timed out ({REQUEST_TIMEOUT:g}s) after {RETRY_ATTEMPTS} attempts"
    if isinstance(exc, aiohttp.ClientError):
        return f"network error ({type(exc).__name__})"
    if isinstance(exc, _ProviderError):
        return str(exc)
    if isinstance(exc, (ValueError, KeyError, TypeError, AttributeError)):
        return f"malformed response: {str(exc)[:100] or type(exc).__name__}"
    return f"unexpected error ({type(exc).__name__})"


# ---------------------------------------------------------------------------
# NVD
# ---------------------------------------------------------------------------


def _to_cpe23(cpe: str) -> str | None:
    """Return a 13-field CPE 2.3 formatted name for NVD, or None if unsupported.

    Nmap emits CPE 2.2 URIs ("cpe:/a:vendor:product:version"); NVD's `cpeName`
    wants the 2.3 formatted string. Escaped/percent-encoded or packed-edition
    names are not converted (returned as None) rather than guessed.
    """
    if not isinstance(cpe, str) or "\\" in cpe or "%" in cpe:
        return None
    if cpe.startswith("cpe:2.3:"):
        parts = cpe.split(":")
        return cpe if len(parts) == 13 and parts[4] else None
    if cpe.startswith("cpe:/"):
        fields = cpe[5:].split(":")
        if not 3 <= len(fields) <= 7 or not fields[2] or fields[0] not in ("a", "o", "h"):
            return None
        fields += [""] * (7 - len(fields))
        if fields[5].startswith("~"):
            return None
        fields = [f or "*" for f in fields]
        return "cpe:2.3:" + ":".join(fields) + ":*:*:*:*"
    return None


def _has_exact_version(cpe23: str) -> bool:
    return cpe23.split(":")[5] not in ("", "*", "-")


def _nvd_cvss(cve: dict[str, Any]) -> float | None:
    """CVSS v3.x base score, preferring v3.1 and NVD's own ("Primary") assessment."""
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        ordered = sorted(
            (e for e in entries if isinstance(e, dict)),
            key=lambda e: e.get("type") != "Primary",
        )
        if ordered:
            return _score(ordered[0]["cvssData"]["baseScore"], 10, "NVD baseScore")
    return None


async def _nvd_query(
    session: aiohttp.ClientSession,
    cpe23: str,
    headers: dict[str, str],
    limiter: RateLimiter,
) -> dict[str, float | None]:
    found: dict[str, float | None] = {}
    start = 0
    for _ in range(NVD_MAX_PAGES):
        params = {"cpeName": cpe23, "resultsPerPage": NVD_PAGE_SIZE, "startIndex": start}
        data = await _get_json(session, NVD_URL, params, headers, before=limiter.acquire)
        vulns = data["vulnerabilities"]
        total = data["totalResults"]
        if not isinstance(vulns, list) or isinstance(total, bool) or not isinstance(total, int):
            raise ValueError("unexpected NVD envelope")
        for item in vulns:
            cve = item["cve"]
            found[_id(cve["id"])] = _nvd_cvss(cve)
        start += len(vulns)
        if not vulns or start >= total:
            break
    return found


async def _nvd_lookup(
    session: aiohttp.ClientSession,
    cpes: dict[str, str],
    key: str | None,
    cache: _Cache,
) -> tuple[dict[str, dict[str, float | None]], SourceStatus]:
    """Look up each CPE; return {original cpe: {cve_id: cvss}} and a provider status."""
    headers = {"apiKey": key} if key else {}
    interval = NVD_INTERVAL_WITH_KEY if key else NVD_INTERVAL_NO_KEY
    limiter = RateLimiter(rate_per_second=1.0 / interval if interval > 0 else 1e9, burst=1)

    by_cpe23: dict[str, dict[str, float | None]] = {}
    failures: list[str] = []
    consecutive = 0
    aborted = False
    for cpe23 in sorted(set(cpes.values())):
        cached = cache.get("nvd", cpe23)
        if isinstance(cached, dict):
            by_cpe23[cpe23] = cached
            continue
        if consecutive >= MAX_CONSECUTIVE_NVD_FAILURES:
            aborted = True
            break
        try:
            found = await _nvd_query(session, cpe23, headers, limiter)
        except Exception as exc:  # noqa: BLE001 - a dead API must not crash the scan
            failures.append(_reason(exc))
            consecutive += 1
            continue
        consecutive = 0
        by_cpe23[cpe23] = found
        cache.put("nvd", cpe23, found)

    results = {cpe: by_cpe23[c23] for cpe, c23 in cpes.items() if c23 in by_cpe23}
    total = len(set(cpes.values()))
    done = len(by_cpe23)
    cves = len({cve for hits in by_cpe23.values() for cve in hits})
    if failures or aborted:
        detail = failures[-1] if failures else "unreachable"
        suffix = "; aborted remaining lookups" if aborted else ""
        return results, SourceStatus(
            "failed", f"{done}/{total} CPE lookups succeeded ({cves} CVEs); {detail}{suffix}"
        )
    return results, SourceStatus("ok", f"{done} CPE lookups, {cves} CVEs")


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------


def _parse_kev(data: Any) -> set[str]:
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("KEV feed has no 'vulnerabilities' list")
    return {_id(item["cveID"]) for item in data["vulnerabilities"]}


async def _kev_lookup(
    session: aiohttp.ClientSession, cache: _Cache
) -> tuple[set[str], SourceStatus]:
    cached = cache.get("kev", "ids")
    if isinstance(cached, list):
        try:
            ids = {_id(item) for item in cached}
        except ValueError:
            ids = set()
        if ids:
            return ids, SourceStatus("ok", f"{len(ids)} KEV entries (cached)")

    reasons: list[str] = []
    for url in KEV_URLS:
        host = url.split("/")[2]
        try:
            ids = _parse_kev(await _get_json(session, url))
        except Exception as exc:  # noqa: BLE001
            reasons.append(f"{host}: {_reason(exc)}")
            continue
        cache.put("kev", "ids", sorted(ids))
        return ids, SourceStatus("ok", f"{len(ids)} KEV entries from {host}")
    return set(), SourceStatus("failed", "; ".join(reasons))


# ---------------------------------------------------------------------------
# FIRST EPSS
# ---------------------------------------------------------------------------


def _epss_batches(ids: list[str]) -> list[list[str]]:
    batches: list[list[str]] = []
    current: list[str] = []
    length = 0
    for cve_id in ids:
        added = len(cve_id) + (1 if current else 0)
        if current and (len(current) >= EPSS_MAX_IDS or length + added > EPSS_MAX_CHARS):
            batches.append(current)
            current, length, added = [], 0, len(cve_id)
        current.append(cve_id)
        length += added
    if current:
        batches.append(current)
    return batches


def _parse_epss(data: Any, wanted: set[str]) -> dict[str, float]:
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("EPSS response has no 'data' list")
    scores: dict[str, float] = {}
    for item in data["data"]:
        cve_id = _id(str(item["cve"]).upper())
        # FIRST returns the score as a string ("0.972240000"); accept numbers too.
        raw = item["epss"]
        number = float(raw) if isinstance(raw, str) else raw
        score = _score(number, 1, f"EPSS for {cve_id}")
        if cve_id in wanted:
            scores[cve_id] = score
    return scores


async def _epss_lookup(
    session: aiohttp.ClientSession, ids: list[str], cache: _Cache
) -> tuple[dict[str, float], SourceStatus]:
    scores: dict[str, float] = {}
    missing: list[str] = []
    for cve_id in ids:
        cached = cache.get("epss", cve_id)
        if isinstance(cached, (int, float)) and not isinstance(cached, bool) and 0 <= cached <= 1:
            scores[cve_id] = float(cached)
        else:
            missing.append(cve_id)

    failure = ""
    for batch in _epss_batches(missing):
        try:
            data = await _get_json(session, EPSS_URL, {"cve": ",".join(batch)})
            got = _parse_epss(data, set(batch))
        except Exception as exc:  # noqa: BLE001
            failure = _reason(exc)
            break
        scores.update(got)
        cache.put_many("epss", dict(got))

    summary = f"{len(scores)}/{len(ids)} CVEs scored"
    if failure:
        return scores, SourceStatus("failed", f"{summary}; {failure}")
    return scores, SourceStatus("ok", summary)


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _set_status(ctx: Any, provider: str, status: SourceStatus) -> None:
    statuses = getattr(ctx, "sources_status", None)
    if statuses is not None:
        statuses[f"cve_intel_{provider}"] = status


def _requested_providers(ctx: Any) -> list[str]:
    raw = getattr(ctx.config, "intel_providers", None) or []
    seen: list[str] = []
    for item in raw:
        name = str(item).strip().lower()
        if name and name not in seen:
            seen.append(name)
    return seen


def _observe(
    host: Any,
    cpe_matches: dict[str, list[str]],
    records: dict[str, Any],
    nvd_hits: dict[str, dict[str, float | None]],
) -> dict[str, tuple[str, str, str, str]]:
    """One reference per CVE for a host, retaining the strongest observed match."""
    observed: dict[str, tuple[str, str, str, str]] = {}

    def consider(cve_id: str, confidence: str, source: str, cpe: str, evidence: str) -> None:
        old = observed.get(cve_id)
        if old is None or _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[old[0]]:
            observed[cve_id] = (confidence, source, cpe, evidence)

    for service in host.services:
        for cpe in service.cpe:
            confidence = (
                "high"
                if service.source.lower() == "nmap" and _exact_version(cpe, service.version)
                else "medium"
            )
            for cve_id in cpe_matches.get(cpe, []):
                consider(
                    cve_id, confidence, service.source, cpe,
                    f"{service.proto}/{service.port}: exact CPE match {cpe}",
                )
            for cve_id in nvd_hits.get(cpe, {}):
                consider(
                    cve_id, confidence, service.source, cpe,
                    f"{service.proto}/{service.port}: NVD CPE match {cpe}",
                )
        if service.banner:
            banner = service.banner.casefold()
            for cve_id, record in records.items():
                for signature in record.get("banner_signatures", []):
                    if signature.casefold() in banner:
                        consider(
                            cve_id, "low", service.source, "",
                            f"{service.proto}/{service.port}: banner signature "
                            f"{signature!r}",
                        )
                        break
    return observed


def _make_cache(config: Any) -> _Cache:
    if bool(getattr(config, "no_cache", False)):
        return _Cache(None)
    configured = getattr(config, "cache_dir", None)
    if isinstance(configured, str) and configured.strip():
        return _Cache(Path(configured))
    return _Cache(default_cache_dir())


async def run(ctx: ScanContext, offline_dir: str | Path | None = None) -> None:
    """Add CVE intelligence to hosts from offline files and/or live providers.

    Explicit offline_dir takes precedence over ctx.config.offline_dir.
    Invalid or missing offline files raise an exception before hosts are changed.
    Live provider failures never raise; they are recorded in ctx.sources_status.
    """
    configured = offline_dir if offline_dir is not None else getattr(
        ctx.config, "offline_dir", None
    )
    have_offline = configured is not None and str(configured).strip() != ""
    requested = _requested_providers(ctx)
    providers = [p for p in requested if p in LIVE_PROVIDERS]
    for name in requested:
        if name not in LIVE_PROVIDERS:
            _set_status(ctx, name, SourceStatus(
                "failed", "provider not implemented (supported live providers: nvd, kev, epss)"
            ))
    if not have_offline and not providers:
        if requested:
            return
        raise ValueError("offline_dir is required for CVE intelligence")

    if have_offline:
        kev, epss, records, cpe_matches = _load(Path(str(configured)))
    else:
        kev, epss, records, cpe_matches = set(), {}, {}, {}

    log = getattr(ctx, "log", None) or logging.getLogger("shadowenum")
    nvd_hits: dict[str, dict[str, float | None]] = {}
    live_kev: set[str] = set()
    live_epss: dict[str, float] = {}
    observed_all: dict[str, dict[str, tuple[str, str, str, str]]] | None = None

    if providers:
        cache = _make_cache(ctx.config)
        session: aiohttp.ClientSession | None = None
        try:
            session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
                headers={"User-Agent": f"ShadowEnum/{__version__}"},
            )
        except Exception as exc:  # noqa: BLE001
            for name in providers:
                _set_status(ctx, name, SourceStatus("failed", _reason(exc)))
            providers = []

        if session is not None:
            try:
                nvd_hits = await _run_nvd(ctx, session, cache, providers)
                observed_all = {
                    key: _observe(host, cpe_matches, records, nvd_hits)
                    for key, host in ctx.hosts.items()
                }
                found_ids = sorted({cve for obs in observed_all.values() for cve in obs})
                if "kev" in providers:
                    live_kev = await _run_kev(ctx, session, cache, found_ids)
                if "epss" in providers:
                    live_epss = await _run_epss(ctx, session, cache, found_ids, epss)
            except Exception as exc:  # noqa: BLE001 - last-resort guard: never crash the scan
                log.warning("cve_intel live providers stopped: %s", _reason(exc))
                for name in providers:
                    if f"cve_intel_{name}" not in (getattr(ctx, "sources_status", None) or {}):
                        _set_status(ctx, name, SourceStatus("failed", _reason(exc)))
            finally:
                await session.close()

    nvd_cvss: dict[str, float | None] = {}
    for hits in nvd_hits.values():
        for cve_id, score in hits.items():
            if nvd_cvss.get(cve_id) is None:
                nvd_cvss[cve_id] = score

    if observed_all is None:
        observed_all = {
            key: _observe(host, cpe_matches, records, nvd_hits)
            for key, host in ctx.hosts.items()
        }

    for key, host in ctx.hosts.items():
        observed = observed_all[key]

        # The analyzer stage turns these references into findings.
        refs: list[CveRef] = []
        for cve_id in sorted(observed):
            confidence, source, cpe, _ = observed[cve_id]
            raw_cvss = records.get(cve_id, {}).get("cvss")
            if raw_cvss is None:
                raw_cvss = nvd_cvss.get(cve_id)
            cvss = float(raw_cvss) if raw_cvss is not None else None
            score = epss.get(cve_id)
            if score is None:
                score = live_epss.get(cve_id)
            is_kev = cve_id in kev or cve_id in live_kev
            priority = _priority(is_kev, score, cvss)
            refs.append(CveRef(
                id=cve_id, cvss=cvss, epss=score, kev=is_kev,
                priority=priority, confidence=confidence, source=source,
                matched_cpe=cpe,
            ))

        # Most urgent first. P1 < P2 < P3 < P4 sorts correctly as text.
        refs.sort(key=lambda ref: (ref.priority, not ref.kev, ref.id))

        matched_ids = set(observed)
        host.cves[:] = [ref for ref in host.cves if ref.id not in matched_ids]
        host.cves.extend(refs)


async def _run_nvd(
    ctx: Any, session: aiohttp.ClientSession, cache: _Cache, providers: list[str]
) -> dict[str, dict[str, float | None]]:
    if "nvd" not in providers:
        return {}
    cpes: dict[str, str] = {}
    for host in ctx.hosts.values():
        for service in host.services:
            for cpe in service.cpe:
                cpe23 = _to_cpe23(cpe)
                if cpe23 is not None and _has_exact_version(cpe23):
                    cpes[cpe] = cpe23
    if not cpes:
        _set_status(ctx, "nvd", SourceStatus(
            "skipped", "no service CPE with an exact version to look up"
        ))
        return {}
    key = getattr(ctx.config, "nvd_key", None) or os.environ.get("NVD_API_KEY") or None
    hits, status = await _nvd_lookup(session, cpes, key, cache)
    _set_status(ctx, "nvd", status)
    return hits


async def _run_kev(
    ctx: Any, session: aiohttp.ClientSession, cache: _Cache, found_ids: list[str]
) -> set[str]:
    if not found_ids:
        _set_status(ctx, "kev", SourceStatus("ok", "no CVEs found; catalog not fetched"))
        return set()
    ids, status = await _kev_lookup(session, cache)
    _set_status(ctx, "kev", status)
    return ids


async def _run_epss(
    ctx: Any,
    session: aiohttp.ClientSession,
    cache: _Cache,
    found_ids: list[str],
    offline_epss: dict[str, float],
) -> dict[str, float]:
    needed = [cve for cve in found_ids if cve not in offline_epss]
    if not needed:
        _set_status(ctx, "epss", SourceStatus("ok", "no CVEs need an EPSS score"))
        return {}
    scores, status = await _epss_lookup(session, needed, cache)
    _set_status(ctx, "epss", status)
    return scores
