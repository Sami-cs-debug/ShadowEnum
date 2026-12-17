"""Resolver failures must be reported, not shown as "0 hosts" (all DNS is mocked)."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import dns.exception
import dns.resolver
import pytest
from rich.console import Console

from shadowenum.cli import EXIT_OK, EXIT_RESOLVER_UNREACHABLE, main
from shadowenum.context import ScanContext
from shadowenum.modules import dns_brute, wildcard
from shadowenum.modules.resolver import resolve_subdomain, resolve_with_status


class _A:
    address = "127.0.1.11"


class _Resolver:
    """`behave(qname, rdtype)` returns an answer list or an exception to raise."""

    def __init__(self, behave) -> None:
        self.behave = behave
        self.names: list[str] = []

    async def resolve(self, qname: str, rdtype: str) -> list:
        self.names.append(qname)
        result = self.behave(qname, rdtype)
        if isinstance(result, BaseException) or (
            isinstance(result, type) and issubclass(result, BaseException)
        ):
            raise result
        return result


def _install(monkeypatch: pytest.MonkeyPatch, behave) -> _Resolver:
    fake = _Resolver(behave)
    monkeypatch.setattr(dns_brute, "build_resolver", lambda *a, **k: fake)
    monkeypatch.setattr(wildcard, "build_resolver", lambda *a, **k: fake)
    return fake


def _wordlist(tmp_path: Path, count: int) -> str:
    path = tmp_path / "words.txt"
    path.write_text("".join(f"w{i}\n" for i in range(count)), encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN, dns.resolver.NoAnswer])
async def test_missing_name_is_normal(error: type[Exception]) -> None:
    outcome = await resolve_with_status("x.example.com", _Resolver(lambda q, t: error))
    assert (outcome.host, outcome.error, outcome.answered) == (None, None, True)


async def test_answer_is_normal() -> None:
    outcome = await resolve_with_status("x.example.com", _Resolver(lambda q, t: [_A()]))
    assert outcome.error is None and outcome.host.ips == ["127.0.1.11"]


@pytest.mark.parametrize(
    "error",
    [
        dns.exception.Timeout,
        TimeoutError,
        dns.resolver.NoNameservers,  # what dnspython raises for SERVFAIL
        ConnectionRefusedError,
        dns.exception.FormError,
    ],
)
async def test_resolver_failure_is_error(error: type[BaseException]) -> None:
    outcome = await resolve_with_status("x.example.com", _Resolver(lambda q, t: error))
    assert outcome.host is None and outcome.error and not outcome.answered


async def test_cname_failure_after_no_answer_still_counts_as_reachable() -> None:
    behave = lambda q, t: dns.resolver.NoAnswer if t == "A" else dns.exception.Timeout  # noqa: E731
    outcome = await resolve_with_status("x.example.com", _Resolver(behave))
    assert outcome.error == "timeout" and outcome.answered


async def test_old_function_behaviour_is_unchanged() -> None:
    fake = _Resolver(lambda q, t: dns.exception.Timeout)
    assert await resolve_subdomain("x.example.com", fake) is None
    with pytest.raises(ConnectionRefusedError):
        await resolve_subdomain("x.example.com", _Resolver(lambda q, t: ConnectionRefusedError))


async def test_nxdomain_with_cname_is_still_kept() -> None:
    import dns.message
    import dns.name
    import dns.rcode
    import dns.rrset

    qname = dns.name.from_text("d.example.com")
    response = dns.message.make_response(dns.message.make_query(qname, "A"))
    response.answer.append(
        dns.rrset.from_text("d.example.com.", 60, "IN", "CNAME", "gone.example.net.")
    )
    response.set_rcode(dns.rcode.NXDOMAIN)
    error = dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: response})

    outcome = await resolve_with_status("d.example.com", _Resolver(lambda q, t: error))
    assert outcome.error is None and outcome.host.cnames == ["gone.example.net"]


@pytest.mark.parametrize("count", [3, 10, 500])
async def test_all_errors_fail_the_stage_and_stop_early(
    sample_context: ScanContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    fake = _install(monkeypatch, lambda q, t: dns.exception.Timeout)
    sample_context.config.wordlist = _wordlist(tmp_path, count)

    started = time.monotonic()
    await dns_brute.run(sample_context)

    assert time.monotonic() - started < 2
    assert len(fake.names) == min(count, dns_brute.FAIL_FAST_QUERIES)
    status = sample_context.sources_status["dns_brute"]
    assert status.status == "failed"
    assert "127.0.0.1:5353 unreachable" in status.message
    assert f"all {min(count, 10)} queries failed (timeout)" in status.message
    assert ("Skipped the remaining 490." in status.message) == (count == 500)
    assert sample_context.resolver_unreachable


async def test_partial_errors_stay_ok_and_are_counted(
    sample_context: ScanContext, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = ("w0.", "w1.", "w12.")

    def behave(q: str, t: str):
        return dns.exception.Timeout if q.startswith(bad) else dns.resolver.NXDOMAIN

    fake = _install(monkeypatch, behave)
    sample_context.config.wordlist = _wordlist(tmp_path, 15)
    await dns_brute.run(sample_context)

    status = sample_context.sources_status["dns_brute"]
    assert status.status == "ok"
    assert status.message.endswith("3 of 15 queries failed.")
    assert len(fake.names) == 15
    assert not sample_context.resolver_unreachable


async def test_skipped_brute_force_is_not_a_failure(
    sample_context: ScanContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _install(monkeypatch, lambda q, t: dns.exception.Timeout)
    sample_context.config.use_bruteforce = False
    await dns_brute.run(sample_context)

    assert sample_context.sources_status["dns_brute"].status == "skipped"
    assert not sample_context.resolver_unreachable and not fake.names


def _run_cli(tmp_path: Path, *extra: str) -> tuple[int, str, dict]:
    err = io.StringIO()
    out_dir = tmp_path / "out"
    code = main(
        ["-d", "example.com", "--resolver", "127.0.0.1:5399", "--no-osint",
         "--wordlist", _wordlist(tmp_path, 15), "--format", "json",
         "--output", str(out_dir), "--silent", *extra],
        console=Console(file=io.StringIO()),
        err_console=Console(file=err, width=60),
    )
    report = json.loads(next(out_dir.glob("*.json")).read_text(encoding="utf-8"))
    return code, err.getvalue(), report


def test_cli_unreachable_resolver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _install(monkeypatch, lambda q, t: dns.exception.Timeout)
    code, err, report = _run_cli(tmp_path)

    assert code == EXIT_RESOLVER_UNREACHABLE == 4
    assert "Resolver 127.0.0.1:5399 unreachable" in err
    assert report["sources_status"]["dns_brute"]["status"] == "failed"
    assert report["sources_status"]["wildcard"]["status"] == "skipped"
    assert len(fake.names) == 10  # no wildcard canaries either


def test_cli_reachable_resolver_with_no_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, lambda q, t: dns.resolver.NXDOMAIN)
    code, err, report = _run_cli(tmp_path)

    assert code == EXIT_OK and err == ""
    assert report["sources_status"]["dns_brute"]["status"] == "ok"
    assert report["hosts"] == []
