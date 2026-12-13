"""Unit tests for the authorized Nmap scanner, XML parser, scope guard, and safety limits."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from shadowenum.context import ScanContext
from shadowenum.modules import nmap_scanner
from shadowenum.scope import ScopeError, load_scope
from shadowenum.validation import InvalidInput

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


class _FakeStream:
    """Minimal asyncio.StreamReader stand-in for mocked subprocess stdout/stderr."""

    def __init__(self, payload: bytes, delay: float = 0.0) -> None:
        self._buf = payload
        self._pos = 0
        self._delay = delay

    async def read(self, n: int = -1) -> bytes:
        if self._delay > 0:
            await asyncio.sleep(self._delay)
        if self._pos >= len(self._buf):
            return b""
        if n < 0:
            chunk = self._buf[self._pos :]
            self._pos = len(self._buf)
            return chunk
        chunk = self._buf[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


class _FakeProcess:
    """Minimal asyncio.subprocess.Process stand-in tracking terminate/kill calls."""

    def __init__(
        self,
        stdout_bytes: bytes,
        stderr_bytes: bytes = b"",
        returncode: int = 0,
        read_delay: float = 0.0,
    ) -> None:
        self.stdout = _FakeStream(stdout_bytes, delay=read_delay)
        self.stderr = _FakeStream(stderr_bytes)
        self.returncode: int | None = None
        self._final_rc = returncode
        self.terminated = False
        self.killed = False

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        self.returncode = -15

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def test_build_nmap_argv_allowlist_and_injection_rejection() -> None:
    argv = nmap_scanner.build_nmap_argv("127.0.1.10", top_ports=100, host_timeout=120)
    assert argv == [
        "nmap",
        "-sT",
        "-sV",
        "-Pn",
        "-T3",
        "--top-ports",
        "100",
        "-oX",
        "-",
        "--host-timeout",
        "120s",
        "127.0.1.10",
    ]

    argv_v6 = nmap_scanner.build_nmap_argv("::1", top_ports=50)
    assert "-6" in argv_v6
    assert argv_v6[-1] == "::1"

    # Reject option injection or arbitrary hostnames.
    for bad_ip in ("--script=vuln", "127.0.0.1; id", "example.com", ""):
        with pytest.raises(InvalidInput):
            nmap_scanner.build_nmap_argv(bad_ip)

    with pytest.raises(InvalidInput):
        nmap_scanner.build_nmap_argv("127.0.1.10", top_ports=5000)


def test_parse_nmap_xml_ssh_http_fixture() -> None:
    xml_bytes = (FIXTURES_DIR / "nmap_ssh_http.xml").read_bytes()
    parsed = nmap_scanner.parse_nmap_xml(xml_bytes)

    assert "127.0.1.10" in parsed
    services = parsed["127.0.1.10"]
    # Closed port 443 is excluded; only open 22 and 80 remain.
    assert [s.port for s in services] == [22, 80]

    ssh = services[0]
    assert ssh.name == "ssh"
    assert ssh.product == "OpenSSH"
    assert "9.2p1" in ssh.version
    assert ssh.source == "nmap"
    assert ssh.confidence == "high"
    assert "cpe:/a:openbsd:openssh:9.2p1" in ssh.cpe

    http = services[1]
    assert http.name == "http"
    assert http.product == "nginx"
    assert http.version == "1.24.0"
    assert http.confidence == "high"


def test_parse_nmap_xml_telnet_ftp_mysql_fixture() -> None:
    xml_bytes = (FIXTURES_DIR / "nmap_telnet_ftp_mysql.xml").read_bytes()
    parsed = nmap_scanner.parse_nmap_xml(xml_bytes)

    services = parsed["127.0.1.99"]
    by_port = {s.port: s for s in services}
    assert set(by_port.keys()) == {21, 23, 3306}
    assert by_port[21].confidence == "high"
    # Telnet has product without version -> confidence must be medium.
    assert by_port[23].confidence == "medium"
    assert by_port[3306].product == "MariaDB"
    assert by_port[3306].version == "10.11.6"
    assert by_port[3306].confidence == "high"


def test_parse_nmap_xml_rejects_doctype_entity_and_oversized_xml() -> None:
    xxe = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><nmaprun/>'
    with pytest.raises(ValueError, match="DOCTYPE or ENTITY"):
        nmap_scanner.parse_nmap_xml(xxe)

    with pytest.raises(ValueError, match="Malformed Nmap XML"):
        nmap_scanner.parse_nmap_xml(b"<nmaprun><unclosed>")

    oversized = b" " * (nmap_scanner.MAX_XML_BYTES + 10)
    with pytest.raises(ValueError, match="maximum allowed size"):
        nmap_scanner.parse_nmap_xml(oversized)


async def test_nmap_run_without_consent_raises_and_never_spawns_subprocess(
    sample_context: ScanContext,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\n127.0.1.0/24\n", encoding="utf-8")
    sample_context.scope = load_scope(scope_file)
    sample_context.config.use_nmap = True
    sample_context.config.confirm_authorized = False
    sample_context.merge_host("ssh.example.com", ips=["127.0.1.10"], sources={"bruteforce"})

    exec_mock = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", exec_mock)

    with pytest.raises(ScopeError):
        await nmap_scanner.run(sample_context, nmap_bin="/usr/bin/nmap")

    exec_mock.assert_not_called()


async def test_nmap_run_handles_missing_binary_gracefully(
    sample_context: ScanContext,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\n127.0.1.0/24\n", encoding="utf-8")
    sample_context.scope = load_scope(scope_file)
    sample_context.config.use_nmap = True
    sample_context.config.confirm_authorized = True
    sample_context.merge_host("ssh.example.com", ips=["127.0.1.10"], sources={"bruteforce"})

    monkeypatch.setattr("shutil.which", lambda _name: None)
    await nmap_scanner.run(sample_context)

    assert sample_context.sources_status["nmap"].status == "failed"
    assert "not found in PATH" in sample_context.sources_status["nmap"].message
    assert "Npcap" in sample_context.sources_status["nmap"].message


async def test_nmap_run_enforces_ip_scope_and_merges_parsed_services(
    sample_context: ScanContext,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\n203.0.113.0/24\n", encoding="utf-8")
    sample_context.scope = load_scope(scope_file)
    sample_context.config.use_nmap = True
    sample_context.config.confirm_authorized = True

    # Allowed: loopback + CIDR 203.0.113.5. Disallowed: public CDN 8.8.8.8.
    sample_context.merge_host("ssh.example.com", ips=["127.0.1.10"], sources={"bruteforce"})
    sample_context.merge_host("cdn.example.com", ips=["8.8.8.8"], sources={"bruteforce"})

    xml_bytes = (FIXTURES_DIR / "nmap_ssh_http.xml").read_bytes()
    scanned_argvs: list[tuple[Any, ...]] = []

    async def fake_exec(*argv: Any, **kwargs: Any) -> _FakeProcess:
        scanned_argvs.append(argv)
        return _FakeProcess(stdout_bytes=xml_bytes, returncode=0)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await nmap_scanner.run(sample_context, nmap_bin="/usr/bin/nmap")

    # Only 127.0.1.10 should be passed to Nmap; 8.8.8.8 must be recorded in skipped_targets.
    assert len(scanned_argvs) == 1
    assert scanned_argvs[0][-1] == "127.0.1.10"
    assert any("8.8.8.8" in sk.target for sk in sample_context.skipped_targets)

    ssh_host = sample_context.hosts["ssh.example.com"]
    assert sorted(s.port for s in ssh_host.services) == [22, 80]
    assert sample_context.sources_status["nmap"].status == "ok"


async def test_nmap_scan_single_ip_handles_timeout_and_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Timeout must terminate the subprocess cleanly and return an error message.
    slow_proc = _FakeProcess(stdout_bytes=b"<nmaprun/>", read_delay=1.0)

    async def fake_exec_slow(*argv: Any, **kwargs: Any) -> _FakeProcess:
        return slow_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_slow)
    services, warning = await nmap_scanner.scan_single_ip(
        "127.0.1.10", hard_timeout=0.05, nmap_bin="/usr/bin/nmap"
    )
    assert services == []
    assert warning is not None and "timed out" in warning.lower()
    assert slow_proc.terminated is True

    # 2. Oversized output exceeding max_xml_bytes must terminate and abort parsing.
    big_proc = _FakeProcess(stdout_bytes=b"X" * 1024)

    async def fake_exec_big(*argv: Any, **kwargs: Any) -> _FakeProcess:
        return big_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_big)
    services2, warning2 = await nmap_scanner.scan_single_ip(
        "127.0.1.10", max_xml_bytes=128, nmap_bin="/usr/bin/nmap"
    )
    assert services2 == []
    assert warning2 is not None and "exceeded" in warning2.lower()
    assert big_proc.terminated is True
