"""Shared pytest fixtures and network isolation guard for unit tests."""

from __future__ import annotations

import logging
import socket
from pathlib import Path
from typing import Any

import pytest

from shadowenum.config import Config
from shadowenum.context import ScanContext


@pytest.fixture(autouse=True)
def _block_real_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent unit tests from making any real network calls unless marked `@pytest.mark.lab`."""
    if request.node.get_closest_marker("lab") is not None:
        return

    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Unit tests must never make real network calls.")

    real_connect = socket.socket.connect

    def _local_only(sock: socket.socket, address: Any) -> Any:
        # Windows asyncio connects to 127.0.0.1 to start its event loop.
        return real_connect(sock, address) if address[0] in ("127.0.0.1", "::1") else _forbid()

    monkeypatch.setattr(socket.socket, "connect", _local_only)
    monkeypatch.setattr(socket.socket, "connect_ex", _forbid)
    monkeypatch.setattr(socket.socket, "sendto", _forbid)


@pytest.fixture
def sample_config(tmp_path: Path) -> Config:
    """Return a clean offline-ready Config pointing at a temporary output directory."""
    return Config(
        domain="example.com",
        use_bruteforce=True,
        use_osint=False,
        use_shodan=False,
        use_internetdb=False,
        resolvers=["127.0.0.1:5353"],
        output_dir=str(tmp_path / "out"),
        silent=True,
    )


@pytest.fixture
def sample_context(sample_config: Config) -> ScanContext:
    """Return a ScanContext wired with a quiet test logger."""
    logger = logging.getLogger("shadowenum.test")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    return ScanContext(config=sample_config, scope=None, log=logger)
