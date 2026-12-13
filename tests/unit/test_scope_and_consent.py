"""Unit tests for scope parsing, IP/CIDR filtering, and active-scan consent gate."""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from rich.console import Console

from shadowenum.cli import EXIT_SCOPE_ERROR, main
from shadowenum.scope import (
    ScopeError,
    enforce_scope_and_consent,
    is_ip_allowed_for_active_scan,
    load_scope,
)


def test_load_scope_parses_domains_ips_cidrs_and_comments(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text(
        "# Lab scope\n"
        "lab.test\n"
        "203.0.113.0/24  # documentation CIDR\n"
        "198.51.100.42\n"
        "\n",
        encoding="utf-8",
    )

    scope = load_scope(scope_file)
    assert scope.domain_in_scope("lab.test")
    assert scope.domain_in_scope("ssh.lab.test")
    assert not scope.domain_in_scope("other.test")

    # Section 13 explicit IP/CIDR checks
    allowed_pub, _ = is_ip_allowed_for_active_scan("8.8.8.8", scope)
    assert not allowed_pub

    allowed_priv, _ = is_ip_allowed_for_active_scan("10.1.2.3", scope)
    assert allowed_priv

    allowed_loop, _ = is_ip_allowed_for_active_scan("127.0.1.10", scope)
    assert allowed_loop

    allowed_cidr, _ = is_ip_allowed_for_active_scan("203.0.113.5", scope)
    assert allowed_cidr

    allowed_exact, _ = is_ip_allowed_for_active_scan("198.51.100.42", scope)
    assert allowed_exact


def test_load_scope_fails_closed_on_missing_empty_or_invalid_entries(tmp_path: Path) -> None:
    with pytest.raises(ScopeError):
        load_scope(tmp_path / "missing.txt")

    empty_file = tmp_path / "empty.txt"
    empty_file.write_text("# only comments\n\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope(empty_file)

    bad_cidr = tmp_path / "bad_cidr.txt"
    bad_cidr.write_text("999.999.999.999/24\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope(bad_cidr)

    bad_entry = tmp_path / "bad_entry.txt"
    bad_entry.write_text("http://example.com\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope(bad_entry)


def test_enforce_scope_and_consent_blocks_missing_consent_or_scope(tmp_path: Path) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("lab.test\n127.0.1.0/24\n", encoding="utf-8")
    scope = load_scope(scope_file)

    with pytest.raises(ScopeError, match="--confirm-authorized"):
        enforce_scope_and_consent(
            target_domain="lab.test",
            requires_active=True,
            confirm_authorized=False,
            scope=scope,
        )

    with pytest.raises(ScopeError, match="--scope"):
        enforce_scope_and_consent(
            target_domain="lab.test",
            requires_active=True,
            confirm_authorized=True,
            scope=None,
        )

    with pytest.raises(ScopeError, match="outside the authorized domains"):
        enforce_scope_and_consent(
            target_domain="evil.example",
            requires_active=False,
            confirm_authorized=False,
            scope=scope,
        )

    # Valid active consent + matching scope passes cleanly.
    enforce_scope_and_consent(
        target_domain="lab.test",
        requires_active=True,
        confirm_authorized=True,
        scope=scope,
    )


def test_cli_nmap_without_consent_exits_2_and_never_invokes_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("lab.test\n127.0.1.0/24\n", encoding="utf-8")

    subprocess_mock = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", subprocess_mock)

    err_console = Console(record=True, stderr=True)
    code = main(
        ["-d", "lab.test", "--nmap", "--scope", str(scope_file)],
        console=Console(record=True),
        err_console=err_console,
    )
    assert code == EXIT_SCOPE_ERROR
    subprocess_mock.assert_not_called()
    assert "--confirm-authorized" in err_console.export_text()


def test_cli_deep_preset_without_scope_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    subprocess_mock = AsyncMock()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", subprocess_mock)

    code = main(
        ["-d", "lab.test", "--preset", "deep", "--confirm-authorized"],
        console=Console(record=True),
        err_console=Console(record=True, stderr=True),
    )
    assert code == EXIT_SCOPE_ERROR
    subprocess_mock.assert_not_called()
