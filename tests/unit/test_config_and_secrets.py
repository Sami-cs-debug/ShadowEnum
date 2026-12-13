"""Unit tests for secrets loading, redaction, deprecation warnings, and repo secret scan."""

from __future__ import annotations

import logging
import re
from pathlib import Path

import pytest
from rich.console import Console

from shadowenum.cli import _build_scan_config, build_parser
from shadowenum.config import Config, load_api_keys, load_preset
from shadowenum.logging_setup import setup_logging
from shadowenum.validation import InvalidInput


def test_load_api_keys_precedence_env_and_toml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text(
        '[api_keys]\nshodan = "toml-shodan-key"\nvirustotal = "toml-vt-key"\n',
        encoding="utf-8",
    )

    # Env var overrides config.toml
    keys = load_api_keys(
        env={"SHODAN_API_KEY": "env-shodan-key", "ST_API_KEY": "env-st-key"},
        config_file=cfg_file,
    )
    assert keys["shodan_key"] == "env-shodan-key"
    assert keys["vt_key"] == "toml-vt-key"
    assert keys["st_key"] == "env-st-key"
    assert keys["nvd_key"] is None


def test_config_snapshot_and_logger_never_leak_secrets(tmp_path: Path) -> None:
    secret = "SUPER_SECRET_SHODAN_TOKEN_987654"
    cfg = Config(
        domain="example.com",
        shodan_key=secret,
        vt_key="VT_SECRET_XYZ",
    )

    snapshot = cfg.to_safe_snapshot()
    assert secret not in str(snapshot)
    assert "VT_SECRET_XYZ" not in str(snapshot)
    assert snapshot["api_keys_configured"]["shodan"] is True
    assert snapshot["api_keys_configured"]["virustotal"] is True

    log_file = tmp_path / "shadowenum.log"
    logger = setup_logging(
        verbose=True,
        log_file=log_file,
        secrets=cfg.secret_values(),
        logger_name="shadowenum.secret_test",
    )
    logger.debug("Request failed for url https://api.shodan.io/?key=%s", secret)
    for h in logger.handlers:
        h.flush()

    log_contents = log_file.read_text(encoding="utf-8")
    assert secret not in log_contents
    assert "[REDACTED]" in log_contents

    # Clean up logger handlers.
    for h in list(logger.handlers):
        h.close()
        logger.removeHandler(h)
    assert logging.getLogger("shadowenum.secret_test").handlers == []


def test_deprecated_cli_key_flag_prints_warning() -> None:
    parser = build_parser()
    args = parser.parse_args(["scan", "-d", "example.com", "--shodan-key", "legacy-secret-val"])
    err_console = Console(record=True, stderr=True)

    cfg = _build_scan_config(args, err_console)
    assert cfg.shodan_key == "legacy-secret-val"
    warning_text = err_console.export_text()
    assert "DeprecationWarning" in warning_text
    assert "SHODAN_API_KEY" in warning_text
    assert "legacy-secret-val" not in warning_text


def test_load_presets_packaged_yaml() -> None:
    quick = load_preset("quick")
    assert quick["bruteforce"] is False
    assert quick["osint"] is True
    assert quick["nmap"] is False

    standard = load_preset("standard")
    assert standard["bruteforce"] is True
    assert standard["internetdb"] is True

    deep = load_preset("deep")
    assert deep["nmap"] is True
    assert deep["takeover_http"] is True

    with pytest.raises(InvalidInput):
        load_preset("nonexistent")


def test_repository_contains_no_real_secret_tokens() -> None:
    """Scan Python source, workflows, and data files for accidental committed secrets."""
    repo_root = Path(__file__).resolve().parents[2]
    scan_dirs = [repo_root / "src" / "shadowenum", repo_root / ".github"]
    secret_patterns = [
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ]

    matches: list[str] = []
    for base in scan_dirs:
        if not base.exists():
            continue
        for file_path in base.rglob("*"):
            if not file_path.is_file() or "__pycache__" in file_path.parts:
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
            for pattern in secret_patterns:
                if pattern.search(text):
                    matches.append(f"{file_path}: matched {pattern.pattern}")

    assert matches == [], f"Potential committed secrets detected: {matches}"
