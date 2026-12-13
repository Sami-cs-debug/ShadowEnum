"""Logging setup with automatic secret redaction.

Diagnostics go through Python's standard `logging` module; Rich is reserved for
user-facing CLI output.
"""

from __future__ import annotations

import logging
from pathlib import Path


class SecretRedactingFilter(logging.Filter):
    """Logging filter that redacts known secret values before records are emitted."""

    def __init__(self, secrets: list[str] | None = None) -> None:
        super().__init__()
        self._secrets = [s for s in (secrets or []) if s]

    def _redact_value(self, value: object) -> object:
        if not isinstance(value, str):
            return value
        redacted = value
        for secret in self._secrets:
            if secret in redacted:
                redacted = redacted.replace(secret, "[REDACTED]")
        return redacted

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub secrets from the log message and formatted arguments."""
        if not self._secrets:
            return True

        record.msg = self._redact_value(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._redact_value(arg) for arg in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self._redact_value(v) for k, v in record.args.items()}
        return True


def setup_logging(
    verbose: bool = False,
    log_file: str | Path | None = None,
    secrets: list[str] | None = None,
    logger_name: str = "shadowenum",
) -> logging.Logger:
    """Create and configure a ShadowEnum logger without leaving duplicate handlers."""
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False

    # Close and clear existing handlers so repeated runs do not duplicate lines.
    for handler in list(logger.handlers):
        handler.close()
        logger.removeHandler(handler)

    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    redactor = SecretRedactingFilter(secrets=secrets)

    if verbose:
        stream_handler = logging.StreamHandler()
        stream_handler.setLevel(logging.DEBUG)
        stream_handler.setFormatter(formatter)
        stream_handler.addFilter(redactor)
        logger.addHandler(stream_handler)

    if log_file is not None:
        file_path = Path(log_file)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(file_path, encoding="utf-8")
        file_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(redactor)
        logger.addHandler(file_handler)

    if not logger.handlers:
        null_handler = logging.NullHandler()
        null_handler.addFilter(redactor)
        logger.addHandler(null_handler)

    return logger
