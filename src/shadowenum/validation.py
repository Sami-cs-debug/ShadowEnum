"""Input validation helpers for ShadowEnum CLI options and domains."""

from __future__ import annotations

import ipaddress
import re

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_WHITESPACE_RE = re.compile(r"\s")


class InvalidInput(ValueError):
    """Raised when user-supplied CLI input fails validation (maps to exit code 3)."""


def validate_domain(raw: str) -> str:
    """Validate and normalize a domain name to lowercase ASCII (IDNA).

    Enforces RFC 1035 / 1123 limits:
    - Rejects schemes, paths, query strings, ports, IP literals, wildcards, and spaces.
    - Converts internationalized domains via IDNA (punycode).
    - Requires at least two labels, each 1..63 characters, total <= 253 characters.
    """
    if not isinstance(raw, str):
        raise InvalidInput("Domain must be a string.")

    value = raw.strip()
    if not value:
        raise InvalidInput("Domain cannot be empty.")
    if "://" in value:
        raise InvalidInput("Domain must not include a URL scheme (e.g. http:// or https://).")
    if any(ch in value for ch in ("/", "?", "#")):
        raise InvalidInput("Domain must not include a path, query string, or fragment.")
    if ":" in value:
        raise InvalidInput("Domain must not include a port number or IPv6 literal.")
    if "*" in value:
        raise InvalidInput("Domain must not include wildcards (e.g. *.example.com).")
    if _WHITESPACE_RE.search(value):
        raise InvalidInput("Domain must not contain whitespace.")

    # Strip a single trailing DNS root dot if present.
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise InvalidInput("Domain cannot be just a dot.")

    # Reject bare IP addresses passed where a domain name is expected.
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise InvalidInput(f"'{value}' is an IP address; pass a domain name with -d/--domain.")

    try:
        ascii_domain = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidInput(f"Invalid IDNA domain '{value}': {exc}") from exc

    if len(ascii_domain) > 253:
        raise InvalidInput(f"Domain exceeds 253 ASCII characters ({len(ascii_domain)} given).")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise InvalidInput(
            f"Domain '{ascii_domain}' must contain at least two labels (e.g. example.com)."
        )

    for label in labels:
        if not label:
            raise InvalidInput(f"Domain '{ascii_domain}' contains an empty label ('..').")
        if len(label) > 63:
            raise InvalidInput(f"Domain label '{label}' exceeds 63 characters.")
        if not _LABEL_RE.match(label):
            raise InvalidInput(
                f"Invalid label '{label}': use letters, digits, and interior hyphens only."
            )

    return ascii_domain


def validate_top_ports(value: int) -> int:
    """Validate --top-ports value (must be between 1 and 1000)."""
    if not isinstance(value, int) or value < 1 or value > 1000:
        raise InvalidInput("--top-ports must be an integer between 1 and 1000.")
    return value


def validate_positive_int(value: int, name: str, max_value: int | None = None) -> int:
    """Validate a positive integer option with an optional upper bound."""
    if not isinstance(value, int) or value < 1:
        raise InvalidInput(f"{name} must be a positive integer.")
    if max_value is not None and value > max_value:
        raise InvalidInput(f"{name} must not exceed {max_value}.")
    return value


def validate_positive_float(value: float, name: str) -> float:
    """Validate a strictly positive floating-point timeout or interval."""
    if not isinstance(value, (int, float)) or value <= 0:
        raise InvalidInput(f"{name} must be greater than zero.")
    return float(value)
