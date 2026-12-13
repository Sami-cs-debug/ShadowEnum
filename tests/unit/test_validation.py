"""Unit tests for domain and CLI numeric input validation."""

from __future__ import annotations

import pytest

from shadowenum.validation import (
    InvalidInput,
    validate_domain,
    validate_positive_float,
    validate_positive_int,
    validate_top_ports,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        ("sub.domain.example.com", "sub.domain.example.com"),
        ("lab.test.", "lab.test"),
        ("my-app-1.example-org.co.uk", "my-app-1.example-org.co.uk"),
        ("münchen.de", "xn--mnchen-3ya.de"),
        (f"{'a' * 63}.example.com", f"{'a' * 63}.example.com"),
    ],
)
def test_validate_domain_accepts_valid_inputs(raw: str, expected: str) -> None:
    assert validate_domain(raw) == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        ".",
        "localhost",
        "bad domain!",
        "http://example.com",
        "https://example.com",
        "example.com/admin",
        "example.com?q=1",
        "example.com#frag",
        "example.com:443",
        "127.0.0.1",
        "8.8.8.8",
        "::1",
        "*.example.com",
        "sub..example.com",
        "-leading.example.com",
        "trailing-.example.com",
        f"{'a' * 64}.example.com",
        ".".join(["a" * 50] * 6),  # > 253 chars
    ],
)
def test_validate_domain_rejects_invalid_inputs(bad_input: str) -> None:
    with pytest.raises(InvalidInput):
        validate_domain(bad_input)


def test_validate_numeric_helpers() -> None:
    assert validate_top_ports(100) == 100
    assert validate_top_ports(1000) == 1000
    with pytest.raises(InvalidInput):
        validate_top_ports(0)
    with pytest.raises(InvalidInput):
        validate_top_ports(1001)

    assert validate_positive_int(150, "--threads", max_value=2000) == 150
    with pytest.raises(InvalidInput):
        validate_positive_int(0, "--threads")
    with pytest.raises(InvalidInput):
        validate_positive_int(5000, "--threads", max_value=2000)

    assert validate_positive_float(3.0, "--timeout") == 3.0
    with pytest.raises(InvalidInput):
        validate_positive_float(0.0, "--timeout")
    with pytest.raises(InvalidInput):
        validate_positive_float(-1.5, "--timeout")
