"""Authorization scope parsing and active-scan safety gate.

Safety invariant: active scanning (Nmap, HTTP takeover probes, or `deep` preset)
requires BOTH `--confirm-authorized` AND a valid `--scope` file. Violations raise
`ScopeError`, which exits the CLI with exit code 2 before any packet is sent.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from shadowenum.validation import InvalidInput, validate_domain

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(Exception):
    """Raised when authorization consent or scope constraints fail (exit code 2)."""


@dataclass
class Scope:
    """Parsed authorization scope containing allowed domains, IPs, and CIDRs."""

    domains: list[str] = field(default_factory=list)
    ips: list[IPAddress] = field(default_factory=list)
    networks: list[IPNetwork] = field(default_factory=list)
    source_path: str = ""

    def domain_in_scope(self, domain: str) -> bool:
        """Return True if `domain` matches any scope domain or is a subdomain of one."""
        normalized = domain.strip().lower().rstrip(".")
        for allowed in self.domains:
            if normalized == allowed or normalized.endswith(f".{allowed}"):
                return True
        return False

    def ip_in_scope(self, ip_str: str) -> bool:
        """Return True if `ip_str` is explicitly listed in scope IPs or CIDRs."""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False

        if addr in self.ips:
            return True
        return any(addr in net for net in self.networks)


def load_scope(path: str | Path) -> Scope:
    """Parse a scope file containing domains, IP addresses, or CIDRs (one per line).

    Blank lines and `#` comments are ignored. Invalid lines raise `ScopeError` so
    misconfigured scope files fail closed instead of silently widening scope.
    """
    scope_path = Path(path)
    if not scope_path.is_file():
        raise ScopeError(f"Scope file not found: {scope_path}")

    domains: list[str] = []
    ips: list[IPAddress] = []
    networks: list[IPNetwork] = []

    try:
        lines = scope_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ScopeError(f"Could not read scope file '{scope_path}': {exc}") from exc

    for line_no, raw_line in enumerate(lines, start=1):
        entry = raw_line.split("#", 1)[0].strip()
        if not entry:
            continue

        if "/" in entry:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError as exc:
                raise ScopeError(
                    f"Invalid CIDR '{entry}' at {scope_path}:{line_no}: {exc}"
                ) from exc
            continue

        try:
            ips.append(ipaddress.ip_address(entry))
            continue
        except ValueError:
            pass

        try:
            domains.append(validate_domain(entry))
        except InvalidInput as exc:
            raise ScopeError(
                f"Invalid scope entry '{entry}' at {scope_path}:{line_no}: {exc}"
            ) from exc

    if not domains and not ips and not networks:
        raise ScopeError(f"Scope file '{scope_path}' contains no domains, IPs, or CIDRs.")

    return Scope(
        domains=sorted(set(domains)),
        ips=ips,
        networks=networks,
        source_path=str(scope_path),
    )


def enforce_scope_and_consent(
    target_domain: str,
    requires_active: bool,
    confirm_authorized: bool,
    scope: Scope | None,
) -> None:
    """Enforce the non-negotiable consent and scope rules before any network call.

    Raises `ScopeError` (exit code 2) if:
    - An active module is enabled without `--confirm-authorized`.
    - An active module is enabled without `--scope FILE`.
    - `--scope FILE` is provided with domain rules and `target_domain` is outside them.
    """
    if requires_active:
        if not confirm_authorized:
            raise ScopeError(
                "Active scanning (--nmap, --takeover HTTP probes, or --preset deep) requires "
                "--confirm-authorized to confirm written permission. No packets were sent."
            )
        if scope is None:
            raise ScopeError(
                "Active scanning requires --scope FILE listing authorized domains, IPs, or CIDRs. "
                "No packets were sent."
            )

    if scope is not None and scope.domains and not scope.domain_in_scope(target_domain):
        raise ScopeError(
            f"Target domain '{target_domain}' is outside the authorized domains in "
            f"'{scope.source_path}'. No packets were sent."
        )


def is_ip_allowed_for_active_scan(ip_str: str, scope: Scope | None) -> tuple[bool, str]:
    """Check whether a resolved IP may be actively scanned by Nmap.

    Subdomains frequently point to third-party CDNs or cloud providers, so a domain
    match alone is NOT enough. Only IPs explicitly inside the scope IPs/CIDRs, OR
    loopback/private addresses (for local labs), are allowed.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address '{ip_str}'."

    if scope is not None and scope.ip_in_scope(ip_str):
        return True, "IP matches authorized scope IP/CIDR."

    if addr.is_loopback:
        return True, "Loopback address allowed for local lab testing."

    if addr.is_private:
        return True, "RFC1918/private address allowed."

    return (
        False,
        "Public IP is not in scope IPs/CIDRs (domain match alone is insufficient because "
        "subdomains often point to third-party CDNs or clouds).",
    )
