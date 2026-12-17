"""Shared ScanContext passed to every module in the scan pipeline."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from shadowenum.config import Config
from shadowenum.models import (
    Host,
    ScanResult,
    SkippedTarget,
    SourceStatus,
)
from shadowenum.scope import Scope


@dataclass
class ScanContext:
    """Mutable per-scan state shared explicitly across pipeline stages.

    Passing this dataclass into every module avoids global mutable state and
    makes every stage straightforward to unit-test in isolation.
    """

    config: Config
    scope: Scope | None
    hosts: dict[str, Host] = field(default_factory=dict)  # key = lowercase FQDN
    sources_status: dict[str, SourceStatus] = field(default_factory=dict)
    skipped_targets: list[SkippedTarget] = field(default_factory=list)
    wildcard_zones: list[str] = field(default_factory=list)
    resolver_unreachable: bool = False  # set by dns_brute; not part of the report
    log: logging.Logger = field(default_factory=lambda: logging.getLogger("shadowenum"))

    def merge_host(
        self,
        subdomain: str,
        ips: list[str] | None = None,
        cnames: list[str] | None = None,
        sources: set[str] | list[str] | None = None,
        wildcard: bool = False,
    ) -> Host:
        """Insert or merge DNS discovery records for `subdomain` (key = lowercase FQDN)."""
        fqdn = subdomain.strip().lower().rstrip(".")
        existing = self.hosts.get(fqdn)
        if existing is None:
            host = Host(
                subdomain=fqdn,
                ips=sorted(set(ips or [])),
                cnames=sorted(set(cnames or [])),
                sources=sorted(set(sources or [])),
                wildcard=wildcard,
            )
            host.refresh_exposure()
            self.hosts[fqdn] = host
            return host

        if ips:
            merged_ips = set(existing.ips)
            merged_ips.update(ips)
            existing.ips = sorted(merged_ips)
        if cnames:
            merged_cnames = set(existing.cnames)
            merged_cnames.update(cnames)
            existing.cnames = sorted(merged_cnames)
        if sources:
            merged_sources = set(existing.sources)
            merged_sources.update(sources)
            existing.sources = sorted(merged_sources)
        if wildcard:
            existing.wildcard = True

        existing.refresh_exposure()
        return existing

    def to_scan_result(self, started_at: str, finished_at: str) -> ScanResult:
        """Build the immutable ScanResult snapshot from this context."""
        return ScanResult(
            target=self.config.domain,
            started_at=started_at,
            finished_at=finished_at,
            preset=self.config.preset,
            config_snapshot=self.config.to_safe_snapshot(),
            hosts=list(self.hosts.values()),
            sources_status=dict(self.sources_status),
            skipped_targets=list(self.skipped_targets),
            wildcard_zones=sorted(set(self.wildcard_zones)),
        )
