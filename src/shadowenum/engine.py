"""Orchestration engine running the ShadowEnum pipeline stages safely.

Every module stage is wrapped so a failure in one stage records
`sources_status[name] = SourceStatus("failed", redacted_message)` and never
crashes the entire scan. Every stage in the pipeline always records an explicit
`ok`, `skipped`, or `failed` status in `sources_status` (an unimplemented stage
is never silently ignored). Input validation and scope/consent checks run BEFORE
any network call and propagate `InvalidInput` (exit 3) or `ScopeError` (exit 2).
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

from rich.console import Console

from shadowenum.analyzer import engine as analyzer_engine
from shadowenum.analyzer.rules_loader import RuleValidationError, load_rules
from shadowenum.config import Config
from shadowenum.context import ScanContext
from shadowenum.logging_setup import setup_logging
from shadowenum.models import ScanResult, SourceStatus, utc_now_iso
from shadowenum.modules import (
    cve_intel,
    dns_brute,
    nmap_scanner,
    osint,
    shodan_enricher,
    wildcard,
)
from shadowenum.modules.resolver import validate_nameservers
from shadowenum.scope import Scope, enforce_scope_and_consent, load_scope
from shadowenum.validation import (
    InvalidInput,
    validate_domain,
    validate_positive_float,
    validate_positive_int,
    validate_top_ports,
)

StageRunner = Callable[[ScanContext], Awaitable[None]]


class ScanEngine:
    """Runs the staged ShadowEnum scan pipeline and produces a `ScanResult`."""

    def __init__(
        self,
        config: Config,
        console: Console | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self.console = console
        self.logger = logger

    def prepare(self) -> tuple[Scope | None, logging.Logger]:
        """Stage 1: validate input, load scope, and enforce active-scan consent gate.

        Runs synchronously before any network activity so invalid input exits 3 and
        missing consent/scope exits 2 with zero packets sent.
        """
        self.config.domain = validate_domain(self.config.domain)
        validate_nameservers(self.config.get_resolvers())
        validate_positive_int(self.config.max_concurrency, "--threads", max_value=2000)
        validate_positive_float(self.config.timeout, "--timeout")
        validate_top_ports(self.config.top_ports)

        if self.config.rules_file is not None:
            try:
                load_rules(self.config.rules_file)
            except RuleValidationError as exc:
                raise InvalidInput(str(exc)) from exc

        scope: Scope | None = None
        if self.config.scope_file:
            scope = load_scope(self.config.scope_file)

        enforce_scope_and_consent(
            target_domain=self.config.domain,
            requires_active=self.config.requires_active_scan(),
            confirm_authorized=self.config.confirm_authorized,
            scope=scope,
        )

        log = self.logger or setup_logging(
            verbose=self.config.verbose,
            log_file=self.config.log_file,
            secrets=self.config.secret_values(),
        )
        return scope, log

    async def run(
        self,
        stages: list[tuple[str, StageRunner]] | None = None,
    ) -> ScanResult:
        """Execute Stage 1 checks and then all configured asynchronous scan stages."""
        scope, log = self.prepare()
        started_at = utc_now_iso()

        ctx = ScanContext(
            config=self.config,
            scope=scope,
            log=log,
        )

        pipeline: list[tuple[str, StageRunner]] = (
            stages if stages is not None else self._default_stages()
        )

        for stage_name, stage_fn in pipeline:
            await self._run_stage(ctx, stage_name, stage_fn)

        # Ensure every host has up-to-date exposure classification before export.
        for host in ctx.hosts.values():
            host.refresh_exposure()

        finished_at = utc_now_iso()
        return ctx.to_scan_result(started_at=started_at, finished_at=finished_at)

    def _default_stages(self) -> list[tuple[str, StageRunner]]:
        async def _brute(ctx: ScanContext) -> None:
            await dns_brute.run(ctx, console=self.console)

        async def _osint(ctx: ScanContext) -> None:
            await osint.run(ctx)

        async def _wildcard(ctx: ScanContext) -> None:
            await wildcard.run(ctx)

        async def _shodan(ctx: ScanContext) -> None:
            await shodan_enricher.run(ctx)

        async def _nmap(ctx: ScanContext) -> None:
            await nmap_scanner.run(ctx)

        async def _takeover(ctx: ScanContext) -> None:
            if ctx.config.use_takeover or ctx.config.use_takeover_http:
                ctx.sources_status["takeover"] = SourceStatus(
                    "failed",
                    "Takeover stage was requested but is not implemented yet (scheduled for Phase 3).",
                )
            else:
                ctx.sources_status["takeover"] = SourceStatus(
                    "skipped",
                    "Takeover check not enabled.",
                )

        async def _cve_intel(ctx: ScanContext) -> None:
            if ctx.config.intel_offline_dir or ctx.config.intel_providers:
                await cve_intel.run(ctx, offline_dir=ctx.config.intel_offline_dir)
                parts = []
                if ctx.config.intel_offline_dir:
                    parts.append("offline CVE data applied")
                provider_status = {
                    key.removeprefix("cve_intel_"): status
                    for key, status in ctx.sources_status.items()
                    if key.startswith("cve_intel_")
                }
                for name, status in sorted(provider_status.items()):
                    detail = f" ({status.message})" if status.status == "failed" else ""
                    parts.append(f"{name}: {status.status}{detail}")
                text = "; ".join(parts)
                message = text[:1].upper() + text[1:] + "."
                # Live providers were requested but none worked and no offline data
                # was applied: report the stage itself as failed.
                nothing_worked = not ctx.config.intel_offline_dir and not any(
                    s.status in ("ok", "skipped") for s in provider_status.values()
                )
                ctx.sources_status["cve_intel"] = SourceStatus(
                    "failed" if nothing_worked else "ok", message
                )
            else:
                ctx.sources_status["cve_intel"] = SourceStatus(
                    "skipped",
                    "CVE intelligence providers not enabled.",
                )

        async def _analyzer(ctx: ScanContext) -> None:
            await analyzer_engine.run(ctx)

        return [
            ("dns_brute", _brute),
            ("osint", _osint),
            ("wildcard", _wildcard),
            ("shodan", _shodan),
            ("nmap", _nmap),
            ("takeover", _takeover),
            ("cve_intel", _cve_intel),
            ("analyzer", _analyzer),
        ]

    async def _run_stage(
        self,
        ctx: ScanContext,
        stage_name: str,
        stage_fn: StageRunner,
    ) -> None:
        ctx.log.info("Starting stage: %s", stage_name)
        keys_before = set(ctx.sources_status.keys())
        try:
            await stage_fn(ctx)
        except Exception as exc:  # noqa: BLE001 - guarantee one stage failure never aborts the scan
            safe_message = self.config.redact_secrets(str(exc)) or exc.__class__.__name__
            ctx.log.error("Stage '%s' failed: %s", stage_name, safe_message)
            ctx.sources_status[stage_name] = SourceStatus("failed", safe_message)
            return

        # Enforce Correction #3: every stage must leave an explicit status entry.
        if stage_name not in ctx.sources_status and set(ctx.sources_status.keys()) == keys_before:
            ctx.sources_status[stage_name] = SourceStatus("ok", "Completed.")
