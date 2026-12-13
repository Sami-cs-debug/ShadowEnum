"""Typed data model shared across every ShadowEnum module.

Every model is a plain dataclass with explicit `to_dict()` and `from_dict()`
methods so JSON output always validates against `scan_result.schema.json`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from shadowenum import __version__

SCHEMA_VERSION = "1.0"
MAX_BANNER_LENGTH = 200
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class Severity(str, Enum):
    """Finding severity ordered from highest to lowest risk."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class Category(str, Enum):
    """High-level category for a defensive finding."""

    EXPOSED_SERVICE = "exposed_service"
    LEGACY_PROTOCOL = "legacy_protocol"
    VULNERABLE_VERSION = "vulnerable_version"
    WEB_EXPOSURE = "web_exposure"
    DNS_TAKEOVER = "dns_takeover"
    INFO_DISCLOSURE = "info_disclosure"


class ActionType(str, Enum):
    """Defensive action recommended to the operator."""

    VERIFY = "verify"
    ENUMERATE = "enumerate"
    HARDEN = "harden"
    PATCH = "patch"
    MONITOR = "monitor"


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with a trailing Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sanitize_banner(raw: str, max_length: int = MAX_BANNER_LENGTH) -> str:
    """Strip control characters, collapse whitespace, and cap untrusted banners."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", raw)
    cleaned = " ".join(cleaned.split()).strip()
    if len(cleaned) <= max_length:
        return cleaned
    if max_length <= 3:
        return cleaned[:max_length]
    return cleaned[: max_length - 3] + "..."


def classify_exposure(ips: list[str]) -> str:
    """Classify host exposure from its resolved IPs.

    If any IP is globally routable, treat the host as 'public' because external
    attackers can reach that address directly.
    """
    if not ips:
        return "other"

    exposures: set[str] = set()
    for ip_str in ips:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            exposures.add("other")
            continue

        if addr.is_loopback:
            exposures.add("loopback")
        elif addr.is_private or addr.is_link_local:
            exposures.add("private")
        elif addr.is_global:
            exposures.add("public")
        else:
            exposures.add("other")

    if "public" in exposures:
        return "public"
    if "private" in exposures:
        return "private"
    if "loopback" in exposures:
        return "loopback"
    return "other"


@dataclass
class Service:
    """Network service detected on a host via Nmap, Shodan, or InternetDB."""

    port: int
    proto: str = "tcp"
    name: str = ""
    product: str = ""
    version: str = ""
    cpe: list[str] = field(default_factory=list)
    banner: str = ""
    source: str = "shodan"
    state: str = "open"
    confidence: str = "medium"

    def __post_init__(self) -> None:
        # Untrusted banner strings are always sanitized and capped at 200 chars.
        self.proto = self.proto.lower()
        self.banner = sanitize_banner(self.banner)
        self.cpe = [str(item)[:250] for item in self.cpe]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this service to a schema-compliant dictionary."""
        return {
            "port": int(self.port),
            "proto": self.proto,
            "name": self.name[:120],
            "product": self.product[:160],
            "version": self.version[:120],
            "cpe": list(self.cpe),
            "banner": sanitize_banner(self.banner),
            "source": self.source,
            "state": self.state[:40],
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Service:
        """Deserialize a Service from a dictionary."""
        return cls(
            port=int(data["port"]),
            proto=str(data.get("proto", "tcp")),
            name=str(data.get("name", "")),
            product=str(data.get("product", "")),
            version=str(data.get("version", "")),
            cpe=[str(c) for c in data.get("cpe", [])],
            banner=str(data.get("banner", "")),
            source=str(data.get("source", "shodan")),
            state=str(data.get("state", "open")),
            confidence=str(data.get("confidence", "medium")),
        )


@dataclass
class CveRef:
    """Potentially affected CVE linked to a host or service."""

    id: str
    cvss: float | None = None
    epss: float | None = None
    kev: bool = False
    priority: str = "P4"
    confidence: str = "medium"
    source: str = "shodan"
    matched_cpe: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this CVE reference to a dictionary."""
        return {
            "id": self.id,
            "cvss": self.cvss,
            "epss": self.epss,
            "kev": bool(self.kev),
            "priority": self.priority,
            "confidence": self.confidence,
            "source": self.source[:100],
            "matched_cpe": self.matched_cpe[:250],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CveRef:
        """Deserialize a CveRef from a dictionary."""
        return cls(
            id=str(data["id"]),
            cvss=float(data["cvss"]) if data.get("cvss") is not None else None,
            epss=float(data["epss"]) if data.get("epss") is not None else None,
            kev=bool(data.get("kev", False)),
            priority=str(data.get("priority", "P4")),
            confidence=str(data.get("confidence", "medium")),
            source=str(data.get("source", "shodan")),
            matched_cpe=str(data.get("matched_cpe", "")),
        )


@dataclass
class Finding:
    """Explainable defensive finding produced by an analyzer rule or check."""

    rule_id: str
    title: str
    category: Category
    action_type: ActionType
    severity: Severity
    why_flagged: str
    recommendation: str
    fix: str
    evidence: list[str] = field(default_factory=list)
    source: str = "analyzer"
    confidence: str = "high"
    references: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this finding to a schema-compliant dictionary."""
        return {
            "rule_id": self.rule_id[:100],
            "title": self.title[:200],
            "category": self.category.value,
            "action_type": self.action_type.value,
            "severity": self.severity.value,
            "why_flagged": self.why_flagged[:1000],
            "recommendation": self.recommendation[:1000],
            "fix": self.fix[:1500],
            "evidence": [str(item)[:500] for item in self.evidence],
            "source": self.source[:100],
            "confidence": self.confidence,
            "references": [str(ref)[:300] for ref in self.references],
            "attack_ids": [str(aid)[:40] for aid in self.attack_ids],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Deserialize a Finding from a dictionary."""
        return cls(
            rule_id=str(data["rule_id"]),
            title=str(data["title"]),
            category=Category(data["category"]),
            action_type=ActionType(data["action_type"]),
            severity=Severity(data["severity"]),
            why_flagged=str(data["why_flagged"]),
            recommendation=str(data["recommendation"]),
            fix=str(data["fix"]),
            evidence=[str(e) for e in data.get("evidence", [])],
            source=str(data.get("source", "analyzer")),
            confidence=str(data.get("confidence", "high")),
            references=[str(r) for r in data.get("references", [])],
            attack_ids=[str(a) for a in data.get("attack_ids", [])],
        )


@dataclass
class TakeoverResult:
    """Outcome of a read-only dangling DNS / takeover check on a host."""

    status: str  # potential | not_vulnerable | unknown
    service: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this takeover result to a dictionary."""
        return {
            "status": self.status,
            "service": self.service[:120],
            "evidence": self.evidence[:500],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TakeoverResult:
        """Deserialize a TakeoverResult from a dictionary."""
        return cls(
            status=str(data["status"]),
            service=str(data.get("service", "")),
            evidence=str(data.get("evidence", "")),
        )


@dataclass
class Host:
    """Discovered subdomain with DNS records, services, CVEs, and findings."""

    subdomain: str
    ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    wildcard: bool = False
    exposure: str = "other"
    services: list[Service] = field(default_factory=list)
    cves: list[CveRef] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    takeover: TakeoverResult | None = None
    org: str | None = None
    country: str | None = None

    def refresh_exposure(self) -> None:
        """Recompute host exposure from its current IP list."""
        self.exposure = classify_exposure(self.ips)

    def add_service(self, service: Service) -> None:
        """Merge a service without creating duplicate (port, proto, source) entries."""
        for existing in self.services:
            if (
                existing.port == service.port
                and existing.proto == service.proto
                and existing.source == service.source
            ):
                if service.name and not existing.name:
                    existing.name = service.name
                if service.product and not existing.product:
                    existing.product = service.product
                if service.version and not existing.version:
                    existing.version = service.version
                if service.banner and not existing.banner:
                    existing.banner = sanitize_banner(service.banner)
                for cpe in service.cpe:
                    if cpe not in existing.cpe:
                        existing.cpe.append(cpe)
                return
        self.services.append(service)

    def add_cve(self, cve: CveRef) -> None:
        """Merge a CVE reference by CVE ID without creating duplicates."""
        for existing in self.cves:
            if existing.id == cve.id:
                if existing.cvss is None and cve.cvss is not None:
                    existing.cvss = cve.cvss
                if existing.epss is None and cve.epss is not None:
                    existing.epss = cve.epss
                existing.kev = existing.kev or cve.kev
                if not existing.matched_cpe and cve.matched_cpe:
                    existing.matched_cpe = cve.matched_cpe
                return
        self.cves.append(cve)

    def to_dict(self) -> dict[str, Any]:
        """Serialize this host to a schema-compliant dictionary."""
        return {
            "subdomain": self.subdomain[:253],
            "ips": sorted(set(self.ips)),
            "cnames": sorted(set(self.cnames)),
            "sources": sorted(set(self.sources)),
            "wildcard": bool(self.wildcard),
            "exposure": self.exposure,
            "org": self.org[:160] if self.org else None,
            "country": self.country[:80] if self.country else None,
            "services": [
                s.to_dict() for s in sorted(self.services, key=lambda x: (x.port, x.proto, x.source))
            ],
            "cves": [c.to_dict() for c in sorted(self.cves, key=lambda x: (x.priority, x.id))],
            "findings": [f.to_dict() for f in self.findings],
            "takeover": self.takeover.to_dict() if self.takeover else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Host:
        """Deserialize a Host from a dictionary."""
        takeover_raw = data.get("takeover")
        return cls(
            subdomain=str(data["subdomain"]),
            ips=[str(ip) for ip in data.get("ips", [])],
            cnames=[str(cn) for cn in data.get("cnames", [])],
            sources=[str(src) for src in data.get("sources", [])],
            wildcard=bool(data.get("wildcard", False)),
            exposure=str(data.get("exposure", "other")),
            services=[Service.from_dict(s) for s in data.get("services", [])],
            cves=[CveRef.from_dict(c) for c in data.get("cves", [])],
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            takeover=TakeoverResult.from_dict(takeover_raw) if takeover_raw else None,
            org=str(data["org"]) if data.get("org") is not None else None,
            country=str(data["country"]) if data.get("country") is not None else None,
        )


@dataclass
class SourceStatus:
    """Execution outcome of a scan stage or third-party data source."""

    status: str  # ok | failed | skipped
    message: str = ""

    def to_dict(self) -> dict[str, str]:
        """Serialize this source status to a dictionary."""
        return {
            "status": self.status,
            "message": self.message[:500],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceStatus:
        """Deserialize a SourceStatus from a dictionary."""
        return cls(
            status=str(data["status"]),
            message=str(data.get("message", "")),
        )


@dataclass
class SkippedTarget:
    """Host or IP intentionally skipped (for example by scope guard or wildcard filter)."""

    target: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        """Serialize this skipped target entry to a dictionary."""
        return {
            "target": self.target[:300],
            "reason": self.reason[:500],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SkippedTarget:
        """Deserialize a SkippedTarget from a dictionary."""
        return cls(
            target=str(data["target"]),
            reason=str(data["reason"]),
        )


@dataclass
class ScanResult:
    """Top-level ShadowEnum Analyzer output artifact (schema_version 1.0)."""

    target: str
    started_at: str
    finished_at: str
    preset: str = "standard"
    tool_version: str = __version__
    schema_version: str = SCHEMA_VERSION
    config_snapshot: dict[str, Any] = field(default_factory=dict)
    hosts: list[Host] = field(default_factory=list)
    sources_status: dict[str, SourceStatus] = field(default_factory=dict)
    skipped_targets: list[SkippedTarget] = field(default_factory=list)
    wildcard_zones: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete scan result to a schema-compliant dictionary."""
        return {
            "schema_version": self.schema_version,
            "tool_version": self.tool_version,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "preset": self.preset,
            "config_snapshot": dict(self.config_snapshot),
            "hosts": [h.to_dict() for h in sorted(self.hosts, key=lambda x: x.subdomain)],
            "sources_status": {k: v.to_dict() for k, v in sorted(self.sources_status.items())},
            "skipped_targets": [s.to_dict() for s in self.skipped_targets],
            "wildcard_zones": sorted(set(self.wildcard_zones)),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanResult:
        """Deserialize a ScanResult from a dictionary."""
        return cls(
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
            tool_version=str(data.get("tool_version", __version__)),
            target=str(data["target"]),
            started_at=str(data["started_at"]),
            finished_at=str(data["finished_at"]),
            preset=str(data.get("preset", "standard")),
            config_snapshot=dict(data.get("config_snapshot", {})),
            hosts=[Host.from_dict(h) for h in data.get("hosts", [])],
            sources_status={
                k: SourceStatus.from_dict(v) for k, v in data.get("sources_status", {}).items()
            },
            skipped_targets=[SkippedTarget.from_dict(s) for s in data.get("skipped_targets", [])],
            wildcard_zones=[str(z) for z in data.get("wildcard_zones", [])],
        )
