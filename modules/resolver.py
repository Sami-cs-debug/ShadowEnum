"""
Subdomain result model + async DNS resolver wrapper
"""
import asyncio
import dns.asyncresolver
import dns.exception
from dataclasses import dataclass, field
from typing import List, Set, Optional


@dataclass
class SubdomainResult:
    subdomain: str
    ips: List[str] = field(default_factory=list)
    cnames: List[str] = field(default_factory=list)
    sources: Set[str] = field(default_factory=set)

    # Shodan enrichment (populated later)
    ports: List[int] = field(default_factory=list)
    banners: List[str] = field(default_factory=list)
    org: Optional[str] = None
    country: Optional[str] = None
    vulns: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "subdomain": self.subdomain,
            "ips": self.ips,
            "cnames": self.cnames,
            "sources": list(self.sources),
            "ports": self.ports,
            "org": self.org,
            "country": self.country,
            "vulns": self.vulns,
        }


async def resolve_subdomain(
    subdomain: str,
    resolver: dns.asyncresolver.Resolver,
    timeout: float = 3.0
) -> Optional[SubdomainResult]:
    """
    Resolve a subdomain — returns SubdomainResult if it resolves, None otherwise.
    Tries A records first, then CNAME fallback.
    """
    result = SubdomainResult(subdomain=subdomain)

    try:
        # Try A record
        answers = await asyncio.wait_for(
            resolver.resolve(subdomain, "A"),
            timeout=timeout
        )
        result.ips = [rdata.address for rdata in answers]
        return result

    except asyncio.TimeoutError:
        return None
    except dns.exception.NXDOMAIN:
        return None
    except dns.exception.NoAnswer:
        pass  # Try CNAME
    except dns.resolver.NoNameservers:
        return None
    except Exception:
        return None

    try:
        # CNAME fallback
        answers = await asyncio.wait_for(
            resolver.resolve(subdomain, "CNAME"),
            timeout=timeout
        )
        result.cnames = [rdata.target.to_text() for rdata in answers]
        return result if result.cnames else None

    except Exception:
        return None


def build_resolver(nameservers: List[str], timeout: float) -> dns.asyncresolver.Resolver:
    """Create a configured async DNS resolver."""
    resolver = dns.asyncresolver.Resolver()
    resolver.nameservers = nameservers
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2
    return resolver
