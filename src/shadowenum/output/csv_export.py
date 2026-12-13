"""Formula-safe CSV exporter including sanitized service banners."""

from __future__ import annotations

import csv
from pathlib import Path

from shadowenum.models import SEVERITY_ORDER, ScanResult, sanitize_banner

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def neutralize_csv_cell(value: str) -> str:
    """Neutralize spreadsheet formula injection by prefixing risky leading characters with `'`."""
    cleaned = value.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    stripped_leading = cleaned.lstrip(" ")
    if stripped_leading and stripped_leading[0] in _FORMULA_PREFIXES:
        return "'" + cleaned
    return cleaned


def export_csv(result: ScanResult, path: str | Path) -> Path:
    """Export `result` to a formula-safe UTF-8 CSV file with sanitized banners."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    headers = [
        "subdomain",
        "exposure",
        "wildcard",
        "ips",
        "cnames",
        "ports",
        "banners",
        "org",
        "country",
        "cves",
        "top_severity",
        "sources",
    ]

    with out_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)

        for host in sorted(result.hosts, key=lambda h: h.subdomain):
            ports_str = "|".join(
                f"{svc.port}/{svc.proto}"
                for svc in sorted(host.services, key=lambda s: (s.port, s.proto))
            )
            banners_str = " | ".join(
                f"{svc.port}:{sanitize_banner(svc.banner)}"
                for svc in sorted(host.services, key=lambda s: s.port)
                if svc.banner
            )
            cves_str = "|".join(
                f"{cve.id}({cve.priority})"
                for cve in sorted(host.cves, key=lambda c: (c.priority, c.id))
            )
            top_severity = (
                min(host.findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity.value
                if host.findings
                else "none"
            )

            row = [
                host.subdomain,
                host.exposure,
                str(host.wildcard).lower(),
                "|".join(sorted(set(host.ips))),
                "|".join(sorted(set(host.cnames))),
                ports_str,
                banners_str,
                host.org or "",
                host.country or "",
                cves_str,
                top_severity,
                "|".join(sorted(set(host.sources))),
            ]
            writer.writerow([neutralize_csv_cell(cell) for cell in row])

    return out_path
