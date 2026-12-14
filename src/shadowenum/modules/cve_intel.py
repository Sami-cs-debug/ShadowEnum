"""Offline CVE intelligence using the ShadowEnum demo interchange format.

All four files are required:

* kev.json: {"cve_ids": ["CVE-2099-0001"]}
* epss.json: {"scores": {"CVE-2099-0001": 0.5}}
* cves.json: {"cves": {"CVE-2099-0001": {"cvss": 9.0,
  "banner_signatures": ["example signature"]}}}
* cves_by_cpe.json: {"matches": {"cpe:...": ["CVE-2099-0001"]}}

These are local interchange formats, not representations of upstream APIs.
CPE matching is exact; banner signatures are case-insensitive substrings.
Neither match establishes that a host is actually affected.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

import yaml

from shadowenum.context import ScanContext
from shadowenum.models import CveRef

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
_THRESHOLDS = yaml.safe_load(
    (Path(__file__).parent.parent / "data" / "rules" / "cve_thresholds.yaml").read_text(
        encoding="utf-8"
    )
)


def _read_object(directory: Path, name: str, key: str, expected: type) -> Any:
    with (directory / name).open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get(key), expected):
        raise ValueError(f"{name} must contain {key!r} as {expected.__name__}")
    return data[key]


def _score(value: Any, maximum: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or not 0 <= result <= maximum:
        raise ValueError(f"{label} must be between 0 and {maximum:g}")
    return result


def _id(value: Any) -> str:
    if not isinstance(value, str) or not _CVE_ID.fullmatch(value):
        raise ValueError(f"invalid CVE ID: {value!r}")
    return value


def _load(directory: Path) -> tuple[set[str], dict[str, float], dict, dict]:
    kev_raw = _read_object(directory, "kev.json", "cve_ids", list)
    epss_raw = _read_object(directory, "epss.json", "scores", dict)
    cves = _read_object(directory, "cves.json", "cves", dict)
    matches = _read_object(directory, "cves_by_cpe.json", "matches", dict)

    kev = {_id(item) for item in kev_raw}
    epss = {_id(key): _score(value, 1, f"EPSS for {key}")
            for key, value in epss_raw.items()}

    for cve_id, record in cves.items():
        _id(cve_id)
        if not isinstance(record, dict):
            raise ValueError(f"record for {cve_id} must be an object")
        if record.get("cvss") is not None:
            _score(record["cvss"], 10, f"CVSS for {cve_id}")
        signatures = record.get("banner_signatures", [])
        if not isinstance(signatures, list) or any(
            not isinstance(s, str) or not s.strip() for s in signatures
        ):
            raise ValueError(f"banner signatures for {cve_id} must be nonempty strings")

    for cpe, ids in matches.items():
        if not isinstance(cpe, str) or not cpe or not isinstance(ids, list):
            raise ValueError("CPE matches must map nonempty strings to lists")
        for cve_id in ids:
            _id(cve_id)
            if cve_id not in cves:
                raise ValueError(f"CPE match references missing record {cve_id}")

    return kev, epss, cves, matches


def _priority(kev: bool, epss: float | None, cvss: float | None) -> str:
    t = _THRESHOLDS
    # A missing score never raises the priority.
    likely = -1.0 if epss is None else epss
    score = -1.0 if cvss is None else cvss
    if kev or likely >= t["p1_epss"]:
        return "P1"
    if likely >= t["p2_epss"] or (score >= t["p2_cvss"] and likely >= t["p2_cvss_epss"]):
        return "P2"
    if score >= t["p3_cvss"] or likely >= t["p3_epss"]:
        return "P3"
    return "P4"


def _exact_version(cpe: str, version: str) -> bool:
    """Conservatively recognize an unescaped, exact CPE version."""
    if not version or "\\" in cpe or "\\" in version:
        return False
    parts = cpe.split(":")
    if cpe.startswith("cpe:2.3:") and len(parts) == 13:
        cpe_version = parts[5]
    elif cpe.startswith("cpe:/") and 5 <= len(parts) <= 9:
        cpe_version = parts[4]
    else:
        return False
    # Nmap appends distro text to the version ("9.2p1 Debian 2+deb12u3").
    return cpe_version not in ("", "*", "-") and cpe_version == version.split()[0]


async def run(ctx: ScanContext, offline_dir: str | Path | None = None) -> None:
    """Add offline intelligence to hosts; no network requests are made.

    Explicit offline_dir takes precedence over ctx.config.offline_dir.
    Invalid or missing files raise an exception before hosts are changed.
    """
    configured = offline_dir if offline_dir is not None else getattr(
        ctx.config, "offline_dir", None
    )
    if configured is None or str(configured).strip() == "":
        raise ValueError("offline_dir is required for CVE intelligence")
    kev, epss, records, cpe_matches = _load(Path(configured))

    for host in ctx.hosts.values():
        # One reference per CVE, retaining the strongest observed match.
        observed: dict[str, tuple[str, str, str, str]] = {}

        def consider(
            cve_id: str, confidence: str, source: str, cpe: str, evidence: str
        ) -> None:
            old = observed.get(cve_id)  # noqa: B023
            if old is None or _CONFIDENCE_RANK[confidence] > _CONFIDENCE_RANK[old[0]]:
                observed[cve_id] = (confidence, source, cpe, evidence)  # noqa: B023

        for service in host.services:
            for cpe in service.cpe:
                for cve_id in cpe_matches.get(cpe, []):
                    confidence = (
                        "high"
                        if service.source.lower() == "nmap"
                        and _exact_version(cpe, service.version)
                        else "medium"
                    )
                    consider(
                        cve_id, confidence, service.source, cpe,
                        f"{service.proto}/{service.port}: exact CPE match {cpe}",
                    )
            if service.banner:
                banner = service.banner.casefold()
                for cve_id, record in records.items():
                    for signature in record.get("banner_signatures", []):
                        if signature.casefold() in banner:
                            consider(
                                cve_id, "low", service.source, "",
                                f"{service.proto}/{service.port}: banner signature "
                                f"{signature!r}",
                            )
                            break

        # The analyzer stage turns these references into findings.
        refs: list[CveRef] = []
        for cve_id in sorted(observed):
            confidence, source, cpe, _ = observed[cve_id]
            raw_cvss = records[cve_id].get("cvss")
            cvss = float(raw_cvss) if raw_cvss is not None else None
            score = epss.get(cve_id)
            is_kev = cve_id in kev
            priority = _priority(is_kev, score, cvss)
            refs.append(CveRef(
                id=cve_id, cvss=cvss, epss=score, kev=is_kev,
                priority=priority, confidence=confidence, source=source,
                matched_cpe=cpe,
            ))

        # Most urgent first. P1 < P2 < P3 < P4 sorts correctly as text.
        refs.sort(key=lambda ref: (ref.priority, not ref.kev, ref.id))

        matched_ids = set(observed)
        host.cves[:] = [ref for ref in host.cves if ref.id not in matched_ids]
        host.cves.extend(refs)
