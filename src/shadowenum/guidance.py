"""Attacker/defender guidance for ShadowEnum findings.

Guidance lives in ``data/rules/guidance.yaml`` (data, not code).  Attack
stages are technique-category descriptions only, each prefixed with one
Lockheed Martin Cyber Kill Chain phase; defend items are each prefixed with
one Lockheed Martin Course of Action.  Everything rendered here is escaped.
"""

from __future__ import annotations

import html
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

CVE_KEY = "CVE"
UNKNOWN_KEY = "SVC-UNKNOWN-PORT"
_CVE_PREFIX = "CVE-"
_SERVICE_PREFIX = "SVC-"

ATTACKER_HEADING = "Attacker's perspective"
DEFENDER_HEADING = "Defender's perspective"


@lru_cache(maxsize=1)
def _load() -> dict[str, dict[str, Any]]:
    resource = (
        resources.files("shadowenum.data").joinpath("rules").joinpath("guidance.yaml")
    )
    data = yaml.safe_load(resource.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("guidance.yaml must be a mapping of rule_id to guidance entries.")
    return data


def guidance_for(rule_id: str | None) -> dict[str, Any] | None:
    """Return the guidance entry for a rule_id, or None when rule_id is empty.

    Lookup order: exact rule_id, then the ``CVE`` entry for any
    ``CVE-<priority>-<id>`` rule_id, then the ``SVC-UNKNOWN-PORT`` fallback.
    The returned dict is shared; callers must not mutate it.
    """
    if not rule_id:
        return None
    data = _load()
    if rule_id in data:
        return data[rule_id]
    if rule_id.startswith(_CVE_PREFIX):
        return data[CVE_KEY]
    return data[UNKNOWN_KEY]


def _applies(rule_id: str | None) -> bool:
    """True when guidance is meaningful for this rule_id.

    The unknown-port fallback describes an unclassified open port, so it is
    only shown for service-style IDs.  Other analyzer checks (for example
    DNS-TAKEOVER-001) have no matching guidance and render nothing rather
    than a misleading generic section.
    """
    if not rule_id:
        return False
    return (
        rule_id in _load()
        or rule_id.startswith(_CVE_PREFIX)
        or rule_id.startswith(_SERVICE_PREFIX)
    )


def _entry(rule_id: str | None) -> dict[str, Any] | None:
    return guidance_for(rule_id) if _applies(rule_id) else None


def html_block(rule_id: str | None, *, include_attacker: bool = True) -> list[str]:
    """Return escaped HTML lines for the guidance sections (empty if none)."""
    entry = _entry(rule_id)
    if entry is None:
        return []
    esc = html.escape
    out: list[str] = []
    if include_attacker and entry.get("attacks"):
        out.append('<div class="guidance attacker">')
        out.append(f"<h5>{ATTACKER_HEADING}</h5>")
        for attack in entry["attacks"]:
            out.append("<p><strong>" + esc(str(attack["name"]), quote=True) + "</strong></p>")
            out.append('<ol class="kill-chain">')
            for stage in attack["stages"]:
                phase, _, description = str(stage).partition(" - ")
                if not description:
                    # No recognised "Phase - text" split: render the whole
                    # stage as plain text rather than guessing a split.
                    out.append("<li>" + esc(stage, quote=True) + "</li>")
                    continue
                out.append(
                    "<li><details><summary>" + esc(phase, quote=True) + "</summary><p>"
                    + esc(description, quote=True) + "</p></details></li>"
                )
            out.append("</ol>")
        out.append("</div>")
    if entry.get("defend"):
        out.append('<div class="guidance defender">')
        out.append(f"<h5>{DEFENDER_HEADING}</h5>")
        out.append('<ul class="tight">')
        for item in entry["defend"]:
            out.append("<li>" + esc(str(item), quote=True) + "</li>")
        out.append("</ul>")
        out.append("</div>")
    return out


def md_lines(rule_id: str | None, *, include_attacker: bool = True) -> list[str]:
    """Return Markdown lines for the guidance sections (empty if none)."""
    entry = _entry(rule_id)
    if entry is None:
        return []

    def clean(text: Any) -> str:
        return " ".join(html.escape(str(text), quote=True).replace("|", "\\|").splitlines())

    out: list[str] = []
    if include_attacker and entry.get("attacks"):
        out.append("")
        out.append(f"**{ATTACKER_HEADING}**")
        for attack in entry["attacks"]:
            out.append("")
            out.append(f"_{clean(attack['name'])}_")
            out.append("")
            for i, stage in enumerate(attack["stages"], start=1):
                out.append(f"{i}. {clean(stage)}")
    if entry.get("defend"):
        out.append("")
        out.append(f"**{DEFENDER_HEADING}**")
        out.append("")
        for item in entry["defend"]:
            out.append(f"- {clean(item)}")
    return out


def show_attacker(rule_id: str | None, confidence: str | None) -> bool:
    """Policy shared by both reports: omit the attacker section for
    low-confidence CVE findings (banner-only matches that may be false
    positives); the defender section is always kept."""
    is_cve = bool(rule_id) and str(rule_id).startswith(_CVE_PREFIX)
    return not (is_cve and str(confidence).lower() == "low")
