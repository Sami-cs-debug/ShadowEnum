"""Strict loader and validator for ``data/rules/attack_mapping.yaml``.

The mapping file links analyzer rule IDs to verified MITRE ATT&CK technique
and CWE weakness IDs.  Every ID entry carries the official name and source URL
so the data can be re-checked against the official catalogs.  Names and URLs
are validated only for shape here; the catalog cross-check is recorded in the
file header and in ``TODO_VERIFY.md``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

ATTACK_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
CWE_ID_RE = re.compile(r"^CWE-\d{1,5}$")
_ATTACK_URL_PREFIX = "https://attack.mitre.org/techniques/"
_CWE_URL_PREFIX = "https://cwe.mitre.org/data/definitions/"
_MAX_ID_LENGTH = 40
SPECIAL_RULE_IDS = frozenset({"DNS-TAKEOVER-001", "CVE", "SVC-UNKNOWN-PORT"})
_ALLOWED_RULE_KEYS = frozenset({"attack", "cwe"})
_ALLOWED_ENTRY_KEYS = frozenset({"id", "name", "source_url"})
_REQUIRED_ENTRY_KEYS = ("id", "name", "source_url")


class AttackMappingError(ValueError):
    """Raised when ``attack_mapping.yaml`` has syntax or schema errors."""

    def __init__(self, errors: list[str], source: str = "") -> None:
        self.errors = errors
        self.source = source
        header = f"Invalid attack mapping '{source}':" if source else "Invalid attack mapping:"
        detail = "\n".join(f"  - {err}" for err in errors)
        super().__init__(f"{header}\n{detail}")


@dataclass(frozen=True)
class MappedId:
    """One verified ATT&CK or CWE identifier with its official metadata."""

    id: str
    name: str
    source_url: str


@dataclass(frozen=True)
class RuleMapping:
    """Verified ATT&CK and CWE IDs mapped to one analyzer rule ID."""

    rule_id: str
    attack: tuple[MappedId, ...] = ()
    cwe: tuple[MappedId, ...] = ()

    def ids(self) -> tuple[str, ...]:
        """Return all mapped IDs in file order (ATT&CK first, then CWE)."""
        return tuple(item.id for item in (*self.attack, *self.cwe))


def _node_line(node: yaml.Node) -> int:
    return int(node.start_mark.line) + 1


def _construct_safe(node: yaml.Node) -> Any:
    loader = yaml.SafeLoader("")
    return loader.construct_object(node, deep=True)


@lru_cache(maxsize=1)
def _default_known_rule_ids() -> frozenset[str]:
    from shadowenum.analyzer.rules_loader import load_rules

    return frozenset(rule.rule_id for rule in load_rules()) | SPECIAL_RULE_IDS


def _parse_entry_list(
    section_node: yaml.Node,
    section: str,
    rule_id: str,
    seen_ids: set[str],
    errors: list[str],
) -> tuple[MappedId, ...]:
    line = _node_line(section_node)
    if not isinstance(section_node, yaml.SequenceNode):
        errors.append(f"line {line}: '{section}' for rule '{rule_id}' must be a list.")
        return ()

    parsed: list[MappedId] = []
    for item_index, item_node in enumerate(section_node.value, start=1):
        item_line = _node_line(item_node)
        if not isinstance(item_node, yaml.MappingNode):
            errors.append(
                f"line {item_line}: '{section}' item #{item_index} for rule '{rule_id}' "
                "must be a mapping with id, name and source_url."
            )
            continue

        fields: dict[str, tuple[Any, int]] = {}
        seen_keys: set[str] = set()
        for key_node, val_node in item_node.value:
            key = _construct_safe(key_node)
            key_line = _node_line(key_node)
            if not isinstance(key, str):
                errors.append(f"line {key_line}: mapping keys must be strings.")
                continue
            if key in seen_keys:
                errors.append(f"line {key_line}: duplicate key '{key}' in '{section}' entry.")
                continue
            seen_keys.add(key)
            if key not in _ALLOWED_ENTRY_KEYS:
                allowed = ", ".join(sorted(_ALLOWED_ENTRY_KEYS))
                errors.append(
                    f"line {key_line}: unknown key '{key}' in '{section}' entry "
                    f"(allowed: {allowed})."
                )
                continue
            fields[key] = (_construct_safe(val_node), _node_line(val_node))

        missing = [key for key in _REQUIRED_ENTRY_KEYS if key not in fields]
        if missing:
            errors.append(
                f"line {item_line}: '{section}' item #{item_index} for rule '{rule_id}' "
                f"is missing required key(s): {', '.join(missing)}."
            )
            continue

        raw_id, id_line = fields["id"]
        raw_name, name_line = fields["name"]
        raw_url, url_line = fields["source_url"]

        if not isinstance(raw_id, str) or not raw_id.strip():
            errors.append(f"line {id_line}: '{section}.id' must be a non-empty string.")
            continue
        identifier = raw_id.strip()

        if section == "attack":
            if not ATTACK_ID_RE.fullmatch(identifier):
                errors.append(
                    f"line {id_line}: invalid ATT&CK ID '{identifier}' for rule '{rule_id}' "
                    "(expected T1234 or T1234.567)."
                )
                continue
            url_prefix = _ATTACK_URL_PREFIX
        else:
            if not CWE_ID_RE.fullmatch(identifier):
                errors.append(
                    f"line {id_line}: invalid CWE ID '{identifier}' for rule '{rule_id}' "
                    "(expected CWE-<digits>, 1 to 5 digits)."
                )
                continue
            url_prefix = _CWE_URL_PREFIX

        if len(identifier) > _MAX_ID_LENGTH:
            errors.append(
                f"line {id_line}: ID '{identifier}' exceeds {_MAX_ID_LENGTH} characters."
            )
            continue

        if identifier in seen_ids:
            errors.append(
                f"line {id_line}: duplicate ID '{identifier}' in rule '{rule_id}'."
            )
            continue
        seen_ids.add(identifier)

        if not isinstance(raw_name, str) or not raw_name.strip():
            errors.append(
                f"line {name_line}: 'name' for ID '{identifier}' must be a non-empty string."
            )
            continue

        if (
            not isinstance(raw_url, str)
            or not raw_url.strip()
            or not raw_url.strip().startswith(url_prefix)
            or any(ch.isspace() for ch in raw_url.strip())
        ):
            errors.append(
                f"line {url_line}: 'source_url' for ID '{identifier}' must be a URL under "
                f"{url_prefix}."
            )
            continue

        parsed.append(
            MappedId(id=identifier, name=raw_name.strip(), source_url=raw_url.strip())
        )

    return tuple(parsed)


def parse_attack_mapping(
    raw_text: str,
    source: str = "<yaml>",
    known_rule_ids: Iterable[str] | None = None,
) -> dict[str, RuleMapping]:
    """Parse and strictly validate an attack mapping YAML document."""
    try:
        root = yaml.compose(raw_text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_hint = f"line {mark.line + 1}: " if mark is not None else ""
        raise AttackMappingError(
            [f"{line_hint}YAML syntax error: {exc}"], source=source
        ) from exc

    if root is None:
        raise AttackMappingError(
            ["line 1: attack mapping file is empty (expected a mapping of rule_id to mapping)."],
            source=source,
        )
    if not isinstance(root, yaml.MappingNode):
        raise AttackMappingError(
            [f"line {_node_line(root)}: YAML root must be a mapping of rule_id to mapping."],
            source=source,
        )

    known = (
        frozenset(str(item) for item in known_rule_ids)
        if known_rule_ids is not None
        else _default_known_rule_ids()
    )
    errors: list[str] = []
    result: dict[str, RuleMapping] = {}
    seen_rule_ids: dict[str, int] = {}

    for key_node, val_node in root.value:
        rule_id_raw = _construct_safe(key_node)
        rule_line = _node_line(key_node)
        if not isinstance(rule_id_raw, str) or not rule_id_raw.strip():
            errors.append(f"line {rule_line}: rule_id keys must be non-empty strings.")
            continue
        rule_id = rule_id_raw.strip()

        if rule_id in seen_rule_ids:
            errors.append(
                f"line {rule_line}: duplicate rule_id '{rule_id}' "
                f"(first defined on line {seen_rule_ids[rule_id]})."
            )
            continue
        seen_rule_ids[rule_id] = rule_line

        if rule_id not in known:
            errors.append(
                f"line {rule_line}: unknown rule_id '{rule_id}' "
                "(not in bundled services.yaml or built-in finding types)."
            )
            continue

        if not isinstance(val_node, yaml.MappingNode):
            errors.append(
                f"line {_node_line(val_node)}: mapping for rule '{rule_id}' must be a mapping "
                "with 'attack' and 'cwe' lists."
            )
            continue

        section_nodes: dict[str, yaml.Node] = {}
        seen_keys: set[str] = set()
        for sub_key_node, sub_val_node in val_node.value:
            sub_key = _construct_safe(sub_key_node)
            sub_line = _node_line(sub_key_node)
            if not isinstance(sub_key, str):
                errors.append(f"line {sub_line}: rule mapping keys must be strings.")
                continue
            if sub_key in seen_keys:
                errors.append(
                    f"line {sub_line}: duplicate key '{sub_key}' for rule '{rule_id}'."
                )
                continue
            seen_keys.add(sub_key)
            if sub_key not in _ALLOWED_RULE_KEYS:
                allowed = ", ".join(sorted(_ALLOWED_RULE_KEYS))
                errors.append(
                    f"line {sub_line}: unknown key '{sub_key}' for rule '{rule_id}' "
                    f"(allowed: {allowed})."
                )
                continue
            section_nodes[sub_key] = sub_val_node

        missing = [key for key in ("attack", "cwe") if key not in section_nodes]
        if missing:
            errors.append(
                f"line {rule_line}: rule '{rule_id}' is missing required key(s): "
                f"{', '.join(missing)}."
            )
            continue

        seen_ids: set[str] = set()
        attack = _parse_entry_list(section_nodes["attack"], "attack", rule_id, seen_ids, errors)
        cwe = _parse_entry_list(section_nodes["cwe"], "cwe", rule_id, seen_ids, errors)
        result[rule_id] = RuleMapping(rule_id=rule_id, attack=attack, cwe=cwe)

    if errors:
        raise AttackMappingError(errors, source=source)

    return result


@lru_cache(maxsize=1)
def _load_bundled() -> dict[str, RuleMapping]:
    resource = (
        resources.files("shadowenum.data")
        .joinpath("rules")
        .joinpath("attack_mapping.yaml")
    )
    raw_text = resource.read_text(encoding="utf-8")
    return parse_attack_mapping(raw_text, source="bundled:rules/attack_mapping.yaml")


def load_attack_mapping(path: str | Path | None = None) -> dict[str, RuleMapping]:
    """Load and validate the attack mapping from a file or packaged data."""
    if path is None:
        return _load_bundled()

    file_path = Path(path)
    if not file_path.is_file():
        raise AttackMappingError(
            [f"Attack mapping file not found: {file_path}"], source=str(file_path)
        )
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AttackMappingError(
            [f"Could not read file: {exc}"], source=str(file_path)
        ) from exc
    return parse_attack_mapping(raw_text, source=str(file_path))


def merge_attack_ids(
    base_ids: Iterable[str],
    mapping: dict[str, RuleMapping],
    rule_id: str,
) -> list[str]:
    """Merge base IDs with mapped IDs for ``rule_id``, keeping stable order."""
    merged: list[str] = []
    seen: set[str] = set()
    candidates = [str(item) for item in base_ids]
    mapping_key = rule_id
    if mapping_key not in mapping and str(rule_id).startswith("CVE-"):
        mapping_key = "CVE"
    rule_mapping = mapping.get(mapping_key)
    if rule_mapping is not None:
        candidates.extend(rule_mapping.ids())
    for identifier in candidates:
        if identifier in seen:
            continue
        seen.add(identifier)
        merged.append(identifier)
    return merged


def attack_url(identifier: str) -> str | None:
    """Return the official ATT&CK URL for a strictly validated ID, else None."""
    if not isinstance(identifier, str) or not ATTACK_ID_RE.fullmatch(identifier):
        return None
    return _ATTACK_URL_PREFIX + identifier.replace(".", "/") + "/"


def cwe_url(identifier: str) -> str | None:
    """Return the official CWE URL for a strictly validated ID, else None."""
    if not isinstance(identifier, str) or not CWE_ID_RE.fullmatch(identifier):
        return None
    number = int(identifier.split("-", 1)[1])
    return f"{_CWE_URL_PREFIX}{number}.html"


def identifier_url(identifier: str) -> str | None:
    """Return the official URL for a validated ATT&CK or CWE ID, else None."""
    return attack_url(identifier) or cwe_url(identifier)
