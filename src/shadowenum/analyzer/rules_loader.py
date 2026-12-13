"""Strict YAML loader and validator for ShadowEnum analyzer rules.

Uses PyYAML's `yaml.compose(..., Loader=yaml.SafeLoader)` so every validation error
reports an exact 1-based line number for unknown keys, bad enums, invalid ports,
malformed regexes, or duplicate rule IDs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from shadowenum.models import ActionType, Category, Severity

_ALLOWED_RULE_KEYS = frozenset(
    {
        "rule_id",
        "match",
        "title",
        "category",
        "action_type",
        "severity",
        "why",
        "recommendation",
        "fix",
        "references",
        "attack_ids",
    }
)
_REQUIRED_RULE_KEYS = frozenset(
    {
        "rule_id",
        "match",
        "title",
        "category",
        "action_type",
        "severity",
        "why",
        "recommendation",
        "fix",
    }
)
_ALLOWED_MATCH_KEYS = frozenset(
    {"port", "ports", "proto", "service_name", "product_regex", "missing_port"}
)
_RULE_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,79}$")


class RuleValidationError(ValueError):
    """Raised when a YAML rules file contains syntax or schema errors."""

    def __init__(self, errors: list[str], source: str = "") -> None:
        self.errors = errors
        self.source = source
        header = f"Invalid rules file '{source}':" if source else "Invalid rules file:"
        detail = "\n".join(f"  - {err}" for err in errors)
        super().__init__(f"{header}\n{detail}")


@dataclass(frozen=True)
class RuleMatch:
    """Declarative match criteria for a service rule."""

    port: int | None = None
    ports: tuple[int, ...] = field(default_factory=tuple)
    proto: str | None = None
    service_name: str | None = None
    product_regex: str | None = None
    missing_port: int | None = None


@dataclass(frozen=True)
class Rule:
    """Single validated defensive rule loaded from `services.yaml`."""

    rule_id: str
    match: RuleMatch
    title: str
    category: Category
    action_type: ActionType
    severity: Severity
    why: str
    recommendation: str
    fix: str
    references: tuple[str, ...] = field(default_factory=tuple)
    attack_ids: tuple[str, ...] = field(default_factory=tuple)
    line: int = 1


def _node_line(node: yaml.Node) -> int:
    return int(node.start_mark.line) + 1


def _construct_safe(node: yaml.Node) -> Any:
    loader = yaml.SafeLoader("")
    return loader.construct_object(node, deep=True)


def _validate_port(value: Any, label: str, line: int, errors: list[str]) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 65535:
        errors.append(f"line {line}: '{label}' must be an integer between 1 and 65535.")
        return None
    return value


def _parse_match_node(match_node: yaml.Node, errors: list[str]) -> RuleMatch | None:
    line = _node_line(match_node)
    if not isinstance(match_node, yaml.MappingNode):
        errors.append(f"line {line}: 'match' must be a YAML mapping.")
        return None

    seen_keys: set[str] = set()
    fields: dict[str, tuple[Any, int]] = {}

    for key_node, val_node in match_node.value:
        key = _construct_safe(key_node)
        key_line = _node_line(key_node)
        if not isinstance(key, str):
            errors.append(f"line {key_line}: match keys must be strings.")
            continue
        if key in seen_keys:
            errors.append(f"line {key_line}: duplicate match key '{key}'.")
            continue
        seen_keys.add(key)
        if key not in _ALLOWED_MATCH_KEYS:
            allowed = ", ".join(sorted(_ALLOWED_MATCH_KEYS))
            errors.append(f"line {key_line}: unknown match key '{key}' (allowed: {allowed}).")
            continue
        fields[key] = (_construct_safe(val_node), _node_line(val_node))

    port_val: int | None = None
    if "port" in fields:
        port_val = _validate_port(fields["port"][0], "match.port", fields["port"][1], errors)

    ports_list: list[int] = []
    if "ports" in fields:
        raw_ports, p_line = fields["ports"]
        if not isinstance(raw_ports, list) or not raw_ports:
            errors.append(f"line {p_line}: 'match.ports' must be a non-empty list of ports.")
        else:
            for item in raw_ports:
                parsed_port = _validate_port(item, "match.ports[]", p_line, errors)
                if parsed_port is not None:
                    ports_list.append(parsed_port)

    proto_val: str | None = None
    if "proto" in fields:
        raw_proto, pr_line = fields["proto"]
        if not isinstance(raw_proto, str) or raw_proto.lower() not in ("tcp", "udp"):
            errors.append(f"line {pr_line}: 'match.proto' must be 'tcp' or 'udp'.")
        else:
            proto_val = raw_proto.lower()

    service_name: str | None = None
    if "service_name" in fields:
        raw_sn, sn_line = fields["service_name"]
        if not isinstance(raw_sn, str) or not raw_sn.strip():
            errors.append(f"line {sn_line}: 'match.service_name' must be a non-empty string.")
        else:
            service_name = raw_sn.strip().lower()

    product_regex: str | None = None
    if "product_regex" in fields:
        raw_rx, rx_line = fields["product_regex"]
        if not isinstance(raw_rx, str) or not raw_rx.strip():
            errors.append(f"line {rx_line}: 'match.product_regex' must be a non-empty regex string.")
        else:
            try:
                re.compile(raw_rx)
                product_regex = raw_rx
            except re.error as exc:
                errors.append(f"line {rx_line}: invalid 'match.product_regex': {exc}.")

    missing_port: int | None = None
    if "missing_port" in fields:
        missing_port = _validate_port(
            fields["missing_port"][0], "match.missing_port", fields["missing_port"][1], errors
        )

    if port_val is None and not ports_list and service_name is None and product_regex is None:
        errors.append(
            f"line {line}: 'match' must specify at least one of port, ports, service_name, or product_regex."
        )

    return RuleMatch(
        port=port_val,
        ports=tuple(ports_list),
        proto=proto_val,
        service_name=service_name,
        product_regex=product_regex,
        missing_port=missing_port,
    )


def _require_non_empty_str(
    fields: dict[str, tuple[Any, int]],
    key: str,
    rule_line: int,
    errors: list[str],
) -> str:
    if key not in fields:
        return ""
    val, line = fields[key]
    if not isinstance(val, str) or not val.strip():
        errors.append(f"line {line}: '{key}' must be a non-empty string.")
        return ""
    return val.strip()


def _parse_str_list(
    fields: dict[str, tuple[Any, int]],
    key: str,
    errors: list[str],
) -> tuple[str, ...]:
    if key not in fields:
        return ()
    val, line = fields[key]
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        errors.append(f"line {line}: '{key}' must be a list of strings.")
        return ()
    return tuple(item.strip() for item in val if item.strip())


def parse_rules_yaml(raw_text: str, source: str = "<yaml>") -> list[Rule]:
    """Parse and strictly validate a YAML rules document.

    Raises `RuleValidationError` with line-numbered diagnostics if any rule is invalid.
    """
    try:
        root = yaml.compose(raw_text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        line_hint = f"line {mark.line + 1}: " if mark is not None else ""
        raise RuleValidationError([f"{line_hint}YAML syntax error: {exc}"], source=source) from exc

    if root is None:
        raise RuleValidationError(["line 1: rules file is empty (expected a YAML list)."], source=source)

    if not isinstance(root, yaml.SequenceNode):
        raise RuleValidationError(
            [f"line {_node_line(root)}: YAML root must be a list of rule objects."],
            source=source,
        )

    errors: list[str] = []
    rules: list[Rule] = []
    seen_ids: dict[str, int] = {}

    for idx, item_node in enumerate(root.value, start=1):
        item_line = _node_line(item_node)
        if not isinstance(item_node, yaml.MappingNode):
            errors.append(f"line {item_line}: rule #{idx} must be a YAML mapping.")
            continue

        item_errors_start = len(errors)
        seen_keys: set[str] = set()
        fields: dict[str, tuple[Any, int]] = {}
        match_node: yaml.Node | None = None

        for key_node, val_node in item_node.value:
            key = _construct_safe(key_node)
            key_line = _node_line(key_node)
            if not isinstance(key, str):
                errors.append(f"line {key_line}: rule keys must be strings.")
                continue
            if key in seen_keys:
                errors.append(f"line {key_line}: duplicate key '{key}' in rule #{idx}.")
                continue
            seen_keys.add(key)

            if key not in _ALLOWED_RULE_KEYS:
                allowed = ", ".join(sorted(_ALLOWED_RULE_KEYS))
                errors.append(
                    f"line {key_line}: unknown rule key '{key}' (allowed: {allowed})."
                )
                continue

            if key == "match":
                match_node = val_node
            else:
                fields[key] = (_construct_safe(val_node), _node_line(val_node))

        missing = sorted(_REQUIRED_RULE_KEYS - seen_keys)
        if missing:
            errors.append(
                f"line {item_line}: rule #{idx} is missing required key(s): {', '.join(missing)}."
            )

        rule_id = _require_non_empty_str(fields, "rule_id", item_line, errors)
        if rule_id:
            id_line = fields["rule_id"][1]
            if not _RULE_ID_RE.match(rule_id):
                errors.append(
                    f"line {id_line}: invalid rule_id '{rule_id}' "
                    "(use uppercase letters, digits, hyphens, underscores)."
                )
            elif rule_id in seen_ids:
                errors.append(
                    f"line {id_line}: duplicate rule_id '{rule_id}' "
                    f"(first defined on line {seen_ids[rule_id]})."
                )
            else:
                seen_ids[rule_id] = id_line

        title = _require_non_empty_str(fields, "title", item_line, errors)
        why = _require_non_empty_str(fields, "why", item_line, errors)
        recommendation = _require_non_empty_str(fields, "recommendation", item_line, errors)
        fix = _require_non_empty_str(fields, "fix", item_line, errors)

        category: Category | None = None
        if "category" in fields:
            raw_cat, cat_line = fields["category"]
            try:
                category = Category(str(raw_cat))
            except ValueError:
                valid = ", ".join(c.value for c in Category)
                errors.append(
                    f"line {cat_line}: invalid category '{raw_cat}' (allowed: {valid})."
                )

        action_type: ActionType | None = None
        if "action_type" in fields:
            raw_act, act_line = fields["action_type"]
            try:
                action_type = ActionType(str(raw_act))
            except ValueError:
                valid = ", ".join(a.value for a in ActionType)
                errors.append(
                    f"line {act_line}: invalid action_type '{raw_act}' (allowed: {valid})."
                )

        severity: Severity | None = None
        if "severity" in fields:
            raw_sev, sev_line = fields["severity"]
            try:
                severity = Severity(str(raw_sev))
            except ValueError:
                valid = ", ".join(s.value for s in Severity)
                errors.append(
                    f"line {sev_line}: invalid severity '{raw_sev}' (allowed: {valid})."
                )

        parsed_match = _parse_match_node(match_node, errors) if match_node is not None else None
        references = _parse_str_list(fields, "references", errors)
        attack_ids = _parse_str_list(fields, "attack_ids", errors)

        if (
            len(errors) == item_errors_start
            and parsed_match is not None
            and category is not None
            and action_type is not None
            and severity is not None
        ):
            rules.append(
                Rule(
                    rule_id=rule_id,
                    match=parsed_match,
                    title=title,
                    category=category,
                    action_type=action_type,
                    severity=severity,
                    why=why,
                    recommendation=recommendation,
                    fix=fix,
                    references=references,
                    attack_ids=attack_ids,
                    line=item_line,
                )
            )

    if errors:
        raise RuleValidationError(errors, source=source)

    return rules


def load_rules(path: str | Path | None = None) -> list[Rule]:
    """Load and validate defensive analyzer rules from disk or packaged `services.yaml`."""
    if path is None:
        resource = (
            resources.files("shadowenum.data")
            .joinpath("rules")
            .joinpath("services.yaml")
        )
        raw_text = resource.read_text(encoding="utf-8")
        return parse_rules_yaml(raw_text, source="bundled:rules/services.yaml")

    file_path = Path(path)
    if not file_path.is_file():
        raise RuleValidationError([f"Rules file not found: {file_path}"], source=str(file_path))

    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleValidationError([f"Could not read file: {exc}"], source=str(file_path)) from exc

    return parse_rules_yaml(raw_text, source=str(file_path))


def validate_rules_file(path: str | Path | None = None) -> tuple[list[Rule], list[str]]:
    """Validate a rules file and return `(rules, errors)` without raising."""
    try:
        return load_rules(path), []
    except RuleValidationError as exc:
        return [], list(exc.errors)
