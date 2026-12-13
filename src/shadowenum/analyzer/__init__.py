"""Rules-as-data defensive analyzer package for ShadowEnum."""

from shadowenum.analyzer.engine import analyze, collect_sorted_findings, run
from shadowenum.analyzer.rules_loader import (
    Rule,
    RuleMatch,
    RuleValidationError,
    load_rules,
    validate_rules_file,
)

__all__ = [
    "Rule",
    "RuleMatch",
    "RuleValidationError",
    "analyze",
    "collect_sorted_findings",
    "load_rules",
    "run",
    "validate_rules_file",
]
