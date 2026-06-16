"""Base translator contracts and Sigma condition helpers."""

from __future__ import annotations

import importlib
import logging
import re
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from detectforge.models import DetectionRule, FieldWarning, TranslationOptions

LOGGER = logging.getLogger(__name__)


class TranslationError(RuntimeError):
    """Raised when a Sigma rule cannot be translated."""


@dataclass(slots=True)
class BaseTranslator(ABC):
    """Abstract base class for Sigma translators."""

    target: str

    @abstractmethod
    def translate(self, sigma_yaml: str, options: TranslationOptions | None = None) -> str:
        """Return translated query text for the target SIEM."""

    @abstractmethod
    def validate_fields(self, sigma_yaml: str) -> list[FieldWarning]:
        """Return field warnings for the target SIEM."""


def load_rule(sigma_yaml: str) -> DetectionRule:
    """Parse a Sigma rule and wrap parsing errors as translation errors."""

    try:
        return DetectionRule.from_sigma_yaml(sigma_yaml)
    except ValueError as exc:
        raise TranslationError(str(exc)) from exc


def render_condition(
    detection: dict[str, Any],
    render_selection: Callable[[dict[str, Any]], str],
    *,
    operator_case: str,
) -> str:
    """Render a Sigma detection condition using a target-specific selection renderer."""

    condition = str(detection.get("condition", "")).strip()
    if not condition:
        raise TranslationError("Sigma detection section is missing condition")

    selections = {
        key: value
        for key, value in detection.items()
        if key != "condition" and isinstance(value, dict)
    }
    if not selections:
        raise TranslationError("Sigma detection section does not contain any selections")

    one_of_match = re.fullmatch(r"1\s+of\s+([A-Za-z0-9_*.-]+)", condition, flags=re.IGNORECASE)
    if one_of_match:
        prefix = one_of_match.group(1).replace("*", "")
        rendered = [
            f"({render_selection(value)})"
            for key, value in selections.items()
            if key.startswith(prefix)
        ]
        if not rendered:
            raise TranslationError(f"Condition did not match any selections: {condition}")
        return _join(rendered, "or", operator_case)

    all_of_match = re.fullmatch(r"all\s+of\s+([A-Za-z0-9_*.-]+)", condition, flags=re.IGNORECASE)
    if all_of_match:
        prefix = all_of_match.group(1).replace("*", "")
        rendered = [
            f"({render_selection(value)})"
            for key, value in selections.items()
            if key.startswith(prefix)
        ]
        if not rendered:
            raise TranslationError(f"Condition did not match any selections: {condition}")
        return _join(rendered, "and", operator_case)

    rendered_by_name = {name: f"({render_selection(value)})" for name, value in selections.items()}
    expression = condition
    for name in sorted(rendered_by_name, key=len, reverse=True):
        expression = re.sub(rf"\b{re.escape(name)}\b", rendered_by_name[name], expression)
    expression = _replace_operators(expression, operator_case)
    if re.search(r"\b[A-Za-z_][A-Za-z0-9_.-]*\b", _strip_field_expressions(expression)):
        raise TranslationError(f"Unsupported or unresolved Sigma condition: {condition}")
    return expression


def validate_known_fields(
    rule: DetectionRule,
    *,
    target: str,
    known_fields: set[str],
) -> list[FieldWarning]:
    """Validate Sigma detection fields against a target field set."""

    warnings: list[FieldWarning] = []
    for selection in _selection_dicts(rule.detection):
        for field_expression in selection:
            field_name = field_expression.split("|", 1)[0]
            if field_name not in known_fields:
                warnings.append(
                    FieldWarning(
                        field_name=field_name,
                        target=target,
                        message=f"{field_name} is not in the built-in {target} field map",
                    )
                )
    return warnings


def render_splunk_selection(selection: dict[str, Any]) -> str:
    """Render a Sigma selection as a Splunk SPL boolean expression."""

    return _render_selection(selection, _splunk_field_expression, "AND")


def render_kql_selection(selection: dict[str, Any]) -> str:
    """Render a Sigma selection as a KQL boolean expression."""

    return _render_selection(selection, _kql_field_expression, "and")


def try_pysigma_backend(
    sigma_yaml: str,
    backend_candidates: list[tuple[str, str]],
) -> str | None:
    """Try pySigma backends and return converted output when available."""

    try:
        from sigma.collection import SigmaCollection
    except ModuleNotFoundError:
        return None

    backend_cls: type[Any] | None = None
    for module_name, class_name in backend_candidates:
        try:
            module = importlib.import_module(module_name)
            backend_cls = getattr(module, class_name)
            break
        except (ModuleNotFoundError, AttributeError):
            continue

    if backend_cls is None:
        return None

    try:
        collection = SigmaCollection.from_yaml(sigma_yaml)
        backend = backend_cls()
        converted = backend.convert(collection)
    except Exception as exc:  # noqa: BLE001 - backend errors vary by plugin.
        LOGGER.debug("pySigma backend failed; falling back to internal translator: %s", exc)
        return None

    if isinstance(converted, list):
        return "\n\n".join(str(item) for item in converted)
    return str(converted)


def _selection_dicts(detection: dict[str, Any]) -> list[dict[str, Any]]:
    return [value for key, value in detection.items() if key != "condition" and isinstance(value, dict)]


def _render_selection(
    selection: dict[str, Any],
    render_field: Callable[[str, Any], str],
    joiner: str,
) -> str:
    parts = [render_field(field_expression, value) for field_expression, value in selection.items()]
    if not parts:
        raise TranslationError("Empty Sigma selection cannot be translated")
    return f" {joiner} ".join(f"({part})" if f" {joiner} " in part else part for part in parts)


def _splunk_field_expression(field_expression: str, value: Any) -> str:
    field_name, modifiers = _split_modifiers(field_expression)
    values = _as_list(value)
    rendered = [_splunk_value(field_name, modifiers, item) for item in values]
    return " OR ".join(rendered) if len(rendered) > 1 else rendered[0]


def _kql_field_expression(field_expression: str, value: Any) -> str:
    field_name, modifiers = _split_modifiers(field_expression)
    values = _as_list(value)
    rendered = [_kql_value(field_name, modifiers, item) for item in values]
    return " or ".join(rendered) if len(rendered) > 1 else rendered[0]


def _split_modifiers(field_expression: str) -> tuple[str, set[str]]:
    parts = field_expression.split("|")
    return parts[0], {part.lower() for part in parts[1:]}


def _as_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _splunk_value(field: str, modifiers: set[str], value: str) -> str:
    escaped = value.replace('"', '\\"')
    if "contains" in modifiers:
        return f'{field}="*{escaped}*"'
    if "startswith" in modifiers:
        return f'{field}="{escaped}*"'
    if "endswith" in modifiers:
        return f'{field}="*{escaped}"'
    if "re" in modifiers or "regex" in modifiers:
        return f'| regex {field}="{escaped}"'
    return f'{field}="{escaped}"'


def _kql_value(field: str, modifiers: set[str], value: str) -> str:
    escaped = value.replace('"', '\\"')
    if "contains" in modifiers:
        return f'{field} contains "{escaped}"'
    if "startswith" in modifiers:
        return f'{field} startswith "{escaped}"'
    if "endswith" in modifiers:
        return f'{field} endswith "{escaped}"'
    if "re" in modifiers or "regex" in modifiers:
        return f'{field} matches regex "{escaped}"'
    return f'{field} =~ "{escaped}"'


def _replace_operators(expression: str, operator_case: str) -> str:
    replacements = {
        "and": "AND" if operator_case == "upper" else "and",
        "or": "OR" if operator_case == "upper" else "or",
        "not": "NOT" if operator_case == "upper" else "not",
    }
    for source, target in replacements.items():
        expression = re.sub(rf"\b{source}\b", target, expression, flags=re.IGNORECASE)
    return expression


def _join(parts: list[str], operator: str, operator_case: str) -> str:
    rendered_operator = operator.upper() if operator_case == "upper" else operator.lower()
    return f" {rendered_operator} ".join(parts)


def _strip_field_expressions(expression: str) -> str:
    without_strings = re.sub(r'"[^"]*"', "", expression)
    without_fields = re.sub(r"[A-Za-z0-9_.-]+\s*(?:=~|=|contains|startswith|endswith|matches regex)", "", without_strings)
    without_operators = re.sub(r"\b(?:AND|OR|NOT|and|or|not)\b", "", without_fields)
    return without_operators
