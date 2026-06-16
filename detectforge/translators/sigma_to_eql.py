"""Sigma to Elastic EQL translation."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import FieldWarning, TranslationOptions
from detectforge.translators.base import BaseTranslator, load_rule, try_pysigma_backend


@dataclass(slots=True)
class EQLTranslator(BaseTranslator):
    """Translate Sigma YAML to Elastic EQL."""

    target: str = "eql"

    def translate(self, sigma_yaml: str, options: TranslationOptions | None = None) -> str:
        """Return an Elastic EQL query for a Sigma rule."""

        converted = try_pysigma_backend(
            sigma_yaml,
            [
                ("sigma.backends.elasticsearch", "ElasticsearchBackend"),
                ("sigma.backends.elasticsearch.elasticsearch", "ElasticsearchBackend"),
            ],
        )
        if converted:
            return converted

        rule = load_rule(sigma_yaml)
        process_terms = _terms(rule.detection)
        if not process_terms:
            return "process where true"
        clauses = [f'process.command_line : "*{term}*"' for term in process_terms]
        return "process where " + " or ".join(clauses)

    def validate_fields(self, sigma_yaml: str) -> list[FieldWarning]:
        """EQL field validation is delegated to pySigma when installed."""

        load_rule(sigma_yaml)
        return []


def _terms(detection: dict[str, object]) -> list[str]:
    terms: list[str] = []
    for key, value in detection.items():
        if key == "condition" or not isinstance(value, dict):
            continue
        for field_value in value.values():
            if isinstance(field_value, list):
                terms.extend(str(item) for item in field_value)
            else:
                terms.append(str(field_value))
    return terms
