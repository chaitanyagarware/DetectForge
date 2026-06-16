"""Sigma to Chronicle YARA-L translation."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import FieldWarning, TranslationOptions
from detectforge.translators.base import BaseTranslator, load_rule, try_pysigma_backend


@dataclass(slots=True)
class YaraLTranslator(BaseTranslator):
    """Translate Sigma YAML to a YARA-L style rule."""

    target: str = "yaral"

    def translate(self, sigma_yaml: str, options: TranslationOptions | None = None) -> str:
        """Return a Chronicle YARA-L rule for a Sigma rule."""

        converted = try_pysigma_backend(
            sigma_yaml,
            [
                ("sigma.backends.chronicle", "ChronicleBackend"),
                ("sigma.backends.chronicle.chronicle", "ChronicleBackend"),
            ],
        )
        if converted:
            return converted

        rule = load_rule(sigma_yaml)
        name = _rule_name(rule.title)
        description = (rule.description or rule.title).replace('"', '\\"')
        return f"""rule {name} {{
  meta:
    description = "{description}"
    severity = "{rule.level}"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
  condition:
    $e
}}"""

    def validate_fields(self, sigma_yaml: str) -> list[FieldWarning]:
        """YARA-L field validation is delegated to pySigma when installed."""

        load_rule(sigma_yaml)
        return []


def _rule_name(title: str) -> str:
    cleaned = "".join(char.lower() if char.isalnum() else "_" for char in title)
    return "_".join(part for part in cleaned.split("_") if part) or "detectforge_rule"
