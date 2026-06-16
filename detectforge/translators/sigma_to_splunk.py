"""Sigma to Splunk SPL translation."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import FieldWarning, TranslationOptions
from detectforge.translators.base import (
    BaseTranslator,
    load_rule,
    render_condition,
    render_splunk_selection,
    try_pysigma_backend,
    validate_known_fields,
)

SPLUNK_FIELDS = {
    "CommandLine",
    "Image",
    "ParentImage",
    "ParentCommandLine",
    "User",
    "Computer",
    "EventCode",
    "TargetFilename",
    "DestinationIp",
    "DestinationPort",
    "SourceIp",
    "ProcessId",
    "ProcessGuid",
}


@dataclass(slots=True)
class SplunkTranslator(BaseTranslator):
    """Translate Sigma YAML to Splunk SPL."""

    target: str = "splunk"

    def translate(self, sigma_yaml: str, options: TranslationOptions | None = None) -> str:
        """Return a Splunk SPL query for a Sigma rule."""

        converted = try_pysigma_backend(
            sigma_yaml,
            [
                ("sigma.backends.splunk", "SplunkBackend"),
                ("sigma.backends.splunk.splunk", "SplunkBackend"),
            ],
        )
        if converted:
            return converted

        rule = load_rule(sigma_yaml)
        options = options or TranslationOptions()
        expression = render_condition(
            rule.detection,
            render_splunk_selection,
            operator_case="upper",
        )
        index = options.index or "main"
        return f"search index={index} {expression}"

    def validate_fields(self, sigma_yaml: str) -> list[FieldWarning]:
        """Check Sigma fields against the built-in Splunk field map."""

        return validate_known_fields(load_rule(sigma_yaml), target=self.target, known_fields=SPLUNK_FIELDS)
