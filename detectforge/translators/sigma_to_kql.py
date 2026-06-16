"""Sigma to Microsoft KQL translation."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import FieldWarning, TranslationOptions
from detectforge.translators.base import (
    BaseTranslator,
    load_rule,
    render_condition,
    render_kql_selection,
    try_pysigma_backend,
    validate_known_fields,
)

KQL_FIELDS = {
    "CommandLine",
    "ProcessCommandLine",
    "Image",
    "FolderPath",
    "InitiatingProcessCommandLine",
    "InitiatingProcessFileName",
    "AccountName",
    "DeviceName",
    "RemoteIP",
    "RemotePort",
    "FileName",
    "SHA256",
}

TABLE_BY_CATEGORY = {
    "process_creation": "DeviceProcessEvents",
    "network_connection": "DeviceNetworkEvents",
    "authentication": "SigninLogs",
    "file_event": "DeviceFileEvents",
}


@dataclass(slots=True)
class KQLTranslator(BaseTranslator):
    """Translate Sigma YAML to Microsoft Sentinel or Defender KQL."""

    target: str = "kql"

    def translate(self, sigma_yaml: str, options: TranslationOptions | None = None) -> str:
        """Return a KQL query for a Sigma rule."""

        converted = try_pysigma_backend(
            sigma_yaml,
            [
                ("sigma.backends.kusto", "KustoBackend"),
                ("sigma.backends.microsoft365defender", "Microsoft365DefenderBackend"),
                ("sigma.backends.microsoft365defender.microsoft365defender", "Microsoft365DefenderBackend"),
            ],
        )
        if converted:
            return converted

        rule = load_rule(sigma_yaml)
        options = options or TranslationOptions()
        expression = render_condition(rule.detection, render_kql_selection, operator_case="lower")
        table = options.table or _table_for_rule(rule.logsource)
        return f"{table}\n| where {expression}"

    def validate_fields(self, sigma_yaml: str) -> list[FieldWarning]:
        """Check Sigma fields against the built-in KQL field map."""

        return validate_known_fields(load_rule(sigma_yaml), target=self.target, known_fields=KQL_FIELDS)


def _table_for_rule(logsource: dict[str, object]) -> str:
    category = str(logsource.get("category", "")).lower()
    return TABLE_BY_CATEGORY.get(category, "DeviceEvents")
