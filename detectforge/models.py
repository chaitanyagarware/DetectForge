"""Shared typed data models used across the DetectForge pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from detectforge.yaml_utils import safe_dump, safe_load


@dataclass(slots=True)
class ThreatIntelContext:
    """Normalized threat intelligence consumed by generators and translators."""

    ttp_ids: list[str]
    cve_ids: list[str]
    title: str
    description: str
    affected_platforms: list[str]
    log_sources: list[str]
    severity: str
    source_type: str
    raw_input: str

    def normalized_severity(self) -> str:
        """Return a normalized severity string."""

        severity = self.severity.lower().strip()
        return severity if severity in {"critical", "high", "medium", "low"} else "medium"


@dataclass(slots=True)
class DetectionRule:
    """Parsed Sigma detection rule with raw YAML retained for translation."""

    title: str
    status: str
    logsource: dict[str, Any]
    detection: dict[str, Any]
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)
    level: str = "medium"
    raw_yaml: str = ""
    rule_id: str | None = None
    description: str | None = None
    references: list[str] = field(default_factory=list)

    @classmethod
    def from_sigma_yaml(cls, sigma_yaml: str) -> "DetectionRule":
        """Parse Sigma YAML into a typed detection rule."""

        parsed = safe_load(sigma_yaml)
        if not isinstance(parsed, dict):
            raise ValueError("Sigma YAML must parse to a mapping")

        missing = [key for key in ("title", "logsource", "detection") if key not in parsed]
        if missing:
            raise ValueError(f"Sigma rule is missing required field(s): {', '.join(missing)}")

        logsource = parsed["logsource"]
        detection = parsed["detection"]
        if not isinstance(logsource, dict) or not isinstance(detection, dict):
            raise ValueError("Sigma logsource and detection sections must be mappings")

        return cls(
            title=str(parsed["title"]),
            status=str(parsed.get("status", "experimental")),
            logsource=logsource,
            detection=detection,
            tags=_string_list(parsed.get("tags", [])),
            falsepositives=_string_list(parsed.get("falsepositives", [])),
            level=str(parsed.get("level", "medium")),
            raw_yaml=sigma_yaml,
            rule_id=str(parsed["id"]) if parsed.get("id") is not None else None,
            description=str(parsed["description"]) if parsed.get("description") else None,
            references=_string_list(parsed.get("references", [])),
        )

    def to_sigma_yaml(self) -> str:
        """Serialize the rule back to Sigma YAML."""

        value: dict[str, Any] = {
            "title": self.title,
            "status": self.status,
            "logsource": self.logsource,
            "detection": self.detection,
            "falsepositives": self.falsepositives,
            "level": self.level,
        }
        if self.rule_id:
            value["id"] = self.rule_id
        if self.description:
            value["description"] = self.description
        if self.references:
            value["references"] = self.references
        if self.tags:
            value["tags"] = self.tags
        return safe_dump(value)


@dataclass(frozen=True, slots=True)
class TranslationOptions:
    """Options shared by translator implementations."""

    index: str | None = None
    table: str | None = None
    tenant: str | None = None
    strict_fields: bool = False


@dataclass(frozen=True, slots=True)
class FieldWarning:
    """Field availability warning produced during translation."""

    field_name: str
    target: str
    message: str


@dataclass(slots=True)
class TranslationResult:
    """Translated SIEM query plus validation metadata."""

    target: str
    query: str
    warnings: list[FieldWarning] = field(default_factory=list)
    source_title: str | None = None


@dataclass(frozen=True, slots=True)
class TechniqueGap:
    """Uncovered ATT&CK technique with prioritization context."""

    technique_id: str
    technique_name: str
    priority: str
    rationale: str


@dataclass(slots=True)
class CoverageReport:
    """ATT&CK coverage summary for a directory of rules."""

    covered_techniques: dict[str, list[str]]
    uncovered_techniques: list[str]
    coverage_percentage: float
    high_priority_gaps: list[TechniqueGap]
    total_rules_scanned: int
    heatmap_html_path: str = ""


@dataclass(frozen=True, slots=True)
class QualityScore:
    """Detection rule quality score across four 25-point dimensions."""

    specificity: int
    noise_level: int
    field_availability: int
    mitre_confidence: int
    findings: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        """Return the total 0-100 quality score."""

        return self.specificity + self.noise_level + self.field_availability + self.mitre_confidence

    @property
    def grade(self) -> str:
        """Return a letter grade for the total score."""

        if self.total >= 90:
            return "A"
        if self.total >= 80:
            return "B"
        if self.total >= 70:
            return "C"
        if self.total >= 60:
            return "D"
        return "F"


def load_sigma_file(path: str | Path) -> DetectionRule:
    """Load and parse a Sigma rule from disk."""

    sigma_yaml = Path(path).read_text(encoding="utf-8")
    return DetectionRule.from_sigma_yaml(sigma_yaml)


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]
