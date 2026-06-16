"""Map Sigma rules to ATT&CK technique coverage."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from detectforge.models import CoverageReport, DetectionRule

ATTACK_TAG_PATTERN = re.compile(r"attack\.t(\d{4}(?:\.\d{3})?)", re.IGNORECASE)


@dataclass(slots=True)
class AttackMapper:
    """Scan Sigma rules and map ATT&CK tags to rule paths."""

    known_techniques: set[str] | None = None

    def map_directory(self, directory: str | Path) -> CoverageReport:
        """Build a coverage report for all YAML rules in a directory."""

        root = Path(directory)
        rule_paths = sorted(
            path for path in root.rglob("*") if path.suffix.lower() in {".yml", ".yaml"}
        )
        covered: dict[str, list[str]] = {}
        scanned = 0
        for path in rule_paths:
            try:
                rule = DetectionRule.from_sigma_yaml(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            scanned += 1
            for technique_id in extract_attack_techniques(rule):
                covered.setdefault(technique_id, []).append(str(path))

        known = self.known_techniques or set(covered) or {"T1059.001", "T1003.001", "T1078"}
        uncovered = sorted(known - set(covered))
        percentage = (len(set(covered) & known) / len(known) * 100.0) if known else 0.0
        return CoverageReport(
            covered_techniques=dict(sorted(covered.items())),
            uncovered_techniques=uncovered,
            coverage_percentage=round(percentage, 2),
            high_priority_gaps=[],
            total_rules_scanned=scanned,
        )


def extract_attack_techniques(rule: DetectionRule) -> list[str]:
    """Extract ATT&CK technique IDs from Sigma tags."""

    techniques = []
    for tag in rule.tags:
        match = ATTACK_TAG_PATTERN.fullmatch(tag)
        if match:
            techniques.append(f"T{match.group(1).upper()}")
    return sorted(set(techniques))
