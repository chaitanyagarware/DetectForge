"""Rank uncovered ATT&CK technique gaps."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import TechniqueGap

HIGH_PREVALENCE_TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1059.001": ("PowerShell", "Frequently abused for execution and defense evasion."),
    "T1003.001": ("LSASS Memory", "High-impact credential dumping path."),
    "T1078": ("Valid Accounts", "Common initial access and persistence behavior."),
    "T1055": ("Process Injection", "Common defense evasion and privilege technique."),
    "T1105": ("Ingress Tool Transfer", "Common payload staging behavior."),
}


@dataclass(slots=True)
class GapAnalyzer:
    """Rank uncovered ATT&CK techniques by operational priority."""

    def analyze(self, uncovered_techniques: list[str]) -> list[TechniqueGap]:
        """Return sorted high-priority gaps."""

        gaps: list[TechniqueGap] = []
        for technique_id in uncovered_techniques:
            name, rationale = HIGH_PREVALENCE_TECHNIQUES.get(
                technique_id,
                (technique_id, "Technique is not covered by the current rule set."),
            )
            priority = "high" if technique_id in HIGH_PREVALENCE_TECHNIQUES else "medium"
            gaps.append(
                TechniqueGap(
                    technique_id=technique_id,
                    technique_name=name,
                    priority=priority,
                    rationale=rationale,
                )
            )
        return sorted(gaps, key=lambda gap: (gap.priority != "high", gap.technique_id))
