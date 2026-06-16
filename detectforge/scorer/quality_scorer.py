"""Rule quality scoring."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.models import DetectionRule, QualityScore

COMMON_FIELDS = {
    "CommandLine",
    "Image",
    "ParentImage",
    "ParentCommandLine",
    "User",
    "Computer",
    "TargetFilename",
    "DestinationIp",
    "SourceIp",
}


@dataclass(slots=True)
class QualityScorer:
    """Score Sigma rules across specificity, noise, field availability, and MITRE confidence."""

    known_fields: set[str] | None = None

    def score(self, sigma_yaml: str) -> QualityScore:
        """Return a 0-100 quality score for Sigma YAML."""

        rule = DetectionRule.from_sigma_yaml(sigma_yaml)
        fields = self.known_fields or COMMON_FIELDS
        findings: list[str] = []
        specificity = _specificity(rule, findings)
        noise = _noise(rule, findings)
        field_availability = _field_availability(rule, fields, findings)
        mitre = _mitre_confidence(rule, findings)
        return QualityScore(
            specificity=specificity,
            noise_level=noise,
            field_availability=field_availability,
            mitre_confidence=mitre,
            findings=findings,
        )


def _specificity(rule: DetectionRule, findings: list[str]) -> int:
    selectors = _selector_items(rule)
    score = min(25, 8 + len(selectors) * 4)
    if any("|contains" in field for field, _ in selectors):
        score += 3
    if len(selectors) < 2:
        findings.append("Rule has a small number of detection predicates.")
    return min(score, 25)


def _noise(rule: DetectionRule, findings: list[str]) -> int:
    false_positive_count = len(rule.falsepositives)
    score = 12 + min(false_positive_count * 4, 8)
    selectors = _selector_items(rule)
    generic_terms = {"cmd.exe", "powershell.exe", "python", "bash"}
    if any(str(value).lower() in generic_terms for _, value in selectors):
        findings.append("Rule includes generic command terms that may be noisy.")
        score -= 4
    return max(0, min(score, 25))


def _field_availability(rule: DetectionRule, known_fields: set[str], findings: list[str]) -> int:
    selectors = _selector_items(rule)
    if not selectors:
        findings.append("Rule has no selectable fields.")
        return 0
    known = sum(1 for field, _ in selectors if field.split("|", 1)[0] in known_fields)
    score = round(25 * known / len(selectors))
    if score < 25:
        findings.append("Some fields are not in the built-in common field map.")
    return score


def _mitre_confidence(rule: DetectionRule, findings: list[str]) -> int:
    attack_tags = [tag for tag in rule.tags if tag.lower().startswith("attack.t")]
    if not attack_tags:
        findings.append("Rule is missing ATT&CK technique tags.")
        return 8
    if any("." in tag for tag in attack_tags):
        return 25
    return 18


def _selector_items(rule: DetectionRule) -> list[tuple[str, object]]:
    items: list[tuple[str, object]] = []
    for key, value in rule.detection.items():
        if key == "condition" or not isinstance(value, dict):
            continue
        for field, field_value in value.items():
            if isinstance(field_value, list):
                items.extend((field, item) for item in field_value)
            else:
                items.append((field, field_value))
    return items
