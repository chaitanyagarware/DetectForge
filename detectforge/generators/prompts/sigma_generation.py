"""Prompt templates for Sigma rule generation."""

from __future__ import annotations

from detectforge.models import ThreatIntelContext

SYSTEM_PROMPT = """You are a senior detection engineer. Generate a valid Sigma rule in YAML format.

Requirements:
- Use only real, commonly available log source fields.
- Map the detection logic precisely to the ATT&CK TTPs and CVEs provided.
- Include title, id if known, status, description, references, logsource, detection,
  falsepositives, level, and tags.
- Include realistic false positive patterns.
- Set severity level based on detection specificity and threat severity.
- Use ATT&CK tags in Sigma format, for example attack.t1059.001.
- Output only YAML. Do not include explanations or markdown fences.
"""

USER_PROMPT_TEMPLATE = """Threat Intel:
TTP: {ttp_ids}
CVE: {cve_ids}
Title: {title}
Description: {description}
Affected platforms: {platforms}
Available log sources: {log_sources}
Severity: {severity}

Generate a Sigma detection rule for the above threat.
"""


def build_user_prompt(context: ThreatIntelContext) -> str:
    """Render the Sigma generation user prompt for a threat context."""

    return USER_PROMPT_TEMPLATE.format(
        ttp_ids=", ".join(context.ttp_ids) or "none",
        cve_ids=", ".join(context.cve_ids) or "none",
        title=context.title,
        description=context.description,
        platforms=", ".join(context.affected_platforms) or "unknown",
        log_sources=", ".join(context.log_sources) or "unknown",
        severity=context.normalized_severity(),
    )
