"""MITRE ATT&CK technique ingestion."""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.ingestors.base import BaseIngestor, IngestorError, extract_ttp_ids
from detectforge.models import ThreatIntelContext


@dataclass(frozen=True, slots=True)
class TechniqueMetadata:
    """Offline technique metadata used before a full ATT&CK STIX cache is configured."""

    name: str
    description: str
    platforms: list[str]
    log_sources: list[str]
    severity: str = "high"


TECHNIQUES: dict[str, TechniqueMetadata] = {
    "T1059": TechniqueMetadata(
        "Command and Scripting Interpreter",
        "Adversaries abuse command and script interpreters to execute commands, scripts, or binaries.",
        ["windows", "linux", "macos"],
        ["process_creation", "script_block", "command_line"],
    ),
    "T1059.001": TechniqueMetadata(
        "PowerShell",
        "Adversaries abuse PowerShell for execution, discovery, defense evasion, and payload staging.",
        ["windows"],
        ["process_creation", "powershell", "script_block"],
    ),
    "T1078": TechniqueMetadata(
        "Valid Accounts",
        "Adversaries obtain and abuse credentials of existing accounts to gain or maintain access.",
        ["windows", "linux", "cloud"],
        ["authentication", "identity", "audit"],
    ),
    "T1003": TechniqueMetadata(
        "OS Credential Dumping",
        "Adversaries attempt to dump credentials from operating system stores.",
        ["windows", "linux", "macos"],
        ["process_creation", "file_access", "security"],
        "critical",
    ),
    "T1003.001": TechniqueMetadata(
        "LSASS Memory",
        "Adversaries access LSASS process memory to obtain credentials from Windows systems.",
        ["windows"],
        ["process_creation", "process_access", "security"],
        "critical",
    ),
    "T1055": TechniqueMetadata(
        "Process Injection",
        "Adversaries inject code into processes to evade defenses or elevate privileges.",
        ["windows", "linux", "macos"],
        ["process_creation", "process_access", "image_load"],
    ),
    "T1027": TechniqueMetadata(
        "Obfuscated Files or Information",
        "Adversaries obfuscate files, scripts, or command content to evade detection.",
        ["windows", "linux", "macos"],
        ["process_creation", "file", "command_line"],
    ),
    "T1105": TechniqueMetadata(
        "Ingress Tool Transfer",
        "Adversaries transfer tools or payloads from external systems into a compromised environment.",
        ["windows", "linux", "macos"],
        ["network", "process_creation", "proxy"],
    ),
    "T1053.005": TechniqueMetadata(
        "Scheduled Task",
        "Adversaries abuse Windows scheduled tasks to execute code or maintain persistence.",
        ["windows"],
        ["process_creation", "task_scheduler", "security"],
    ),
    "T1110": TechniqueMetadata(
        "Brute Force",
        "Adversaries use repeated authentication attempts to gain access to accounts.",
        ["windows", "linux", "cloud"],
        ["authentication", "identity", "network"],
    ),
    "T1566": TechniqueMetadata(
        "Phishing",
        "Adversaries send phishing messages to gain access, execute payloads, or collect credentials.",
        ["email", "cloud"],
        ["email", "proxy", "identity"],
    ),
    "T1204": TechniqueMetadata(
        "User Execution",
        "Adversaries rely on users to execute malicious content or enable malicious actions.",
        ["windows", "macos", "linux"],
        ["process_creation", "email", "endpoint"],
    ),
}


class AttackIngestor(BaseIngestor):
    """Normalize MITRE ATT&CK technique IDs into threat intelligence context."""

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Build context from a MITRE ATT&CK technique ID."""

        ttp_ids = extract_ttp_ids(value)
        if not ttp_ids:
            raise IngestorError(f"Expected ATT&CK technique ID, got: {value}")
        ttp_id = ttp_ids[0]
        metadata = TECHNIQUES.get(ttp_id, _generic_metadata(ttp_id))
        return ThreatIntelContext(
            ttp_ids=[ttp_id],
            cve_ids=[],
            title=metadata.name,
            description=metadata.description,
            affected_platforms=metadata.platforms,
            log_sources=metadata.log_sources,
            severity=metadata.severity,
            source_type="ttp",
            raw_input=value,
        )


def _generic_metadata(ttp_id: str) -> TechniqueMetadata:
    return TechniqueMetadata(
        name=f"MITRE ATT&CK Technique {ttp_id}",
        description=(
            f"Detection request for MITRE ATT&CK technique {ttp_id}. "
            "No local metadata was found; use available telemetry to build a focused detection."
        ),
        platforms=["windows", "linux", "macos", "cloud"],
        log_sources=["process_creation", "authentication", "network"],
        severity="medium",
    )
