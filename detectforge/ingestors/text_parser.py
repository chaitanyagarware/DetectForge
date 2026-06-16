"""Free-text threat report ingestion."""

from __future__ import annotations

from detectforge.ingestors.base import BaseIngestor, extract_cve_ids, extract_ttp_ids
from detectforge.models import ThreatIntelContext


class TextIngestor(BaseIngestor):
    """Extract detection context from a free-text threat report."""

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Normalize a free-text report using deterministic extraction heuristics."""

        text = value.strip()
        lowered = text.lower()
        return ThreatIntelContext(
            ttp_ids=extract_ttp_ids(text),
            cve_ids=extract_cve_ids(text),
            title=_title_from_text(text),
            description=text,
            affected_platforms=_platforms(lowered),
            log_sources=_log_sources(lowered),
            severity=_severity(lowered),
            source_type="text",
            raw_input=value,
        )


def _title_from_text(text: str) -> str:
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if not first_line:
        return "Free-text threat report"
    return first_line[:120]


def _platforms(lowered: str) -> list[str]:
    platforms = [
        platform
        for platform in ("windows", "linux", "macos", "cloud", "aws", "azure", "gcp")
        if platform in lowered
    ]
    return platforms or ["unknown"]


def _log_sources(lowered: str) -> list[str]:
    sources = {"process_creation"}
    if any(term in lowered for term in ["powershell", "script", "command"]):
        sources.add("script_block")
    if any(term in lowered for term in ["network", "dns", "http", "proxy", "url", "ip address"]):
        sources.add("network")
    if any(term in lowered for term in ["login", "credential", "account", "authentication"]):
        sources.add("authentication")
    if any(term in lowered for term in ["file", "registry", "directory"]):
        sources.add("file")
    return sorted(sources)


def _severity(lowered: str) -> str:
    if any(term in lowered for term in ["critical", "rce", "remote code execution", "wormable"]):
        return "critical"
    if any(term in lowered for term in ["high", "credential theft", "privilege escalation"]):
        return "high"
    if "low" in lowered:
        return "low"
    return "medium"
