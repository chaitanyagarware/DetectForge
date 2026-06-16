"""Base interfaces and shared helpers for threat intelligence ingestors."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod

from detectforge.models import ThreatIntelContext

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
TTP_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


class IngestorError(RuntimeError):
    """Raised when an ingestor cannot normalize its input."""


class BaseIngestor(ABC):
    """Abstract base class for all threat intelligence ingestors."""

    @abstractmethod
    async def ingest(self, value: str) -> ThreatIntelContext:
        """Normalize input into a ThreatIntelContext."""


def extract_cve_ids(text: str) -> list[str]:
    """Extract CVE IDs from free text."""

    return sorted({match.upper() for match in CVE_PATTERN.findall(text)})


def extract_ttp_ids(text: str) -> list[str]:
    """Extract ATT&CK technique IDs from free text."""

    return sorted({match.upper() for match in TTP_PATTERN.findall(text)})


def normalize_severity(value: str | None) -> str:
    """Normalize severity values from external sources."""

    if not value:
        return "medium"
    normalized = value.lower().strip()
    if normalized in {"critical", "high", "medium", "low"}:
        return normalized
    if normalized in {"severe", "important"}:
        return "high"
    if normalized in {"moderate"}:
        return "medium"
    return "low"
