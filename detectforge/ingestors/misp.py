"""MISP event ingestion."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from detectforge.ingestors.base import BaseIngestor, IngestorError, extract_cve_ids, extract_ttp_ids
from detectforge.models import ThreatIntelContext


class MISPIngestor(BaseIngestor):
    """Normalize a MISP event JSON document into threat context."""

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Parse MISP event JSON from a path or inline string."""

        data = _load_json(value)
        event = data.get("Event", data)
        if not isinstance(event, dict):
            raise IngestorError("MISP input must contain an Event object")

        attributes = event.get("Attribute", []) or []
        tags = event.get("Tag", []) or []
        parts = [
            str(event.get("info") or "MISP event"),
            *(str(attr.get("value", "")) for attr in attributes if isinstance(attr, dict)),
            *(str(tag.get("name", "")) for tag in tags if isinstance(tag, dict)),
        ]
        text = " ".join(parts)
        return ThreatIntelContext(
            ttp_ids=extract_ttp_ids(text),
            cve_ids=extract_cve_ids(text),
            title=str(event.get("info") or "MISP event"),
            description=text,
            affected_platforms=["windows", "linux", "macos", "cloud"],
            log_sources=["process_creation", "network", "authentication"],
            severity="medium",
            source_type="misp",
            raw_input=value,
        )


def _load_json(value: str) -> dict[str, Any]:
    candidate = Path(value)
    try:
        if candidate.exists():
            value = candidate.read_text(encoding="utf-8")
    except OSError:
        pass
    try:
        data = json.loads(value)
    except json.JSONDecodeError as exc:
        raise IngestorError(f"Invalid MISP JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise IngestorError("MISP input must be a JSON object")
    return data
