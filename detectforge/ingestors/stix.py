"""STIX 2.1 bundle ingestion."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from detectforge.ingestors.base import BaseIngestor, IngestorError, extract_cve_ids, extract_ttp_ids
from detectforge.models import ThreatIntelContext


class STIXIngestor(BaseIngestor):
    """Normalize a local STIX bundle or JSON string into threat context."""

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Parse STIX JSON from a path or inline bundle string."""

        data = _load_json(value)
        objects = data.get("objects", [])
        if not isinstance(objects, list):
            raise IngestorError("STIX bundle must contain an objects list")

        title = "STIX threat intelligence bundle"
        descriptions: list[str] = []
        ids: list[str] = []
        for item in objects:
            if not isinstance(item, dict):
                continue
            title = str(item.get("name") or title)
            descriptions.append(str(item.get("description") or item.get("pattern") or ""))
            for reference in item.get("external_references", []) or []:
                if isinstance(reference, dict) and reference.get("external_id"):
                    ids.append(str(reference["external_id"]))

        text = " ".join([value, *descriptions, *ids])
        return ThreatIntelContext(
            ttp_ids=extract_ttp_ids(text),
            cve_ids=extract_cve_ids(text),
            title=title,
            description=" ".join(part for part in descriptions if part) or title,
            affected_platforms=["windows", "linux", "macos", "cloud"],
            log_sources=["process_creation", "network", "authentication"],
            severity="medium",
            source_type="stix",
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
        raise IngestorError(f"Invalid STIX JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise IngestorError("STIX input must be a JSON object")
    return data
