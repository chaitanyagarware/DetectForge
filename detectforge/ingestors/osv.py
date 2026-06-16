"""OSV vulnerability ingestion."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from detectforge.ingestors.base import BaseIngestor, IngestorError, extract_cve_ids, normalize_severity
from detectforge.models import ThreatIntelContext


@dataclass(slots=True)
class OSVIngestor(BaseIngestor):
    """Fetch vulnerability records from the OSV API."""

    endpoint: str = "https://api.osv.dev/v1/vulns"

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Fetch and normalize an OSV vulnerability ID."""

        vuln_id = value.strip()
        if not vuln_id:
            raise IngestorError("OSV vulnerability ID cannot be empty")
        data = await asyncio.to_thread(self._fetch, vuln_id)
        aliases = [str(alias) for alias in data.get("aliases", [])]
        cve_ids = extract_cve_ids(" ".join([vuln_id, *aliases]))
        details = str(data.get("details") or data.get("summary") or "")
        return ThreatIntelContext(
            ttp_ids=[],
            cve_ids=cve_ids,
            title=str(data.get("summary") or vuln_id),
            description=details or f"OSV vulnerability record for {vuln_id}",
            affected_platforms=_ecosystems(data),
            log_sources=["process_creation", "network"],
            severity=normalize_severity(_severity(data)),
            source_type="osv",
            raw_input=value,
        )

    def _fetch(self, vuln_id: str) -> dict[str, Any]:
        request = urllib.request.Request(
            f"{self.endpoint}/{vuln_id}",
            headers={"User-Agent": "detectforge/0.1.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise IngestorError(f"Could not fetch {vuln_id} from OSV: {exc}") from exc


def _ecosystems(data: dict[str, Any]) -> list[str]:
    ecosystems = {
        str(item.get("package", {}).get("ecosystem", "")).lower()
        for item in data.get("affected", [])
        if isinstance(item, dict)
    }
    return sorted(item for item in ecosystems if item) or ["unknown"]


def _severity(data: dict[str, Any]) -> str | None:
    severities = data.get("severity") or []
    if severities and isinstance(severities[0], dict):
        score = str(severities[0].get("score", ""))
        if score.upper().startswith("CVSS:"):
            return None
    return None
