"""NVD CVE ingestion."""

from __future__ import annotations

import asyncio
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from detectforge.config import DetectForgeConfig, load_config
from detectforge.ingestors.base import BaseIngestor, IngestorError, extract_cve_ids, normalize_severity
from detectforge.models import ThreatIntelContext

LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class NVDIngestor(BaseIngestor):
    """Fetch CVE metadata from the NVD 2.0 API."""

    config: DetectForgeConfig | None = None
    endpoint: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    async def ingest(self, value: str) -> ThreatIntelContext:
        """Fetch and normalize a CVE from NVD."""

        cve_ids = extract_cve_ids(value)
        if not cve_ids:
            raise IngestorError(f"Expected CVE ID, got: {value}")
        cve_id = cve_ids[0]
        data = await asyncio.to_thread(self._fetch, cve_id)
        return self._context_from_response(cve_id, data, value)

    def _fetch(self, cve_id: str) -> dict[str, Any]:
        config = self.config or load_config()
        url = f"{self.endpoint}?{urllib.parse.urlencode({'cveId': cve_id})}"
        headers = {"User-Agent": "detectforge/0.1.0"}
        if config.nvd_api_key:
            headers["apiKey"] = config.nvd_api_key
        request = urllib.request.Request(url, headers=headers)
        LOGGER.debug("Fetching CVE metadata from NVD: %s", cve_id)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise IngestorError(f"Could not fetch {cve_id} from NVD: {exc}") from exc

    def _context_from_response(
        self,
        cve_id: str,
        data: dict[str, Any],
        raw_input: str,
    ) -> ThreatIntelContext:
        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            raise IngestorError(f"NVD did not return a vulnerability for {cve_id}")
        cve = vulnerabilities[0].get("cve", {})
        descriptions = cve.get("descriptions", [])
        description = next(
            (item.get("value", "") for item in descriptions if item.get("lang") == "en"),
            "",
        )
        metrics = cve.get("metrics", {})
        severity = _severity_from_metrics(metrics)
        platforms = _platforms_from_configurations(cve.get("configurations", []))
        return ThreatIntelContext(
            ttp_ids=[],
            cve_ids=[cve_id],
            title=cve_id,
            description=description or f"NVD vulnerability record for {cve_id}",
            affected_platforms=platforms or ["unknown"],
            log_sources=_guess_log_sources(description),
            severity=severity,
            source_type="cve",
            raw_input=raw_input,
        )


def _severity_from_metrics(metrics: dict[str, Any]) -> str:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key) or []
        if not values:
            continue
        severity = values[0].get("cvssData", {}).get("baseSeverity") or values[0].get("baseSeverity")
        return normalize_severity(str(severity) if severity else None)
    return "medium"


def _platforms_from_configurations(configurations: list[dict[str, Any]]) -> list[str]:
    platforms: set[str] = set()
    haystack = json.dumps(configurations).lower()
    for platform in ("windows", "linux", "macos", "android", "ios", "cloud"):
        if platform in haystack:
            platforms.add(platform)
    return sorted(platforms)


def _guess_log_sources(description: str) -> list[str]:
    lowered = description.lower()
    sources = {"process_creation"}
    if any(term in lowered for term in ["http", "web", "remote", "network"]):
        sources.add("network")
    if any(term in lowered for term in ["auth", "credential", "login", "account"]):
        sources.add("authentication")
    if any(term in lowered for term in ["file", "directory", "path"]):
        sources.add("file")
    return sorted(sources)
