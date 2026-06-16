# Module Overview

DetectForge follows a composable pipeline:

1. Ingest threat intelligence into `ThreatIntelContext`.
2. Generate Sigma YAML with an async provider.
3. Translate Sigma into SIEM-specific targets.
4. Score the detection and map ATT&CK coverage.
