# DetectForge

DetectForge turns threat intelligence into detection engineering artifacts:
Sigma, Splunk SPL, Microsoft KQL, Chronicle YARA-L, Elastic EQL, coverage
reports, and quality scores.

## Phase 1 Modules

- `detectforge.models` for shared dataclasses.
- `detectforge.ingestors` for CVE, ATT&CK, OSV, STIX, MISP, and text inputs.
- `detectforge.generators` for async LLM-backed Sigma generation.
- `detectforge.translators` for SIEM query output.
- `detectforge.cli` for the command-line interface.
