# DetectForge

> AI-powered detection engineering platform.
> From CVE or MITRE ATT&CK TTP to production-ready Sigma, Splunk, KQL, YARA-L,
> or EQL rule output.

DetectForge is a Python CLI and SDK for turning threat intelligence into portable
detection content. It starts with CVE IDs, ATT&CK technique IDs, STIX/MISP data,
or free-text reports, then produces Sigma and SIEM-specific outputs with scoring
and coverage mapping.

## Install

```bash
pip install detectforge
```

For local development:

```bash
pip install -e ".[dev]"
```

## 3 Commands You Will Actually Use

```bash
# Generate a Splunk rule from an ATT&CK technique
detectforge generate --ttp T1059.001 --output splunk

# Translate your existing Sigma rules to KQL
detectforge translate --dir ./rules --to kql

# Visualize your ATT&CK coverage
detectforge coverage --dir ./rules --output heatmap.html
```

## Supported Outputs

Sigma YAML, Splunk SPL, Microsoft KQL, Google Chronicle YARA-L, and Elastic EQL.

## Supported Inputs

CVE IDs, MITRE ATT&CK TTP IDs, OSV IDs, STIX 2.1 bundles, MISP events, and
free-text threat reports.

## Configuration

DetectForge reads configuration from environment variables first, then from
`~/.detectforge/config.yaml`.

```bash
OPENAI_API_KEY=sk-...
ANTHROPIC_API_KEY=sk-ant-...
DETECTFORGE_DEFAULT_PROVIDER=openai
DETECTFORGE_DEFAULT_MODEL=gpt-4o
DETECTFORGE_OUTPUT_DIR=./output
```

## Project Status

This repository is in Phase 1: core package structure, typed data models,
ingestors, async AI providers, Sigma generation, translators, CLI wiring, and
unit tests.
