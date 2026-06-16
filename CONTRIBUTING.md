# Contributing

Thanks for helping build DetectForge.

## Development Setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quality Checks

```bash
ruff check .
mypy detectforge
pytest
```

## Detection Content Guidelines

- Prefer Sigma field names that exist in common telemetry sources.
- Include realistic false positive guidance.
- Map tags to MITRE ATT&CK technique IDs using `attack.txxxx` format.
- Keep generated examples vendor-neutral unless the example is explicitly for a
  target SIEM.
