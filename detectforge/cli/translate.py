"""Translate command implementation."""

from __future__ import annotations

from pathlib import Path

from detectforge.cli.generate import translator_for
from detectforge.models import TranslationOptions


def run_translate(
    *,
    input_path: str | None = None,
    directory: str | None = None,
    targets: str = "splunk",
    index: str | None = None,
    table: str | None = None,
) -> dict[str, str]:
    """Translate one Sigma file or a directory of Sigma files."""

    if (input_path is None) == (directory is None):
        raise ValueError("Provide exactly one of --input or --dir")

    target_list = [target.strip() for target in targets.split(",") if target.strip()]
    if input_path:
        sigma_yaml = Path(input_path).read_text(encoding="utf-8")
        return {
            target: translator_for(target).translate(
                sigma_yaml,
                TranslationOptions(index=index, table=table),
            )
            for target in target_list
        }

    root = Path(directory or ".")
    results: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        sigma_yaml = path.read_text(encoding="utf-8")
        for target in target_list:
            key = f"{path}:{target}"
            results[key] = translator_for(target).translate(
                sigma_yaml,
                TranslationOptions(index=index, table=table),
            )
    return results
