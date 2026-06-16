"""Ingest command implementation."""

from __future__ import annotations

from dataclasses import asdict

from detectforge.cli.generate import build_context


async def run_ingest(
    *,
    ttp: str | None = None,
    cve: str | None = None,
    file: str | None = None,
    text: str | None = None,
) -> dict[str, object]:
    """Preview normalized threat intelligence context."""

    return asdict(await build_context(ttp=ttp, cve=cve, file=file, text=text))
