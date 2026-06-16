"""Generate command implementation."""

from __future__ import annotations

from pathlib import Path

from detectforge.generators.rule_generator import RuleGenerator, deterministic_sigma
from detectforge.ingestors.attack import AttackIngestor
from detectforge.ingestors.nvd import NVDIngestor
from detectforge.ingestors.text_parser import TextIngestor
from detectforge.models import ThreatIntelContext, TranslationOptions
from detectforge.translators.sigma_to_eql import EQLTranslator
from detectforge.translators.sigma_to_kql import KQLTranslator
from detectforge.translators.sigma_to_splunk import SplunkTranslator
from detectforge.translators.sigma_to_yaral import YaraLTranslator


async def run_generate(
    *,
    ttp: str | None = None,
    cve: str | None = None,
    file: str | None = None,
    text: str | None = None,
    output: str = "sigma",
    provider: str | None = None,
    model: str | None = None,
    dry_run: bool = False,
    index: str | None = None,
    table: str | None = None,
) -> str:
    """Generate a Sigma rule or translated query from threat intelligence input."""

    context = _dry_run_cve_context(cve) if dry_run and cve else await build_context(
        ttp=ttp,
        cve=cve,
        file=file,
        text=text,
    )
    rule = deterministic_sigma(context) if dry_run else await RuleGenerator(provider, model).generate(context)
    sigma_yaml = rule.raw_yaml or rule.to_sigma_yaml()
    if output == "sigma":
        return sigma_yaml
    translator = translator_for(output)
    return translator.translate(sigma_yaml, TranslationOptions(index=index, table=table))


async def build_context(
    *,
    ttp: str | None = None,
    cve: str | None = None,
    file: str | None = None,
    text: str | None = None,
) -> ThreatIntelContext:
    """Build a threat context from one supported CLI input."""

    provided = [value is not None for value in (ttp, cve, file, text)].count(True)
    if provided != 1:
        raise ValueError("Provide exactly one of --ttp, --cve, --file, or --text")
    if ttp:
        return await AttackIngestor().ingest(ttp)
    if cve:
        return await NVDIngestor().ingest(cve)
    if file:
        return await TextIngestor().ingest(Path(file).read_text(encoding="utf-8"))
    if text:
        return await TextIngestor().ingest(text)
    raise ValueError("No input provided")


def translator_for(target: str):
    """Return a translator for a target output format."""

    normalized = target.lower().strip()
    if normalized == "splunk":
        return SplunkTranslator()
    if normalized == "kql":
        return KQLTranslator()
    if normalized == "yaral":
        return YaraLTranslator()
    if normalized == "eql":
        return EQLTranslator()
    raise ValueError(f"Unsupported output target: {target}")


def _dry_run_cve_context(cve: str | None) -> ThreatIntelContext | None:
    if not cve:
        return None
    return ThreatIntelContext(
        ttp_ids=[],
        cve_ids=[cve.upper()],
        title=cve.upper(),
        description=f"Dry-run detection context for {cve.upper()}",
        affected_platforms=["unknown"],
        log_sources=["process_creation", "network"],
        severity="medium",
        source_type="cve",
        raw_input=cve,
    )
