"""DetectForge CLI entry point."""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import asdict
from typing import Any

from detectforge.cli.coverage import coverage_to_dict, run_coverage
from detectforge.cli.generate import run_generate
from detectforge.cli.ingest import run_ingest
from detectforge.cli.score import run_score
from detectforge.cli.translate import run_translate

try:  # pragma: no cover - exercised when optional CLI dependencies are installed.
    import typer
    from rich.console import Console
    from rich.table import Table
except ModuleNotFoundError:  # pragma: no cover - fallback is covered with stdlib.
    typer = None
    Console = None
    Table = None


if typer is not None:
    app = typer.Typer(
        name="detectforge",
        help="AI-powered detection engineering platform.",
        no_args_is_help=True,
    )
    console = Console()

    @app.command()
    def generate(
        ttp: str | None = typer.Option(None, "--ttp", help="MITRE ATT&CK technique ID."),
        cve: str | None = typer.Option(None, "--cve", help="CVE ID."),
        file: str | None = typer.Option(None, "--file", help="Threat report text file."),
        text: str | None = typer.Option(None, "--text", help="Inline threat report text."),
        output: str = typer.Option("sigma", "--output", help="sigma, splunk, kql, yaral, or eql."),
        provider: str | None = typer.Option(None, "--provider", help="openai, anthropic, or ollama."),
        model: str | None = typer.Option(None, "--model", help="Provider model override."),
        dry_run: bool = typer.Option(False, "--dry-run", help="Use deterministic local generation."),
        index: str | None = typer.Option(None, "--index", help="Splunk index."),
        table: str | None = typer.Option(None, "--table", help="KQL table."),
    ) -> None:
        """Generate a detection rule from threat intelligence."""

        result = asyncio.run(
            run_generate(
                ttp=ttp,
                cve=cve,
                file=file,
                text=text,
                output=output,
                provider=provider,
                model=model,
                dry_run=dry_run,
                index=index,
                table=table,
            )
        )
        console.print(result)

    @app.command()
    def translate(
        input: str | None = typer.Option(None, "--input", help="Sigma YAML file."),
        dir: str | None = typer.Option(None, "--dir", help="Directory of Sigma YAML files."),
        to: str = typer.Option("splunk", "--to", help="Comma-separated targets."),
        index: str | None = typer.Option(None, "--index", help="Splunk index."),
        table: str | None = typer.Option(None, "--table", help="KQL table."),
    ) -> None:
        """Translate Sigma rules to SIEM query formats."""

        results = run_translate(input_path=input, directory=dir, targets=to, index=index, table=table)
        _print_results(results)

    @app.command()
    def coverage(
        dir: str = typer.Option(..., "--dir", help="Directory of Sigma rules."),
        output: str | None = typer.Option(None, "--output", help="HTML heatmap output path."),
        gaps: bool = typer.Option(False, "--gaps", help="Show high-priority gaps."),
    ) -> None:
        """Generate ATT&CK coverage from a rule directory."""

        report = run_coverage(dir, output)
        if gaps:
            table = Table("Technique", "Priority", "Rationale")
            for gap in report.high_priority_gaps[:10]:
                table.add_row(gap.technique_id, gap.priority, gap.rationale)
            console.print(table)
        else:
            console.print_json(json.dumps(coverage_to_dict(report)))

    @app.command()
    def score(input: str = typer.Option(..., "--input", help="Sigma YAML file.")) -> None:
        """Score a Sigma rule."""

        result = run_score(input)
        console.print_json(json.dumps(asdict(result)))

    @app.command()
    def ingest(
        ttp: str | None = typer.Option(None, "--ttp", help="MITRE ATT&CK technique ID."),
        cve: str | None = typer.Option(None, "--cve", help="CVE ID."),
        file: str | None = typer.Option(None, "--file", help="Threat report text file."),
        text: str | None = typer.Option(None, "--text", help="Inline threat report text."),
    ) -> None:
        """Preview normalized threat intelligence context."""

        console.print_json(json.dumps(asyncio.run(run_ingest(ttp=ttp, cve=cve, file=file, text=text))))

else:

    def app() -> None:
        """Fallback stdlib CLI used when Typer/Rich are not installed."""

        parser = _fallback_parser()
        args = parser.parse_args()
        if args.command == "generate":
            result = asyncio.run(
                run_generate(
                    ttp=args.ttp,
                    cve=args.cve,
                    file=args.file,
                    text=args.text,
                    output=args.output,
                    provider=args.provider,
                    model=args.model,
                    dry_run=args.dry_run,
                    index=args.index,
                    table=args.table,
                )
            )
            print(result)
            return
        if args.command == "translate":
            _print_results(
                run_translate(
                    input_path=args.input,
                    directory=args.dir,
                    targets=args.to,
                    index=args.index,
                    table=args.table,
                )
            )
            return
        if args.command == "coverage":
            report = run_coverage(args.dir, args.output)
            print(json.dumps(coverage_to_dict(report), indent=2))
            return
        if args.command == "score":
            print(json.dumps(asdict(run_score(args.input)), indent=2))
            return
        if args.command == "ingest":
            print(
                json.dumps(
                    asyncio.run(run_ingest(ttp=args.ttp, cve=args.cve, file=args.file, text=args.text)),
                    indent=2,
                )
            )
            return
        parser.print_help()


def _fallback_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="detectforge")
    subcommands = parser.add_subparsers(dest="command")

    generate = subcommands.add_parser("generate")
    _add_input_options(generate)
    generate.add_argument("--output", default="sigma")
    generate.add_argument("--provider")
    generate.add_argument("--model")
    generate.add_argument("--dry-run", action="store_true")
    generate.add_argument("--index")
    generate.add_argument("--table")

    translate = subcommands.add_parser("translate")
    translate.add_argument("--input")
    translate.add_argument("--dir")
    translate.add_argument("--to", default="splunk")
    translate.add_argument("--index")
    translate.add_argument("--table")

    coverage = subcommands.add_parser("coverage")
    coverage.add_argument("--dir", required=True)
    coverage.add_argument("--output")
    coverage.add_argument("--gaps", action="store_true")

    score = subcommands.add_parser("score")
    score.add_argument("--input", required=True)

    ingest = subcommands.add_parser("ingest")
    _add_input_options(ingest)
    return parser


def _add_input_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ttp")
    parser.add_argument("--cve")
    parser.add_argument("--file")
    parser.add_argument("--text")


def _print_results(results: dict[str, Any]) -> None:
    for key, value in results.items():
        print(f"== {key} ==")
        print(value)


if __name__ == "__main__":
    app()
