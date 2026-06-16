"""Coverage command implementation."""

from __future__ import annotations

from dataclasses import asdict

from detectforge.coverage.attack_mapper import AttackMapper
from detectforge.coverage.gap_analyzer import GapAnalyzer
from detectforge.coverage.heatmap_generator import HeatmapGenerator
from detectforge.models import CoverageReport


def run_coverage(directory: str, output: str | None = None) -> CoverageReport:
    """Generate an ATT&CK coverage report for a rules directory."""

    report = AttackMapper().map_directory(directory)
    report.high_priority_gaps = GapAnalyzer().analyze(report.uncovered_techniques)
    if output:
        HeatmapGenerator().generate(report, output)
    return report


def coverage_to_dict(report: CoverageReport) -> dict[str, object]:
    """Convert a coverage report into JSON-friendly data."""

    return asdict(report)
