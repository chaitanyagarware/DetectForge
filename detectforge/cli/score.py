"""Score command implementation."""

from __future__ import annotations

from pathlib import Path

from detectforge.models import QualityScore
from detectforge.scorer.quality_scorer import QualityScorer


def run_score(input_path: str) -> QualityScore:
    """Score a Sigma rule file."""

    sigma_yaml = Path(input_path).read_text(encoding="utf-8")
    return QualityScorer().score(sigma_yaml)
