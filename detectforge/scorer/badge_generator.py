"""SVG badge generation for rule quality scores."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from detectforge.models import QualityScore


@dataclass(slots=True)
class BadgeGenerator:
    """Generate small SVG badges for README or CI output."""

    def render(self, score: QualityScore) -> str:
        """Return SVG badge markup for a quality score."""

        color = _color(score.total)
        label = f"DetectForge {score.total} {score.grade}"
        width = max(170, 10 * len(label))
        return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="20" role="img">
  <rect width="{width}" height="20" fill="#263238"/>
  <rect x="96" width="{width - 96}" height="20" fill="{color}"/>
  <text x="8" y="14" fill="#fff" font-family="Verdana" font-size="11">quality</text>
  <text x="104" y="14" fill="#fff" font-family="Verdana" font-size="11">{score.total} {score.grade}</text>
</svg>
"""

    def write(self, score: QualityScore, output_path: str | Path) -> Path:
        """Write a quality score SVG badge to disk."""

        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render(score), encoding="utf-8")
        return path


def _color(total: int) -> str:
    if total >= 90:
        return "#1b8f4d"
    if total >= 80:
        return "#3f9f5f"
    if total >= 70:
        return "#c3922e"
    if total >= 60:
        return "#c96b2c"
    return "#b33a3a"
