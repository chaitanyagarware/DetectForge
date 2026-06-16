"""Generate interactive HTML ATT&CK coverage heatmaps."""

from __future__ import annotations

import html
from dataclasses import dataclass
from pathlib import Path

from detectforge.models import CoverageReport


@dataclass(slots=True)
class HeatmapGenerator:
    """Render coverage reports as standalone HTML."""

    def generate(self, report: CoverageReport, output_path: str | Path) -> Path:
        """Write an interactive HTML coverage heatmap."""

        path = Path(output_path)
        cells = []
        for technique_id, rules in sorted(report.covered_techniques.items()):
            cells.append(_cell(technique_id, "covered", f"{len(rules)} rule(s)"))
        for technique_id in report.uncovered_techniques:
            cells.append(_cell(technique_id, "gap", "No mapped rules"))

        document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DetectForge ATT&CK Coverage</title>
  <style>
    body {{ font-family: Inter, Segoe UI, Arial, sans-serif; margin: 32px; color: #16202a; }}
    header {{ margin-bottom: 24px; }}
    .metric {{ font-size: 32px; font-weight: 700; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; }}
    .cell {{ border: 1px solid #c9d3df; border-radius: 6px; padding: 12px; min-height: 74px; }}
    .covered {{ background: #e8f7ee; border-color: #75b989; }}
    .gap {{ background: #fff0f0; border-color: #e08a8a; }}
    .technique {{ font-weight: 700; }}
    .detail {{ margin-top: 8px; font-size: 13px; color: #44515f; }}
  </style>
</head>
<body>
  <header>
    <h1>DetectForge ATT&CK Coverage</h1>
    <div class="metric">{report.coverage_percentage:.2f}% covered</div>
    <p>{report.total_rules_scanned} Sigma rule(s) scanned.</p>
  </header>
  <main class="grid">
    {''.join(cells)}
  </main>
</body>
</html>
"""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(document, encoding="utf-8")
        report.heatmap_html_path = str(path)
        return path


def _cell(technique_id: str, state: str, detail: str) -> str:
    return (
        f'<section class="cell {state}" title="{html.escape(detail)}">'
        f'<div class="technique">{html.escape(technique_id)}</div>'
        f'<div class="detail">{html.escape(detail)}</div>'
        "</section>"
    )
