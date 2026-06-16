"""Coverage tests."""

import tempfile
import unittest
from pathlib import Path

from detectforge.coverage.attack_mapper import AttackMapper


class CoverageTests(unittest.TestCase):
    def test_map_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rule.yml"
            path.write_text(SAMPLE_SIGMA, encoding="utf-8")
            report = AttackMapper(known_techniques={"T1059.001"}).map_directory(directory)
            self.assertEqual(report.coverage_percentage, 100.0)
            self.assertEqual(report.total_rules_scanned, 1)


SAMPLE_SIGMA = """title: PowerShell Encoded Command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains: -EncodedCommand
  condition: selection
falsepositives:
  - Administrative scripts
level: high
tags:
  - attack.t1059.001
"""
