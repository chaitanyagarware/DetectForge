"""Scorer tests."""

import unittest

from detectforge.scorer.quality_scorer import QualityScorer


class ScorerTests(unittest.TestCase):
    def test_score_rule(self) -> None:
        score = QualityScorer().score(SAMPLE_SIGMA)
        self.assertGreaterEqual(score.total, 60)
        self.assertEqual(score.grade in {"A", "B", "C", "D"}, True)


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
