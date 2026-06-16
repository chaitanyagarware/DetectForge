"""Model tests."""

import unittest

from detectforge.models import DetectionRule


class DetectionRuleTests(unittest.TestCase):
    def test_parse_sigma_yaml(self) -> None:
        rule = DetectionRule.from_sigma_yaml(SAMPLE_SIGMA)
        self.assertEqual(rule.title, "PowerShell Encoded Command")
        self.assertIn("attack.t1059.001", rule.tags)


SAMPLE_SIGMA = """title: PowerShell Encoded Command
status: experimental
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine|contains:
      - -EncodedCommand
      - FromBase64String
  condition: selection
falsepositives:
  - Administrative scripts
level: high
tags:
  - attack.t1059.001
"""
