"""Translator tests."""

import unittest

from detectforge.translators.sigma_to_kql import KQLTranslator
from detectforge.translators.sigma_to_splunk import SplunkTranslator


class TranslatorTests(unittest.TestCase):
    def test_splunk_translation(self) -> None:
        query = SplunkTranslator().translate(SAMPLE_SIGMA)
        self.assertIn("search index=main", query)
        self.assertIn("CommandLine", query)

    def test_kql_translation(self) -> None:
        query = KQLTranslator().translate(SAMPLE_SIGMA)
        self.assertIn("DeviceProcessEvents", query)
        self.assertIn("contains", query)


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
