"""Generator tests."""

import unittest

from detectforge.generators.providers.base import BaseProvider
from detectforge.generators.rule_generator import RuleGenerator, deterministic_sigma
from detectforge.ingestors.attack import AttackIngestor


class FakeProvider(BaseProvider):
    """Provider fixture."""

    def __init__(self) -> None:
        super().__init__(model="fake")

    async def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        return SAMPLE_SIGMA


class GeneratorTests(unittest.IsolatedAsyncioTestCase):
    async def test_generator_parses_provider_sigma(self) -> None:
        context = await AttackIngestor().ingest("T1059.001")
        rule = await RuleGenerator(provider=FakeProvider()).generate(context)
        self.assertEqual(rule.title, "PowerShell Encoded Command")
        self.assertIn("attack.t1059.001", rule.tags)

    async def test_deterministic_sigma(self) -> None:
        context = await AttackIngestor().ingest("T1059.001")
        rule = deterministic_sigma(context)
        self.assertIn("PowerShell", rule.title)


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
