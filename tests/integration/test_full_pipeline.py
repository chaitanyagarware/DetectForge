"""Integration-style pipeline tests using local deterministic generation."""

import unittest

from detectforge.cli.generate import run_generate


class FullPipelineTests(unittest.IsolatedAsyncioTestCase):
    async def test_generate_and_translate_dry_run(self) -> None:
        query = await run_generate(ttp="T1059.001", output="splunk", dry_run=True)
        self.assertIn("CommandLine", query)
