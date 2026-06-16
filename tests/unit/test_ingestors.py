"""Ingestor tests."""

import unittest

from detectforge.ingestors.attack import AttackIngestor
from detectforge.ingestors.text_parser import TextIngestor


class IngestorTests(unittest.IsolatedAsyncioTestCase):
    async def test_attack_ingestor(self) -> None:
        context = await AttackIngestor().ingest("T1059.001")
        self.assertEqual(context.ttp_ids, ["T1059.001"])
        self.assertIn("process_creation", context.log_sources)

    async def test_text_ingestor_extracts_ids(self) -> None:
        context = await TextIngestor().ingest("CVE-2024-12345 uses T1059.001 on Windows")
        self.assertEqual(context.cve_ids, ["CVE-2024-12345"])
        self.assertEqual(context.ttp_ids, ["T1059.001"])
        self.assertIn("windows", context.affected_platforms)
