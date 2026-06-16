# Phase 1 Examples

```python
import asyncio

from detectforge.ingestors.attack import AttackIngestor
from detectforge.generators.rule_generator import deterministic_sigma


async def main():
    context = await AttackIngestor().ingest("T1059.001")
    rule = deterministic_sigma(context)
    print(rule.to_sigma_yaml())


asyncio.run(main())
```
