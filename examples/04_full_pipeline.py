"""Run the local deterministic pipeline for an ATT&CK technique."""

import asyncio

from detectforge.cli.generate import run_generate


async def main() -> None:
    sigma = await run_generate(ttp="T1059.001", output="sigma", dry_run=True)
    splunk = await run_generate(ttp="T1059.001", output="splunk", dry_run=True)
    print(sigma)
    print(splunk)


if __name__ == "__main__":
    asyncio.run(main())
