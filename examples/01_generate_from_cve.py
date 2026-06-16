"""Generate a Sigma rule from a CVE ID."""

import asyncio

from detectforge.cli.generate import run_generate


async def main() -> None:
    result = await run_generate(cve="CVE-2024-1234", output="sigma", dry_run=True)
    print(result)


if __name__ == "__main__":
    asyncio.run(main())
