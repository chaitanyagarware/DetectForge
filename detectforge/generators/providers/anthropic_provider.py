"""Anthropic provider implementation."""

from __future__ import annotations

import os
from dataclasses import dataclass

from detectforge.generators.providers.base import BaseProvider, ProviderError, retry_async


@dataclass(slots=True)
class AnthropicProvider(BaseProvider):
    """Generate Sigma rules with Anthropic messages."""

    model: str = "claude-sonnet-4-6"
    api_key: str | None = None

    async def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate text using the Anthropic async client."""

        try:
            from anthropic import AsyncAnthropic
        except ModuleNotFoundError as exc:
            raise ProviderError("Install the anthropic package to use provider 'anthropic'") from exc

        api_key = self.api_key or os.getenv("ANTHROPIC_API_KEY")
        if not api_key:
            raise ProviderError("ANTHROPIC_API_KEY is required for provider 'anthropic'")

        client = AsyncAnthropic(api_key=api_key)

        async def request() -> str:
            response = await client.messages.create(
                model=self.model,
                max_tokens=2000,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
                temperature=0.2,
            )
            chunks = [getattr(block, "text", "") for block in response.content]
            content = "".join(chunks).strip()
            if not content:
                raise ProviderError("Anthropic returned an empty response")
            return content

        return await retry_async(request)
