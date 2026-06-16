"""OpenAI provider implementation."""

from __future__ import annotations

import os
from dataclasses import dataclass

from detectforge.generators.providers.base import BaseProvider, ProviderError, retry_async


@dataclass(slots=True)
class OpenAIProvider(BaseProvider):
    """Generate Sigma rules with OpenAI chat completions."""

    model: str = "gpt-4o"
    api_key: str | None = None

    async def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate text using the OpenAI async client."""

        try:
            from openai import AsyncOpenAI
        except ModuleNotFoundError as exc:
            raise ProviderError("Install the openai package to use provider 'openai'") from exc

        api_key = self.api_key or os.getenv("OPENAI_API_KEY")
        if not api_key:
            raise ProviderError("OPENAI_API_KEY is required for provider 'openai'")

        client = AsyncOpenAI(api_key=api_key)

        async def request() -> str:
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=0.2,
            )
            content = response.choices[0].message.content
            if not content:
                raise ProviderError("OpenAI returned an empty response")
            return str(content)

        return await retry_async(request)
