"""Ollama local provider implementation."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from detectforge.generators.providers.base import BaseProvider, ProviderError


@dataclass(slots=True)
class OllamaProvider(BaseProvider):
    """Generate Sigma rules with a local Ollama chat endpoint."""

    model: str = "llama3"
    base_url: str = "http://localhost:11434"

    async def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate text using Ollama's chat API."""

        return await asyncio.to_thread(self._generate_sync, system_prompt, user_prompt)

    def _generate_sync(self, system_prompt: str, user_prompt: str) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                data = json.loads(response.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise ProviderError(f"Could not reach Ollama at {self.base_url}: {exc}") from exc

        content = data.get("message", {}).get("content")
        if not content:
            raise ProviderError("Ollama returned an empty response")
        return str(content)
