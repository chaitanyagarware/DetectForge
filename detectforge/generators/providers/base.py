"""Base provider interface for LLM-backed generation."""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TypeVar

LOGGER = logging.getLogger(__name__)
T = TypeVar("T")


class ProviderError(RuntimeError):
    """Raised when a provider cannot complete a request."""


@dataclass(slots=True)
class BaseProvider(ABC):
    """Abstract async text-generation provider."""

    model: str

    @abstractmethod
    async def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate text from system and user prompts."""


async def retry_async(
    operation: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay: float = 0.5,
) -> T:
    """Retry an async operation with exponential backoff."""

    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return await operation()
        except Exception as exc:  # noqa: BLE001 - provider SDKs raise broad exceptions.
            last_error = exc
            if attempt == attempts:
                break
            delay = base_delay * (2 ** (attempt - 1))
            LOGGER.debug("Provider request failed on attempt %s; retrying in %.2fs", attempt, delay)
            await asyncio.sleep(delay)
    raise ProviderError(f"Provider request failed after {attempts} attempts: {last_error}") from last_error
