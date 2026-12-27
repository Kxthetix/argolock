"""Fail-closed provider for legacy agent flows while native tasks are incomplete."""

from __future__ import annotations

from typing import Optional

from ai_providers.base_provider import BaseProvider
from native_intelligence.errors import RuntimeUnavailableError


class OfflineFallbackProvider(BaseProvider):
    """Preserve legacy agent fallback behavior without making network calls."""

    model = "offline-deterministic-fallback"

    async def complete(
        self,
        prompt: str,
        system: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: float = 0.3,
    ) -> str:
        raise RuntimeUnavailableError(
            "hosted and external model providers are disabled; this task has no native generator"
        )

    async def complete_with_retry(self, *args, **kwargs) -> str:
        # Legacy agent fallback paths should activate immediately without retry
        # delays or any attempt to contact an external provider.
        return await self.complete(*args, **kwargs)
