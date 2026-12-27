"""Provider compatibility boundary with no external model clients."""

from ai_providers.offline_provider import OfflineFallbackProvider


def get_provider() -> OfflineFallbackProvider:
    """Return a fail-closed adapter for legacy deterministic fallback paths."""
    return OfflineFallbackProvider()

__all__ = ["get_provider"]
