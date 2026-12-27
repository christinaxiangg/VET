"""Generic expiring cache and rate-limit helper for external reputation providers.

Every provider gets its own namespace (``SqlitePluginCache``) plus a key prefix
containing the provider cache version and a fingerprint of the relevant
non-secret configuration.  Changing a config URL or bumping the cache version
therefore cannot reuse old entries.  Secrets and API keys are never part of a
cache key or payload.

The cache is for definitive provider answers only (a found report, or an
explicit not-found result with a shorter TTL).  Malformed payloads, auth
failures, rate-limit responses, server errors and network errors must never be
stored as results; only the server-requested ``Retry-After`` back-off deadline
is remembered so the next lookup fails closed locally instead of hammering the
service.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from vet.scanners.base import PluginCache

LAST_REQUEST_SUFFIX = "last_request"
BACKOFF_SUFFIX = "not_before"


def parse_retry_after(value: str, now: datetime) -> datetime | None:
    """Parse a Retry-After header (delta-seconds or HTTP-date) into a deadline."""
    text = (value or "").strip()
    if not text:
        return None
    try:
        seconds = float(text)
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError, OverflowError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    if not math.isfinite(seconds) or seconds < 0:
        return None
    try:
        return now + timedelta(seconds=seconds)
    except OverflowError:
        return None


def config_fingerprint(**settings: Any) -> str:
    """Short stable digest of non-secret provider settings (never pass API keys)."""
    encoded = json.dumps(settings, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:12]


class ProviderCache:
    """Version- and config-scoped view over a plugin's namespaced cache."""

    def __init__(
        self,
        cache: PluginCache | None,
        *,
        provider: str,
        cache_version: int = 1,
        config_digest: str = "",
        now_fn: Callable[[], datetime],
    ) -> None:
        self._cache = cache
        self._provider = provider
        self._cache_version = int(cache_version)
        self._config_digest = config_digest
        self._now = now_fn

    @property
    def enabled(self) -> bool:
        return self._cache is not None

    def _prefix(self) -> str:
        version = f"v{self._cache_version}"
        digest = f":{self._config_digest}" if self._config_digest else ""
        return f"{self._provider}:{version}{digest}"

    def result_key(self, identifier: str) -> str:
        return f"{self._prefix()}:result:{identifier}"

    def _meta_key(self, suffix: str) -> str:
        return f"{self._prefix()}:_meta:{suffix}"

    # ---------------------------------------------------------------- results
    def get_result(self, identifier: str) -> dict[str, Any] | None:
        if self._cache is None:
            return None
        payload = self._cache.get(self.result_key(identifier))
        return payload if isinstance(payload, dict) else None

    def set_result(
        self, identifier: str, payload: dict[str, Any], *, ttl_seconds: int
    ) -> None:
        """Store a definitive, validated provider result (never an error/malformed body)."""
        if self._cache is None:
            return
        if not isinstance(payload, dict) or not payload:
            raise ValueError("Refusing to cache an empty or non-object provider result.")
        self._cache.set(self.result_key(identifier), payload, ttl_seconds=max(0, int(ttl_seconds)))

    # ------------------------------------------------------------- rate limit
    def backoff_remaining(self) -> float:
        if self._cache is None:
            return 0.0
        raw = self._cache.get(self._meta_key(BACKOFF_SUFFIX))
        if not raw or not isinstance(raw.get("ts"), (int, float)):
            return 0.0
        return max(0.0, float(raw["ts"]) - self._now().timestamp())

    def local_rate_limit_remaining(self, min_interval_seconds: float) -> float:
        if self._cache is None or min_interval_seconds <= 0:
            return 0.0
        raw = self._cache.get(self._meta_key(LAST_REQUEST_SUFFIX))
        if not raw or not isinstance(raw.get("ts"), (int, float)):
            return 0.0
        elapsed = self._now().timestamp() - float(raw["ts"])
        # A negative elapsed means the clock moved backwards; fail closed.
        if elapsed < min_interval_seconds:
            return min_interval_seconds - elapsed
        return 0.0

    def note_request(self, *, min_interval_seconds: float) -> None:
        if self._cache is None:
            return
        self._cache.set(
            self._meta_key(LAST_REQUEST_SUFFIX),
            {"ts": self._now().timestamp()},
            ttl_seconds=max(3600, int(min_interval_seconds) + 60),
        )

    def record_retry_after(self, retry_after: str) -> tuple[datetime | None, int | None]:
        """Parse and remember a valid Retry-After deadline; invalid values are ignored."""
        deadline = parse_retry_after(retry_after, self._now())
        if deadline is None:
            return None, None
        wait = max(0, int((deadline - self._now()).total_seconds()))
        if self._cache is not None:
            self._cache.set(
                self._meta_key(BACKOFF_SUFFIX),
                {"ts": deadline.timestamp()},
                ttl_seconds=max(3600, wait + 60),
            )
        return deadline, wait
