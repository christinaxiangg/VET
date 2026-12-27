"""Tests for the generic provider cache and Retry-After helper."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from vet.scanners.provider_cache import (
    ProviderCache,
    config_fingerprint,
    parse_retry_after,
)

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


class FakeCache:
    def __init__(self) -> None:
        self.data: dict[str, dict] = {}
        self.ttls: dict[str, int] = {}

    def get(self, key):
        entry = self.data.get(key)
        return entry

    def set(self, key, payload, ttl_seconds):
        self.data[key] = payload
        self.ttls[key] = ttl_seconds


class FakeClock:
    def __init__(self) -> None:
        self.current = NOW

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs) -> None:
        self.current += timedelta(**kwargs)


def make_store(cache=None, *, version: int = 1, digest: str = "abc", clock=None):
    return ProviderCache(
        cache,
        provider="demo",
        cache_version=version,
        config_digest=digest,
        now_fn=clock or (lambda: NOW),
    )


def test_result_keys_include_provider_version_and_config_digest():
    store = make_store(version=2, digest="deadbeef")
    assert store.result_key("x") == "demo:v2:deadbeef:result:x"
    assert make_store(digest="").result_key("x") == "demo:v1:result:x"
    # A version bump or config change can never reuse old entries.
    assert make_store(version=1).result_key("x") != make_store(version=2).result_key("x")
    assert make_store(digest="a").result_key("x") != make_store(digest="b").result_key("x")


def test_disabled_store_is_a_no_op():
    store = make_store(None)
    assert store.enabled is False
    assert store.get_result("x") is None
    store.set_result("x", {"ok": True}, ttl_seconds=10)
    assert store.backoff_remaining() == 0.0
    assert store.local_rate_limit_remaining(30) == 0.0
    store.note_request(min_interval_seconds=30)
    deadline, wait = store.record_retry_after("10")
    assert deadline == NOW + timedelta(seconds=10)
    assert wait == 10


def test_result_round_trip_and_ttl():
    cache = FakeCache()
    store = make_store(cache)
    assert store.get_result("k") is None
    store.set_result("k", {"found": True}, ttl_seconds=120)
    assert store.get_result("k") == {"found": True}
    key = store.result_key("k")
    assert cache.ttls[key] == 120
    # Negative TTLs are clamped to zero rather than passed to the cache.
    store.set_result("zero", {"found": False}, ttl_seconds=-5)
    assert cache.ttls[store.result_key("zero")] == 0


def test_non_dict_cached_payload_is_ignored():
    cache = FakeCache()
    store = make_store(cache)
    cache.data[store.result_key("k")] = "not a dict"
    assert store.get_result("k") is None


@pytest.mark.parametrize("payload", [{}, [], "text", None])
def test_empty_or_non_object_results_are_never_cached(payload):
    cache = FakeCache()
    store = make_store(cache)
    with pytest.raises(ValueError):
        store.set_result("k", payload, ttl_seconds=10)
    assert cache.data == {}


def test_local_rate_limit_uses_last_request_timestamp():
    cache = FakeCache()
    clock = FakeClock()
    store = make_store(cache, clock=clock)
    assert store.local_rate_limit_remaining(30) == 0.0

    store.note_request(min_interval_seconds=30)
    assert store.local_rate_limit_remaining(30) == pytest.approx(30.0)
    clock.advance(seconds=10)
    assert store.local_rate_limit_remaining(30) == pytest.approx(20.0)
    clock.advance(seconds=20)
    assert store.local_rate_limit_remaining(30) == 0.0
    # Core state is stored in a short-lived metadata key, not a result key.
    meta_key = "demo:v1:abc:_meta:last_request"
    assert cache.data[meta_key]["ts"] == NOW.timestamp()
    assert cache.ttls[meta_key] >= 30 + 60


def test_zero_min_interval_disables_local_throttle():
    cache = FakeCache()
    store = make_store(cache)
    store.note_request(min_interval_seconds=0)
    assert store.local_rate_limit_remaining(0) == 0.0


def test_clock_moving_backwards_fails_closed():
    cache = FakeCache()
    clock = FakeClock()
    store = make_store(cache, clock=clock)
    store.note_request(min_interval_seconds=30)
    clock.advance(seconds=-100)
    remaining = store.local_rate_limit_remaining(30)
    assert remaining >= 30.0


def test_record_retry_after_remembers_backoff_deadline():
    cache = FakeCache()
    clock = FakeClock()
    store = make_store(cache, clock=clock)
    assert store.backoff_remaining() == 0.0

    deadline, wait = store.record_retry_after("120")
    assert deadline == NOW + timedelta(seconds=120)
    assert wait == 120
    assert store.backoff_remaining() == pytest.approx(120.0)
    meta_key = "demo:v1:abc:_meta:not_before"
    assert cache.ttls[meta_key] >= 120 + 60

    clock.advance(seconds=100)
    assert store.backoff_remaining() == pytest.approx(20.0)
    clock.advance(seconds=20)
    assert store.backoff_remaining() == 0.0


def test_invalid_retry_after_is_ignored_and_not_recorded():
    cache = FakeCache()
    store = make_store(cache)
    for raw in ("", "soon", "-5", "nan", "inf"):
        deadline, wait = store.record_retry_after(raw)
        assert deadline is None
        assert wait is None
    assert store.backoff_remaining() == 0.0
    assert cache.data == {}


def test_parse_retry_after_accepts_seconds_and_http_date():
    assert parse_retry_after("45", NOW) == NOW + timedelta(seconds=45)
    assert parse_retry_after("0", NOW) == NOW
    header = "Sun, 20 Dec 2026 12:05:00 GMT"
    assert parse_retry_after(header, NOW) == datetime(2026, 12, 20, 12, 5, tzinfo=UTC)
    assert parse_retry_after("", NOW) is None
    assert parse_retry_after("not a date", NOW) is None


def test_config_fingerprint_changes_with_settings_and_is_stable():
    first = config_fingerprint(base_url="https://a.example", timeout=5)
    same = config_fingerprint(timeout=5, base_url="https://a.example")
    changed = config_fingerprint(base_url="https://b.example", timeout=5)
    assert first == same
    assert first != changed
    assert len(first) == 12


def test_backoff_metadata_with_bad_shape_is_ignored():
    cache = FakeCache()
    store = make_store(cache)
    cache.data["demo:v1:abc:_meta:not_before"] = {"ts": "not a number"}
    assert store.backoff_remaining() == 0.0
    cache.data["demo:v1:abc:_meta:last_request"] = {"ts": None}
    assert store.local_rate_limit_remaining(30) == 0.0
