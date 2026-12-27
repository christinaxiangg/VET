from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from helpers import make_artifact
from vet.core.config import VirusTotalConfig
from vet.core.models import CheckStatus, Severity
from vet.scanners.virustotal import VirusTotalPlugin

DEFAULT_SHA = make_artifact().sha256


class FakeCache:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, payload, ttl_seconds):
        self.data[key] = payload


class FakeClock:
    def __init__(self):
        self.current = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)

    def __call__(self):
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


def vt_json(
    *,
    malicious: int = 0,
    suspicious: int = 0,
    harmless: int = 60,
    undetected: int = 10,
    results: dict | None = None,
    sha256: str = DEFAULT_SHA,
) -> dict:
    return {
        "data": {
            "type": "file",
            "id": sha256,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "harmless": harmless,
                    "timeout": 0,
                    "confirmed-timeout": 0,
                    "failure": 0,
                    "type-unsupported": 2,
                },
                "last_analysis_results": results or {},
                "meaningful_name": "tool.exe",
                "names": ["tool.exe"],
                "reputation": 12,
                "last_analysis_date": 1_766_000_000,
                "type_description": "Win32 EXE",
            },
        }
    }


def malicious_results(*names: str) -> dict:
    return {
        name: {"engine_name": name, "category": "malicious", "result": "Trojan.Test"}
        for name in names
    }


def run_plugin(
    handler,
    *,
    artifact=None,
    config=None,
    cache=None,
    clock=None,
):
    requests: list[httpx.Request] = []

    def recording_handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    client = httpx.Client(
        transport=httpx.MockTransport(recording_handler), follow_redirects=False
    )
    plugin = VirusTotalPlugin(
        config
        or VirusTotalConfig(api_key="test-key", min_interval_seconds=0, timeout_seconds=5),
        cache if cache is not None else FakeCache(),
        http_client=client,
        now_fn=clock or FakeClock(),
    )
    findings = plugin.run(artifact or make_artifact())
    return findings, requests


def test_request_is_hash_only_get(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=vt_json())

    artifact = make_artifact()
    findings, requests = run_plugin(handler, artifact=artifact)
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "GET"
    assert str(request.url) == f"https://www.virustotal.com/api/v3/files/{artifact.sha256}"
    assert request.headers["x-apikey"] == "test-key"
    assert request.content == b""
    assert len(findings) == 1
    assert findings[0].severity is Severity.INFO
    assert findings[0].status is CheckStatus.COMPLETE
    assert "no detections" in findings[0].title.lower()
    assert "0 of" in findings[0].evidence


def test_clean_result_is_cached_and_reused():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=vt_json())

    cache = FakeCache()
    artifact = make_artifact()
    first, _ = run_plugin(handler, artifact=artifact, cache=cache)
    second, requests = run_plugin(handler, artifact=artifact, cache=cache)
    assert len(calls) == 1
    assert requests == []
    assert second[0].details["cached"] is True
    assert second[0].severity is first[0].severity


def test_one_or_two_malicious_detections_are_a_medium_signal():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=vt_json(malicious=2, results=malicious_results("EngineA", "EngineB")),
        )

    findings, _ = run_plugin(handler)
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].status is CheckStatus.COMPLETE
    assert "weak signal" in findings[0].title
    assert "EngineA: Trojan.Test" in findings[0].evidence


def test_three_malicious_detections_are_critical():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=vt_json(
                malicious=3, results=malicious_results("EngineA", "EngineB", "EngineC")
            ),
        )

    findings, _ = run_plugin(handler)
    assert findings[0].severity is Severity.CRITICAL
    assert "3 of" in findings[0].title


def test_suspicious_only_is_low():
    def handler(request: httpx.Request) -> httpx.Response:
        results = {
            "EngineX": {
                "engine_name": "EngineX",
                "category": "suspicious",
                "result": "Suspicious.Packer",
            }
        }
        return httpx.Response(200, json=vt_json(suspicious=1, results=results))

    findings, _ = run_plugin(handler)
    assert findings[0].severity is Severity.LOW
    assert findings[0].status is CheckStatus.COMPLETE
    assert "suspicious" in findings[0].title.lower()


def test_no_record_is_incomplete_and_cached():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    cache = FakeCache()
    artifact = make_artifact()
    first, _ = run_plugin(handler, artifact=artifact, cache=cache)
    second, requests = run_plugin(handler, artifact=artifact, cache=cache)
    assert len(calls) == 1
    assert requests == []
    assert first[0].status is CheckStatus.INCOMPLETE
    assert "no virustotal record" in first[0].title.lower()
    assert "--refresh-lookups" in first[0].evidence
    assert second[0].details["cached"] is True
    assert "cached VirusTotal 'no record' answer" in second[0].evidence
    assert "Refresh cached lookups" in second[0].evidence


def test_invalid_api_key_is_incomplete_and_not_cached():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(401, json={"error": {"code": "WrongCredentialsError"}})

    cache = FakeCache()
    artifact = make_artifact()
    first, _ = run_plugin(handler, artifact=artifact, cache=cache)
    run_plugin(handler, artifact=artifact, cache=cache)
    assert len(calls) == 2
    assert first[0].status is CheckStatus.INCOMPLETE
    assert "api key" in first[0].title.lower()
    assert artifact.sha256 not in cache.data


def test_rate_limit_includes_retry_after():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"retry-after": "30"})

    findings, _ = run_plugin(handler)
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "429" in findings[0].title
    assert "30" in findings[0].evidence


def test_server_error_is_incomplete():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    findings, _ = run_plugin(handler)
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "503" in findings[0].title


def test_network_error_is_incomplete():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    findings, _ = run_plugin(handler)
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "request failed" in findings[0].title.lower()


def test_malformed_json_is_incomplete():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"<html>not json</html>")

    findings, _ = run_plugin(handler)
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "unexpected" in findings[0].title.lower()


def test_missing_api_key_skips_request():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=vt_json())

    config = VirusTotalConfig(api_key="", min_interval_seconds=0)
    findings, _ = run_plugin(handler, config=config)
    assert calls == []
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "api key not configured" in findings[0].title.lower()


def test_disabled_lookup_skips_request():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json=vt_json())

    config = VirusTotalConfig(enabled=False, api_key="test-key", min_interval_seconds=0)
    findings, _ = run_plugin(handler, config=config)
    assert calls == []
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "disabled" in findings[0].title.lower()


def test_local_throttle_blocks_second_lookup_until_interval_passes():
    clock = FakeClock()
    cache = FakeCache()
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        requested_sha = str(request.url).rsplit("/", 1)[-1]
        return httpx.Response(200, json=vt_json(sha256=requested_sha))

    config = VirusTotalConfig(api_key="test-key", min_interval_seconds=15, timeout_seconds=5)
    first, _ = run_plugin(
        handler, artifact=make_artifact(b"one"), config=config, cache=cache, clock=clock
    )
    second, requests = run_plugin(
        handler, artifact=make_artifact(b"two"), config=config, cache=cache, clock=clock
    )
    assert len(calls) == 1
    assert requests == []
    assert first[0].status is CheckStatus.COMPLETE
    assert second[0].status is CheckStatus.INCOMPLETE
    assert "local rate limit" in second[0].title.lower()

    clock.advance(20)
    third, _ = run_plugin(
        handler, artifact=make_artifact(b"three"), config=config, cache=cache, clock=clock
    )
    assert len(calls) == 2
    assert third[0].status is CheckStatus.COMPLETE


def test_api_key_never_appears_in_findings():
    secret = "super-secret-api-key"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=vt_json())

    config = VirusTotalConfig(api_key=secret, min_interval_seconds=0)
    findings, _ = run_plugin(handler, config=config)
    serialized = json.dumps(findings[0].to_dict())
    assert secret not in serialized


def test_cache_payload_does_not_contain_api_key():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=vt_json())

    cache = FakeCache()
    run_plugin(handler, cache=cache)
    assert "test-key" not in json.dumps(cache.data)


def test_malformed_200_reports_are_incomplete_and_not_cached():
    good_stats = {
        "malicious": 0,
        "suspicious": 0,
        "undetected": 10,
        "harmless": 60,
        "timeout": 0,
        "confirmed-timeout": 0,
        "failure": 0,
        "type-unsupported": 2,
    }
    malformed = [
        {"data": {"id": DEFAULT_SHA, "type": "file", "attributes": {}}},
        {
            "data": {
                "id": DEFAULT_SHA,
                "type": "file",
                "attributes": {"last_analysis_stats": {"malicious": 0}},
            }
        },
        {
            "data": {
                "id": DEFAULT_SHA,
                "type": "file",
                "attributes": {
                    "last_analysis_stats": {**good_stats, "malicious": "zero"}
                },
            }
        },
        {
            "data": {
                "id": "not-the-requested-hash",
                "type": "file",
                "attributes": {"last_analysis_stats": good_stats},
            }
        },
        {
            "data": {
                "id": DEFAULT_SHA,
                "type": "folder",
                "attributes": {"last_analysis_stats": good_stats},
            }
        },
        {"data": {"id": DEFAULT_SHA, "type": "file"}},
        {"data": []},
        {"unexpected": True},
    ]
    for payload in malformed:
        cache = FakeCache()
        findings, _ = run_plugin(
            lambda request, body=payload: httpx.Response(200, json=body), cache=cache
        )
        assert findings[0].status is CheckStatus.INCOMPLETE, payload
        assert findings[0].severity is Severity.LOW, payload
        assert DEFAULT_SHA not in cache.data, payload


@pytest.mark.parametrize("retry_after", ["nan", "inf", "-5", "1e300"])
def test_non_finite_or_negative_retry_after_is_reported_not_crashing(retry_after):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"retry-after": retry_after})

    cache = FakeCache()
    findings, _ = run_plugin(handler, cache=cache)
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert findings[0].severity is Severity.LOW
    assert "429" in findings[0].title
    assert "not_before" not in " ".join(cache.data)


def test_retry_after_is_enforced_on_next_request():
    clock = FakeClock()
    cache = FakeCache()
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "60"})
        requested_sha = str(request.url).rsplit("/", 1)[-1]
        return httpx.Response(200, json=vt_json(sha256=requested_sha))

    config = VirusTotalConfig(api_key="test-key", min_interval_seconds=0, timeout_seconds=5)
    first, _ = run_plugin(
        handler, artifact=make_artifact(b"one"), config=config, cache=cache, clock=clock
    )
    assert first[0].status is CheckStatus.INCOMPLETE
    assert "60" in first[0].evidence

    clock.advance(30)
    second, requests = run_plugin(
        handler, artifact=make_artifact(b"two"), config=config, cache=cache, clock=clock
    )
    assert len(calls) == 1
    assert requests == []
    assert "rate limit" in second[0].title.lower()

    clock.advance(31)
    third, _ = run_plugin(
        handler, artifact=make_artifact(b"three"), config=config, cache=cache, clock=clock
    )
    assert len(calls) == 2
    assert third[0].status is CheckStatus.COMPLETE


def test_backwards_clock_does_not_bypass_local_throttle():
    clock = FakeClock()
    cache = FakeCache()
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        requested_sha = str(request.url).rsplit("/", 1)[-1]
        return httpx.Response(200, json=vt_json(sha256=requested_sha))

    config = VirusTotalConfig(api_key="test-key", min_interval_seconds=15, timeout_seconds=5)
    first, _ = run_plugin(
        handler, artifact=make_artifact(b"one"), config=config, cache=cache, clock=clock
    )
    assert first[0].status is CheckStatus.COMPLETE

    clock.advance(-5)
    second, requests = run_plugin(
        handler, artifact=make_artifact(b"two"), config=config, cache=cache, clock=clock
    )
    assert len(calls) == 1
    assert requests == []
    assert second[0].status is CheckStatus.INCOMPLETE
    assert "local rate limit" in second[0].title.lower()
