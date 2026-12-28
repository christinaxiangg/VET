from __future__ import annotations

import json
import logging
import threading
from dataclasses import replace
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


class FakeMonotonic:
    """Deterministic monotonic clock whose ``sleep`` advances time."""

    def __init__(self, start: float = 0.0, on_sleep=None):
        self.now = start
        self.sleeps: list[float] = []
        self._on_sleep = on_sleep

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self._on_sleep is not None:
            self._on_sleep(seconds)


def run_plugin(
    handler,
    *,
    artifact=None,
    config=None,
    cache=None,
    clock=None,
    upload=False,
    cancel_event=None,
    monotonic=None,
):
    requests: list[httpx.Request] = []

    def recording_handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return handler(request)

    client = httpx.Client(
        transport=httpx.MockTransport(recording_handler), follow_redirects=False
    )
    mono = monotonic if monotonic is not None else FakeMonotonic()
    plugin = VirusTotalPlugin(
        config
        or VirusTotalConfig(api_key="test-key", min_interval_seconds=0, timeout_seconds=5),
        cache if cache is not None else FakeCache(),
        http_client=client,
        now_fn=clock or FakeClock(),
        upload=upload,
        sleep_fn=mono.sleep,
        monotonic_fn=mono,
    )
    plugin.bind_cancel_event(cancel_event)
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


def not_found_body(sha256: str = DEFAULT_SHA) -> dict:
    return {
        "error": {
            "code": "NotFoundError",
            "message": f'File "{sha256}" not found',
        }
    }


def test_no_record_is_incomplete_and_cached():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(404, json=not_found_body())

    cache = FakeCache()
    artifact = make_artifact()
    first, _ = run_plugin(handler, artifact=artifact, cache=cache)
    second, requests = run_plugin(handler, artifact=artifact, cache=cache)
    assert len(calls) == 1
    assert requests == []
    assert first[0].status is CheckStatus.INCOMPLETE
    assert "no virustotal record" in first[0].title.lower()
    assert "fresh lookup" in first[0].evidence
    assert "HTTP 404 NotFoundError at 2026-12-19T21:00:00Z" in first[0].evidence
    assert artifact.sha256 in first[0].evidence
    assert "same SHA-256" in first[0].evidence
    assert "--refresh-lookups" in first[0].evidence
    assert first[0].details["cached"] is False
    assert first[0].details["http_status"] == 404
    assert first[0].details["provider_error_code"] == "NotFoundError"
    assert first[0].details["queried_sha256"] == artifact.sha256
    assert first[0].details["queried_at"] == "2026-12-19T21:00:00Z"
    assert second[0].details["cached"] is True
    assert second[0].details["queried_at"] == "2026-12-19T21:00:00Z"
    assert "cached VirusTotal HTTP 404 NotFoundError" in second[0].evidence
    assert "Refresh cached lookups" in second[0].evidence


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(404, content=b"<html>proxy not found</html>"),
        httpx.Response(404, json={"error": {"code": "NotFoundError"}}),
        httpx.Response(404, json={"error": {"code": "OtherError", "message": DEFAULT_SHA}}),
        httpx.Response(
            404,
            json={
                "error": {
                    "code": "NotFoundError",
                    "message": 'File "not-the-queried-hash" not found',
                }
            },
        ),
        httpx.Response(404, json={"error": "NotFoundError"}),
    ],
)
def test_unconfirmed_404_is_not_cached_or_reported_as_no_record(response):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return response

    cache = FakeCache()
    artifact = make_artifact()
    first, _ = run_plugin(handler, artifact=artifact, cache=cache)
    second, _ = run_plugin(handler, artifact=artifact, cache=cache)
    assert len(calls) == 2
    assert not any(":result:" in key for key in cache.data)
    for findings in (first, second):
        finding = findings[0]
        assert finding.status is CheckStatus.INCOMPLETE
        assert finding.severity is Severity.LOW
        assert "unexpected 404" in finding.title.lower()
        assert finding.details["cached"] is False
        assert finding.details["http_status"] == 404
        assert "no virustotal record" not in finding.title.lower()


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


# ------------------------------------------------- opt-in upload after 404
GOOD_STATS = {
    "malicious": 0,
    "suspicious": 0,
    "undetected": 10,
    "harmless": 60,
    "timeout": 0,
    "confirmed-timeout": 0,
    "failure": 0,
    "type-unsupported": 2,
}

ANALYSIS_ID = "analysis-abc123"
BASE_URL = "https://www.virustotal.com/api/v3"


def upload_config(**overrides) -> VirusTotalConfig:
    settings = {
        "api_key": "test-key",
        "min_interval_seconds": 0,
        "timeout_seconds": 5,
        "upload_poll_interval_seconds": 1.0,
        "upload_poll_timeout_seconds": 60.0,
    }
    settings.update(overrides)
    return VirusTotalConfig(**settings)


def local_artifact(tmp_path, data: bytes = b"hello vet\n", *, name: str = "sample.txt"):
    path = tmp_path / name
    path.write_bytes(data)
    return make_artifact(data, name=name, path=str(path))


def analysis_body(
    analysis_id: str = ANALYSIS_ID,
    status: str = "in-progress",
    *,
    stats=None,
    results=None,
) -> dict:
    attributes: dict = {"status": status}
    if stats is not None:
        attributes["stats"] = stats
    if results is not None:
        attributes["results"] = results
    return {
        "data": {
            "type": "analysis",
            "id": analysis_id,
            "attributes": attributes,
        }
    }


def accepted_body(analysis_id: str = ANALYSIS_ID) -> dict:
    return {"data": {"type": "analysis", "id": analysis_id}}


def completed_analysis(analysis_id: str = ANALYSIS_ID) -> httpx.Response:
    return httpx.Response(
        200,
        json=analysis_body(
            analysis_id, "completed", stats=GOOD_STATS, results={}
        ),
    )


def fail_handler(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"unexpected HTTP request: {request.method} {request.url}")


def no_result_cached(cache: FakeCache) -> bool:
    return not any(":result:" in key for key in cache.data)


def test_default_lookup_after_confirmed_404_never_uploads(tmp_path):
    artifact = local_artifact(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json=not_found_body(artifact.sha256))

    cache = FakeCache()
    findings, requests = run_plugin(handler, artifact=artifact, cache=cache)
    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert requests[0].content == b""
    assert str(requests[0].url) == f"{BASE_URL}/files/{artifact.sha256}"
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "No VirusTotal record" in finding.title
    assert "uploaded_by_vet" not in finding.details
    cached_payload = next(
        payload for key, payload in cache.data.items() if ":result:" in key
    )
    assert cached_payload["found"] is False
    assert "uploaded_by_vet" not in cached_payload


def test_optin_upload_records_provenance_evidence_and_cache(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    sha = artifact.sha256
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json=accepted_body()),
            httpx.Response(200, json=analysis_body(status="queued")),
            httpx.Response(200, json=analysis_body(status="in-progress")),
            completed_analysis(),
            httpx.Response(200, json=vt_json(sha256=sha)),
        ]
    )
    mono = FakeMonotonic()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
        monotonic=mono,
    )

    assert [(request.method, str(request.url)) for request in requests] == [
        ("GET", f"{BASE_URL}/files/{sha}"),
        ("POST", f"{BASE_URL}/files"),
        ("GET", f"{BASE_URL}/analyses/{ANALYSIS_ID}"),
        ("GET", f"{BASE_URL}/analyses/{ANALYSIS_ID}"),
        ("GET", f"{BASE_URL}/analyses/{ANALYSIS_ID}"),
        ("GET", f"{BASE_URL}/files/{sha}"),
    ]
    assert requests[0].headers["x-apikey"] == "test-key"
    assert requests[0].content == b""
    upload_request = requests[1]
    assert upload_request.headers["x-apikey"] == "test-key"
    assert upload_request.headers["content-type"].startswith("multipart/form-data; boundary=")
    assert b'name="file"' in upload_request.content
    assert b'filename="sample.txt"' in upload_request.content
    assert b"hello vet\n" in upload_request.content
    assert mono.sleeps == [1.0, 1.0]

    finding = findings[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert "no detections" in finding.title.lower()
    assert (
        "VET uploaded this file to VirusTotal at the user's explicit request "
        f"(analysis {ANALYSIS_ID})"
    ) in finding.evidence
    assert "because VirusTotal had no record of this SHA-256" in finding.evidence
    assert finding.details["uploaded_by_vet"] is True
    assert finding.details["analysis_id"] == ANALYSIS_ID
    assert finding.details["analysis_attempts"] == 3
    assert finding.details["uploaded_at"] == "2026-12-19T21:00:00Z"
    assert finding.details["upload_endpoint"] == "files"
    assert finding.details["queried_sha256"] == sha
    assert finding.details["lookup_http_status"] == 404
    assert finding.details["lookup_error_code"] == "NotFoundError"
    assert finding.details["cached"] is False
    assert finding.details["found"] is True
    assert "test-key" not in json.dumps(finding.to_dict())

    result_keys = [key for key in cache.data if ":result:" in key]
    assert len(result_keys) == 1
    cached_payload = cache.data[result_keys[0]]
    assert cached_payload["found"] is True
    assert cached_payload["uploaded_by_vet"] is True
    assert cached_payload["analysis_id"] == ANALYSIS_ID
    assert cached_payload["analysis_attempts"] == 3
    assert cached_payload["queried_sha256"] == sha
    assert "test-key" not in json.dumps(cache.data)

    # A later scan reuses the cached found report, even though a new upload
    # opt-in is set, and still explains where the cached report came from.
    reuse, no_requests = run_plugin(
        fail_handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    assert no_requests == []
    reused = reuse[0]
    assert reused.status is CheckStatus.COMPLETE
    assert reused.details["cached"] is True
    assert reused.details["uploaded_by_vet"] is True
    assert reused.details["analysis_id"] == ANALYSIS_ID
    assert "(cached result)" in reused.title
    assert (
        "cached report came from a VirusTotal upload that vet performed at the "
        f"user's explicit request (analysis {ANALYSIS_ID})"
    ) in reused.evidence

    plain_reuse, plain_requests = run_plugin(
        fail_handler, artifact=artifact, config=upload_config(), cache=cache
    )
    assert plain_requests == []
    assert plain_reuse[0].details["cached"] is True
    assert plain_reuse[0].details["uploaded_by_vet"] is True


def test_optin_upload_bypasses_cached_negative_result(tmp_path):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    cache = FakeCache()

    first, _ = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        cache=cache,
    )
    assert first[0].status is CheckStatus.INCOMPLETE
    assert "No VirusTotal record" in first[0].title

    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json=accepted_body()),
            completed_analysis(),
            httpx.Response(200, json=vt_json(sha256=sha)),
        ]
    )
    uploaded, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET", "GET"]
    assert str(requests[0].url) == f"{BASE_URL}/files/{sha}"
    assert uploaded[0].status is CheckStatus.COMPLETE
    assert uploaded[0].details["cached"] is False
    assert uploaded[0].details["uploaded_by_vet"] is True
    assert uploaded[0].details["analysis_id"] == ANALYSIS_ID
    assert uploaded[0].details["analysis_attempts"] == 1

    cached, no_requests = run_plugin(
        fail_handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    assert no_requests == []
    assert cached[0].status is CheckStatus.COMPLETE
    assert cached[0].details["cached"] is True
    assert cached[0].details["uploaded_by_vet"] is True


def test_cached_found_result_is_reused_and_marked_not_uploaded_by_vet():
    cache = FakeCache()
    first, _ = run_plugin(lambda request: httpx.Response(200, json=vt_json()), cache=cache)
    assert first[0].details["uploaded_by_vet"] is False
    assert "VET uploaded" not in first[0].evidence

    second, requests = run_plugin(
        fail_handler, cache=cache, upload=True, config=upload_config()
    )
    assert requests == []
    finding = second[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["cached"] is True
    assert finding.details["uploaded_by_vet"] is False
    assert "VET uploaded" not in finding.evidence
    assert "cached report came from" not in finding.evidence


def test_cached_negative_without_upload_still_reuses_the_negative_answer(tmp_path):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    cache = FakeCache()
    first, _ = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        cache=cache,
    )
    assert first[0].details["cached"] is False

    second, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        cache=cache,
    )
    assert requests == []
    assert second[0].details["cached"] is True
    assert "cached VirusTotal HTTP 404 NotFoundError" in second[0].evidence


def test_unconfirmed_404_never_uploads_even_when_opted_in(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, content=b"<html>proxy not found</html>"),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "unexpected 404" in finding.title.lower()
    assert "uploaded_by_vet" not in finding.details
    assert no_result_cached(cache)


def test_confidential_artifact_is_never_queried_or_uploaded_even_when_opted_in(tmp_path):
    artifact = replace(local_artifact(tmp_path), confidential=True)
    cache = FakeCache()
    findings, requests = run_plugin(
        fail_handler,
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert requests == []
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "External lookup skipped: virustotal" in finding.title
    assert finding.details["confidential"] is True
    assert finding.details["skipped"] is True
    assert finding.details["external_lookup"] is True
    # The cached-negative bypass must not run either.
    assert cache.data == {}


def test_optin_upload_cancelled_before_upload_sends_nothing(tmp_path):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    cancel = threading.Event()
    cancel.set()
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
        cancel_event=cancel,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "upload cancelled" in finding.title.lower()
    assert "Nothing was uploaded" in finding.evidence
    assert finding.details["uploaded_by_vet"] is False
    assert finding.details["cancelled"] is True
    assert no_result_cached(cache)


@pytest.mark.parametrize("status", [400, 401, 403, 429, 500, 503])
def test_lookup_failures_before_404_never_upload_even_when_opted_in(tmp_path, status):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(status),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert findings[0].details.get("uploaded_by_vet") is not True
    assert no_result_cached(cache)


def test_lookup_network_failure_never_uploads_even_when_opted_in(tmp_path):
    artifact = local_artifact(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out", request=request)

    cache = FakeCache()
    findings, requests = run_plugin(
        handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    assert len(requests) == 1
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "request failed" in findings[0].title.lower()
    assert no_result_cached(cache)


# ---------------------------------------------- local source verification
def test_upload_skips_missing_file_without_uploading(tmp_path):
    artifact = make_artifact(path=str(tmp_path / "missing.txt"))
    sha = artifact.sha256
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "file could not be read" in finding.title.lower()
    assert "Nothing was uploaded" in finding.evidence
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)


def test_upload_refuses_when_local_file_changed_after_scan(tmp_path):
    artifact = local_artifact(tmp_path, b"original bytes\n")
    sha = artifact.sha256
    (tmp_path / "sample.txt").write_bytes(b"tampered bytes\n")
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "local file changed" in finding.title.lower()
    assert "nothing was uploaded" in finding.evidence.lower()
    assert finding.details["uploaded_by_vet"] is False
    assert finding.details["reason"] == "local_hash_mismatch"
    assert finding.details["expected_sha256"] == sha
    assert finding.details["observed_sha256"] != sha
    assert no_result_cached(cache)


def test_upload_skips_empty_file(tmp_path):
    artifact = local_artifact(tmp_path, b"")
    sha = artifact.sha256
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "file is empty" in finding.title.lower()
    assert finding.details["size_bytes"] == 0
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)


def test_upload_skips_file_above_configured_limit(tmp_path):
    artifact = local_artifact(tmp_path, b"x" * 64)
    sha = artifact.sha256
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: httpx.Response(404, json=not_found_body(sha)),
        artifact=artifact,
        config=upload_config(upload_max_file_size_mb=0),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "file is too large" in finding.title.lower()
    assert finding.details["size_bytes"] == 64
    assert finding.details["max_upload_bytes"] == 0
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)


# --------------------------------------------------- upload URL + direct POST
def test_large_file_upload_uses_verified_upload_url(tmp_path, monkeypatch):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256
    upload_url = "https://www.virustotal.com/_ah/upload/token-123"
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json={"data": upload_url}),
            httpx.Response(200, json=accepted_body("big-analysis")),
            completed_analysis("big-analysis"),
            httpx.Response(200, json=vt_json(sha256=sha)),
        ]
    )
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [(request.method, str(request.url)) for request in requests] == [
        ("GET", f"{BASE_URL}/files/{sha}"),
        ("GET", f"{BASE_URL}/files/upload_url"),
        ("POST", upload_url),
        ("GET", f"{BASE_URL}/analyses/big-analysis"),
        ("GET", f"{BASE_URL}/files/{sha}"),
    ]
    assert b"larger than four bytes\n" in requests[2].content
    finding = findings[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["uploaded_by_vet"] is True
    assert finding.details["upload_endpoint"] == "files/upload_url"
    assert finding.details["analysis_id"] == "big-analysis"
    assert "token-123" not in json.dumps(finding.to_dict())
    assert "token-123" not in json.dumps(cache.data)
    assert "test-key" not in json.dumps(finding.to_dict())
    assert "test-key" not in json.dumps(cache.data)


@pytest.mark.parametrize(
    "upload_url",
    [
        "http://www.virustotal.com/_ah/upload/abc",
        "https://evil.example/_ah/upload/abc",
        "https://www.virustotal.com.evil.example/_ah/upload/abc",
        "https://user:pass@www.virustotal.com/_ah/upload/abc",
        "https://www.virustotal.com:8443/_ah/upload/abc",
        "not a url",
        "",
    ],
)
def test_untrusted_upload_url_is_rejected_without_uploading(
    tmp_path, monkeypatch, upload_url
):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json={"data": upload_url}),
        ]
    )
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "unexpected upload url" in finding.title.lower()
    assert "Nothing was uploaded" in finding.evidence
    assert finding.details["upload_endpoint"] == "files/upload_url"
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)


@pytest.mark.parametrize("body", [{"data": None}, {"data": 123}, {}, []])
def test_malformed_upload_url_response_is_incomplete_and_not_uploaded(
    tmp_path, monkeypatch, body
):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json=body),
        ]
    )
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "GET"]
    assert findings[0].status is CheckStatus.INCOMPLETE
    assert "unexpected upload url" in findings[0].title.lower()
    assert no_result_cached(cache)


@pytest.mark.parametrize("status", [401, 403, 429, 500, 503])
def test_upload_url_request_failures_never_post_and_are_not_cached(
    tmp_path, monkeypatch, status
):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256
    headers = {"retry-after": "30"} if status == 429 else {}
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(status, headers=headers),
        ]
    )
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.details["upload_endpoint"] == "files/upload_url"
    assert finding.details["upload_http_status"] == status
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)
    backoff_keys = [key for key in cache.data if key.endswith("_meta:not_before")]
    assert bool(backoff_keys) is (status == 429)


def test_upload_url_request_network_error_never_posts(tmp_path, monkeypatch):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            raise AssertionError("must not POST after upload URL failure")
        if str(request.url).endswith(f"/files/{sha}"):
            return httpx.Response(404, json=not_found_body(sha))
        raise httpx.ConnectError("upload url unreachable", request=request)

    cache = FakeCache()
    findings, requests = run_plugin(
        handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    assert [request.method for request in requests] == ["GET", "GET"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "upload failed" in finding.title.lower()
    assert "ConnectError" in finding.evidence
    assert "upload url unreachable" not in finding.evidence
    assert no_result_cached(cache)


@pytest.mark.parametrize(
    ("status", "headers", "expected_title", "expected_evidence"),
    [
        (400, {}, "returned http 400", "unexpected response status"),
        (401, {}, "rejected the api key", "api key"),
        (403, {}, "rejected the api key", "api key"),
        (429, {"retry-after": "30"}, "rate limit exceeded", "30"),
        (500, {}, "server error", "temporarily unavailable"),
        (503, {}, "server error", "temporarily unavailable"),
    ],
)
def test_upload_http_failures_are_incomplete_and_not_cached(
    tmp_path, status, headers, expected_title, expected_evidence
):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(status, headers=headers),
        ]
    )
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST"]
    assert len(cache.data) >= 1
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert expected_title in finding.title.lower()
    assert str(status) in finding.title
    assert expected_evidence in finding.evidence.lower()
    assert "not cached" in finding.evidence.lower()
    assert finding.details["uploaded_by_vet"] is False
    assert finding.details["upload_endpoint"] == "files"
    assert finding.details["upload_http_status"] == status
    assert no_result_cached(cache)
    backoff_keys = [key for key in cache.data if key.endswith("_meta:not_before")]
    assert bool(backoff_keys) is (status == 429)
    assert "test-key" not in json.dumps(finding.to_dict())


def test_upload_network_error_is_incomplete_and_not_cached(tmp_path):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    secret_detail = "raw-transport-detail-secret"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            raise httpx.ConnectError(secret_detail, request=request)
        return httpx.Response(404, json=not_found_body(sha))

    cache = FakeCache()
    findings, requests = run_plugin(
        handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    assert [request.method for request in requests] == ["GET", "POST"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "upload failed" in finding.title.lower()
    assert "ConnectError" in finding.evidence
    assert secret_detail not in finding.evidence
    assert secret_detail not in json.dumps(finding.to_dict())
    assert finding.details["uploaded_by_vet"] is False
    assert no_result_cached(cache)


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, json={"data": {"type": "file", "id": ANALYSIS_ID}}),
        httpx.Response(200, json={"data": {"type": "analysis"}}),
        httpx.Response(200, json={"data": {"type": "analysis", "id": ""}}),
        httpx.Response(200, json={"data": {"type": "analysis", "id": "has space"}}),
        httpx.Response(200, json={"data": {"type": "analysis", "id": "x" * 513}}),
        httpx.Response(200, json={"data": None}),
        httpx.Response(200, json={"unexpected": True}),
    ],
)
def test_invalid_upload_response_is_incomplete_and_not_cached(tmp_path, response):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    responses = iter([httpx.Response(404, json=not_found_body(sha)), response])
    cache = FakeCache()
    findings, requests = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST"]
    finding = findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "unexpected upload response" in finding.title.lower()
    assert "not cached" in finding.evidence.lower()
    assert finding.details["uploaded_by_vet"] is False
    assert finding.details["upload_endpoint"] == "files"
    assert no_result_cached(cache)


# ------------------------------------------------------ analysis polling
def upload_then_poll_handler(artifact, poll_results, *, final_report=None):
    """Return 404 -> accepted -> the given sequence of poll responses/exceptions.

    If the flow reaches the final ``GET /files/{sha256}``, ``final_report`` is
    returned (only used by poll tests that run all the way to completion).
    """
    sha = artifact.sha256
    polls = iter(poll_results)
    state = {"file_gets": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json=accepted_body())
        url = str(request.url)
        if "/analyses/" in url:
            item = next(polls)
            if isinstance(item, BaseException):
                raise item
            return item
        assert url == f"{BASE_URL}/files/{sha}", url
        state["file_gets"] += 1
        if state["file_gets"] == 1:
            return httpx.Response(404, json=not_found_body(sha))
        assert final_report is not None, "unexpected final report fetch"
        return httpx.Response(200, json=final_report)

    return handler


def assert_uploaded_incomplete(finding, *, cache: FakeCache, title_part: str):
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert title_part in finding.title.lower()
    assert finding.details["uploaded_by_vet"] is True
    assert finding.details["analysis_id"] == ANALYSIS_ID
    assert no_result_cached(cache)


def test_poll_timeout_is_incomplete_with_upload_evidence_and_not_cached(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    mono = FakeMonotonic()
    handler = upload_then_poll_handler(
        artifact,
        [
            httpx.Response(200, json=analysis_body(status="queued")),
            httpx.Response(200, json=analysis_body(status="in-progress")),
        ],
    )
    findings, requests = run_plugin(
        handler,
        artifact=artifact,
        config=upload_config(
            upload_poll_interval_seconds=10.0, upload_poll_timeout_seconds=5.0
        ),
        cache=cache,
        upload=True,
        monotonic=mono,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET", "GET"]
    assert mono.sleeps == [1.0] * 5
    finding = findings[0]
    assert_uploaded_incomplete(
        finding, cache=cache, title_part="did not complete in time"
    )
    assert finding.details["analysis_status"] == "in-progress"
    assert finding.details["poll_attempts"] == 2
    assert ANALYSIS_ID in finding.evidence


def test_poll_interval_is_respected_between_polls(tmp_path):
    artifact = local_artifact(tmp_path)
    mono = FakeMonotonic()
    handler = upload_then_poll_handler(
        artifact,
        [
            httpx.Response(200, json=analysis_body(status="queued")),
            httpx.Response(200, json=analysis_body(status="in-progress")),
            completed_analysis(),
        ],
        final_report=vt_json(sha256=artifact.sha256),
    )
    findings, _ = run_plugin(
        handler,
        artifact=artifact,
        config=upload_config(
            upload_poll_interval_seconds=2.5, upload_poll_timeout_seconds=60.0
        ),
        upload=True,
        monotonic=mono,
    )
    assert findings[0].status is CheckStatus.COMPLETE
    assert sum(mono.sleeps) == 5.0
    assert max(mono.sleeps) <= 1.0


def test_poll_cancellation_keeps_upload_evidence_and_does_not_cache(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    cancel = threading.Event()
    mono = FakeMonotonic(on_sleep=lambda _seconds: cancel.set())
    handler = upload_then_poll_handler(
        artifact,
        [httpx.Response(200, json=analysis_body(status="in-progress"))],
    )
    findings, requests = run_plugin(
        handler,
        artifact=artifact,
        config=upload_config(upload_poll_interval_seconds=100.0),
        cache=cache,
        upload=True,
        cancel_event=cancel,
        monotonic=mono,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET"]
    assert mono.sleeps == [1.0]
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part="cancelled")
    assert finding.details["cancelled"] is True
    assert finding.details["analysis_status"] == "in-progress"
    assert finding.details["poll_attempts"] == 1
    assert ANALYSIS_ID in finding.evidence
    assert "was not cached" in finding.evidence


def test_poll_cancellation_observed_before_first_poll(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    cancel = threading.Event()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            cancel.set()
            return httpx.Response(200, json=accepted_body())
        return httpx.Response(404, json=not_found_body(artifact.sha256))

    findings, requests = run_plugin(
        handler,
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
        cancel_event=cancel,
    )
    assert [request.method for request in requests] == ["GET", "POST"]
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part="cancelled")
    assert finding.details["poll_attempts"] == 0
    assert finding.details["analysis_status"] == "unknown"


@pytest.mark.parametrize(
    ("response", "expected_title", "expected_evidence"),
    [
        (httpx.Response(401), "rejected the api key", "api key"),
        (httpx.Response(403), "rejected the api key", "api key"),
        (httpx.Response(404), "returned http 404", "unexpected status while checking"),
        (httpx.Response(400), "returned http 400", "unexpected status while checking"),
        (httpx.Response(500), "server error", "temporarily unavailable while checking"),
        (httpx.Response(503), "server error", "temporarily unavailable while checking"),
    ],
)
def test_analysis_poll_http_failures_are_incomplete_and_not_cached(
    tmp_path, response, expected_title, expected_evidence
):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        upload_then_poll_handler(artifact, [response]),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET"]
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part=expected_title)
    assert expected_evidence in finding.evidence.lower()
    assert str(response.status_code) in finding.title
    assert "was uploaded" in finding.evidence.lower()
    assert finding.details["poll_http_status"] == response.status_code


def test_analysis_poll_rate_limit_records_backoff_and_is_not_cached(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, _ = run_plugin(
        upload_then_poll_handler(
            artifact, [httpx.Response(429, headers={"retry-after": "45"})]
        ),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part="rate limit exceeded")
    assert "45" in finding.evidence
    assert any(key.endswith("_meta:not_before") for key in cache.data)


def test_analysis_poll_network_error_is_incomplete_and_not_cached(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    hidden_detail = "poll-transport-secret"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json=accepted_body())
        if "/analyses/" in str(request.url):
            raise httpx.ReadTimeout(hidden_detail, request=request)
        return httpx.Response(404, json=not_found_body(artifact.sha256))

    findings, _ = run_plugin(
        handler, artifact=artifact, config=upload_config(), cache=cache, upload=True
    )
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part="analysis request failed")
    assert "ReadTimeout" in finding.evidence
    assert hidden_detail not in finding.evidence
    assert hidden_detail not in json.dumps(finding.to_dict())


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, json={"data": None}),
        httpx.Response(
            200,
            json={
                "data": {
                    "type": "file",
                    "id": ANALYSIS_ID,
                    "attributes": {"status": "in-progress"},
                }
            },
        ),
        httpx.Response(
            200,
            json={
                "data": {
                    "type": "analysis",
                    "id": "different-analysis",
                    "attributes": {"status": "in-progress"},
                }
            },
        ),
        httpx.Response(
            200, json={"data": {"type": "analysis", "id": ANALYSIS_ID}}
        ),
        httpx.Response(200, json={"unexpected": True}),
    ],
)
def test_malformed_analysis_response_is_incomplete_and_not_cached(tmp_path, response):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        upload_then_poll_handler(artifact, [response]),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET"]
    finding = findings[0]
    assert_uploaded_incomplete(
        finding, cache=cache, title_part="unexpected analysis response"
    )
    assert finding.details["poll_http_status"] == 200


@pytest.mark.parametrize(
    "attributes",
    [
        {"status": "completed"},
        {"status": "completed", "stats": GOOD_STATS},
        {"status": "completed", "results": {}},
        {"status": "completed", "stats": {"malicious": 0}, "results": {}},
        {
            "status": "completed",
            "stats": {**GOOD_STATS, "malicious": "zero"},
            "results": {},
        },
        {
            "status": "completed",
            "stats": {**GOOD_STATS, "malicious": True},
            "results": {},
        },
        {"status": "completed", "stats": GOOD_STATS, "results": []},
    ],
)
def test_completed_analysis_without_valid_stats_or_results_is_incomplete(
    tmp_path, attributes
):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    response = httpx.Response(
        200,
        json={"data": {"type": "analysis", "id": ANALYSIS_ID, "attributes": attributes}},
    )
    findings, requests = run_plugin(
        upload_then_poll_handler(artifact, [response]),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET"]
    finding = findings[0]
    assert_uploaded_incomplete(
        finding, cache=cache, title_part="incomplete analysis report"
    )
    assert finding.details["analysis_status"] == "completed"


@pytest.mark.parametrize("raw_status", ["weird", None, "", "completed-with-errors"])
def test_unexpected_analysis_status_is_incomplete_and_not_cached(tmp_path, raw_status):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    response = httpx.Response(
        200,
        json={
            "data": {
                "type": "analysis",
                "id": ANALYSIS_ID,
                "attributes": {"status": raw_status},
            }
        },
    )
    findings, _ = run_plugin(
        upload_then_poll_handler(artifact, [response]),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part="unexpected analysis status")
    assert finding.details["analysis_status"] == (
        raw_status if isinstance(raw_status, str) else "unknown"
    )


# ------------------------------------------------------ final report fetch
def completed_upload_handler(artifact, final_result):
    """Return 404 -> upload accepted -> analysis completed -> final_result.

    ``final_result`` is either an ``httpx.Response`` or an exception instance.
    """
    sha = artifact.sha256
    state = {"file_gets": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(200, json=accepted_body())
        url = str(request.url)
        if "/analyses/" in url:
            return completed_analysis()
        assert url == f"{BASE_URL}/files/{sha}", url
        state["file_gets"] += 1
        if state["file_gets"] == 1:
            return httpx.Response(404, json=not_found_body(sha))
        if isinstance(final_result, BaseException):
            raise final_result
        return final_result

    return handler


@pytest.mark.parametrize(
    ("response", "expected_title", "expected_evidence"),
    [
        (httpx.Response(401), "rejected the api key", "api key"),
        (httpx.Response(403), "rejected the api key", "api key"),
        (httpx.Response(404), "returned http 404", "unexpected status while fetching"),
        (httpx.Response(400), "returned http 400", "unexpected status while fetching"),
        (httpx.Response(500), "server error", "temporarily unavailable while fetching"),
        (httpx.Response(503), "server error", "temporarily unavailable while fetching"),
        (httpx.Response(429, headers={"retry-after": "20"}), "rate limit exceeded", "20"),
    ],
)
def test_final_report_http_failures_after_upload_are_incomplete_and_not_cached(
    tmp_path, response, expected_title, expected_evidence
):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        completed_upload_handler(artifact, response),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET", "GET"]
    finding = findings[0]
    assert_uploaded_incomplete(finding, cache=cache, title_part=expected_title)
    assert expected_evidence in finding.evidence.lower()
    assert str(response.status_code) in finding.title
    assert "was uploaded" in finding.evidence.lower()
    assert finding.details["report_http_status"] == response.status_code
    backoff_keys = [key for key in cache.data if key.endswith("_meta:not_before")]
    assert bool(backoff_keys) is (response.status_code == 429)


def test_final_report_network_error_after_upload_is_incomplete_and_not_cached(tmp_path):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, _ = run_plugin(
        completed_upload_handler(
            artifact, httpx.ConnectError("report unreachable")
        ),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    finding = findings[0]
    assert_uploaded_incomplete(
        finding, cache=cache, title_part="report request failed after upload"
    )
    assert "ConnectError" in finding.evidence
    assert finding.details["report_http_status"] is None


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"<html>not json</html>"),
        httpx.Response(200, json={"data": {"type": "file", "id": "other", "attributes": {}}}),
        httpx.Response(200, json={"data": {"type": "folder", "id": DEFAULT_SHA, "attributes": {}}}),
        httpx.Response(200, json={"data": {"type": "file", "id": DEFAULT_SHA, "attributes": {}}}),
        httpx.Response(200, json={"data": None}),
    ],
)
def test_invalid_final_report_after_upload_is_incomplete_and_not_cached(
    tmp_path, response
):
    artifact = local_artifact(tmp_path)
    cache = FakeCache()
    findings, requests = run_plugin(
        completed_upload_handler(artifact, response),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    assert [request.method for request in requests] == ["GET", "POST", "GET", "GET"]
    finding = findings[0]
    assert_uploaded_incomplete(
        finding, cache=cache, title_part="invalid final report after upload"
    )
    assert finding.details["report_http_status"] == 200


# ------------------------------------------------ provenance + secret hygiene
def test_upload_api_key_and_upload_url_never_leak_into_findings_cache_or_logs(
    tmp_path, monkeypatch, caplog
):
    monkeypatch.setattr("vet.scanners.virustotal._DIRECT_UPLOAD_MAX_BYTES", 4)
    artifact = local_artifact(tmp_path, b"larger than four bytes\n")
    sha = artifact.sha256
    secret_key = "super-secret-upload-key"
    upload_url = "https://www.virustotal.com/_ah/upload/capability-token-secret"
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json={"data": upload_url}),
            httpx.Response(200, json=accepted_body()),
            completed_analysis(),
            httpx.Response(200, json=vt_json(sha256=sha)),
        ]
    )
    cache = FakeCache()
    with caplog.at_level(logging.DEBUG, logger="vet"):
        findings, _ = run_plugin(
            lambda request: next(responses),
            artifact=artifact,
            config=upload_config(api_key=secret_key),
            cache=cache,
            upload=True,
        )
    assert findings[0].status is CheckStatus.COMPLETE
    blobs = [json.dumps(findings[0].to_dict()), json.dumps(cache.data), caplog.text]
    for blob in blobs:
        assert secret_key not in blob
        assert "capability-token-secret" not in blob


def test_upload_of_malicious_file_maps_to_critical_and_keeps_upload_evidence(tmp_path):
    artifact = local_artifact(tmp_path)
    sha = artifact.sha256
    responses = iter(
        [
            httpx.Response(404, json=not_found_body(sha)),
            httpx.Response(200, json=accepted_body()),
            completed_analysis(),
            httpx.Response(
                200,
                json=vt_json(
                    malicious=3,
                    sha256=sha,
                    results=malicious_results("EngineA", "EngineB", "EngineC"),
                ),
            ),
        ]
    )
    cache = FakeCache()
    findings, _ = run_plugin(
        lambda request: next(responses),
        artifact=artifact,
        config=upload_config(),
        cache=cache,
        upload=True,
    )
    finding = findings[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.CRITICAL
    assert "3 of" in finding.title
    assert "VET uploaded this file to VirusTotal" in finding.evidence
    assert finding.details["uploaded_by_vet"] is True
    cached_payload = next(
        payload for key, payload in cache.data.items() if ":result:" in key
    )
    assert cached_payload["uploaded_by_vet"] is True
    assert cached_payload["stats"]["malicious"] == 3
