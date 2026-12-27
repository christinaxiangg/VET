"""Tests for the OSV.dev dependency vulnerability plugin."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from helpers import make_artifact
from vet.core.config import OsvConfig
from vet.core.models import CheckStatus, Severity
from vet.scanners.osv import OsvPlugin

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
BASE = "https://api.osv.dev"


class FakeCache:
    def __init__(self) -> None:
        self.data: dict[str, dict] = {}
        self.ttls: dict[str, int] = {}

    def get(self, key):
        return self.data.get(key)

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


def lockfile_artifact(tmp_path, name: str = "requirements.txt", text: str = "requests==2.32.3\n"):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return make_artifact(path.read_bytes(), name=name, path=str(path))


def make_plugin(handler, *, config=None, cache=None, clock=None):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    client = httpx.Client(transport=httpx.MockTransport(recording), follow_redirects=False)
    plugin = OsvPlugin(
        config or OsvConfig(min_interval_seconds=0.0),
        cache,
        http_client=client,
        now_fn=clock or (lambda: NOW),
    )
    return plugin, calls


def batch_ok(*results):
    return httpx.Response(200, json={"results": list(results) or [{}]})


def detail_body(vuln_id: str = "OSV-2026-1", **overrides):
    body = {
        "id": vuln_id,
        "summary": "Remote code execution in requests",
        "details": "A long description of the flaw.",
        "aliases": ["CVE-2026-0001"],
        "database_specific": {"severity": "HIGH"},
    }
    body.update(overrides)
    return body


def test_non_lockfile_is_complete_neutral_not_applicable(tmp_path):
    plugin, calls = make_plugin(lambda request: pytest.fail("no request expected"))
    artifact = make_artifact(b"plain text", name="notes.txt")
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert "not applicable" in finding.title
    assert finding.details == {"applicable": False, "lockfile_kind": None}
    assert calls == []


def test_disabled_lookup_is_incomplete_and_makes_no_request(tmp_path):
    artifact = lockfile_artifact(tmp_path)
    plugin, calls = make_plugin(
        lambda request: pytest.fail("no request expected"),
        config=OsvConfig(enabled=False, min_interval_seconds=0.0),
    )
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.title == "OSV lookup disabled"
    assert finding.details["dependencies"] == 1
    assert calls == []


def test_oversized_lockfile_is_incomplete_before_reading(tmp_path):
    artifact = lockfile_artifact(tmp_path, text="requests==2.32.3\n" * 20)
    config = OsvConfig(max_lockfile_bytes=32, min_interval_seconds=0.0)
    plugin, calls = make_plugin(lambda request: pytest.fail("no request"), config=config)
    artifact = make_artifact(b"x" * 64, name="requirements.txt", path=artifact.path)
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "too large" in finding.title
    assert "max_lockfile_bytes=32" in finding.evidence
    assert calls == []


def test_unreadable_lockfile_is_incomplete(tmp_path):
    artifact = make_artifact(b"requests==2.32.3\n", name="requirements.txt", path=str(tmp_path / "gone.txt"))
    plugin, calls = make_plugin(lambda request: pytest.fail("no request"))
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "could not be read" in finding.title
    assert calls == []


def test_non_utf8_lockfile_is_incomplete(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_bytes(b"\xff\xfe\x00")
    artifact = make_artifact(path.read_bytes(), name=path.name, path=str(path))
    plugin, calls = make_plugin(lambda request: pytest.fail("no request"))
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "not valid UTF-8" in finding.title
    assert calls == []


def test_malformed_lockfile_is_incomplete_not_clean(tmp_path):
    artifact = lockfile_artifact(tmp_path, name="poetry.lock", text="[[package]\n")
    plugin, calls = make_plugin(lambda request: pytest.fail("no request"))
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert "could not be parsed" in finding.title
    assert finding.details["lockfile_kind"] == "poetry"
    assert calls == []


def test_lockfile_without_pinned_dependencies_is_complete_neutral(tmp_path):
    artifact = lockfile_artifact(tmp_path, text="# only comments\nrequests>=2\n")
    plugin, calls = make_plugin(lambda request: pytest.fail("no request"))
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert "no exact dependencies" in finding.title
    assert finding.details["dependencies"] == 0
    assert calls == []


def test_clean_batch_is_complete_and_payload_only_contains_name_and_version(tmp_path):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path, text="requests==2.32.3\nUrllib3==2.2.1\n")
    plugin, calls = make_plugin(
        lambda request: httpx.Response(200, json={"results": [{}, {"vulns": []}]}),
        cache=cache,
    )
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert "no known vulnerabilities (2 dependencies)" in finding.title
    assert finding.details["dependencies"] == 2
    assert finding.details["vulnerabilities"] == 0
    assert finding.details["cached"] is False

    assert len(calls) == 1
    request = calls[0]
    assert request.method == "POST"
    assert str(request.url) == f"{BASE}/v1/querybatch"
    body = json.loads(request.content)
    assert body == {
        "queries": [
            {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.32.3"},
            {"package": {"name": "urllib3", "ecosystem": "PyPI"}, "version": "2.2.1"},
        ]
    }
    # Only package identity leaves the machine; no file bytes or paths.
    assert str(tmp_path) not in request.content.decode("utf-8")

    second = plugin.run(artifact)[0]
    assert second.status is CheckStatus.COMPLETE
    assert second.details["cached"] is True
    assert len(calls) == 1
    batch_keys = [key for key in cache.data if ":result:batch:" in key]
    assert len(batch_keys) == 1
    assert cache.ttls[batch_keys[0]] == OsvConfig().cache_ttl_seconds


def test_vulnerability_detail_maps_severity_and_is_cached(tmp_path):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-2026-1", "modified": "2026-12-01T00:00:00Z"}]})
        assert str(request.url) == f"{BASE}/v1/vulns/OSV-2026-1"
        return httpx.Response(200, json=detail_body())

    plugin, calls = make_plugin(handler, cache=cache)
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.HIGH
    assert "OSV-2026-1 affects requests 2.32.3 (high severity)" in finding.title
    assert "Remote code execution in requests" in finding.evidence
    assert "CVE-2026-0001" in finding.evidence
    assert finding.details["advisory"] == "OSV-2026-1"
    assert finding.details["advisory_url"] == "https://osv.dev/vulnerability/OSV-2026-1"
    assert finding.details["severity_label"] == "high"
    assert finding.details["dependency"]["name"] == "requests"
    assert finding.details["detail_available"] is True
    assert finding.details["cached"] is False
    assert [request.method for request in calls] == ["POST", "GET"]

    second = plugin.run(artifact)[0]
    assert second.status is CheckStatus.COMPLETE
    assert "(cached advisory)" in second.title
    assert second.details["cached"] is True
    assert len(calls) == 2
    assert any(":result:vuln:OSV-2026-1:2026-12-01T00:00:00Z" in key for key in cache.data)


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("critical", Severity.CRITICAL),
        ("high", Severity.HIGH),
        ("moderate", Severity.MEDIUM),
        ("medium", Severity.MEDIUM),
        ("low", Severity.LOW),
        ("something-unknown", Severity.MEDIUM),
    ],
)
def test_severity_mapping_from_database_specific(tmp_path, severity, expected):
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1", "modified": "m"}]})
        return httpx.Response(
            200, json={"id": "OSV-1", "database_specific": {"severity": severity}}
        )

    finding = make_plugin(handler)[0].run(artifact)[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is expected


def test_severity_from_affected_ecosystem_specific():
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        path = tmp / "yarn.lock"
        path.write_text('lodash@^4.17.20:\n  version "4.17.20"\n', encoding="utf-8")
        artifact = make_artifact(path.read_bytes(), name=path.name, path=str(path))

        def handler(request):
            if request.method == "POST":
                return batch_ok({"vulns": [{"id": "GHSA-1"}]})
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-1",
                    "affected": [{"ecosystem_specific": {"severity": "CRITICAL"}}],
                },
            )

        finding = make_plugin(handler)[0].run(artifact)[0]
    assert finding.severity is Severity.CRITICAL
    assert "critical severity" in finding.title


def test_missing_severity_defaults_to_medium_review(tmp_path):
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1"}]})
        return httpx.Response(200, json={"id": "OSV-1"})

    finding = make_plugin(handler)[0].run(artifact)[0]
    assert finding.severity is Severity.MEDIUM
    assert finding.status is CheckStatus.COMPLETE
    assert "unknown (weak REVIEW default)" in finding.title
    assert finding.details["severity_label"] == "unknown (weak REVIEW default)"


def test_detail_unavailable_is_still_reported_as_incomplete_medium(tmp_path):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1", "modified": "m1"}]})
        return httpx.Response(404, text="missing")

    plugin, calls = make_plugin(handler, cache=cache)
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.MEDIUM
    assert "severity details unavailable" in finding.title
    assert "HTTP 404" in finding.evidence
    assert finding.details["detail_available"] is False
    assert finding.details["advisory"] == "OSV-1"
    assert not any(":result:vuln:" in key for key in cache.data)
    # Batch details were valid and cached; only the vulnerability detail is retried.
    assert any(":result:batch:" in key for key in cache.data)
    plugin.run(artifact)
    assert len(calls) == 3  # POST (cached), GET retried, no extra POST


@pytest.mark.parametrize(
    ("detail_response", "error_text"),
    [
        (httpx.Response(200, content=b"not json"), "malformed JSON"),
        (httpx.Response(200, json={"id": "OTHER"}), "unexpected detail payload"),
        (httpx.Response(500, text="boom"), "HTTP 500"),
        (httpx.Response(403, text="no"), "HTTP 403"),
    ],
)
def test_detail_malformed_or_error_is_incomplete_and_not_cached(tmp_path, detail_response, error_text):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1", "modified": "m1"}]})
        return detail_response

    finding = make_plugin(handler, cache=cache)[0].run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert error_text in finding.evidence
    assert not any(":result:vuln:" in key for key in cache.data)


def test_detail_network_error_is_incomplete(tmp_path):
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1"}]})
        raise httpx.ConnectError("offline")

    finding = make_plugin(handler)[0].run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "network error (ConnectError)" in finding.evidence


def test_detail_rate_limit_records_backoff(tmp_path):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        if request.method == "POST":
            return batch_ok({"vulns": [{"id": "OSV-1", "modified": "m1"}]})
        return httpx.Response(429, headers={"retry-after": "90"})

    finding = make_plugin(handler, cache=cache)[0].run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "rate limited (HTTP 429)" in finding.evidence
    assert any(":_meta:not_before" in key for key in cache.data)


def test_batch_rate_limit_is_incomplete_and_blocks_next_lookup(tmp_path):
    cache = FakeCache()
    clock = FakeClock()
    artifact = lockfile_artifact(tmp_path)
    other = lockfile_artifact(tmp_path, name="requirements-dev.txt", text="flask==3.0.0\n")
    responses = [
        httpx.Response(429, headers={"retry-after": "120"}),
        httpx.Response(200, json={"results": [{}]}),
    ]
    plugin, calls = make_plugin(lambda request: responses.pop(0), cache=cache, clock=clock)

    first = plugin.run(artifact)[0]
    assert first.status is CheckStatus.INCOMPLETE
    assert first.severity is Severity.LOW
    assert "OSV rate limit exceeded (HTTP 429)" in first.title
    assert "120" in first.evidence
    assert len(calls) == 1
    assert not any(":result:batch:" in key for key in cache.data)

    blocked = plugin.run(other)[0]
    assert blocked.status is CheckStatus.INCOMPLETE
    assert "asked vet to wait" in blocked.evidence
    assert len(calls) == 1

    clock.advance(seconds=121)
    allowed = plugin.run(other)[0]
    assert allowed.status is CheckStatus.COMPLETE
    assert len(calls) == 2


@pytest.mark.parametrize(
    ("response", "title", "evidence"),
    [
        (httpx.Response(401), "rejected the request", "refused the batch lookup"),
        (httpx.Response(403), "rejected the request", "no result was obtained"),
        (httpx.Response(500), "server error (HTTP 500)", "temporarily unavailable"),
        (httpx.Response(503), "server error (HTTP 503)", "temporarily unavailable"),
        (httpx.Response(418), "returned HTTP 418", "Unexpected response status"),
    ],
)
def test_batch_http_failures_are_incomplete_and_not_cached(tmp_path, response, title, evidence):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)
    plugin, calls = make_plugin(lambda request: response, cache=cache)
    finding = plugin.run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert title in finding.title
    assert evidence in finding.evidence
    assert not any(":result:batch:" in key for key in cache.data)
    # Failures are not cached as results; the next call retries.
    plugin.run(artifact)
    assert len(calls) == 2


def test_batch_network_error_is_incomplete(tmp_path):
    artifact = lockfile_artifact(tmp_path)

    def handler(request):
        raise httpx.ReadTimeout("slow")

    finding = make_plugin(handler)[0].run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "OSV request failed"
    assert "ReadTimeout" in finding.evidence


@pytest.mark.parametrize(
    ("response", "title"),
    [
        (httpx.Response(200, content=b"not json"), "unexpected response"),
        (httpx.Response(200, json=["a"]), "unexpected batch response"),
        (httpx.Response(200, json={"results": []}), "unexpected batch response"),
        (httpx.Response(200, json={"results": [{}, {}]}), "unexpected batch response"),
        (httpx.Response(200, json={"results": ["nope"]}), "malformed batch result"),
        (httpx.Response(200, json={"results": [{"vulns": "nope"}]}), "malformed batch result"),
        (httpx.Response(200, json={"results": [{"vulns": ["nope"]}]}), "malformed vulnerability"),
        (httpx.Response(200, json={"results": [{"vulns": [{"modified": "no id"}]}]}), "malformed vulnerability"),
    ],
)
def test_batch_malformed_responses_are_incomplete_and_not_cached(tmp_path, response, title):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)
    finding = make_plugin(lambda request: response, cache=cache)[0].run(artifact)[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert title in finding.title
    assert not any(":result:batch:" in key for key in cache.data)


def test_local_min_interval_throttles_rapid_repeat_lookups(tmp_path):
    cache = FakeCache()
    clock = FakeClock()
    artifact = lockfile_artifact(tmp_path)
    other = lockfile_artifact(tmp_path, name="requirements-dev.txt", text="flask==3.0.0\n")
    plugin, calls = make_plugin(
        lambda request: httpx.Response(200, json={"results": [{}]}),
        config=OsvConfig(min_interval_seconds=30.0),
        cache=cache,
        clock=clock,
    )
    assert plugin.run(artifact)[0].status is CheckStatus.COMPLETE
    blocked = plugin.run(other)[0]
    assert blocked.status is CheckStatus.INCOMPLETE
    assert "skipped by local rate limit" in blocked.title
    assert "keeping 30s between OSV.dev requests" in blocked.evidence
    assert len(calls) == 1

    clock.advance(seconds=31)
    assert plugin.run(other)[0].status is CheckStatus.COMPLETE
    assert len(calls) == 2


def test_batch_cache_hit_survives_when_vuln_detail_cached(tmp_path):
    cache = FakeCache()
    artifact = lockfile_artifact(tmp_path)
    plugin, calls = make_plugin(
        lambda request: httpx.Response(200, json={"results": [{"vulns": [{"id": "OSV-1"}]}]}),
        cache=cache,
    )
    # The detail GET never returns the matching id, so each run reports incomplete
    # detail; only the batch call should be cached.
    assert plugin.run(artifact)[0].status is CheckStatus.INCOMPLETE
    assert plugin.run(artifact)[0].status is CheckStatus.INCOMPLETE
    posts = [request for request in calls if request.method == "POST"]
    assert len(posts) == 1
