"""Tests for repository provenance and OpenSSF Scorecard lookup plugins."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from helpers import make_artifact
from vet.core.config import ScorecardConfig
from vet.core.models import CheckStatus, RepoSubject, Severity
from vet.scanners.repo_provenance import RepoProvenancePlugin
from vet.scanners.scorecard import ScorecardPlugin

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
COMMIT = "a" * 40
BASE = "https://api.securityscorecards.dev"


def repo_subject(**overrides) -> RepoSubject:
    defaults = {
        "host": "github.com",
        "owner": "acme",
        "name": "widget",
        "url": "https://github.com/acme/widget",
        "commit_sha": COMMIT,
        "default_branch": "main",
        "created_at": "2020-01-01T00:00:00Z",
        "pushed_at": "2026-12-01T00:00:00Z",
        "archived": False,
        "license": "MIT",
        "maintainers": ("alice", "bob"),
        "metadata_complete": True,
        "missing_metadata": (),
    }
    defaults.update(overrides)
    return RepoSubject(**defaults)


def repo_artifact(**overrides):
    artifact = make_artifact()
    return replace(artifact, repository=repo_subject(**overrides), subject_kind="repo")


# ------------------------------------------------------------ repo_provenance
def test_repo_provenance_not_applicable_without_repository():
    finding = RepoProvenancePlugin().run(make_artifact())[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert finding.title == "Repository provenance not applicable"
    assert finding.details == {"applicable": False}


def test_complete_historical_repository_reports_age_and_maintainers():
    findings = RepoProvenancePlugin().run(repo_artifact())
    titles = [finding.title for finding in findings]
    assert titles[0].startswith("Repository age: ")
    assert titles[1] == "Repository maintainers: 2"
    assert all(finding.status is CheckStatus.COMPLETE for finding in findings)
    assert all(finding.severity is Severity.INFO for finding in findings)
    age = findings[0]
    assert age.details["full_name"] == "acme/widget"
    assert age.details["commit_sha"] == COMMIT
    assert age.details["metadata_complete"] is True
    assert age.details["age_days"] >= 30
    assert "alice, bob" in findings[1].evidence


def test_very_new_repository_is_medium_review_evidence():
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    finding = RepoProvenancePlugin().run(
        repo_artifact(created_at=now, maintainers=())
    )[0]
    assert finding.title == "Repository is very new"
    assert finding.severity is Severity.MEDIUM
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["age_days"] == 0


def test_archived_repository_is_medium_finding():
    findings = RepoProvenancePlugin().run(repo_artifact(archived=True))
    archived = [finding for finding in findings if finding.title == "Repository is archived"]
    assert len(archived) == 1
    assert archived[0].severity is Severity.MEDIUM
    assert archived[0].status is CheckStatus.COMPLETE
    assert "archived" in archived[0].evidence
    assert archived[0].details["archived"] is True


def test_missing_metadata_is_incomplete_never_clean():
    findings = RepoProvenancePlugin().run(
        repo_artifact(
            metadata_complete=False,
            missing_metadata=("created_at", "maintainers"),
            created_at="",
            maintainers=(),
        )
    )
    incomplete = [finding for finding in findings if finding.status is CheckStatus.INCOMPLETE]
    assert len(incomplete) == 1
    assert incomplete[0].severity is Severity.LOW
    assert incomplete[0].title == "Repository metadata is incomplete"
    assert "created_at, maintainers" in incomplete[0].evidence
    assert "never treated as clean" in incomplete[0].evidence
    assert incomplete[0].details["missing"] == ["created_at", "maintainers"]


def test_incomplete_flag_without_missing_names_still_incomplete():
    finding = RepoProvenancePlugin().run(
        repo_artifact(metadata_complete=False, missing_metadata=())
    )[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "hosting API metadata unavailable" in finding.evidence


def test_missing_commit_sha_is_incomplete():
    findings = RepoProvenancePlugin().run(
        repo_artifact(commit_sha="", metadata_complete=False, missing_metadata=("commit_sha",))
    )
    commit = [f for f in findings if f.title == "Repository commit SHA could not be resolved"]
    assert len(commit) == 1
    assert commit[0].status is CheckStatus.INCOMPLETE
    assert commit[0].severity is Severity.LOW


def test_unparseable_created_at_is_incomplete():
    finding = RepoProvenancePlugin().run(repo_artifact(created_at="last tuesday"))[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.title == "Repository creation date could not be parsed"
    assert "last tuesday" in finding.evidence


def test_no_maintainers_with_complete_metadata_is_info():
    findings = RepoProvenancePlugin().run(repo_artifact(maintainers=()))
    titles = [finding.title for finding in findings]
    assert "No repository maintainers listed" in titles
    assert "No maintainer identity could be confirmed" in findings[1].evidence


def test_missing_maintainers_is_not_reported_as_no_maintainers():
    findings = RepoProvenancePlugin().run(
        repo_artifact(
            maintainers=(),
            metadata_complete=False,
            missing_metadata=("maintainers",),
        )
    )
    titles = [finding.title for finding in findings]
    assert "No repository maintainers listed" not in titles
    assert "Repository metadata is incomplete" in titles


# ---------------------------------------------------------------- scorecard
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


def make_plugin(handler, *, config=None, cache=None, clock=None):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    client = httpx.Client(transport=httpx.MockTransport(recording), follow_redirects=False)
    plugin = ScorecardPlugin(
        config or ScorecardConfig(min_interval_seconds=0.0),
        cache,
        http_client=client,
        now_fn=clock or (lambda: NOW),
    )
    return plugin, calls


def score_body(score: float = 8.5, **overrides):
    body = {
        "repo": {"name": "github.com/acme/widget"},
        "score": score,
        "date": "2026-12-01",
        "scorecard": {
            "version": "v5.0.0",
            "commit": "abc123",
            "checks": [
                {"name": "Maintained", "score": 10, "reason": "active"},
                {"name": "Branch-Protection", "score": 5, "reason": "partial"},
            ],
        },
    }
    body.update(overrides)
    return body


def test_scorecard_not_applicable_without_repository():
    finding = ScorecardPlugin(ScorecardConfig()).run(make_artifact())[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert finding.title == "OpenSSF Scorecard not applicable"
    assert finding.details == {"applicable": False}


def test_scorecard_disabled_is_incomplete_and_makes_no_request():
    plugin, calls = make_plugin(
        lambda request: pytest.fail("no request expected"),
        config=ScorecardConfig(enabled=False),
    )
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert "lookup disabled" in finding.title
    assert calls == []


def test_scorecard_missing_identity_is_incomplete():
    plugin, calls = make_plugin(lambda request: pytest.fail("no request expected"))
    finding = plugin.run(repo_artifact(owner="", name=""))[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "no owner/name identity" in finding.evidence
    assert calls == []


def test_scorecard_high_score_is_info_complete_and_identity_only():
    plugin, calls = make_plugin(lambda request: httpx.Response(200, json=score_body(8.5)))
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.INFO
    assert finding.title == "OpenSSF Scorecard score: 8.5/10"
    assert "OpenSSF Scorecard score 8.5/10 for github.com/acme/widget" in finding.evidence
    assert "Evaluated 2026-12-01" in finding.evidence
    assert "Checks: Maintained=10, Branch-Protection=5" in finding.evidence
    assert finding.details["score"] == 8.5
    assert finding.details["checks"][0]["name"] == "Maintained"
    assert finding.details["cached"] is False
    assert len(calls) == 1
    request = calls[0]
    assert str(request.url) == f"{BASE}/projects/github.com/acme/widget"
    # Only host/owner/name are sent, never archive bytes or paths.
    assert "a" * 40 not in str(request.url)


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (10.0, Severity.INFO),
        (7.0, Severity.INFO),
        (6.9, Severity.LOW),
        (4.0, Severity.LOW),
        (3.9, Severity.MEDIUM),
        (0.0, Severity.MEDIUM),
    ],
)
def test_scorecard_score_to_severity_mapping(score, expected):
    plugin, _ = make_plugin(lambda request: httpx.Response(200, json=score_body(score)))
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is expected


def test_scorecard_nested_scorecard_object_and_matching_repo_dot_git():
    body = {
        "repo": {"name": "gitlab.com/acme/widget.git"},
        "scorecard": {"score": 6.0, "version": "v5", "checks": []},
    }
    plugin, _ = make_plugin(lambda request: httpx.Response(200, json=body))
    finding = plugin.run(repo_artifact(host="gitlab.com"))[0]
    assert finding.status is CheckStatus.COMPLETE
    assert finding.severity is Severity.LOW
    assert finding.details["score"] == 6.0


def test_scorecard_success_is_cached_per_commit():
    cache = FakeCache()
    clock = FakeClock()
    plugin, calls = make_plugin(
        lambda request: httpx.Response(200, json=score_body(8.5)), cache=cache, clock=clock
    )
    first = plugin.run(repo_artifact())[0]
    second = plugin.run(repo_artifact())[0]
    assert first.details["cached"] is False
    assert second.details["cached"] is True
    assert "Cached result." in second.evidence
    assert len(calls) == 1
    result_keys = [key for key in cache.data if ":result:" in key]
    assert len(result_keys) == 1
    assert "github.com/acme/widget@" + COMMIT in result_keys[0]
    assert cache.ttls[result_keys[0]] == ScorecardConfig().cache_ttl_seconds

    # A different commit is a different cache entry.
    plugin.run(repo_artifact(commit_sha="b" * 40))
    assert len(calls) == 2


@pytest.mark.parametrize(
    "body",
    [
        {"repo": {"name": "github.com/acme/widget"}},
        {"score": "8.0"},
        {"score": True},
        {"score": 10.5},
        {"score": -1},
        {"score": None, "scorecard": "not a dict"},
    ],
)
def test_scorecard_incomplete_or_malformed_score_is_incomplete(body):
    plugin, _ = make_plugin(lambda request: httpx.Response(200, json=body))
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW


def test_scorecard_nan_score_is_rejected():
    plugin, _ = make_plugin(
        lambda request: httpx.Response(200, content=b'{"repo": {"name": "github.com/acme/widget"}, "score": NaN}')
    )
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW


@pytest.mark.parametrize(
    ("response", "title"),
    [
        (httpx.Response(200, content=b"not json"), "unexpected response"),
        (httpx.Response(200, json=["list"]), "unexpected response"),
        (
            httpx.Response(200, json=score_body(repo={"name": "github.com/other/repo"})),
            "mismatched report",
        ),
    ],
)
def test_scorecard_malformed_or_mismatched_payload_is_incomplete_and_not_cached(response, title):
    cache = FakeCache()
    plugin, calls = make_plugin(lambda request: response, cache=cache)
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert title in finding.title
    assert not any(":result:" in key for key in cache.data)
    plugin.run(repo_artifact())
    assert len(calls) == 2


def test_scorecard_checks_are_bounded_and_invalid_entries_skipped():
    checks = [
        {"name": f"check-{index}", "score": 10, "reason": "ok"} for index in range(40)
    ] + [{"name": "", "score": 5}, {"name": "bad", "score": True}, "not a dict"]
    body = score_body(9.0, scorecard={"checks": checks})
    plugin, _ = make_plugin(lambda request: httpx.Response(200, json=body))
    finding = plugin.run(repo_artifact())[0]
    assert len(finding.details["checks"]) == 30
    assert all(item["name"].startswith("check-") for item in finding.details["checks"])


def test_scorecard_404_is_incomplete_and_not_cached():
    cache = FakeCache()
    plugin, calls = make_plugin(lambda request: httpx.Response(404, text="missing"), cache=cache)
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert "no result for this repository" in finding.title
    assert "HTTP 404" in finding.evidence
    assert not any(":result:" in key for key in cache.data)
    plugin.run(repo_artifact())
    assert len(calls) == 2


@pytest.mark.parametrize("status", [429, 503])
def test_scorecard_rate_limit_blocks_next_lookup_until_deadline(status):
    cache = FakeCache()
    clock = FakeClock()
    responses = [
        httpx.Response(status, headers={"retry-after": "60"}),
        httpx.Response(200, json=score_body(8.0)),
    ]
    plugin, calls = make_plugin(lambda request: responses.pop(0), cache=cache, clock=clock)
    first = plugin.run(repo_artifact())[0]
    assert first.status is CheckStatus.INCOMPLETE
    assert f"rate limit (HTTP {status})" in first.title
    assert "Try again in about 60s." in first.evidence
    assert len(calls) == 1
    assert not any(":result:" in key for key in cache.data)

    blocked = plugin.run(repo_artifact())[0]
    assert blocked.status is CheckStatus.INCOMPLETE
    assert "asked vet to wait" in blocked.evidence
    assert len(calls) == 1

    clock.advance(seconds=61)
    allowed = plugin.run(repo_artifact())[0]
    assert allowed.status is CheckStatus.COMPLETE
    assert len(calls) == 2


def test_scorecard_rate_limit_without_retry_after_still_incomplete():
    plugin, _ = make_plugin(lambda request: httpx.Response(429))
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "did not provide a usable Retry-After" in finding.evidence


@pytest.mark.parametrize(
    ("response", "evidence"),
    [
        (httpx.Response(500), "error response"),
        (httpx.Response(401), "error response"),
        (httpx.Response(403), "error response"),
    ],
)
def test_scorecard_http_errors_are_incomplete_not_cached(response, evidence):
    cache = FakeCache()
    plugin, _ = make_plugin(lambda request: response, cache=cache)
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert f"HTTP {response.status_code}" in finding.title
    assert evidence in finding.evidence
    assert not any(":result:" in key for key in cache.data)


def test_scorecard_network_error_is_incomplete():
    def handler(request):
        raise httpx.ConnectError("offline")

    plugin, _ = make_plugin(handler)
    finding = plugin.run(repo_artifact())[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "OpenSSF Scorecard request failed"
    assert "ConnectError" in finding.evidence


def test_scorecard_local_min_interval_throttles():
    cache = FakeCache()
    clock = FakeClock()

    def handler(request):
        repo_name = str(request.url).split("/projects/", 1)[1]
        return httpx.Response(200, json=score_body(8.0, repo={"name": repo_name}))

    plugin, calls = make_plugin(
        handler,
        config=ScorecardConfig(min_interval_seconds=30.0),
        cache=cache,
        clock=clock,
    )
    assert plugin.run(repo_artifact())[0].status is CheckStatus.COMPLETE
    other = plugin.run(repo_artifact(owner="acme", name="other", commit_sha="c" * 40))[0]
    assert other.status is CheckStatus.INCOMPLETE
    assert "skipped by local rate limit" in other.title
    assert "keeping 30s between Scorecard requests" in other.evidence
    assert len(calls) == 1
    clock.advance(seconds=31)
    assert plugin.run(repo_artifact(owner="acme", name="other", commit_sha="c" * 40))[0].status is CheckStatus.COMPLETE
    assert len(calls) == 2
