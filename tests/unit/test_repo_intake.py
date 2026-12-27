"""Tests for GitHub repository intake: URL parsing, metadata, commit and tarball."""

from __future__ import annotations

import hashlib
import io
import logging
import tarfile
from pathlib import Path

import httpx
import pytest

from helpers import write_config
from vet.core.config import load_config
from vet.core.errors import IntakeError, RepoError
from vet.intake.quarantine import Quarantine
from vet.intake.repo import RepoRef, fetch_repo, parse_repo_url

COMMIT = "0123456789abcdef0123456789abcdef01234567"
API = "https://api.github.com"
CODELOAD = "https://codeload.github.com"


def repo_tar(files: dict[str, bytes] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in (files or {"widget-main/README.md": b"# widget\n"}).items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def config_for(tmp_path: Path, overrides: dict | None = None):
    return load_config(write_config(tmp_path, overrides))


def make_client(handler):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    return httpx.Client(transport=httpx.MockTransport(recording), follow_redirects=False), calls


def repo_body(**overrides) -> dict:
    body = {
        "full_name": "acme/widget",
        "default_branch": "main",
        "created_at": "2020-01-01T00:00:00Z",
        "pushed_at": "2026-12-01T00:00:00Z",
        "archived": False,
        "license": {"spdx_id": "MIT", "name": "MIT License"},
        "description": "A widget",
    }
    body.update(overrides)
    return body


def contributors_body(*logins) -> list[dict]:
    return [{"login": login} for login in logins]


def make_handler(
    *,
    meta=None,
    commit=None,
    contributors=None,
    archive: bytes | None = None,
    meta_status: int = 200,
    commit_status: int = 200,
    contributors_status: int = 200,
    archive_status: int = 200,
    meta_override=None,
    commit_override=None,
    contributors_override=None,
):
    archive = repo_tar() if archive is None else archive

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/widget":
            if meta_override is not None:
                return meta_override
            if meta_status != 200:
                return httpx.Response(meta_status, text="error")
            return httpx.Response(200, json=repo_body() if meta is None else meta)
        if path.startswith("/repos/acme/widget/commits/"):
            if commit_override is not None:
                return commit_override
            if commit_status != 200:
                return httpx.Response(commit_status, text="error")
            return httpx.Response(200, json={"sha": COMMIT} if commit is None else commit)
        if path == "/repos/acme/widget/contributors":
            if contributors_override is not None:
                return contributors_override
            if contributors_status != 200:
                return httpx.Response(contributors_status, text="error")
            return httpx.Response(
                200, json=contributors_body("alice", "bob") if contributors is None else contributors
            )
        if path == f"/acme/widget/tar.gz/{COMMIT}" or path.startswith("/acme/widget/tar.gz/"):
            if archive_status != 200:
                return httpx.Response(archive_status, text="error")
            return httpx.Response(200, content=archive)
        return httpx.Response(404, text=f"unexpected path {path}")

    return handler


def fetch(config, url, *, handler, tmp_path, ref=None, qname="quarantine"):
    client, calls = make_client(handler)
    artifact = fetch_repo(
        url,
        config=config,
        quarantine=Quarantine(tmp_path / qname),
        ref=ref,
        client=client,
    )
    return artifact, calls


# ------------------------------------------------------------------ URL parsing
@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/acme/widget", RepoRef("github.com", "acme", "widget", None)),
        ("https://github.com/acme/widget/", RepoRef("github.com", "acme", "widget", None)),
        ("https://www.github.com/acme/widget", RepoRef("github.com", "acme", "widget", None)),
        ("https://github.com/acme/widget.git", RepoRef("github.com", "acme", "widget", None)),
        ("https://GitHub.com/acme/widget", RepoRef("github.com", "acme", "widget", None)),
        (
            "https://github.com/acme/widget/tree/main",
            RepoRef("github.com", "acme", "widget", "main"),
        ),
        (
            "https://github.com/acme/widget/tree/feature/x",
            RepoRef("github.com", "acme", "widget", "feature/x"),
        ),
        (
            "https://github.com/acme/widget/tree/v1.2.3",
            RepoRef("github.com", "acme", "widget", "v1.2.3"),
        ),
        (
            "https://github.com/my-org/my.repo_name",
            RepoRef("github.com", "my-org", "my.repo_name", None),
        ),
    ],
)
def test_parse_repo_url_valid(url, expected):
    assert parse_repo_url(url) == expected
    assert expected.host == "github.com"
    assert expected.full_name == expected.owner + "/" + expected.name
    assert expected.html_url == f"https://github.com/{expected.owner}/{expected.name}"


def test_explicit_ref_overrides_embedded_ref_and_blank_ref_is_ignored():
    assert parse_repo_url("https://github.com/acme/widget/tree/main", ref="dev").ref == "dev"
    assert parse_repo_url("https://github.com/acme/widget", ref="  ").ref is None
    assert parse_repo_url("https://github.com/acme/widget", ref=None).ref is None


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("", "absolute HTTPS GitHub URL"),
        ("http://github.com/acme/widget", "must use HTTPS"),
        ("https://user:pass@github.com/acme/widget", "embedded credentials"),
        ("https://gitlab.com/acme/widget", "Unsupported repository host"),
        ("https://github.com.evil.test/acme/widget", "Unsupported repository host"),
        ("https://github.com:8443/acme/widget", "non-standard port"),
        ("https://github.com/acme", "must look like https://github.com/owner/repo"),
        ("https://github.com/", "must look like https://github.com/owner/repo"),
        ("https://github.com/acme/widget/blob/main/x", "optionally /tree/<ref>"),
        ("https://github.com/acme/widget/tree", "optionally /tree/<ref>"),
        ("https://github.com/acme/widget/issues", "optionally /tree/<ref>"),
        ("https://github.com/-bad/widget", "Invalid GitHub owner name"),
        ("https://github.com/../widget", "Invalid GitHub owner name"),
        ("https://github.com/acme/..", "Invalid GitHub repository name"),
        ("https://github.com/acme/.git", "Invalid GitHub repository name"),
        ("https://github.com/acme/bad name", "Invalid GitHub repository name"),
        ("https://github.com/acme/widget/tree/../main", "Invalid repository ref"),
        ("https://github.com/acme/widget/tree/a//b", "Invalid repository ref"),
        ("https://github.com/acme/widget/tree/bad ref", "Invalid repository ref"),
    ],
)
def test_parse_repo_url_invalid(url, message):
    with pytest.raises(RepoError, match=message):
        parse_repo_url(url)


def test_parse_repo_url_invalid_explicit_ref_and_unsafe_url():
    with pytest.raises(RepoError, match="Invalid repository ref"):
        parse_repo_url("https://github.com/acme/widget", ref="../main")
    with pytest.raises(RepoError, match="Invalid repository ref"):
        parse_repo_url("https://github.com/acme/widget", ref="release//1.0")
    with pytest.raises(RepoError, match="absolute HTTPS GitHub URL"):
        parse_repo_url("not a url")


def test_repo_ref_helpers():
    ref = RepoRef("github.com", "acme", "widget", "main")
    assert ref.full_name == "acme/widget"
    assert ref.html_url == "https://github.com/acme/widget"


# ------------------------------------------------------------------ full fetch
def test_fetch_repo_collects_metadata_commit_contributors_and_tarball(tmp_path):
    archive = repo_tar(
        {
            "widget-main/README.md": b"# widget\n",
            "widget-main/setup.py": b"raise SystemExit('must never run')\n",
        }
    )
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://www.github.com/acme/widget.git",
        handler=make_handler(archive=archive),
        tmp_path=tmp_path,
    )
    assert [call.url.path for call in calls] == [
        "/repos/acme/widget",
        "/repos/acme/widget/commits/main",
        "/repos/acme/widget/contributors",
        f"/acme/widget/tar.gz/{COMMIT}",
    ]
    assert calls[0].url.params.get("per_page") is None
    assert calls[2].url.params["per_page"] == "10"
    assert [call.method for call in calls] == ["GET", "GET", "GET", "GET"]

    assert artifact.sha256 == hashlib.sha256(archive).hexdigest()
    assert artifact.quarantined is True
    assert artifact.subject_kind == "repo"
    assert artifact.name == f"widget-{COMMIT[:12]}.tar.gz"
    assert artifact.source.final_domain == "codeload.github.com"

    subject = artifact.repository
    assert subject is not None
    assert subject.host == "github.com"
    assert subject.owner == "acme"
    assert subject.name == "widget"
    assert subject.url == "https://github.com/acme/widget"
    assert subject.commit_sha == COMMIT
    assert subject.requested_ref == ""
    assert subject.default_branch == "main"
    assert subject.created_at == "2020-01-01T00:00:00Z"
    assert subject.pushed_at == "2026-12-01T00:00:00Z"
    assert subject.archived is False
    assert subject.license == "MIT"
    assert subject.maintainers == ("alice", "bob")
    assert subject.metadata_complete is True
    assert subject.missing_metadata == ()
    assert subject.metadata == {
        "description": "A widget",
        "requested_ref": "",
        "download_ref": COMMIT,
        "metadata_warnings": [],
    }
    # The archive is stored read-only in quarantine and no archive code ran.
    assert Path(artifact.path).is_file()


def test_fetch_repo_embedded_and_explicit_refs_change_commit_endpoint(tmp_path):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget/tree/feature/x",
        handler=make_handler(),
        tmp_path=tmp_path,
        qname="q1",
    )
    assert calls[1].url.path == "/repos/acme/widget/commits/feature/x"
    assert artifact.repository.requested_ref == "feature/x"
    assert artifact.repository.metadata["requested_ref"] == "feature/x"
    assert artifact.repository.metadata_complete is True

    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget/tree/feature/x",
        handler=make_handler(),
        tmp_path=tmp_path,
        ref="release/1.0",
        qname="q2",
    )
    assert calls[1].url.path == "/repos/acme/widget/commits/release/1.0"
    assert artifact.repository.requested_ref == "release/1.0"
    assert calls[-1].url.path == f"/acme/widget/tar.gz/{COMMIT}"


def test_fetch_repo_contributor_duplicates_and_junk_are_ignored(tmp_path):
    config = config_for(tmp_path)
    contributors = [
        {"login": "alice"},
        {"login": "alice"},
        {"login": "  "},
        {"login": 5},
        "not-a-dict",
        {"login": "bob"},
    ]
    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(contributors=contributors),
        tmp_path=tmp_path,
    )
    assert artifact.repository.maintainers == ("alice", "bob")
    assert artifact.repository.metadata_complete is True


def test_fetch_repo_accepts_case_differing_full_name_from_api(tmp_path):
    config = config_for(tmp_path)
    archive = repo_tar()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/repos/acme/widget":
            return httpx.Response(200, json=repo_body(full_name="Acme/Widget"))
        if path == "/repos/acme/widget/commits/main":
            return httpx.Response(200, json={"sha": COMMIT.upper()})
        if path == "/repos/acme/widget/contributors":
            return httpx.Response(200, json=contributors_body("alice"))
        if path == f"/acme/widget/tar.gz/{COMMIT}":
            return httpx.Response(200, content=archive)
        return httpx.Response(404, text=path)

    artifact, _ = fetch(
        config, "https://github.com/acme/widget", handler=handler, tmp_path=tmp_path
    )
    # SHA from the API is normalized to lowercase before validation and use.
    assert artifact.repository.commit_sha == COMMIT
    assert artifact.repository.metadata_complete is True
    assert artifact.repository.maintainers == ("alice",)


# -------------------------------------------------------------- missing pieces
def test_repository_metadata_failure_is_recorded_not_hidden(tmp_path):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta_status=404),
        tmp_path=tmp_path,
    )
    # No default branch and no requested ref means the archive is fetched by
    # HEAD and no commit lookup can be made.
    assert [call.url.path for call in calls] == [
        "/repos/acme/widget",
        "/repos/acme/widget/contributors",
        "/acme/widget/tar.gz/HEAD",
    ]
    subject = artifact.repository
    assert subject.commit_sha == ""
    assert subject.default_branch == ""
    assert subject.archived is None
    assert subject.maintainers == ("alice", "bob")
    assert subject.metadata_complete is False
    assert list(subject.missing_metadata) == [
        "repository metadata",
        "default_branch",
        "created_at",
        "pushed_at",
        "commit_sha",
    ]
    assert subject.metadata["metadata_warnings"][0] == "repository metadata: HTTP 404"
    assert subject.metadata["download_ref"] == "HEAD"
    assert artifact.name == "widget-HEAD.tar.gz"


def test_repository_metadata_identity_mismatch_marks_metadata_missing(tmp_path):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta=repo_body(full_name="other/widget")),
        tmp_path=tmp_path,
    )
    assert [call.url.path for call in calls] == [
        "/repos/acme/widget",
        "/repos/acme/widget/contributors",
        "/acme/widget/tar.gz/HEAD",
    ]
    subject = artifact.repository
    assert subject.metadata_complete is False
    assert "repository metadata" in subject.missing_metadata
    assert "commit_sha" in subject.missing_metadata
    assert subject.metadata["metadata_warnings"][0] == (
        "repository metadata: unexpected repository identity"
    )


def test_repository_metadata_non_object_is_missing(tmp_path):
    config = config_for(tmp_path)
    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta_override=httpx.Response(200, json=["not", "an", "object"])),
        tmp_path=tmp_path,
    )
    assert "repository metadata" in artifact.repository.missing_metadata
    assert artifact.repository.metadata_complete is False


def test_repository_metadata_network_error_and_malformed_json_are_recorded(tmp_path):
    config = config_for(tmp_path)

    def offline(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/acme/widget":
            raise httpx.ConnectError("offline")
        return make_handler()(request)

    artifact, _ = fetch(
        config, "https://github.com/acme/widget", handler=offline, tmp_path=tmp_path, qname="q1"
    )
    assert "repository metadata: request failed (ConnectError)" in artifact.repository.metadata[
        "metadata_warnings"
    ]
    assert "repository metadata" in artifact.repository.missing_metadata

    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta_override=httpx.Response(200, content=b"not json")),
        tmp_path=tmp_path,
        qname="q2",
    )
    assert "repository metadata: unreadable JSON" in artifact.repository.metadata[
        "metadata_warnings"
    ]

    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta_override=httpx.Response(200, content=b"x" * (4 * 1024 * 1024 + 1))),
        tmp_path=tmp_path,
        qname="q3",
    )
    assert "repository metadata: metadata exceeds the size limit" in artifact.repository.metadata[
        "metadata_warnings"
    ]


def test_partial_metadata_fields_mark_missing_while_commit_still_resolves(tmp_path):
    config = config_for(tmp_path)
    meta = repo_body(created_at="", pushed_at="", archived="yes")
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(
            meta=meta,
            meta_override=None,
        ),
        tmp_path=tmp_path,
    )
    assert [call.url.path for call in calls] == [
        "/repos/acme/widget",
        "/repos/acme/widget/commits/main",
        "/repos/acme/widget/contributors",
        f"/acme/widget/tar.gz/{COMMIT}",
    ]
    subject = artifact.repository
    assert subject.metadata_complete is False
    assert list(subject.missing_metadata) == ["created_at", "pushed_at", "archived"]
    assert subject.commit_sha == COMMIT
    assert subject.archived is None
    assert subject.metadata["metadata_warnings"] == []


@pytest.mark.parametrize(
    ("override", "warning"),
    [
        (httpx.Response(404, text="missing"), "commit lookup: HTTP 404"),
        (httpx.Response(200, json={"sha": "not-a-sha"}), "commit lookup: invalid commit SHA in response"),
        (httpx.Response(200, json={"no": "sha"}), "commit lookup: unexpected response"),
        (httpx.Response(200, json=["list"]), "commit lookup: unexpected response"),
        (httpx.Response(200, content=b"not json"), "commit lookup: unreadable JSON"),
    ],
)
def test_commit_lookup_failure_falls_back_to_ref_and_marks_incomplete(
    tmp_path, override, warning
):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(commit_override=override),
        tmp_path=tmp_path,
    )
    assert calls[-1].url.path == "/acme/widget/tar.gz/main"
    subject = artifact.repository
    assert subject.commit_sha == ""
    assert list(subject.missing_metadata) == ["commit_sha"]
    assert subject.metadata_complete is False
    assert warning in subject.metadata["metadata_warnings"]
    assert artifact.name == "widget-main.tar.gz"


def test_commit_network_error_is_recorded(tmp_path):
    config = config_for(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/repos/acme/widget/commits/"):
            raise httpx.ReadTimeout("slow")
        return make_handler()(request)

    artifact, calls = fetch(
        config, "https://github.com/acme/widget", handler=handler, tmp_path=tmp_path
    )
    assert calls[-1].url.path == "/acme/widget/tar.gz/main"
    assert "commit lookup: request failed (ReadTimeout)" in artifact.repository.metadata[
        "metadata_warnings"
    ]


def test_requested_ref_failure_marks_incomplete_and_uses_requested_ref_for_tar(tmp_path):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget/tree/dev",
        handler=make_handler(commit_status=500),
        tmp_path=tmp_path,
    )
    assert calls[-1].url.path == "/acme/widget/tar.gz/dev"
    assert artifact.repository.requested_ref == "dev"
    assert list(artifact.repository.missing_metadata) == ["commit_sha"]
    assert artifact.repository.metadata_complete is False


@pytest.mark.parametrize(
    ("override", "warning"),
    [
        (httpx.Response(403, text="rate limited"), "contributors: HTTP 403"),
        (httpx.Response(200, content=b"not json"), "contributors: unreadable JSON"),
        (httpx.Response(200, json={"message": "nope"}), "contributors: unexpected response"),
    ],
)
def test_contributor_lookup_failure_marks_maintainers_missing(tmp_path, override, warning):
    config = config_for(tmp_path)
    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(contributors_override=override),
        tmp_path=tmp_path,
    )
    subject = artifact.repository
    assert subject.maintainers == ()
    assert list(subject.missing_metadata) == ["maintainers"]
    assert subject.metadata_complete is False
    assert warning in subject.metadata["metadata_warnings"]
    assert subject.commit_sha == COMMIT


def test_empty_contributor_list_with_complete_metadata_is_complete(tmp_path):
    config = config_for(tmp_path)
    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(contributors=[]),
        tmp_path=tmp_path,
    )
    assert artifact.repository.maintainers == ()
    assert artifact.repository.metadata_complete is True
    assert artifact.repository.missing_metadata == ()


@pytest.mark.parametrize(
    ("raw_license", "expected"),
    [
        ({"spdx_id": "Apache-2.0", "name": "Apache License 2.0"}, "Apache-2.0"),
        ({"spdx_id": "NOASSERTION", "name": "Custom License"}, "Custom License"),
        ({"name": "Named Only"}, "Named Only"),
        ({"spdx_id": "  "}, ""),
        ("MIT", ""),
        (None, ""),
    ],
)
def test_license_extraction(tmp_path, raw_license, expected):
    config = config_for(tmp_path)
    meta = repo_body(license=raw_license)
    artifact, _ = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(meta=meta),
        tmp_path=tmp_path,
    )
    assert artifact.repository.license == expected


def test_empty_commit_sha_from_api_is_treated_as_invalid(tmp_path):
    config = config_for(tmp_path)
    artifact, calls = fetch(
        config,
        "https://github.com/acme/widget",
        handler=make_handler(commit={"sha": ""}),
        tmp_path=tmp_path,
    )
    assert calls[-1].url.path == "/acme/widget/tar.gz/main"
    assert artifact.repository.commit_sha == ""
    assert "commit lookup: invalid commit SHA in response" in artifact.repository.metadata[
        "metadata_warnings"
    ]


# ---------------------------------------------------------- token and failures
def test_github_token_is_sent_only_to_api_and_never_logged(tmp_path, caplog):
    token = "ghp_super_secret_token_value_1234567890"
    config = config_for(tmp_path, {"repo": {"token": token}})
    archive = repo_tar()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.github.com":
            assert request.headers.get("authorization") == f"Bearer {token}"
            path = request.url.path
            if path == "/repos/acme/widget":
                return httpx.Response(200, json=repo_body())
            if path.startswith("/repos/acme/widget/commits/"):
                return httpx.Response(200, json={"sha": COMMIT})
            if path == "/repos/acme/widget/contributors":
                return httpx.Response(200, json=contributors_body("alice"))
        if request.url.host == "codeload.github.com":
            # The GitHub API token must never be sent to the archive host.
            assert "authorization" not in request.headers
            return httpx.Response(200, content=archive)
        return httpx.Response(404, text="unexpected host")

    with caplog.at_level(logging.DEBUG, logger="vet"):
        artifact, calls = fetch(
            config,
            "https://github.com/acme/widget",
            handler=handler,
            tmp_path=tmp_path,
        )
    assert len(calls) == 4
    assert token not in caplog.text
    assert "repo intake start" in caplog.text
    assert "repo intake complete" in caplog.text
    assert f"commit={COMMIT}" in caplog.text
    assert f"sha256={artifact.sha256}" in caplog.text
    assert artifact.repository.metadata_complete is True
    # The token also must not leak into the quarantine sidecar or artifact name.
    for path in (tmp_path / "quarantine").rglob("*"):
        if path.is_file():
            assert token not in path.read_text(encoding="utf-8", errors="replace")


def test_config_repr_never_shows_repo_token(tmp_path):
    token = "ghp_another_secret_value_0987654321"
    config = config_for(tmp_path, {"repo": {"token": token}})
    assert token not in repr(config)
    assert token not in str(config)


@pytest.mark.parametrize(
    ("status", "message"),
    [
        (404, "HTTP 404 while downloading"),
        (500, "HTTP 500 while downloading"),
    ],
)
def test_tarball_download_failure_is_intake_error_and_logged(tmp_path, caplog, status, message):
    config = config_for(tmp_path)
    with caplog.at_level(logging.WARNING, logger="vet"):
        with pytest.raises(IntakeError, match=message):
            fetch(
                config,
                "https://github.com/acme/widget",
                handler=make_handler(archive_status=status),
                tmp_path=tmp_path,
            )
    assert "repo intake failed" in caplog.text
    assert "repo=acme/widget" in caplog.text


def test_tarball_network_failure_is_intake_error(tmp_path):
    config = config_for(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "codeload.github.com":
            raise httpx.ConnectError("offline")
        return make_handler()(request)

    with pytest.raises(IntakeError, match="offline"):
        fetch(
            config,
            "https://github.com/acme/widget",
            handler=handler,
            tmp_path=tmp_path,
        )


def test_invalid_url_fails_before_any_request(tmp_path):
    config = config_for(tmp_path)
    client, calls = make_client(lambda request: pytest.fail("no request expected"))
    with pytest.raises(RepoError, match="Unsupported repository host"):
        fetch_repo(
            "https://gitlab.com/acme/widget",
            config=config,
            quarantine=Quarantine(tmp_path / "q"),
            client=client,
        )
    assert calls == []


def test_unexpected_internal_error_is_wrapped_as_repo_error(tmp_path):
    config = config_for(tmp_path)

    class ExplodingClient:
        follow_redirects = False

        def get(self, *args, **kwargs):
            raise RuntimeError("boom")

    with pytest.raises(RepoError, match="Repository intake failed: RuntimeError: boom"):
        fetch_repo(
            "https://github.com/acme/widget",
            config=config,
            quarantine=Quarantine(tmp_path / "q"),
            client=ExplodingClient(),
        )
