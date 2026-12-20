from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from vet.core.config import DownloadConfig
from vet.core.errors import DownloadError, DownloadTooLargeError, UnsafeUrlError
from vet.intake.download import download_to_quarantine, validate_download_url
from vet.intake.hashing import hash_bytes
from vet.intake.quarantine import Quarantine

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)


def make_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def download(tmp_path, handler, *, config=None, url="https://downloads.example.test/tool.txt"):
    quarantine = Quarantine(tmp_path / "q")
    client = make_client(handler)
    artifact = download_to_quarantine(
        url,
        quarantine=quarantine,
        config=config or DownloadConfig(max_size_mb=16, max_redirects=5, timeout_seconds=5),
        client=client,
        now=NOW,
    )
    return artifact, quarantine


def test_validate_url_requires_https():
    with pytest.raises(UnsafeUrlError):
        validate_download_url("http://example.test/tool.exe")
    with pytest.raises(UnsafeUrlError):
        validate_download_url("ftp://example.test/tool.exe")
    with pytest.raises(UnsafeUrlError):
        validate_download_url("https:///no-host")
    with pytest.raises(UnsafeUrlError):
        validate_download_url("https://user:pass@example.test/tool.exe")
    assert validate_download_url("https://example.test/tool.exe") == "https://example.test/tool.exe"


def test_successful_download_is_hashed_and_quarantined(tmp_path):
    payload = b"hello from the internet\n"

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://downloads.example.test/tool.txt"
        return httpx.Response(
            200, content=payload, headers={"content-type": "text/plain; charset=utf-8"}
        )

    artifact, quarantine = download(tmp_path, handler)
    hashes = hash_bytes(payload)
    assert artifact.sha256 == hashes.sha256
    assert artifact.sha1 == hashes.sha1
    assert artifact.md5 == hashes.md5
    assert artifact.size_bytes == len(payload)
    assert artifact.name == "tool.txt"
    assert artifact.quarantined is True
    assert artifact.path == str(quarantine.files_dir / hashes.sha256)
    assert artifact.file_type.kind == "text"
    assert artifact.source.original_url == "https://downloads.example.test/tool.txt"
    assert artifact.source.final_url == "https://downloads.example.test/tool.txt"
    assert artifact.source.final_domain == "downloads.example.test"
    assert artifact.source.redirect_chain == ()
    assert artifact.source.content_type == "text/plain; charset=utf-8"
    assert artifact.source.downloaded_at == NOW
    assert (quarantine.files_dir / hashes.sha256).read_bytes() == payload
    assert list(quarantine.incoming_dir.iterdir()) == []


def test_redirect_chain_is_recorded_and_final_domain_used(tmp_path):
    payload = b"PK\x03\x04" + b"zipdata"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://downloads.example.test/start":
            return httpx.Response(302, headers={"location": "https://cdn.example.test/a"})
        if url == "https://cdn.example.test/a":
            return httpx.Response(301, headers={"location": "/final.zip"})
        if url == "https://cdn.example.test/final.zip":
            return httpx.Response(200, content=payload)
        raise AssertionError(f"unexpected URL {url}")

    artifact, _ = download(tmp_path, handler, url="https://downloads.example.test/start")
    chain = artifact.source.redirect_chain
    assert [(hop.url, hop.status_code, hop.location) for hop in chain] == [
        ("https://downloads.example.test/start", 302, "https://cdn.example.test/a"),
        ("https://cdn.example.test/a", 301, "https://cdn.example.test/final.zip"),
    ]
    assert artifact.source.final_url == "https://cdn.example.test/final.zip"
    assert artifact.source.final_domain == "cdn.example.test"
    assert artifact.name == "final.zip"
    assert artifact.file_type.kind == "zip"


def test_http_url_is_rejected_without_a_request(tmp_path):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, content=b"x")

    with pytest.raises(UnsafeUrlError):
        download(tmp_path, handler, url="http://example.test/tool.exe")
    assert calls == []


def test_redirect_downgrade_to_http_is_rejected(tmp_path):
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://insecure.example.test/tool.exe"})

    with pytest.raises(UnsafeUrlError):
        download(tmp_path, handler)
    assert calls == ["https://downloads.example.test/tool.txt"]


def test_too_many_redirects_is_rejected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    config = DownloadConfig(max_size_mb=1, max_redirects=2)
    with pytest.raises(UnsafeUrlError, match="Too many redirects"):
        download(tmp_path, handler, config=config)
    assert list((tmp_path / "q" / ".incoming").iterdir()) == []


def test_redirect_without_location_is_an_error(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302)

    with pytest.raises(DownloadError, match="Location"):
        download(tmp_path, handler)


def test_http_error_status_is_reported(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, content=b"not found")

    with pytest.raises(DownloadError, match="404"):
        download(tmp_path, handler)
    assert list((tmp_path / "q" / ".incoming").iterdir()) == []


def test_declared_content_length_over_limit_is_rejected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=b"small", headers={"content-length": str(2 * 1024 * 1024)}
        )

    config = DownloadConfig(max_size_mb=1)
    with pytest.raises(DownloadTooLargeError):
        download(tmp_path, handler, config=config)


def test_streaming_over_limit_aborts_and_cleans_up(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        chunks = iter([b"x" * 600_000, b"x" * 600_000])
        return httpx.Response(200, content=chunks)

    config = DownloadConfig(max_size_mb=1)
    with pytest.raises(DownloadTooLargeError):
        download(tmp_path, handler, config=config)
    quarantine = Quarantine(tmp_path / "q")
    assert list(quarantine.incoming_dir.iterdir()) == []
    assert list(quarantine.files_dir.iterdir()) == []


def test_network_error_is_wrapped(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(DownloadError, match="failed"):
        download(tmp_path, handler)


def test_filename_is_sanitized_from_final_url(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"data")

    artifact, _ = download(
        tmp_path, handler, url="https://example.test/files/%3Cscript%3E.exe?token=abc"
    )
    assert artifact.name == "script.exe"


def test_url_without_filename_gets_a_default(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"data")

    artifact, _ = download(tmp_path, handler, url="https://example.test/download/")
    assert artifact.name == "download.bin"


def test_second_download_of_same_bytes_reuses_quarantine(tmp_path):
    payload = b"same content"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=payload)

    artifact_one, quarantine = download(tmp_path, handler)
    artifact_two, _ = download(tmp_path, handler, url="https://mirror.example.test/copy.bin")
    assert artifact_two.path == artifact_one.path
    assert artifact_two.sha256 == artifact_one.sha256
    entry = quarantine.read_entry(artifact_one.sha256)
    assert entry is not None
    assert entry.source.original_url == "https://downloads.example.test/tool.txt"
    assert artifact_two.name == artifact_one.name == "tool.txt"
    assert artifact_two.source.original_url == entry.source.original_url
    assert artifact_two.source.original_url == "https://downloads.example.test/tool.txt"


def test_logs_do_not_include_url_query_secrets(tmp_path, caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"data")

    import logging

    with caplog.at_level(logging.INFO, logger="vet.intake.download"):
        download(
            tmp_path,
            handler,
            url="https://downloads.example.test/tool.txt?token=supersecret#fragment-secret",
        )
    assert "supersecret" not in caplog.text
    assert "fragment-secret" not in caplog.text
    assert "https://downloads.example.test/tool.txt" in caplog.text


def test_error_messages_and_logs_redact_url_secrets(tmp_path, caplog):
    import logging

    from vet.core.errors import DownloadError

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(
                302, headers={"location": "https://cdn.example.test/next?token=redirectsecret"}
            )
        return httpx.Response(404, content=b"not found")

    with caplog.at_level(logging.INFO, logger="vet.intake.download"):
        with pytest.raises(DownloadError) as excinfo:
            download(
                tmp_path,
                handler,
                url="https://downloads.example.test/start?token=supersecret#fragment-secret",
            )
    assert "supersecret" not in str(excinfo.value)
    assert "redirectsecret" not in str(excinfo.value)
    assert "fragment-secret" not in str(excinfo.value)
    assert "https://cdn.example.test/next" in str(excinfo.value)
    assert "supersecret" not in caplog.text
    assert "redirectsecret" not in caplog.text
    assert "fragment-secret" not in caplog.text


def test_sanitize_text_redacts_urls_inside_exception_messages():
    from vet.intake.download import _sanitize_text

    cleaned = _sanitize_text(
        "failed for https://user:pass@host.test/a?token=secret#frag (retry)."
    )
    assert cleaned == "failed for https://host.test/a (retry)."
