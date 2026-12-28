from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import httpx

from helpers import make_finding, make_report
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import Verdict
from vet.intake.hashing import hash_bytes
from vet.intake.quarantine import Quarantine
from vet.storage.db import Database

START = "https://downloads.example.test/start"
PAYLOAD = b"hello from the internet\n"


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def install_transport(monkeypatch, handler):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    transport = httpx.MockTransport(recording)

    def fake_build_client(config):
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr("vet.intake.download._build_client", fake_build_client)
    return calls


def redirect_handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if url == START:
        return httpx.Response(302, headers={"location": "https://cdn.example.test/a"})
    if url == "https://cdn.example.test/a":
        return httpx.Response(301, headers={"location": "/final/tool.txt"})
    if url == "https://cdn.example.test/final/tool.txt":
        return httpx.Response(
            200, content=PAYLOAD, headers={"content-type": "text/plain; charset=utf-8"}
        )
    raise AssertionError(f"unexpected request to {url}")


def quarantine_for(config: Path) -> Quarantine:
    return Quarantine(load_config(config).quarantine.path)


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def test_download_no_scan_stores_read_only_file_and_provenance(runner, app_config, monkeypatch):
    calls = install_transport(monkeypatch, redirect_handler)
    result = invoke(runner, app_config, "download", START, "--no-scan")
    assert result.exit_code == 0, result.output
    assert "Downloaded and quarantined" in result.output
    assert "cdn.example.test" in result.output
    assert "Redirects" in result.output
    assert [str(request.url) for request in calls] == [
        START,
        "https://cdn.example.test/a",
        "https://cdn.example.test/final/tool.txt",
    ]
    assert all(request.method == "GET" for request in calls)

    quarantine = quarantine_for(app_config)
    entries = quarantine.list_entries()
    assert len(entries) == 1
    entry = entries[0]
    digest = hash_bytes(PAYLOAD).sha256
    assert entry.sha256 == digest
    assert entry.name == "tool.txt"
    assert entry.source.original_url == START
    assert entry.source.final_url == "https://cdn.example.test/final/tool.txt"
    assert entry.source.final_domain == "cdn.example.test"
    assert entry.source.content_type == "text/plain; charset=utf-8"
    assert [(hop.status_code, hop.url, hop.location) for hop in entry.source.redirect_chain] == [
        (302, START, "https://cdn.example.test/a"),
        (301, "https://cdn.example.test/a", "https://cdn.example.test/final/tool.txt"),
    ]
    stored = quarantine.files_dir / digest
    assert stored == entry.file_path
    assert stored.read_bytes() == PAYLOAD
    if os.name == "nt":
        assert stored.stat().st_mode & stat.S_IWRITE == 0
    else:
        assert stat.S_IMODE(stored.stat().st_mode) == 0o444

    sidecar = json.loads((quarantine.meta_dir / f"{digest}.json").read_text(encoding="utf-8"))
    assert sidecar["source"]["original_url"] == START
    assert len(sidecar["source"]["redirect_chain"]) == 2
    assert sidecar["name"] == "tool.txt"

    assert list(quarantine.incoming_dir.iterdir()) == []
    assert db_for(app_config).list_scans() == [], "--no-scan must not create a scan record"


def test_download_then_scan_with_dummy_is_pass(runner, app_config, monkeypatch):
    install_transport(monkeypatch, redirect_handler)
    result = invoke(
        runner, app_config, "download", START, "--plugin", "dummy", "--format", "json"
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    artifact = data["artifact"]
    assert artifact["quarantined"] is True
    assert artifact["name"] == "tool.txt"
    assert artifact["sha256"] == hash_bytes(PAYLOAD).sha256
    assert artifact["source"]["original_url"] == START
    assert artifact["source"]["final_domain"] == "cdn.example.test"
    assert [hop["status_code"] for hop in artifact["source"]["redirect_chain"]] == [302, 301]
    assert artifact["file_type"]["kind"] == "text"
    assert data["findings"][0]["check"] == "dummy"

    scans = db_for(app_config).list_scans()
    assert len(scans) == 1
    assert scans[0].verdict is Verdict.PASS
    assert scans[0].origin == "cdn.example.test"
    assert Path(artifact["path"]).is_file()


def test_download_default_scan_without_virustotal_is_review_incomplete(runner, app_config, monkeypatch):
    install_transport(monkeypatch, redirect_handler)
    result = invoke(runner, app_config, "download", START, "--format", "json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    assert data["artifact"]["quarantined"] is True
    assert data["findings"][0]["check"] == "virustotal"
    assert data["findings"][0]["status"] == "incomplete"


def test_download_html_report_to_file(runner, app_config, tmp_path, monkeypatch):
    install_transport(monkeypatch, redirect_handler)
    output = tmp_path / "report.html"
    result = invoke(
        runner,
        app_config,
        "download",
        START,
        "--plugin",
        "dummy",
        "--format",
        "html",
        "--output",
        str(output),
    )
    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "PASS" in html
    assert "cdn.example.test" in html
    assert "Redirect chain" in html
    assert START in html
    assert "quarantined, read-only" in html


def test_download_forwards_refresh_lookups_to_the_scan_engine(runner, app_config, monkeypatch):
    install_transport(monkeypatch, redirect_handler)
    captured: list[dict] = []

    class RecordingEngine:
        def __init__(self, config, db):
            self.config = config
            self.db = db

        def scan_artifact(self, artifact, plugin_names=None, **kwargs):
            captured.append(
                {
                    "artifact": artifact,
                    "plugin_names": list(plugin_names or []),
                    **kwargs,
                }
            )
            return make_report(
                [make_finding(check="dummy", title="Dummy check completed")],
                artifact=artifact,
            )

    monkeypatch.setattr("vet.cli.cmd_download.ScanEngine", RecordingEngine)
    result = invoke(
        runner,
        app_config,
        "download",
        START,
        "--plugin",
        "dummy",
        "--refresh-lookups",
        "--format",
        "json",
    )
    assert result.exit_code == 0, result.output
    assert captured[-1]["plugin_names"] == ["dummy"]
    assert captured[-1]["refresh_lookups"] is True


def test_download_forwards_upload_to_virustotal_and_defaults_off(runner, app_config, monkeypatch):
    install_transport(monkeypatch, redirect_handler)
    captured: list[dict] = []

    class RecordingEngine:
        def __init__(self, config, db):
            self.config = config
            self.db = db

        def scan_artifact(self, artifact, plugin_names=None, **kwargs):
            captured.append(
                {
                    "artifact": artifact,
                    "plugin_names": list(plugin_names or []),
                    **kwargs,
                }
            )
            return make_report(
                [make_finding(check="dummy", title="Dummy check completed")],
                artifact=artifact,
            )

    monkeypatch.setattr("vet.cli.cmd_download.ScanEngine", RecordingEngine)
    with_flag = invoke(
        runner,
        app_config,
        "download",
        START,
        "--plugin",
        "dummy",
        "--upload-to-virustotal",
        "--format",
        "json",
    )
    assert with_flag.exit_code == 0, with_flag.output
    assert captured[-1]["upload_to_virustotal"] is True

    without_flag = invoke(
        runner,
        app_config,
        "download",
        START,
        "--plugin",
        "dummy",
        "--format",
        "json",
    )
    assert without_flag.exit_code == 0, without_flag.output
    assert captured[-1]["upload_to_virustotal"] is False


def test_download_refuses_http_without_making_a_request(runner, app_config, monkeypatch):
    calls = install_transport(monkeypatch, redirect_handler)
    result = invoke(runner, app_config, "download", "http://downloads.example.test/tool.txt", "--no-scan")
    assert result.exit_code == 3, result.output
    assert "HTTPS" in result.output
    assert calls == []
    assert not quarantine_for(app_config).root.exists()


def test_download_refuses_redirect_downgrade_to_http(runner, app_config, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "http://insecure.example.test/tool.exe"})

    calls = install_transport(monkeypatch, handler)
    result = invoke(runner, app_config, "download", START, "--no-scan")
    assert result.exit_code == 3, result.output
    assert "HTTPS" in result.output
    assert len(calls) == 1
    assert quarantine_for(app_config).list_entries() == []


def test_download_http_error_is_operational_error(runner, app_config, monkeypatch):
    install_transport(monkeypatch, lambda request: httpx.Response(404, content=b"missing"))
    result = invoke(runner, app_config, "download", START, "--no-scan")
    assert result.exit_code == 3, result.output
    assert "404" in result.output
    quarantine = quarantine_for(app_config)
    assert list(quarantine.incoming_dir.iterdir()) == []
    assert quarantine.list_entries() == []


def test_download_network_error_is_operational_error(runner, app_config, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    install_transport(monkeypatch, handler)
    result = invoke(runner, app_config, "download", START, "--no-scan")
    assert result.exit_code == 3, result.output
    assert "failed" in result.output.lower()
    assert quarantine_for(app_config).list_entries() == []


def test_download_declared_size_limit_override(runner, app_config, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=b"small", headers={"content-length": str(2 * 1024 * 1024)}
        )

    install_transport(monkeypatch, handler)
    result = invoke(runner, app_config, "download", START, "--no-scan", "--max-size-mb", "1")
    assert result.exit_code == 3, result.output
    assert "exceeds" in result.output.lower()
    quarantine = quarantine_for(app_config)
    assert list(quarantine.incoming_dir.iterdir()) == []
    assert quarantine.list_entries() == []


def test_download_streamed_size_limit_cleans_up(runner, app_config, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=iter([b"x" * 600_000, b"x" * 600_000]))

    install_transport(monkeypatch, handler)
    result = invoke(runner, app_config, "download", START, "--no-scan", "--max-size-mb", "1")
    assert result.exit_code == 3, result.output
    assert "limit" in result.output.lower()
    quarantine = quarantine_for(app_config)
    assert list(quarantine.incoming_dir.iterdir()) == []
    assert quarantine.list_entries() == []
    assert list(quarantine.files_dir.iterdir()) == []


def test_download_without_filename_uses_default_name(runner, app_config, monkeypatch):
    install_transport(monkeypatch, lambda request: httpx.Response(200, content=b"data"))
    result = invoke(runner, app_config, "download", "https://example.test/download/", "--no-scan")
    assert result.exit_code == 0, result.output
    entries = quarantine_for(app_config).list_entries()
    assert len(entries) == 1
    assert entries[0].name == "download.bin"


def test_second_download_of_same_bytes_reuses_quarantine_entry(runner, app_config, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://mirror.example.test/copy.txt":
            return httpx.Response(200, content=PAYLOAD)
        return redirect_handler(request)

    install_transport(monkeypatch, handler)
    first = invoke(runner, app_config, "download", START, "--no-scan")
    assert first.exit_code == 0, first.output
    second = invoke(
        runner, app_config, "download", "https://mirror.example.test/copy.txt", "--no-scan"
    )
    assert second.exit_code == 0, second.output
    entries = quarantine_for(app_config).list_entries()
    assert len(entries) == 1
    assert entries[0].source.original_url == START
    assert len(list(quarantine_for(app_config).files_dir.iterdir())) == 1


def test_download_no_scan_rejects_report_options(runner, app_config, tmp_path, monkeypatch):
    calls = install_transport(monkeypatch, redirect_handler)
    bad_format = invoke(runner, app_config, "download", START, "--no-scan", "--format", "json")
    assert bad_format.exit_code == 3
    assert "--no-scan" in bad_format.output
    explicit_terminal = invoke(
        runner, app_config, "download", START, "--no-scan", "--format", "terminal"
    )
    assert explicit_terminal.exit_code == 3
    assert "--no-scan" in explicit_terminal.output
    bad_output = invoke(
        runner,
        app_config,
        "download",
        START,
        "--no-scan",
        "--format",
        "json",
        "--output",
        str(tmp_path / "report.json"),
    )
    assert bad_output.exit_code == 3
    assert "--no-scan" in bad_output.output
    assert calls == []
    assert not (tmp_path / "report.json").exists()


def test_download_usage_errors_exit_with_three(runner, app_config):
    result = invoke(runner, app_config, "download")
    assert result.exit_code == 3, result.output
