from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from helpers import write_config
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import CheckStatus, Verdict
from vet.intake.hashing import hash_bytes, hash_file
from vet.storage.db import Database


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def test_version_and_help(runner):
    version = runner.invoke(app, ["--version"])
    assert version.exit_code == 0
    assert "vet 0.1.0" in version.output

    help_result = runner.invoke(app, ["--help"])
    assert help_result.exit_code == 0
    for command in ("scan", "download", "report", "history", "approve", "gui", "tools"):
        assert command in help_result.output


def test_python_m_vet_entrypoint():
    result = subprocess.run(
        [sys.executable, "-m", "vet", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "vet 0.1.0" in result.stdout


def test_dummy_scan_passes_and_is_stored_in_sqlite(runner, app_config, sample_file):
    result = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "dummy")
    assert result.exit_code == 0, result.output
    assert "PASS" in result.output
    assert "Dummy check completed" in result.output
    assert "2026-12-19" in result.output or "20" in result.output  # UTC timestamp is present
    assert "A PASS means vet found no known problems." in result.output
    assert "Not approved" in result.output

    db = db_for(app_config)
    scans = db.list_scans()
    assert len(scans) == 1
    summary = scans[0]
    assert summary.verdict is Verdict.PASS
    assert summary.complete is True
    assert summary.name == "sample.txt"
    assert summary.sha256 == hash_file(sample_file).sha256
    assert summary.origin == "local file"

    report = db.get_report(summary.scan_id)
    assert report is not None
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert report.findings[0].check == "dummy"
    assert report.findings[0].severity.value == "info"
    assert report.findings[0].status is CheckStatus.COMPLETE
    assert report.findings[0].details["vet_version"] == report.vet_version
    assert report.findings[0].details["timestamp"].startswith("20")
    assert report.plugins[0].name == "dummy"
    assert report.artifact.source.local_path == str(sample_file.resolve())
    assert report.artifact.quarantined is False


def test_default_scan_without_virustotal_key_is_review_incomplete(runner, app_config, sample_file):
    result = invoke(runner, app_config, "scan", str(sample_file))
    assert result.exit_code == 1, result.output
    assert "REVIEW (incomplete)" in result.output
    assert "VirusTotal API key not configured" in " ".join(result.output.split())

    report = db_for(app_config).latest_scan_for_hash(hash_file(sample_file).sha256)
    assert report is not None
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.findings[0].status is CheckStatus.INCOMPLETE
    assert any(reason.startswith("INCOMPLETE: virustotal") for reason in report.reasons)


def test_scan_json_output_is_valid_json(runner, app_config, sample_file):
    result = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert data["approval"] is None
    assert data["artifact"]["name"] == "sample.txt"
    assert data["artifact"]["sha256"] == hash_file(sample_file).sha256
    assert data["findings"][0]["check"] == "dummy"
    assert data["findings"][0]["details"]["vet_version"] == "0.1.0"
    assert data["plugins"][0]["name"] == "dummy"


def test_scan_html_output_to_file(runner, app_config, sample_file, tmp_path):
    output = tmp_path / "out" / "report.html"
    result = invoke(
        runner,
        app_config,
        "scan",
        str(sample_file),
        "--plugin",
        "dummy",
        "--format",
        "html",
        "--output",
        str(output),
    )
    assert result.exit_code == 0, result.output
    assert "Report (html) written" in result.output
    html = output.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    assert "PASS" in html
    assert "sample.txt" in html
    assert "Dummy check completed" in html


def test_scan_output_flag_with_terminal_format_is_an_error(runner, app_config, sample_file, tmp_path):
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--output", str(tmp_path / "x")
    )
    assert result.exit_code == 3
    assert "--output is only supported" in result.output


def test_scan_unsupported_format_is_an_error(runner, app_config, sample_file):
    result = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "xml")
    assert result.exit_code == 3
    assert "Unsupported report format" in result.output


def test_scan_unknown_plugin_is_an_operational_error(runner, app_config, sample_file):
    result = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "nope")
    assert result.exit_code == 3
    assert "Unknown plugin 'nope'" in result.output
    normalized = " ".join(result.output.split())
    assert (
        "Available: archive, artifact, bandit, capa, clamav, defender, die, dummy, "
        "floss, gitleaks, grype, guarddog, malwarebazaar, osv, osv_scanner, "
        "package_provenance, repo_provenance, scorecard, semgrep, syft, typosquat, "
        "virustotal, yara"
    ) in normalized
    assert db_for(app_config).list_scans() == []


def test_scan_missing_file_is_an_operational_error(runner, app_config, tmp_path):
    result = invoke(runner, app_config, "scan", str(tmp_path / "missing.exe"), "--plugin", "dummy")
    assert result.exit_code == 3
    assert "File not found" in result.output


def test_scan_directory_is_an_operational_error(runner, app_config, tmp_path):
    directory = tmp_path / "folder"
    directory.mkdir()
    result = invoke(runner, app_config, "scan", str(directory), "--plugin", "dummy")
    assert result.exit_code == 3
    assert "Not a regular file" in result.output


def test_scan_usage_errors_exit_with_three_not_two(runner, app_config, sample_file):
    missing_argument = invoke(runner, app_config, "scan")
    assert missing_argument.exit_code == 3, missing_argument.output
    unknown_option = invoke(runner, app_config, "scan", str(sample_file), "--bogus")
    assert unknown_option.exit_code == 3, unknown_option.output


def test_scan_invalid_config_is_an_operational_error(runner, tmp_path, sample_file):
    bad = tmp_path / "bad.yaml"
    bad.write_text("storage: [unclosed\n", encoding="utf-8")
    result = invoke(runner, bad, "scan", str(sample_file), "--plugin", "dummy")
    assert result.exit_code == 3
    assert "Invalid YAML" in result.output


def test_scan_missing_config_file_is_an_operational_error(runner, tmp_path, sample_file):
    result = invoke(runner, tmp_path / "nope.yaml", "scan", str(sample_file), "--plugin", "dummy")
    assert result.exit_code == 3
    assert "Config file not found" in result.output


def test_operational_errors_go_to_stderr_not_stdout(runner, app_config, tmp_path):
    result = invoke(runner, app_config, "scan", str(tmp_path / "missing.bin"), "--format", "json")
    assert result.exit_code == 3
    assert result.stdout == ""
    assert "Error: File not found" in result.stderr


def test_scan_validates_report_options_before_scanning(runner, app_config, sample_file, tmp_path):
    bad_output = invoke(
        runner,
        app_config,
        "scan",
        str(sample_file),
        "--plugin",
        "dummy",
        "--output",
        str(tmp_path / "report.json"),
    )
    assert bad_output.exit_code == 3
    assert "--output" in bad_output.output

    bad_format = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "xml"
    )
    assert bad_format.exit_code == 3
    assert "Unsupported report format" in bad_format.output
    assert db_for(app_config).list_scans() == []


def test_output_path_expands_user(runner, app_config, sample_file, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    result = invoke(
        runner,
        app_config,
        "scan",
        str(sample_file),
        "--plugin",
        "dummy",
        "--format",
        "json",
        "--output",
        "~/reports/report.json",
    )
    assert result.exit_code == 0, result.output
    assert (home / "reports" / "report.json").is_file()


def test_late_approval_read_failure_is_an_operational_error(
    runner, app_config, sample_file, monkeypatch
):
    from vet.core.errors import StorageError

    def fail_approval_read(self, sha256):
        raise StorageError("approval read failed")

    monkeypatch.setattr("vet.storage.db.Database.get_latest_approval", fail_approval_read)
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "json"
    )
    assert result.exit_code == 3
    assert result.stdout == ""
    assert "approval read failed" in result.stderr


def test_scan_reports_extension_mismatch(runner, app_config, tmp_path):
    disguised = tmp_path / "invoice.pdf"
    disguised.write_text("this is plain text, not a PDF\n", encoding="utf-8")
    result = invoke(runner, app_config, "scan", str(disguised), "--plugin", "dummy", "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    file_type = data["artifact"]["file_type"]
    assert file_type["kind"] == "text"
    assert file_type["extension"] == ".pdf"
    assert file_type["expected_kind"] == "pdf"
    assert file_type["extension_mismatch"] is True

    terminal = invoke(runner, app_config, "scan", str(disguised), "--plugin", "dummy")
    assert "EXTENSION MISMATCH" in terminal.output


def test_plugin_names_can_be_comma_separated(runner, app_config, sample_file):
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy,virustotal", "--format", "json"
    )
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert [run["name"] for run in data["plugins"]] == ["dummy", "virustotal"]
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False


def vt_config(tmp_path: Path) -> Path:
    return write_config(
        tmp_path,
        {
            "virustotal": {
                "enabled": True,
                "api_key": "test-key",
                "min_interval_seconds": 0,
                "cache_ttl_seconds": 3600,
                "not_found_cache_ttl_seconds": 600,
            }
        },
    )


def vt_response(malicious: int = 0, suspicious: int = 0, sha256: str | None = None) -> dict:
    results = {}
    for index in range(malicious):
        name = f"Engine{index}"
        results[name] = {"engine_name": name, "category": "malicious", "result": "Trojan.Test"}
    for index in range(suspicious):
        name = f"Suspicious{index}"
        results[name] = {"engine_name": name, "category": "suspicious", "result": "Suspicious.Pack"}
    return {
        "data": {
            "type": "file",
            "id": sha256 or hash_bytes(b"hello vet\n").sha256,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": 5,
                    "harmless": 60,
                    "timeout": 0,
                    "confirmed-timeout": 0,
                    "failure": 0,
                    "type-unsupported": 1,
                },
                "last_analysis_results": results,
                "names": ["sample.txt"],
                "meaningful_name": "sample.txt",
                "reputation": 0,
                "last_analysis_date": 1_766_000_000,
                "type_description": "Text",
            },
        }
    }


def install_vt_transport(monkeypatch, handler):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    transport = httpx.MockTransport(recording)

    def fake_build_client(config):
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr("vet.scanners.virustotal._build_client", fake_build_client)
    return calls


def test_scan_with_virustotal_clean_is_pass_and_cached(runner, tmp_path, sample_file, monkeypatch):
    config = vt_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET"
        assert request.content == b""
        assert str(request.url) == f"https://www.virustotal.com/api/v3/files/{hash_file(sample_file).sha256}"
        assert request.headers["x-apikey"] == "test-key"
        return httpx.Response(200, json=vt_response(sha256=hash_file(sample_file).sha256))

    calls = install_vt_transport(monkeypatch, handler)
    first = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert first.exit_code == 0, first.output
    data = json.loads(first.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert data["findings"][0]["check"] == "virustotal"
    assert data["findings"][0]["severity"] == "info"
    assert data["findings"][0]["status"] == "complete"
    assert "test-key" not in first.stdout

    second = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert second.exit_code == 0, second.output
    second_data = json.loads(second.stdout)
    assert second_data["findings"][0]["details"]["cached"] is True
    assert len(calls) == 1, "second scan must be served from the local cache"


def test_scan_with_virustotal_malicious_is_reject_exit_two(runner, tmp_path, sample_file, monkeypatch):
    config = vt_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256
    install_vt_transport(
        monkeypatch,
        lambda request: httpx.Response(
            200, json=vt_response(malicious=4, sha256=sample_sha)
        ),
    )
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 2, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REJECT"
    assert data["complete"] is True
    assert data["findings"][0]["severity"] == "critical"
    assert "4 of" in data["findings"][0]["title"]
    stored = db_for(config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.verdict is Verdict.REJECT


def test_scan_with_virustotal_weak_signal_is_review(runner, tmp_path, sample_file, monkeypatch):
    config = vt_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256
    install_vt_transport(
        monkeypatch,
        lambda request: httpx.Response(
            200, json=vt_response(malicious=1, sha256=sample_sha)
        ),
    )
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is True
    assert data["findings"][0]["severity"] == "medium"


def test_scan_with_virustotal_not_found_is_review_incomplete(runner, tmp_path, sample_file, monkeypatch):
    config = vt_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256

    def not_found(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            404,
            json={
                "error": {
                    "code": "NotFoundError",
                    "message": f'File "{sample_sha}" not found',
                }
            },
        )

    calls = install_vt_transport(monkeypatch, not_found)
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    finding = data["findings"][0]
    assert finding["status"] == "incomplete"
    assert "No VirusTotal record" in finding["title"]
    assert finding["details"]["queried_sha256"] == sample_sha
    assert finding["details"]["http_status"] == 404
    assert finding["details"]["provider_error_code"] == "NotFoundError"
    assert "api key" not in result.output.lower()

    cached = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert cached.exit_code == 1
    assert len(calls) == 1
    assert json.loads(cached.stdout)["findings"][0]["details"]["cached"] is True


def test_scan_refresh_lookups_bypasses_cached_negative_result(
    runner, tmp_path, sample_file, monkeypatch
):
    config = vt_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256
    request_count = {"value": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        request_count["value"] += 1
        if request_count["value"] == 1:
            return httpx.Response(
                404,
                json={
                    "error": {
                        "code": "NotFoundError",
                        "message": f'File "{sample_sha}" not found',
                    }
                },
            )
        return httpx.Response(200, json=vt_response(sha256=sample_sha))

    calls = install_vt_transport(monkeypatch, handler)
    first = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert first.exit_code == 1, first.output
    first_finding = json.loads(first.stdout)["findings"][0]
    assert "No VirusTotal record" in first_finding["title"]
    assert first_finding["details"]["cached"] is False
    assert "fresh lookup" in first_finding["evidence"]
    assert "same SHA-256" in first_finding["evidence"]
    assert "--refresh-lookups" in first_finding["evidence"]

    cached = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert cached.exit_code == 1, cached.output
    cached_finding = json.loads(cached.stdout)["findings"][0]
    assert cached_finding["details"]["cached"] is True
    assert "(cached)" in cached_finding["title"]
    assert "Refresh cached lookups" in cached_finding["evidence"]
    assert len(calls) == 1

    db = db_for(config)
    with sqlite3.connect(db.path) as connection:
        keys = {
            row[0]
            for row in connection.execute(
                "SELECT cache_key FROM reputation_cache WHERE provider = 'virustotal'"
            )
        }
    last_request_key = next(key for key in keys if key.endswith("last_request"))
    not_before_key = last_request_key[: -len("last_request")] + "not_before"
    db.cache_set("virustotal", not_before_key, {"ts": 0.0}, 3600)

    refreshed = invoke(
        runner, config, "scan", str(sample_file), "--refresh-lookups", "--format", "json"
    )
    assert refreshed.exit_code == 0, refreshed.output
    data = json.loads(refreshed.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert data["findings"][0]["details"]["cached"] is False
    assert "no detections" in data["findings"][0]["title"].lower()
    assert len(calls) == 2
    assert "api key" not in refreshed.output.lower()

    with sqlite3.connect(db.path) as connection:
        keys_after = {
            row[0]
            for row in connection.execute(
                "SELECT cache_key FROM reputation_cache WHERE provider = 'virustotal'"
            )
        }
    assert last_request_key in keys_after
    assert not_before_key in keys_after


@pytest.mark.parametrize("status", [401, 429, 500, 503])
def test_scan_with_virustotal_failures_is_review_incomplete(runner, tmp_path, sample_file, monkeypatch, status):
    config = vt_config(tmp_path)
    install_vt_transport(monkeypatch, lambda request: httpx.Response(status))
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    assert data["findings"][0]["status"] == "incomplete"
    assert str(status) in data["findings"][0]["title"]


# --------------------------------------------- opt-in VirusTotal upload flow
def vt_upload_config(tmp_path: Path) -> Path:
    return write_config(
        tmp_path,
        {
            "virustotal": {
                "enabled": True,
                "api_key": "test-key",
                "min_interval_seconds": 0,
                "cache_ttl_seconds": 3600,
                "not_found_cache_ttl_seconds": 600,
                "upload_poll_interval_seconds": 0,
                "upload_poll_timeout_seconds": 5,
                "upload_max_file_size_mb": 650,
            }
        },
    )


def vt_not_found(sha256: str) -> httpx.Response:
    return httpx.Response(
        404,
        json={
            "error": {
                "code": "NotFoundError",
                "message": f'File "{sha256}" not found',
            }
        },
    )


def vt_completed_analysis(analysis_id: str = "analysis-cli") -> dict:
    return {
        "data": {
            "type": "analysis",
            "id": analysis_id,
            "attributes": {
                "status": "completed",
                "stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 5,
                    "harmless": 60,
                    "timeout": 0,
                    "confirmed-timeout": 0,
                    "failure": 0,
                    "type-unsupported": 1,
                },
                "results": {},
            },
        }
    }


def test_scan_with_upload_to_virustotal_uploads_after_confirmed_404(
    runner, tmp_path, sample_file, monkeypatch
):
    config = vt_upload_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256
    sample_bytes = sample_file.read_bytes()
    state = {"file_gets": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST":
            assert url == "https://www.virustotal.com/api/v3/files"
            assert request.headers["x-apikey"] == "test-key"
            assert request.headers["content-type"].startswith("multipart/form-data; boundary=")
            assert sample_bytes in request.content
            return httpx.Response(
                200, json={"data": {"type": "analysis", "id": "analysis-cli"}}
            )
        if url.endswith("/analyses/analysis-cli"):
            assert request.headers["x-apikey"] == "test-key"
            return httpx.Response(200, json=vt_completed_analysis())
        assert url == f"https://www.virustotal.com/api/v3/files/{sample_sha}"
        state["file_gets"] += 1
        if state["file_gets"] == 1:
            return vt_not_found(sample_sha)
        return httpx.Response(200, json=vt_response(sha256=sample_sha))

    calls = install_vt_transport(monkeypatch, handler)
    result = invoke(
        runner,
        config,
        "scan",
        str(sample_file),
        "--upload-to-virustotal",
        "--format",
        "json",
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    finding = data["findings"][0]
    assert finding["check"] == "virustotal"
    assert finding["status"] == "complete"
    assert finding["details"]["uploaded_by_vet"] is True
    assert finding["details"]["analysis_id"] == "analysis-cli"
    assert finding["details"]["analysis_attempts"] == 1
    assert finding["details"]["lookup_http_status"] == 404
    assert finding["details"]["upload_endpoint"] == "files"
    assert "VET uploaded this file to VirusTotal" in finding["evidence"]
    assert "test-key" not in result.stdout
    assert "test-key" not in result.stderr
    assert [request.method for request in calls] == ["GET", "POST", "GET", "GET"]

    stored = db_for(config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.findings[0].details["uploaded_by_vet"] is True
    assert stored.findings[0].details["analysis_id"] == "analysis-cli"

    # A later plain scan reuses the cached uploaded report without new traffic.
    plain = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert plain.exit_code == 0, plain.output
    plain_finding = json.loads(plain.stdout)["findings"][0]
    assert plain_finding["details"]["cached"] is True
    assert plain_finding["details"]["uploaded_by_vet"] is True
    assert "cached report came from a VirusTotal upload" in plain_finding["evidence"]
    assert len(calls) == 4


def test_scan_without_upload_flag_never_uploads_and_optin_bypasses_cached_negative(
    runner, tmp_path, sample_file, monkeypatch
):
    config = vt_upload_config(tmp_path)
    sample_sha = hash_file(sample_file).sha256
    state = {"uploads": 0, "analysis_complete": False}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST":
            state["uploads"] += 1
            return httpx.Response(
                200, json={"data": {"type": "analysis", "id": "analysis-cli"}}
            )
        if "/analyses/" in url:
            state["analysis_complete"] = True
            return httpx.Response(200, json=vt_completed_analysis())
        assert url == f"https://www.virustotal.com/api/v3/files/{sample_sha}"
        if state["analysis_complete"]:
            return httpx.Response(200, json=vt_response(sha256=sample_sha))
        return vt_not_found(sample_sha)

    calls = install_vt_transport(monkeypatch, handler)
    default = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert default.exit_code == 1, default.output
    default_data = json.loads(default.stdout)
    assert default_data["verdict"] == "REVIEW"
    assert default_data["complete"] is False
    default_finding = default_data["findings"][0]
    assert default_finding["title"] == "No VirusTotal record for this hash"
    assert "uploaded_by_vet" not in default_finding["details"]
    assert "--upload-to-virustotal" in default_finding["evidence"]
    assert "Upload missing files to VirusTotal" in default_finding["evidence"]
    assert state["uploads"] == 0
    assert [request.method for request in calls] == ["GET"]

    opted_in = invoke(
        runner,
        config,
        "scan",
        str(sample_file),
        "--upload-to-virustotal",
        "--format",
        "json",
    )
    assert opted_in.exit_code == 0, opted_in.output
    opted_data = json.loads(opted_in.stdout)
    assert opted_data["verdict"] == "PASS"
    assert opted_data["complete"] is True
    opted_finding = opted_data["findings"][0]
    assert opted_finding["details"]["uploaded_by_vet"] is True
    assert opted_finding["details"]["cached"] is False
    assert opted_finding["details"]["analysis_id"] == "analysis-cli"
    assert state["uploads"] == 1
    # First default lookup, then the opted-in fresh lookup + upload + poll +
    # final report fetch (the cached negative was bypassed, not reused).
    assert [request.method for request in calls] == ["GET", "GET", "POST", "GET", "GET"]
    assert "test-key" not in opted_in.stdout

    cached = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert cached.exit_code == 0, cached.output
    assert json.loads(cached.stdout)["findings"][0]["details"]["cached"] is True
    assert len(calls) == 5
    assert state["uploads"] == 1


def test_scan_confidential_never_uploads_even_with_flag(
    runner, tmp_path, sample_file, monkeypatch
):
    config = vt_upload_config(tmp_path)

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"no external request expected, got {request.method} {request.url}")

    calls = install_vt_transport(monkeypatch, handler)
    result = invoke(
        runner,
        config,
        "scan",
        str(sample_file),
        "--confidential",
        "--upload-to-virustotal",
        "--format",
        "json",
    )
    assert result.exit_code == 1, result.output
    assert calls == []
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    finding = data["findings"][0]
    assert finding["check"] == "virustotal"
    assert finding["status"] == "incomplete"
    assert finding["title"] == "External lookup skipped: virustotal"
    assert finding["details"]["confidential"] is True
    assert "test-key" not in result.output
    log_text = (tmp_path / "state" / "vet.log").read_text(encoding="utf-8")
    assert "scan upload to virustotal skipped: artifact is confidential" in log_text
    assert "test-key" not in log_text


def test_scan_upload_flag_without_virustotal_plugin_is_ignored(
    runner, app_config, sample_file
):
    result = invoke(
        runner,
        app_config,
        "scan",
        str(sample_file),
        "--plugin",
        "dummy",
        "--upload-to-virustotal",
        "--format",
        "json",
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert [run["name"] for run in data["plugins"]] == ["dummy"]
    log_text = (app_config.parent / "state" / "vet.log").read_text(encoding="utf-8")
    assert "upload to virustotal requested but the virustotal plugin is not selected" in log_text
