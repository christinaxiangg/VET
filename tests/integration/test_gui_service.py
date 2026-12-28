from __future__ import annotations

import hashlib
import io
import tarfile
import threading
from pathlib import Path

import httpx
import pytest

from helpers import make_artifact, make_finding, make_report, write_config
from vet.core.config import load_config
from vet.core.errors import ApprovalError, ConfigError, IntakeError, StorageError
from vet.core.models import CheckStatus, Severity, Verdict
from vet.gui.service import GuiScanService
from vet.intake.hashing import hash_bytes, hash_file
from vet.storage.db import Database


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def test_default_gui_scan_without_virustotal_key_is_review_incomplete(app_config, sample_file):
    original = sample_file.read_bytes()
    outcome = GuiScanService(app_config).scan(sample_file)
    report = outcome.report

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.findings[0].check == "virustotal"
    assert report.findings[0].status is CheckStatus.INCOMPLETE
    assert "VirusTotal API key not configured" in report.findings[0].title
    assert outcome.approval is None
    assert outcome.reports_dir == app_config.parent / "state" / "reports"
    assert outcome.html_report_path == outcome.reports_dir / f"{report.scan_id}.html"

    # The same report the CLI would store is persisted, and the file is untouched.
    stored = db_for(app_config).get_report(report.scan_id)
    assert stored is not None
    assert stored.verdict is Verdict.REVIEW
    assert stored.complete is False
    assert sample_file.read_bytes() == original
    assert (app_config.parent / "state" / "vet.log").is_file()


def test_gui_scan_with_dummy_plugin_passes_and_is_stored(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    report = outcome.report

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [finding.check for finding in report.findings] == ["dummy"]
    assert report.findings[0].status is CheckStatus.COMPLETE

    scans = db_for(app_config).list_scans()
    assert len(scans) == 1
    assert scans[0].scan_id == report.scan_id
    assert scans[0].verdict is Verdict.PASS
    assert scans[0].sha256 == hash_file(sample_file).sha256


def test_gui_scan_includes_an_existing_approval_for_the_exact_sha256(app_config, sample_file):
    service = GuiScanService(app_config)
    first = service.scan(sample_file, plugin_names=("dummy",))
    digest = first.report.artifact.sha256
    assert first.approval is None

    db_for(app_config).add_approval(digest, "Verified against vendor hash", scan_id=first.report.scan_id)

    second = service.scan(sample_file, plugin_names=("dummy",))
    assert second.report.artifact.sha256 == digest
    assert second.approval is not None
    assert second.approval.sha256 == digest
    assert second.approval.note == "Verified against vendor hash"
    assert second.approval.scan_id == first.report.scan_id


def test_gui_scan_write_html_creates_the_full_report(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    path = outcome.write_html()

    assert path == outcome.html_report_path
    assert path.is_file()
    html = path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert outcome.report.scan_id in html
    assert outcome.report.artifact.sha256 in html
    assert "sample.txt" in html
    assert "Dummy check completed" in html
    assert "A PASS means vet found no known problems" in html


def test_gui_scan_write_html_wraps_filesystem_errors(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    outcome.reports_dir.parent.mkdir(parents=True, exist_ok=True)
    outcome.reports_dir.write_text("this is a file, not a directory", encoding="utf-8")

    with pytest.raises(StorageError, match="Could not write HTML report"):
        outcome.write_html()


def test_gui_scan_rejects_missing_files_and_directories(app_config, tmp_path):
    service = GuiScanService(app_config)

    with pytest.raises(IntakeError, match="File not found"):
        service.scan(tmp_path / "missing-setup.exe")
    with pytest.raises(IntakeError, match="Not a regular file"):
        service.scan(tmp_path)
    assert not (app_config.parent / "state" / "vet.db").exists()


def test_gui_scan_refresh_lookups_bypasses_cached_negative_result(
    tmp_path, sample_file, monkeypatch
):
    config = write_config(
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
    sample_sha = hash_file(sample_file).sha256
    clean_body = {
        "data": {
            "type": "file",
            "id": sample_sha,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 10,
                    "harmless": 0,
                    "timeout": 0,
                    "confirmed-timeout": 0,
                    "failure": 0,
                    "type-unsupported": 0,
                },
                "last_analysis_results": {},
                "names": ["sample.txt"],
                "meaningful_name": "sample.txt",
            },
        }
    }
    responses = iter(
        [
            httpx.Response(
                404,
                json={
                    "error": {
                        "code": "NotFoundError",
                        "message": f'File "{sample_sha}" not found',
                    }
                },
            ),
            httpx.Response(200, json=clean_body),
        ]
    )
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return next(responses)

    transport = httpx.MockTransport(handler)

    def fake_build_client(_config):
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr("vet.scanners.virustotal._build_client", fake_build_client)
    service = GuiScanService(config)

    first = service.scan(sample_file)
    assert first.report.verdict is Verdict.REVIEW
    assert first.report.complete is False
    assert "No VirusTotal record" in first.report.findings[0].title
    assert first.report.findings[0].details["cached"] is False
    assert len(calls) == 1

    cached = service.scan(sample_file)
    assert len(calls) == 1
    assert cached.report.verdict is Verdict.REVIEW
    assert cached.report.findings[0].details["cached"] is True
    assert "Refresh cached lookups" in cached.report.findings[0].evidence

    refreshed = service.scan(sample_file, refresh_lookups=True)
    assert len(calls) == 2
    assert refreshed.report.verdict is Verdict.PASS
    assert refreshed.report.complete is True
    assert refreshed.report.findings[0].details["cached"] is False
    assert "no detections" in refreshed.report.findings[0].title.lower()
    log_text = (tmp_path / "state" / "vet.log").read_text(encoding="utf-8")
    assert "GUI scan requested target=local" in log_text
    assert "refresh=True" in log_text


def test_gui_scan_optin_upload_after_confirmed_404(tmp_path, sample_file, monkeypatch):
    config = write_config(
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
            }
        },
    )
    sample_sha = hash_file(sample_file).sha256
    sample_bytes = sample_file.read_bytes()
    clean_body = {
        "data": {
            "type": "file",
            "id": sample_sha,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "undetected": 10,
                    "harmless": 60,
                    "timeout": 0,
                    "confirmed-timeout": 0,
                    "failure": 0,
                    "type-unsupported": 0,
                },
                "last_analysis_results": {},
                "names": ["sample.txt"],
                "meaningful_name": "sample.txt",
            },
        }
    }
    state = {"uploads": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "POST":
            state["uploads"] += 1
            assert url == "https://www.virustotal.com/api/v3/files"
            assert sample_bytes in request.content
            return httpx.Response(
                200, json={"data": {"type": "analysis", "id": "analysis-gui"}}
            )
        if url.endswith("/analyses/analysis-gui"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "type": "analysis",
                        "id": "analysis-gui",
                        "attributes": {
                            "status": "completed",
                            "stats": {
                                "malicious": 0,
                                "suspicious": 0,
                                "undetected": 10,
                                "harmless": 60,
                                "timeout": 0,
                                "confirmed-timeout": 0,
                                "failure": 0,
                                "type-unsupported": 0,
                            },
                            "results": {},
                        },
                    }
                },
            )
        assert url == f"https://www.virustotal.com/api/v3/files/{sample_sha}"
        if state["uploads"]:
            return httpx.Response(200, json=clean_body)
        return httpx.Response(
            404,
            json={
                "error": {
                    "code": "NotFoundError",
                    "message": f'File "{sample_sha}" not found',
                }
            },
        )

    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    transport = httpx.MockTransport(recording)

    def fake_build_client(_config):
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr("vet.scanners.virustotal._build_client", fake_build_client)
    service = GuiScanService(config)

    # Default (checkbox off): hash-only lookup, confirmed 404 is cached negative.
    default = service.scan(sample_file)
    assert default.report.verdict is Verdict.REVIEW
    assert default.report.complete is False
    assert "No VirusTotal record" in default.report.findings[0].title
    assert state["uploads"] == 0
    assert [request.method for request in calls] == ["GET"]

    # Checkbox ticked: cached negative is bypassed and the missing file uploaded.
    uploaded = service.scan(sample_file, upload_to_virustotal=True)
    assert uploaded.report.verdict is Verdict.PASS
    assert uploaded.report.complete is True
    finding = uploaded.report.findings[0]
    assert finding.details["uploaded_by_vet"] is True
    assert finding.details["analysis_id"] == "analysis-gui"
    assert finding.details["cached"] is False
    assert "VET uploaded this file to VirusTotal" in finding.evidence
    assert state["uploads"] == 1
    # Default lookup, then the opted-in fresh lookup + upload + poll + report.
    assert [request.method for request in calls] == ["GET", "GET", "POST", "GET", "GET"]
    log_text = (tmp_path / "state" / "vet.log").read_text(encoding="utf-8")
    assert "upload=False" in log_text
    assert "upload=True" in log_text
    assert "test-key" not in log_text
    assert "test-key" not in str(uploaded.report.to_dict())

    # The cached uploaded report is reused by a later default scan.
    cached = service.scan(sample_file)
    assert cached.report.verdict is Verdict.PASS
    assert cached.report.findings[0].details["cached"] is True
    assert cached.report.findings[0].details["uploaded_by_vet"] is True
    assert len(calls) == 5


def test_gui_scan_reloads_config_on_every_scan(tmp_path, sample_file):
    config = write_config(tmp_path)
    service = GuiScanService(config)

    first = service.scan(sample_file, plugin_names=("dummy",))
    assert first.report.verdict is Verdict.PASS
    first_db = tmp_path / "state" / "vet.db"
    assert len(Database(first_db).list_scans()) == 1

    second_db = tmp_path / "second" / "vet.db"
    write_config(tmp_path, {"storage": {"db_path": second_db.as_posix()}})
    second = service.scan(sample_file, plugin_names=("dummy",))
    assert second.report.verdict is Verdict.PASS
    assert second.reports_dir == tmp_path / "second" / "reports"
    assert len(Database(second_db).list_scans()) == 1
    assert len(Database(first_db).list_scans()) == 1
    assert first.report.scan_id != second.report.scan_id


def test_gui_scan_raises_clean_errors_for_bad_config(tmp_path, sample_file):
    missing = tmp_path / "does-not-exist.yaml"
    with pytest.raises(ConfigError, match="Config file not found"):
        GuiScanService(missing).scan(sample_file)

    invalid = write_config(tmp_path)
    invalid.write_text("storage: [not closed", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        GuiScanService(invalid).scan(sample_file)


# ------------------------------------------------- package / repository scans
COMMIT = "0123456789abcdef0123456789abcdef01234567"
PYPI_BASE = "https://pypi.org/pypi"
GITHUB_API = "https://api.github.com"
CODELOAD = "https://codeload.github.com"


def tar_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def install_package_transport(
    monkeypatch, archive: bytes, *, name: str = "alpha", version: str = "1.0.0"
):
    filename = f"{name}-{version}.tar.gz"
    download_url = f"https://files.pythonhosted.org/packages/{filename}"
    digest = hashlib.sha256(archive).hexdigest()
    metadata = {
        "info": {
            "name": name,
            "version": version,
            "maintainer": "Alice Maintainer",
            "home_page": "https://alpha.example",
            "license": "MIT",
        },
        "urls": [
            {
                "url": download_url,
                "packagetype": "sdist",
                "digests": {"sha256": digest},
                "filename": filename,
                "upload_time_iso_8601": "2026-01-02T03:04:05Z",
                "yanked": False,
            }
        ],
    }
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path in (f"/pypi/{name}/json", f"/pypi/{name}/{version}/json"):
            return httpx.Response(200, json=metadata)
        if str(request.url) == download_url:
            return httpx.Response(200, content=archive)
        return httpx.Response(404, text=f"unexpected {request.url}")

    def build(_config) -> httpx.Client:
        return httpx.Client(
            transport=httpx.MockTransport(recording), follow_redirects=False
        )

    monkeypatch.setattr("vet.intake.package._build_client", build)
    return calls


def install_repo_transport(monkeypatch, archive: bytes):
    metadata = {
        "full_name": "acme/widget",
        "default_branch": "main",
        "created_at": "2020-01-01T00:00:00Z",
        "pushed_at": "2026-12-01T00:00:00Z",
        "archived": False,
        "license": {"spdx_id": "MIT", "name": "MIT License"},
        "description": "A widget",
    }
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        path = request.url.path
        if path == "/repos/acme/widget":
            return httpx.Response(200, json=metadata)
        if path == "/repos/acme/widget/commits/main":
            return httpx.Response(200, json={"sha": COMMIT})
        if path == "/repos/acme/widget/contributors":
            return httpx.Response(200, json=[{"login": "alice"}, {"login": "bob"}])
        if path == f"/acme/widget/tar.gz/{COMMIT}":
            return httpx.Response(200, content=archive)
        return httpx.Response(404, text=f"unexpected {path}")

    def build(_config) -> httpx.Client:
        return httpx.Client(
            transport=httpx.MockTransport(recording), follow_redirects=False
        )

    monkeypatch.setattr("vet.intake.repo._build_client", build)
    return calls


def test_gui_package_scan_uses_shared_workflow_and_renders_subject(
    app_config, monkeypatch
):
    archive = tar_bytes(
        {
            "alpha-1.0.0/PKG-INFO": b"Name: alpha\nVersion: 1.0.0\n",
            "alpha-1.0.0/setup.py": b"from setuptools import setup\nsetup(name='alpha')\n",
        }
    )
    calls = install_package_transport(monkeypatch, archive)
    outcome = GuiScanService(app_config).scan_package(
        "pypi", "alpha", "1.0.0", plugin_names=("package_provenance",)
    )
    report = outcome.report

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert report.artifact.package.registry == "pypi"
    assert report.artifact.package.name == "alpha"
    assert report.artifact.package.version == "1.0.0"
    assert report.artifact.package.integrity_verified is True
    assert report.artifact.sha256 == hash_bytes(archive).sha256
    assert outcome.approval is None
    assert [request.url.host for request in calls] == [
        "pypi.org",
        "files.pythonhosted.org",
    ]
    stored = db_for(app_config).get_report(report.scan_id)
    assert stored is not None
    assert stored.artifact.package.name == "alpha"

    html = outcome.write_html().read_text(encoding="utf-8")
    assert "Package provenance" in html
    assert "alpha" in html
    assert "1.0.0" in html
    assert hash_bytes(archive).sha256 in html
    assert "Registry integrity" in html

    log_text = (app_config.parent / "state" / "vet.log").read_text(encoding="utf-8")
    assert "GUI scan requested target=package registry=pypi name=alpha version=1.0.0" in log_text
    assert "workflow package start registry=pypi name=alpha version=1.0.0" in log_text
    assert "workflow package finish registry=pypi name=alpha version=1.0.0" in log_text
    assert "scan stored id=" in log_text


def test_gui_repo_scan_uses_shared_workflow_and_renders_provenance(
    app_config, monkeypatch
):
    archive = tar_bytes({"widget-main/README.md": b"# widget\n"})
    calls = install_repo_transport(monkeypatch, archive)
    outcome = GuiScanService(app_config).scan_repo(
        "https://github.com/acme/widget", plugin_names=("repo_provenance",)
    )
    report = outcome.report

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    repository = report.artifact.repository
    assert repository.full_name == "acme/widget"
    assert repository.commit_sha == COMMIT
    assert repository.metadata_complete is True
    assert repository.maintainers == ("alice", "bob")
    assert report.artifact.name == f"widget-{COMMIT[:12]}.tar.gz"
    assert report.artifact.sha256 == hash_bytes(archive).sha256
    assert [request.url.path for request in calls] == [
        "/repos/acme/widget",
        "/repos/acme/widget/commits/main",
        "/repos/acme/widget/contributors",
        f"/acme/widget/tar.gz/{COMMIT}",
    ]
    stored = db_for(app_config).get_report(report.scan_id)
    assert stored is not None
    assert stored.artifact.repository.commit_sha == COMMIT

    html = outcome.write_html().read_text(encoding="utf-8")
    assert "Repository provenance" in html
    assert "acme/widget" in html
    assert COMMIT in html
    assert "Metadata complete" in html

    log_text = (app_config.parent / "state" / "vet.log").read_text(encoding="utf-8")
    assert "GUI scan requested target=repo url=https://github.com/acme/widget ref=default" in log_text
    assert "workflow repo start url=https://github.com/acme/widget ref=default" in log_text
    assert f"workflow repo finish repo=acme/widget commit={COMMIT}" in log_text


def test_gui_package_scan_forwards_confidential_and_archive_options(
    app_config, monkeypatch
):
    archive = tar_bytes(
        {
            "alpha-1.0.0/PKG-INFO": b"Name: alpha\nVersion: 1.0.0\n",
            "alpha-1.0.0/alpha/__init__.py": b"VALUE = 1\n",
        }
    )
    calls = install_package_transport(monkeypatch, archive)
    outcome = GuiScanService(app_config).scan_package(
        "pypi", "alpha", "1.0.0", confidential=True, scan_archives=True
    )
    report = outcome.report

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.artifact.confidential is True
    findings = {finding.check: finding for finding in report.findings}
    for skipped in ("virustotal", "malwarebazaar", "osv"):
        assert findings[skipped].status is CheckStatus.INCOMPLETE
        assert findings[skipped].details["confidential"] is True
        assert "External lookup skipped" in findings[skipped].title
    assert findings["package_provenance"].status is CheckStatus.COMPLETE
    assert "archive" in [run.name for run in report.plugins]
    assert len(report.children) == 2
    assert sorted(child.artifact.name for child in report.children) == [
        "PKG-INFO",
        "__init__.py",
    ]
    # Confidential scans still fetch from the registry to obtain the package
    # bytes, but never contact any external lookup service.
    assert {request.url.host for request in calls} == {
        "pypi.org",
        "files.pythonhosted.org",
    }


def test_gui_package_and_repo_errors_are_clean_and_logged(
    app_config, tmp_path, monkeypatch
):
    service = GuiScanService(app_config)
    with pytest.raises(IntakeError, match="Invalid PyPI package name"):
        service.scan_package("pypi", "bad name")
    with pytest.raises(IntakeError, match="Unsupported repository host"):
        service.scan_repo("https://gitlab.com/acme/widget")

    calls = install_package_transport(
        monkeypatch, tar_bytes({"alpha-1.0.0/PKG-INFO": b"Name: alpha\n"})
    )
    with pytest.raises(IntakeError, match="HTTP 404"):
        service.scan_package("pypi", "alpha", "9.9.9")
    assert [request.url.host for request in calls] == ["pypi.org"]

    log_text = (app_config.parent / "state" / "vet.log").read_text(encoding="utf-8")
    assert "GUI package scan failed registry=pypi name=bad name version=latest" in log_text
    assert "GUI repository scan failed url=https://gitlab.com/acme/widget" in log_text
    assert "GUI package scan failed registry=pypi name=alpha version=9.9.9" in log_text


# ------------------------------------------------------- cancellation
def test_gui_scan_cancel_event_marks_scan_incomplete_and_skips_plugins(
    app_config, sample_file
):
    cancel = threading.Event()
    cancel.set()
    outcome = GuiScanService(app_config).scan(
        sample_file, plugin_names=("dummy",), cancel_event=cancel
    )
    report = outcome.report
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    cancelled = [finding for finding in report.findings if finding.check == "cancelled"]
    assert len(cancelled) == 1
    assert cancelled[0].status is CheckStatus.INCOMPLETE
    assert cancelled[0].details["cancelled"] is True
    assert "cancelled" in cancelled[0].title.lower()
    # The dummy plugin never ran because cancellation was already requested.
    assert "dummy" not in [finding.check for finding in report.findings]


# ------------------------------------------------------- human approval
def test_gui_approve_uses_the_shared_approval_service_and_exact_hash(
    app_config, sample_file
):
    service = GuiScanService(app_config)
    first = service.scan(sample_file, plugin_names=("dummy",))
    digest = first.report.artifact.sha256

    with pytest.raises(ApprovalError, match="note is required"):
        service.approve(digest, "   ")
    with pytest.raises(ApprovalError, match="64-character SHA-256"):
        service.approve("abc123", "verified")
    assert db_for(app_config).get_latest_approval(digest) is None

    outcome = service.approve(digest.upper(), "  Verified against vendor release  ")
    assert outcome.warning is None
    assert outcome.approval.sha256 == digest
    assert outcome.approval.note == "Verified against vendor release"
    assert outcome.approval.scan_id == first.report.scan_id
    assert outcome.scan_verdict is Verdict.PASS

    second = service.scan(sample_file, plugin_names=("dummy",))
    assert second.approval is not None
    assert second.approval.note == "Verified against vendor release"


def test_gui_approve_requires_force_for_reject_and_warns_for_review(app_config):
    db = db_for(app_config)
    review_artifact = make_artifact(b"review bytes", name="review.bin", path="C:/q/review.bin")
    review_report = make_report(
        [make_finding(severity=Severity.LOW, title="weak signal")],
        artifact=review_artifact,
    )
    db.save_report(review_report)
    service = GuiScanService(app_config)
    review_outcome = service.approve(review_artifact.sha256, "checked myself")
    assert review_outcome.scan_verdict is Verdict.REVIEW
    assert review_outcome.warning is not None
    assert "the latest verdict is REVIEW, not PASS" in review_outcome.warning

    reject_artifact = make_artifact(b"reject bytes", name="reject.bin", path="C:/q/reject.bin")
    reject_report = make_report(
        [make_finding(severity=Severity.CRITICAL, title="malware detected")],
        artifact=reject_artifact,
    )
    db.save_report(reject_report)
    with pytest.raises(ApprovalError, match="Refusing to approve"):
        service.approve(reject_artifact.sha256, "looks fine")
    assert db.get_latest_approval(reject_artifact.sha256) is None
    forced = service.approve(reject_artifact.sha256, "independently verified", force=True)
    assert forced.scan_verdict is Verdict.REJECT
    assert forced.forced is True
    assert "(recorded with --force)" in (forced.warning or "")
