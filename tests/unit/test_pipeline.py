from __future__ import annotations

import re
import threading
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from helpers import make_artifact, make_finding, write_config
from vet.core.config import load_config
from vet.core.errors import UnknownPluginError
from vet.core.models import CheckStatus, Finding, Severity, Verdict
from vet.core.pipeline import ScanEngine
from vet.intake.hashing import hash_file
from vet.scanners.base import PluginMetadata, ScannerPlugin
from vet.storage.db import Database
from vet.trust.models import CheckResult, ToolVerification

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)


def make_engine(tmp_path: Path, *, trust=None) -> ScanEngine:
    config_path = write_config(tmp_path)
    config = load_config(config_path)
    return ScanEngine(config, Database(config.storage.db_path), trust=trust, clock=lambda: NOW)


class FakePlugin(ScannerPlugin):
    def __init__(self, metadata: PluginMetadata, *, findings=None, error: Exception | None = None):
        super().__init__(None)
        self.metadata = metadata
        self._findings = findings
        self._error = error
        self.calls = 0

    def run(self, artifact):
        self.calls += 1
        if self._error is not None:
            raise self._error
        return list(self._findings or [])


class FakeTrust:
    def __init__(self, result: ToolVerification) -> None:
        self.result = result
        self.calls: list[str] = []

    def verify(self, tool_name: str, *, now=None) -> ToolVerification:
        self.calls.append(tool_name)
        return self.result


def tool_result(*, trusted: bool, version: str | None = "4.18.26110.10") -> ToolVerification:
    return ToolVerification(
        tool="microsoft-defender-mpcmdrun",
        status="trusted" if trusted else "hash_mismatch",
        trusted=trusted,
        pinned_version="4.18.26110.10",
        observed_version=version,
        expected_sha256="a" * 64,
        observed_sha256="a" * 64 if trusted else "b" * 64,
        path="C:/tool/MpCmdRun.exe",
        checks=(CheckResult("sha256", trusted, "detail"),),
        reasons=("All 9 trust checks passed." if trusted else "sha256: SHA-256 mismatch",),
        verified_at=NOW,
    )


def use_plugins(monkeypatch, *plugins: ScannerPlugin) -> None:
    monkeypatch.setattr(
        "vet.core.pipeline.build_plugins",
        lambda config, db, names, **kwargs: list(plugins),
    )


def test_dummy_scan_is_pass_complete_and_persisted(tmp_path, sample_file):
    engine = make_engine(tmp_path)
    report = engine.scan_path(sample_file, ["dummy"])

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert report.created_at == NOW
    assert report.scan_id.startswith("20261219-210000-")
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "dummy"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert report.vet_version in finding.evidence
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", finding.evidence)
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", finding.details["timestamp"])
    assert finding.details["vet_version"] == report.vet_version
    assert finding.details["artifact_sha256"] == report.artifact.sha256
    assert [run.name for run in report.plugins] == ["dummy"]
    assert report.plugins[0].tool_verified is None
    assert engine.db.get_report(report.scan_id) == report


def test_local_scan_does_not_copy_or_modify_the_file(tmp_path, sample_file):
    original = sample_file.read_bytes()
    engine = make_engine(tmp_path)
    report = engine.scan_path(sample_file, ["dummy"])
    assert sample_file.read_bytes() == original
    assert report.artifact.path == str(sample_file.resolve())
    assert report.artifact.quarantined is False
    assert not (tmp_path / "quarantine").exists()


def test_default_plugins_without_api_key_give_review_incomplete(tmp_path, sample_file):
    engine = make_engine(tmp_path)
    report = engine.scan_path(sample_file)
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert [run.name for run in report.plugins] == ["virustotal"]
    finding = report.findings[0]
    assert finding.check == "virustotal"
    assert finding.status is CheckStatus.INCOMPLETE
    assert "api key" in finding.title.lower()
    assert any(reason.startswith("INCOMPLETE: virustotal") for reason in report.reasons)


def test_refresh_lookups_clears_only_selected_external_results(tmp_path, sample_file):
    engine = make_engine(tmp_path)
    digest = hash_file(sample_file).sha256
    result_key = f"virustotal:v1:test:result:{digest}"
    meta_key = "virustotal:v1:test:_meta:last_request"
    other_key = f"malwarebazaar:v1:test:result:{digest}"
    engine.db.cache_set("virustotal", result_key, {"found": False}, 600)
    engine.db.cache_set("virustotal", "legacy-held-result", {"found": False}, 600)
    engine.db.cache_set("virustotal", meta_key, {"ts": 1.0}, 3600)
    engine.db.cache_set("malwarebazaar", other_key, {"found": True}, 600)

    engine.scan_path(sample_file, ["virustotal"], refresh_lookups=True)
    assert engine.db.cache_get("virustotal", result_key) is None
    assert engine.db.cache_get("virustotal", "legacy-held-result") is None
    assert engine.db.cache_get("virustotal", meta_key) == {"ts": 1.0}
    assert engine.db.cache_get("malwarebazaar", other_key) == {"found": True}

    # A confidential scan never clears caches because it never performs lookups.
    engine.db.cache_set("virustotal", result_key, {"found": False}, 600)
    engine.scan_path(
        sample_file, ["virustotal"], confidential=True, refresh_lookups=True
    )
    assert engine.db.cache_get("virustotal", result_key) == {"found": False}


def test_upload_to_virustotal_is_forwarded_except_for_confidential(
    tmp_path, sample_file, monkeypatch
):
    captured: list[bool | None] = []
    plugin = FakePlugin(
        PluginMetadata(name="virustotal", version="1.0", description="capture"),
    )

    def fake_build_plugins(config, db, names, **kwargs):
        captured.append(kwargs.get("upload_to_virustotal"))
        return [plugin]

    monkeypatch.setattr("vet.core.pipeline.build_plugins", fake_build_plugins)
    engine = make_engine(tmp_path)

    engine.scan_path(sample_file, ["virustotal"], upload_to_virustotal=True)
    assert captured[-1] is True

    engine.scan_path(sample_file, ["virustotal"])
    assert captured[-1] is False

    engine.scan_path(
        sample_file, ["virustotal"], confidential=True, upload_to_virustotal=True
    )
    assert captured[-1] is False

    engine.scan_artifact(
        make_artifact(), ["virustotal"], upload_to_virustotal=True
    )
    assert captured[-1] is True

    engine.scan_artifact(
        replace(make_artifact(), confidential=True),
        ["virustotal"],
        upload_to_virustotal=True,
    )
    assert captured[-1] is False


def test_pipeline_binds_cancel_event_while_external_plugin_runs(
    tmp_path, sample_file, monkeypatch
):
    cancel = threading.Event()
    observed: list[threading.Event | None] = []

    class CancelAwarePlugin(FakePlugin):
        def __init__(self):
            super().__init__(
                PluginMetadata(name="virustotal", version="1.0", description="cancel")
            )
            self.bound: threading.Event | None = None

        def bind_cancel_event(self, cancel_event: threading.Event | None) -> None:
            self.bound = cancel_event

        def run(self, artifact):
            observed.append(self.bound)
            return super().run(artifact)

    plugin = CancelAwarePlugin()
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    engine.scan_path(
        sample_file,
        ["virustotal"],
        upload_to_virustotal=True,
        cancel_event=cancel,
    )
    assert observed == [cancel]
    assert plugin.bound is None


def test_unknown_plugin_name_is_rejected(tmp_path, sample_file):
    engine = make_engine(tmp_path)
    with pytest.raises(UnknownPluginError, match="no-such-plugin"):
        engine.scan_path(sample_file, ["no-such-plugin"])


def test_plugin_exception_fails_closed(tmp_path, sample_file, monkeypatch):
    plugin = FakePlugin(
        PluginMetadata(name="boom", version="1.0", description="raises"),
        error=RuntimeError("scanner crashed"),
    )
    use_plugins(monkeypatch, plugin)
    report = make_engine(tmp_path).scan_path(sample_file)
    assert plugin.calls == 1
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Plugin failed to complete"
    assert "RuntimeError: scanner crashed" in finding.evidence


def test_plugin_returning_no_findings_is_incomplete(tmp_path, sample_file, monkeypatch):
    plugin = FakePlugin(PluginMetadata(name="silent", version="1.0", description="empty"))
    use_plugins(monkeypatch, plugin)
    report = make_engine(tmp_path).scan_path(sample_file)
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.findings[0].status is CheckStatus.INCOMPLETE
    assert report.findings[0].title == "Plugin returned no findings"


def test_plugin_requiring_untrusted_tool_is_skipped(tmp_path, sample_file, monkeypatch):
    plugin = FakePlugin(
        PluginMetadata(
            name="defender",
            version="1.0",
            description="needs Defender",
            kind="scanner",
            requires_tool="microsoft-defender-mpcmdrun",
        ),
        findings=[make_finding(check="defender", title="clean")],
    )
    use_plugins(monkeypatch, plugin)
    trust = FakeTrust(tool_result(trusted=False))
    engine = make_engine(tmp_path, trust=trust)
    report = engine.scan_path(sample_file)

    assert plugin.calls == 0, "an untrusted scanner must never be executed"
    assert trust.calls == ["microsoft-defender-mpcmdrun"]
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "not trusted" in finding.title
    assert "SHA-256 mismatch" in finding.evidence
    run = report.plugins[0]
    assert run.tool == "microsoft-defender-mpcmdrun"
    assert run.tool_verified is False
    assert run.tool_version == "4.18.26110.10"
    recorded = engine.db.latest_tool_verification("microsoft-defender-mpcmdrun")
    assert recorded is not None
    assert recorded.trusted is False


def test_plugin_requiring_trusted_tool_runs_and_records_version(tmp_path, sample_file, monkeypatch):
    plugin = FakePlugin(
        PluginMetadata(
            name="defender",
            version="1.0",
            description="needs Defender",
            kind="scanner",
            requires_tool="microsoft-defender-mpcmdrun",
        ),
        findings=[
            Finding(
                check="defender",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="No threats found",
            )
        ],
    )
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path, trust=FakeTrust(tool_result(trusted=True)))
    report = engine.scan_path(sample_file)

    assert plugin.calls == 1
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    run = report.plugins[0]
    assert run.tool_verified is True
    assert run.tool_version == "4.18.26110.10"
    assert run.kind == "scanner"


def test_missing_lockfile_blocks_tool_plugin(tmp_path, sample_file, monkeypatch):
    plugin = FakePlugin(
        PluginMetadata(
            name="defender",
            version="1.0",
            description="needs Defender",
            requires_tool="microsoft-defender-mpcmdrun",
        ),
        findings=[make_finding(check="defender", title="clean")],
    )
    use_plugins(monkeypatch, plugin)
    config_path = write_config(
        tmp_path, {"tools": {"lockfile": (tmp_path / "missing.lock").as_posix()}}
    )
    config = load_config(config_path)
    engine = ScanEngine(config, Database(config.storage.db_path), clock=lambda: NOW)
    report = engine.scan_path(sample_file)

    assert plugin.calls == 0
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert "Trust store unavailable" in report.findings[0].evidence


def test_plugin_cannot_mutate_findings_after_return(tmp_path, sample_file, monkeypatch):
    retained = Finding(
        check="mut",
        severity=Severity.INFO,
        status=CheckStatus.COMPLETE,
        title="clean",
        details={"nested": {"value": 1}},
    )
    plugin = FakePlugin(
        PluginMetadata(name="mut", version="1.0", description="retains its finding"),
        findings=[retained],
    )
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)
    report = engine.scan_path(sample_file)

    retained.details["nested"]["value"] = 2
    assert report.findings[0].details == {"nested": {"value": 1}}
    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.findings[0].details == {"nested": {"value": 1}}


def test_untrusted_tool_cannot_hide_behind_other_clean_findings(tmp_path, sample_file, monkeypatch):
    trusted_info = FakePlugin(
        PluginMetadata(name="clean-check", version="1.0", description="info only"),
        findings=[make_finding(check="clean-check", title="all clear")],
    )
    blocked = FakePlugin(
        PluginMetadata(
            name="defender",
            version="1.0",
            description="needs Defender",
            requires_tool="microsoft-defender-mpcmdrun",
        ),
        findings=[make_finding(check="defender", title="clean")],
    )
    use_plugins(monkeypatch, trusted_info, blocked)
    engine = make_engine(tmp_path, trust=FakeTrust(tool_result(trusted=False)))
    report = engine.scan_path(sample_file)
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
