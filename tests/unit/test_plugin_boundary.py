from __future__ import annotations

from datetime import UTC, datetime

import pytest

from helpers import make_finding, write_config
from vet.core.config import load_config
from vet.core.models import CheckStatus, Finding, Severity, Verdict
from vet.core.pipeline import ScanEngine
from vet.scanners.base import (
    ExternalScannerPlugin,
    PluginMetadata,
    ScannerPlugin,
)
from vet.scanners.worker import WorkerOutcome
from vet.storage.db import Database
from vet.trust.models import CheckResult, ToolVerification

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)


def make_engine(tmp_path, *, trust=None) -> ScanEngine:
    config = load_config(write_config(tmp_path))
    return ScanEngine(
        config, Database(config.storage.db_path), trust=trust, clock=lambda: NOW
    )


class FakeTrust:
    def __init__(self, result: ToolVerification) -> None:
        self.result = result
        self.calls: list[str] = []

    def verify(self, tool_name: str, *, now=None) -> ToolVerification:
        self.calls.append(tool_name)
        return self.result


def tool_result(
    *, trusted: bool, version: str | None = None, tool: str = "demo-scanner"
) -> ToolVerification:
    return ToolVerification(
        tool=tool,
        status="trusted" if trusted else "signature_invalid",
        trusted=trusted,
        pinned_version="1.2.3",
        observed_version=version,
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path="C:/tool/scan.exe",
        checks=(
            CheckResult(
                "signature",
                trusted,
                "verified" if trusted else "signature invalid",
            ),
        ),
        reasons=("All trust checks passed.",) if trusted else ("signature: invalid",),
        verified_at=NOW,
    )


class ExternalAdapter(ExternalScannerPlugin):
    def __init__(
        self,
        *,
        name: str = "external",
        requires_tool: str | None = "demo-scanner",
        request: object = None,
        request_error: Exception | None = None,
        command_error: Exception | None = None,
        timeout_seconds: float | None = 7.5,
    ) -> None:
        self.metadata = PluginMetadata(
            name=name,
            version="2.0.0",
            description="test external scanner adapter",
            kind="scanner",
            requires_tool=requires_tool,
            execution="external",
            timeout_seconds=timeout_seconds,
        )
        super().__init__(None)
        self.request = request if request is not None else {"adapter": "selftest"}
        self.request_error = request_error
        self.command_error = command_error
        self.built: list[object] = []
        self.run_calls = 0

    def build_worker_request(self, artifact):
        self.built.append(artifact)
        if self.request_error is not None:
            raise self.request_error
        return self.request

    def worker_command(self):
        if self.command_error is not None:
            raise self.command_error
        return ["fake-worker"]

    def run(self, artifact):
        self.run_calls += 1
        return super().run(artifact)


class RecordingPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="plain-external",
        version="1.0.0",
        description="misconfigured external plugin",
        execution="external",
        requires_tool="demo-scanner",
    )

    def __init__(self, metadata: PluginMetadata | None = None) -> None:
        if metadata is not None:
            self.metadata = metadata
        super().__init__(None)
        self.run_calls = 0

    def run(self, artifact):
        self.run_calls += 1
        return [make_finding(check=self.metadata.name, title="should not run")]


def use_plugins(monkeypatch, *plugins: ScannerPlugin) -> None:
    monkeypatch.setattr(
        "vet.core.pipeline.build_plugins",
        lambda config, db, names, **kwargs: list(plugins),
    )


def install_worker(monkeypatch, outcome: WorkerOutcome):
    calls: list[dict] = []

    def fake_execute_worker(request, *, command=None, timeout_seconds=None):
        calls.append(
            {
                "request": request,
                "command": command,
                "timeout_seconds": timeout_seconds,
            }
        )
        return outcome

    monkeypatch.setattr("vet.core.pipeline.execute_worker", fake_execute_worker)
    return calls


def test_trusted_external_plugin_runs_only_in_worker(tmp_path, sample_file, monkeypatch):
    plugin = ExternalAdapter()
    use_plugins(monkeypatch, plugin)
    outcome = WorkerOutcome(
        ok=True,
        findings=(make_finding(check="external", title="Worker scan clean"),),
        tool_version="worker-reported-2.0",
        signature_db_version="db-2026-12",
        exit_code=0,
        duration_ms=19,
        worker_version="1.0.0",
    )
    calls = install_worker(monkeypatch, outcome)
    trust = FakeTrust(tool_result(trusted=True, version=None))
    engine = make_engine(tmp_path, trust=trust)

    report = engine.scan_path(sample_file, ["external"])

    assert plugin.run_calls == 0, "ExternalScannerPlugin.run must never be called in-process"
    assert len(plugin.built) == 1
    assert plugin.built[0].sha256 == report.artifact.sha256
    assert trust.calls == ["demo-scanner"]
    assert calls == [
        {
            "request": {"adapter": "selftest"},
            "command": ["fake-worker"],
            "timeout_seconds": 7.5,
        }
    ]
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert any(finding.title == "Worker scan clean" for finding in report.findings)
    run = report.plugins[0]
    assert run.name == "external"
    assert run.version == "2.0.0"
    assert run.kind == "scanner"
    assert run.tool == "demo-scanner"
    assert run.tool_verified is True
    assert run.tool_version == "worker-reported-2.0"
    assert run.signature_db_version == "db-2026-12"
    assert run.exit_code == 0
    assert run.timed_out is False
    assert run.worker_version == "1.0.0"
    assert run.sandbox_mode == "process"
    verified = engine.db.latest_tool_verification("demo-scanner")
    assert verified is not None
    assert verified.trusted is True


def test_trusted_tool_version_prefers_pin_observation(tmp_path, sample_file, monkeypatch):
    plugin = ExternalAdapter()
    use_plugins(monkeypatch, plugin)
    install_worker(
        monkeypatch,
        WorkerOutcome(
            ok=True,
            findings=(make_finding(check="external", title="clean"),),
            tool_version="worker-2.0",
            exit_code=0,
        ),
    )
    trust = FakeTrust(tool_result(trusted=True, version="4.18.26110.10"))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)
    assert report.plugins[0].tool_version == "4.18.26110.10"


def test_untrusted_tool_never_calls_builder_or_worker(tmp_path, sample_file, monkeypatch):
    plugin = ExternalAdapter()
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=False, version="4.0.0"))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    assert plugin.built == []
    assert plugin.run_calls == 0
    assert calls == []
    assert trust.calls == ["demo-scanner"]
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = report.findings[0]
    assert finding.check == "external"
    assert finding.status is CheckStatus.INCOMPLETE
    assert "not trusted" in finding.title
    assert "signature: invalid" in finding.evidence
    run = report.plugins[0]
    assert run.tool == "demo-scanner"
    assert run.tool_verified is False
    assert run.tool_version == "4.0.0"
    assert run.sandbox_mode is None
    assert run.exit_code is None
    assert run.worker_version is None
    assert run.timed_out is False


@pytest.mark.parametrize(
    "metadata",
    [
        PluginMetadata(
            name="plain-external",
            version="1.0.0",
            description="not an adapter subclass",
            execution="external",
            requires_tool="demo-scanner",
        ),
        PluginMetadata(
            name="plain-external",
            version="1.0.0",
            description="adapter missing requires_tool",
            execution="external",
            requires_tool=None,
        ),
    ],
)
def test_misconfigured_external_plugin_is_not_run(tmp_path, sample_file, monkeypatch, metadata):
    plugin = RecordingPlugin(metadata)
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=True))
    engine = make_engine(tmp_path, trust=trust)
    # For the requires_tool=None case this is still a non-ExternalScannerPlugin
    # instance, so the pipeline rejects both shapes before any worker call.
    report = engine.scan_path(sample_file)

    assert plugin.run_calls == 0
    assert calls == []
    assert trust.calls == []
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "External plugin is not configured for worker execution"
    assert "requires_tool" in finding.evidence
    run = report.plugins[0]
    assert run.tool == metadata.requires_tool
    assert run.tool_verified is None
    assert run.sandbox_mode is None


def test_adapter_subclass_missing_requires_tool_is_not_run(tmp_path, sample_file, monkeypatch):
    plugin = ExternalAdapter(requires_tool=None)
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=True))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    assert plugin.run_calls == 0
    assert plugin.built == []
    assert calls == []
    assert trust.calls == []
    assert report.findings[0].title == "External plugin is not configured for worker execution"
    assert report.complete is False


def test_invalid_execution_class_is_not_run(tmp_path, sample_file, monkeypatch):
    plugin = RecordingPlugin(
        PluginMetadata(
            name="bad-class",
            version="1.0.0",
            description="unknown execution class",
            execution="wild-west",
            requires_tool="demo-scanner",
        )
    )
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=True))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    assert plugin.run_calls == 0
    assert calls == []
    assert trust.calls == []
    finding = report.findings[0]
    assert finding.check == "bad-class"
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Plugin has an invalid execution class"
    assert "wild-west" in finding.evidence
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.plugins[0].sandbox_mode is None


@pytest.mark.parametrize(
    ("request_payload", "request_error"),
    [
        (None, RuntimeError("request builder crashed")),
        ("not-a-dict", None),
    ],
)
def test_worker_request_build_failure_is_incomplete(
    tmp_path, sample_file, monkeypatch, request_payload, request_error
):
    plugin = ExternalAdapter(request=request_payload, request_error=request_error)
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=True, version="4.18"))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    assert calls == [], "a failed request must never start a worker"
    assert plugin.run_calls == 0
    assert len(plugin.built) == 1
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "External plugin failed to build a worker request"
    if request_error is not None:
        assert "RuntimeError: request builder crashed" in finding.evidence
    else:
        assert "TypeError" in finding.evidence
    run = report.plugins[0]
    assert run.tool_verified is True
    assert run.tool_version == "4.18"
    assert run.sandbox_mode is None
    assert run.exit_code is None


def test_worker_command_failure_does_not_start_worker(tmp_path, sample_file, monkeypatch):
    plugin = ExternalAdapter(command_error=RuntimeError("no command"))
    use_plugins(monkeypatch, plugin)
    calls = install_worker(monkeypatch, WorkerOutcome(ok=True, findings=()))
    trust = FakeTrust(tool_result(trusted=True))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    assert calls == []
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert "RuntimeError: no command" in finding.evidence
    assert report.plugins[0].sandbox_mode is None
    assert report.complete is False


@pytest.mark.parametrize(
    ("outcome", "expected_evidence", "expected_title"),
    [
        (
            WorkerOutcome(
                ok=False,
                error="worker crashed",
                exit_code=9,
                timed_out=True,
                worker_version="1.0.0",
                signature_db_version="db-1",
            ),
            "worker crashed",
            "External scanner worker failed",
        ),
        (
            WorkerOutcome(ok=True, findings=(), error=""),
            "Worker returned no usable findings.",
            "External scanner worker failed",
        ),
    ],
)
def test_worker_failure_or_empty_outcome_is_incomplete(
    tmp_path,
    sample_file,
    monkeypatch,
    outcome,
    expected_evidence,
    expected_title,
):
    plugin = ExternalAdapter()
    use_plugins(monkeypatch, plugin)
    install_worker(monkeypatch, outcome)
    trust = FakeTrust(tool_result(trusted=True))
    report = make_engine(tmp_path, trust=trust).scan_path(sample_file)

    finding = report.findings[0]
    assert finding.check == "external"
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == expected_title
    assert finding.evidence == expected_evidence
    assert finding.details["timed_out"] is outcome.timed_out
    assert finding.details["exit_code"] == outcome.exit_code
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    run = report.plugins[0]
    assert run.exit_code == outcome.exit_code
    assert run.timed_out is outcome.timed_out
    assert run.worker_version == outcome.worker_version
    assert run.sandbox_mode == "process"


def test_external_success_deep_copies_worker_findings(tmp_path, sample_file, monkeypatch):
    retained = Finding(
        check="external",
        severity=Severity.INFO,
        status=CheckStatus.COMPLETE,
        title="clean",
        details={"nested": {"value": 1}},
    )
    plugin = ExternalAdapter()
    use_plugins(monkeypatch, plugin)
    install_worker(monkeypatch, WorkerOutcome(ok=True, findings=(retained,)))
    trust = FakeTrust(tool_result(trusted=True))
    engine = make_engine(tmp_path, trust=trust)
    report = engine.scan_path(sample_file)

    retained.details["nested"]["value"] = 99
    assert report.findings[0].details == {"nested": {"value": 1}}
    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.findings[0].details == {"nested": {"value": 1}}
