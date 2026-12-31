from __future__ import annotations

import json
from pathlib import Path

import pytest

from helpers import make_finding, make_report, write_config
from vet.core.config import load_config
from vet.core.errors import PluginError, UnknownPluginError
from vet.core.models import CheckStatus, Severity
from vet.scanners import worker
from vet.scanners.archive import ArchivePlugin
from vet.scanners.artifact import ArtifactProvenancePlugin
from vet.scanners.base import ExternalScannerPlugin, PluginMetadata
from vet.scanners.dummy import DummyCheck
from vet.scanners.registry import (
    THIRD_PARTY_PLUGINS_ENABLED,
    available_plugins,
    build_builtin_plugin,
    build_plugins,
    default_plugin_names,
    load_third_party_plugin,
    resolve_plugin_names,
)
from vet.scanners.virustotal import VirusTotalPlugin
from vet.scanners.worker import (
    ALLOWED_ENV_KEYS,
    PROTOCOL_VERSION,
    WORKER_VERSION,
    WorkerOutcome,
    execute_worker,
    worker_environment,
)
from vet.storage.db import Database


def test_worker_environment_is_allowlisted_and_redirects_temp(monkeypatch, tmp_path):
    monkeypatch.setenv("VET_DB_PATH", "secret.db")
    monkeypatch.setenv("VET_VIRUSTOTAL_API_KEY", "vt-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "api-secret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("USERPROFILE", "C:/Users/private")
    env = worker_environment(tmp_path)
    assert set(env) <= set(ALLOWED_ENV_KEYS) | {"TEMP", "TMP", "TMPDIR"}
    for key in ("TEMP", "TMP", "TMPDIR"):
        assert env[key] == str(tmp_path)
    for key in (
        "VET_DB_PATH",
        "VET_VIRUSTOTAL_API_KEY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "USERPROFILE",
    ):
        assert key not in env


def test_worker_environment_drops_unknown_variables(monkeypatch, tmp_path):
    monkeypatch.setenv("VET_LOG_FILE", "secret.log")
    monkeypatch.setenv("SOME_RANDOM_SECRET", "value")
    env = worker_environment(tmp_path)
    assert "VET_LOG_FILE" not in env
    assert "SOME_RANDOM_SECRET" not in env


def test_selftest_roundtrip_uses_temp_cwd_and_cleans_up(monkeypatch):
    monkeypatch.setenv("VET_DB_PATH", "C:/secret/vet.db")
    monkeypatch.setenv("VET_VIRUSTOTAL_API_KEY", "vt-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "api-secret")
    monkeypatch.setenv("RANDOM_SECRET", "hidden")
    outcome = execute_worker(
        {
            "adapter": "selftest",
            "artifact": {"sha256": "a" * 64, "name": "sample.txt"},
            "tool": "demo-tool",
            "options": {"answer": 42},
        }
    )
    assert isinstance(outcome, WorkerOutcome)
    assert outcome.ok is True
    assert outcome.error == ""
    assert outcome.tool_version == "selftest-1.0"
    assert outcome.signature_db_version == "selftest-signatures-1"
    assert outcome.exit_code == 0
    assert outcome.timed_out is False
    assert outcome.worker_version == WORKER_VERSION
    assert len(outcome.findings) == 1
    finding = outcome.findings[0]
    assert finding.check == "selftest"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "External selftest adapter completed"
    details = finding.details
    assert details["adapter"] == "selftest"
    assert details["artifact"]["sha256"] == "a" * 64
    assert details["options"] == {"answer": 42}
    assert details["tool"] == "demo-tool"
    cwd = Path(details["cwd"])
    assert cwd.name.startswith("vet-worker-")
    assert not cwd.exists(), "worker temp cwd must be removed after execution"
    assert details["env"]["TEMP"] == str(cwd)
    assert details["env"]["TMP"] == str(cwd)
    assert details["env"]["TMPDIR"] == str(cwd)
    env_keys = set(details["env_keys"])
    assert env_keys <= set(ALLOWED_ENV_KEYS) | {"TEMP", "TMP", "TMPDIR"}
    for secret in (
        "VET_DB_PATH",
        "VET_VIRUSTOTAL_API_KEY",
        "OPENAI_API_KEY",
        "RANDOM_SECRET",
        "USERPROFILE",
    ):
        assert secret not in env_keys
    serialized = json.dumps(details)
    assert "vt-secret" not in serialized
    assert "api-secret" not in serialized


def test_worker_has_no_database_path_and_verdict_database_is_untouched(tmp_path, monkeypatch):
    db = Database(tmp_path / "state" / "vet.db")
    report = make_report([make_finding(title="original verdict row")])
    db.save_report(report)
    monkeypatch.setenv("VET_DB_PATH", str(db.path))
    monkeypatch.setenv("VET_VIRUSTOTAL_API_KEY", "vt-secret")
    request = {
        "adapter": "selftest",
        "artifact": {"path": str(tmp_path / "sample.txt"), "sha256": "a" * 64},
        "tool": None,
        "options": {},
    }
    outcome = execute_worker(request)

    assert outcome.ok is True
    details = outcome.findings[0].details
    exposed = json.dumps({"request": request, "details": details})
    assert str(db.path) not in exposed
    assert "vet.db" not in exposed
    assert "VET_DB_PATH" not in details["env_keys"]
    assert "VET_VIRUSTOTAL_API_KEY" not in details["env_keys"]
    assert "vt-secret" not in exposed
    # The worker's working directory is temporary and removed afterwards,
    # while the pipeline's database still holds exactly the original report.
    assert not Path(details["cwd"]).exists()
    assert db.get_report(report.scan_id) == report
    assert [summary.scan_id for summary in db.list_scans()] == [report.scan_id]


def test_selftest_timeout_kills_worker_and_marks_timed_out():
    outcome = execute_worker(
        {"adapter": "selftest", "options": {"simulate": "timeout"}, "timeout_seconds": 0.4}
    )
    assert outcome.ok is False
    assert outcome.timed_out is True
    assert "timed out" in outcome.error


def test_selftest_crash_is_failure():
    outcome = execute_worker({"adapter": "selftest", "options": {"simulate": "crash"}})
    assert outcome.ok is False
    assert outcome.exit_code == 7
    assert "exited with code 7" in outcome.error


def test_selftest_malformed_output_is_failure():
    outcome = execute_worker({"adapter": "selftest", "options": {"simulate": "malformed"}})
    assert outcome.ok is False
    assert "malformed JSON" in outcome.error


def test_selftest_empty_findings_is_failure():
    outcome = execute_worker({"adapter": "selftest", "options": {"simulate": "empty"}})
    assert outcome.ok is False
    assert "no findings" in outcome.error


def test_selftest_output_flood_is_terminated():
    outcome = execute_worker(
        {"adapter": "selftest", "options": {"simulate": "flood"}},
        timeout_seconds=20,
        max_output_bytes=64 * 1024,
    )
    assert outcome.ok is False
    assert "output exceeded" in outcome.error


def test_unknown_adapter_is_failure():
    outcome = execute_worker({"adapter": "does-not-exist"})
    assert outcome.ok is False
    assert "Unknown worker adapter" in outcome.error


def test_missing_adapter_name_is_failure():
    outcome = execute_worker({"adapter": "   "})
    assert outcome.ok is False
    assert "no adapter name" in outcome.error


def test_missing_worker_command_is_failure():
    outcome = execute_worker(
        {"adapter": "selftest"}, command=["definitely-not-a-real-command-vet-test"]
    )
    assert outcome.ok is False
    assert "Could not start worker process" in outcome.error


def _response(**overrides):
    base = {
        "protocol": PROTOCOL_VERSION,
        "ok": True,
        "findings": [
            {
                "check": "selftest",
                "severity": "info",
                "status": "complete",
                "title": "clean",
                "evidence": "e",
                "details": {"k": "v"},
            }
        ],
    }
    base.update(overrides)
    return json.dumps(base).encode("utf-8")


def test_parse_response_rejects_empty_and_non_json():
    empty = worker._parse_response(b"  \n", "selftest", 0)
    assert empty.ok is False
    assert "without a response" in empty.error
    malformed = worker._parse_response(b"{not json", "selftest", 0)
    assert malformed.ok is False
    assert "malformed JSON" in malformed.error
    array = worker._parse_response(b"[]", "selftest", 0)
    assert array.ok is False
    assert "JSON object" in array.error


def test_parse_response_rejects_bad_protocol_and_failed_status():
    protocol = worker._parse_response(_response(protocol=99), "selftest", 0)
    assert protocol.ok is False
    assert "unsupported protocol" in protocol.error
    failed = worker._parse_response(
        _response(ok=False, error="boom", timed_out=True), "selftest", 1
    )
    assert failed.ok is False
    assert failed.timed_out is True
    assert "boom" in failed.error
    missing = worker._parse_response(
        _response(ok=False), "selftest", 0
    )
    assert missing.ok is False
    assert "worker reported failure" in missing.error


def test_parse_response_rejects_missing_empty_and_malformed_findings():
    missing = worker._parse_response(_response(findings=None), "selftest", 0)
    assert missing.ok is False
    assert "no findings" in missing.error
    empty = worker._parse_response(_response(findings=[]), "selftest", 0)
    assert empty.ok is False
    assert "no findings" in empty.error
    non_list = worker._parse_response(_response(findings={"a": 1}), "selftest", 0)
    assert non_list.ok is False
    non_object = worker._parse_response(_response(findings=[1]), "selftest", 0)
    assert non_object.ok is False
    assert "not a JSON object" in non_object.error
    bad_details = worker._parse_response(
        _response(
            findings=[
                {
                    "severity": "info",
                    "status": "complete",
                    "title": "x",
                    "details": ["not", "object"],
                }
            ]
        ),
        "selftest",
        0,
    )
    assert bad_details.ok is False
    assert "non-object details" in bad_details.error
    bad_finding = worker._parse_response(
        _response(findings=[{"severity": "not-a-severity", "status": "complete", "title": "x"}]),
        "selftest",
        0,
    )
    assert bad_finding.ok is False
    assert "malformed" in bad_finding.error
    missing_title = worker._parse_response(
        _response(findings=[{"severity": "info", "status": "complete"}]), "selftest", 0
    )
    assert missing_title.ok is False


def test_parse_response_forces_check_name_and_normalizes_optional_fields():
    outcome = worker._parse_response(
        _response(
            tool_version="",
            signature_db_version="sig-1",
            exit_code=True,
            duration_ms=-5,
            worker_version="w-1",
        ),
        "adapter-name",
        3,
    )
    assert outcome.ok is True
    # The worker cannot claim another check name: the parent forces its adapter.
    assert outcome.findings[0].check == "adapter-name"
    # Empty optional strings become None; booleans are not accepted as ints.
    assert outcome.tool_version is None
    assert outcome.signature_db_version == "sig-1"
    assert outcome.exit_code == 3
    assert outcome.duration_ms == 0
    assert outcome.worker_version == "w-1"


def test_parse_response_success_uses_reported_exit_and_duration():
    outcome = worker._parse_response(
        _response(
            exit_code=0,
            duration_ms=12,
            tool_version="tool-1",
            signature_db_version=None,
        ),
        "selftest",
        0,
    )
    assert outcome.ok is True
    assert outcome.exit_code == 0
    assert outcome.duration_ms == 12
    assert outcome.tool_version == "tool-1"
    assert outcome.signature_db_version is None


# --------------------------------------------------------------------- registry
def test_registry_metadata_for_builtin_plugins():
    plugins = available_plugins()
    assert set(plugins) == {
        "archive",
        "artifact",
        "bandit",
        "capa",
        "clamav",
        "defender",
        "die",
        "dummy",
        "floss",
        "gitleaks",
        "grype",
        "guarddog",
        "malwarebazaar",
        "osv",
        "osv_scanner",
        "package_provenance",
        "repo_provenance",
        "scorecard",
        "semgrep",
        "syft",
        "typosquat",
        "virustotal",
        "yara",
    }
    assert plugins["archive"].kind == "archive"
    assert plugins["archive"].default_enabled is False
    assert plugins["archive"].execution == "builtin"
    assert plugins["artifact"].kind == "provenance"
    assert plugins["artifact"].default_enabled is False
    assert plugins["artifact"].execution == "builtin"
    assert plugins["dummy"].default_enabled is False
    assert plugins["virustotal"].default_enabled is True
    assert default_plugin_names() == ["virustotal"]


def test_phase4_plugin_metadata_is_opt_in_external_and_tool_bound():
    from vet.scanners.engines import (
        BanditPlugin,
        CapaPlugin,
        DiePlugin,
        FlossPlugin,
        GitleaksPlugin,
        GrypePlugin,
        OsvScannerPlugin,
        SemgrepPlugin,
        SyftPlugin,
    )

    expected_tools = {
        "capa": "capa",
        "floss": "floss",
        "die": "die",
        "semgrep": "semgrep",
        "bandit": "bandit",
        "gitleaks": "gitleaks",
        "osv_scanner": "osv-scanner",
        "syft": "syft",
        "grype": "grype",
    }
    plugins = available_plugins()
    for name, tool in expected_tools.items():
        metadata = plugins[name]
        assert metadata.default_enabled is False, name
        assert metadata.execution == "external", name
        assert metadata.requires_tool == tool, name
        assert metadata.kind == "scanner", name
    assert GrypePlugin.extra_tools == {"syft": "syft"}
    for plugin_class in (
        CapaPlugin,
        FlossPlugin,
        DiePlugin,
        SemgrepPlugin,
        BanditPlugin,
        GitleaksPlugin,
        OsvScannerPlugin,
        SyftPlugin,
    ):
        assert plugin_class.extra_tools == {}, plugin_class.__name__
    assert all(
        name not in ("capa", "floss", "die", "semgrep", "bandit", "gitleaks", "osv_scanner", "syft", "grype")
        for name in default_plugin_names()
    )


def test_resolve_plugin_names_handles_case_commas_and_defaults():
    assert resolve_plugin_names(None) == ["virustotal"]
    assert resolve_plugin_names(["ARCHIVE, dummy", "archive"]) == ["archive", "dummy"]
    assert resolve_plugin_names([" "]) == ["virustotal"]
    with pytest.raises(UnknownPluginError) as excinfo:
        resolve_plugin_names(["nope"])
    assert (
        "Available: archive, artifact, bandit, capa, clamav, defender, die, dummy, "
        "floss, gitleaks, grype, guarddog, malwarebazaar, osv, osv_scanner, "
        "package_provenance, repo_provenance, scorecard, semgrep, syft, typosquat, "
        "virustotal, yara"
    ) in str(excinfo.value)


def test_build_builtin_plugin_constructs_each_plugin_and_rejects_unknown(tmp_path):
    config = load_config(write_config(tmp_path))
    db = Database(config.storage.db_path)
    assert isinstance(build_builtin_plugin("archive", config, db), ArchivePlugin)
    assert isinstance(build_builtin_plugin("artifact", config, db), ArtifactProvenancePlugin)
    assert isinstance(build_builtin_plugin("dummy", config, db), DummyCheck)
    assert isinstance(build_builtin_plugin("virustotal", config, db), VirusTotalPlugin)
    with pytest.raises(UnknownPluginError, match="Unknown plugin"):
        build_builtin_plugin("missing", config, db)


def test_build_plugins_and_builtin_are_independent(tmp_path):
    config = load_config(write_config(tmp_path))
    db = Database(config.storage.db_path)
    defaults = build_plugins(config, db)
    assert [plugin.metadata.name for plugin in defaults] == ["virustotal"]
    selected = build_plugins(config, db, ["dummy", "archive"])
    assert [plugin.metadata.name for plugin in selected] == ["dummy", "archive"]
    assert all(plugin.cache is not None for plugin in selected)


def test_build_plugins_only_opts_virustotal_into_upload(tmp_path):
    config = load_config(write_config(tmp_path))
    db = Database(config.storage.db_path)

    by_default = build_plugins(config, db, ["virustotal"])
    assert by_default[0].metadata.name == "virustotal"
    assert by_default[0]._upload is False

    opted_in = build_plugins(config, db, ["virustotal"], upload_to_virustotal=True)
    assert opted_in[0]._upload is True

    mixed = build_plugins(config, db, ["dummy", "virustotal"], upload_to_virustotal=True)
    assert [plugin.metadata.name for plugin in mixed] == ["dummy", "virustotal"]
    assert not hasattr(mixed[0], "_upload")
    assert mixed[1]._upload is True


def test_third_party_plugins_are_disabled():
    assert THIRD_PARTY_PLUGINS_ENABLED is False
    with pytest.raises(PluginError, match="Third-party in-process plugin loading is disabled"):
        load_third_party_plugin("C:/plugins/evil.py")


def test_external_scanner_plugin_run_refuses_in_process_execution():
    class Adapter(ExternalScannerPlugin):
        metadata = PluginMetadata(
            name="adapter",
            version="1.0.0",
            description="test adapter",
            execution="external",
            requires_tool="demo-tool",
        )

        def build_worker_request(self, artifact):
            return {"adapter": "selftest"}

    adapter = Adapter(None)
    with pytest.raises(PluginError, match="cannot run in-process"):
        adapter.run(None)


def test_archive_plugin_run_must_be_intercepted():
    from vet.scanners.archive import ArchivePlugin

    with pytest.raises(RuntimeError, match="intercepted by the scan pipeline"):
        ArchivePlugin(None).run(None)
