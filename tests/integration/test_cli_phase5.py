from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from helpers import make_finding, write_config
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import CheckStatus, Severity
from vet.intake.hashing import hash_bytes
from vet.scanners.base import PluginMetadata, ScannerPlugin
from vet.storage.db import Database

DIGEST = "a" * 64


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


class ScriptedCheck(ScannerPlugin):
    metadata = PluginMetadata(
        name="yara",
        version="1.0.0",
        description="Deterministic test check",
        kind="scanner",
        default_enabled=False,
    )

    def __init__(self, findings: list):
        super().__init__(None)
        self._findings = findings

    def run(self, artifact):
        return list(self._findings)


def install_check(monkeypatch, *findings) -> None:
    plugin = ScriptedCheck(list(findings))

    def _build(config, db, names, **kwargs):
        return [plugin]

    monkeypatch.setattr("vet.core.pipeline.build_plugins", _build)


def test_block_command_and_blocklist_hard_reject(runner, app_config, sample_file):
    digest = hash_bytes(sample_file.read_bytes()).sha256
    invalid = invoke(runner, app_config, "block", "not-a-sha", "--note", "bad")
    assert invalid.exit_code == 3
    assert "64-character SHA-256" in invalid.output

    no_note = invoke(runner, app_config, "block", digest)
    assert no_note.exit_code == 3
    assert "note is required" in no_note.output

    added = invoke(runner, app_config, "block", digest.upper(), "--note", "known bad")
    assert added.exit_code == 0, added.output
    assert "Blocklisted" in added.output
    assert db_for(app_config).get_blocklist(digest).note == "known bad"

    listed = invoke(runner, app_config, "block", "--list")
    assert listed.exit_code == 0, listed.output
    assert digest in listed.output

    scan = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "json")
    assert scan.exit_code == 2, scan.output
    data = json.loads(scan.stdout)
    assert data["verdict"] == "REJECT"
    assert data["report_schema_version"] == 3
    assert data["policy_version"] == "1.0"
    assert data["allow_block"]["blocklist_hit"]["sha256"] == digest
    assert data["allow_block"]["blocklist_hit"]["note"] == "known bad"
    assert any(reason.startswith("BLOCKLIST:") for reason in data["reasons"])
    assert data["coverage"]["status"] == "full"

    # Approval remains a separate human decision and does not alter the verdict.
    approved = invoke(runner, app_config, "approve", digest, "--note", "judgement", "--force")
    assert approved.exit_code == 0, approved.output
    assert "Warning" in approved.output
    report = invoke(runner, app_config, "report", data["scan_id"], "--format", "json")
    again = json.loads(report.stdout)
    assert again["verdict"] == "REJECT"
    assert again["approval"]["note"] == "judgement"


def test_allow_command_scoped_suppression_is_visible_in_reports(
    runner, tmp_path, sample_file, monkeypatch
):
    config = write_config(
        tmp_path,
        {
            "risk": {"required_plugins": ["yara"]},
        },
    )
    digest = hash_bytes(sample_file.read_bytes()).sha256
    finding = make_finding(
        check="yara",
        severity=Severity.MEDIUM,
        title="Suspicious installer",
        details={"rule": "installer_powershell"},
    )
    install_check(monkeypatch, finding)

    bad_check = invoke(
        runner, config, "allow", digest, "--note", "reviewed", "--check", "unknown_plugin"
    )
    assert bad_check.exit_code == 3
    assert "Unknown --check" in bad_check.output
    bad_expiry = invoke(
        runner, config, "allow", digest, "--note", "reviewed", "--expires", "2020-01-01"
    )
    assert bad_expiry.exit_code == 3
    assert "not in the future" in bad_expiry.output

    added = invoke(
        runner,
        config,
        "allow",
        digest,
        "--note",
        "verified installer",
        "--check",
        "yara",
        "--rule",
        "installer_powershell",
        "--expires",
        "2099-01-01",
    )
    assert added.exit_code == 0, added.output
    assert "Allowlisted" in added.output
    listed = invoke(runner, config, "allow", "--list")
    assert listed.exit_code == 0, listed.output
    assert digest in listed.output
    assert "installer_powershell" in listed.output

    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["score"] == 0
    assert data["coverage"]["status"] == "full"
    assert len(data["allow_block"]["suppressions"]) == 1
    suppression = data["allow_block"]["suppressions"][0]
    assert suppression["check"] == "yara"
    assert suppression["rule_id"] == "installer_powershell"
    assert suppression["fingerprint"] == finding.fingerprint
    assert suppression["note"] == "verified installer"
    assert any(reason.startswith("SUPPRESSED:") for reason in data["reasons"])

    terminal = invoke(runner, config, "report", data["scan_id"])
    assert terminal.exit_code == 0, terminal.output
    assert "SUPPRESSED yara" in terminal.output
    html_path = tmp_path / "allow.html"
    html = invoke(
        runner,
        config,
        "report",
        data["scan_id"],
        "--format",
        "html",
        "--output",
        str(html_path),
    )
    assert html.exit_code == 0, html.output
    assert "SUPPRESSED" in html_path.read_text(encoding="utf-8")


def test_allowlist_never_overrides_reject_or_incomplete(
    runner, tmp_path, sample_file, monkeypatch
):
    config = write_config(tmp_path, {"risk": {"required_plugins": ["yara"]}})
    digest = hash_bytes(sample_file.read_bytes()).sha256
    assert invoke(runner, config, "allow", digest, "--note", "allow all").exit_code == 0

    high = make_finding(check="yara", severity=Severity.HIGH, title="Trojan")
    install_check(monkeypatch, high)
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert json.loads(result.stdout)["verdict"] == "REJECT"
    assert json.loads(result.stdout)["allow_block"]["suppressions"] == []

    incomplete = make_finding(
        check="yara",
        severity=Severity.LOW,
        status=CheckStatus.INCOMPLETE,
        title="tool unavailable",
    )
    install_check(monkeypatch, incomplete)
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    assert data["allow_block"]["suppressions"] == []


def test_partial_coverage_caps_verdict_and_blocks_approval(runner, tmp_path, sample_file):
    # Explicit null means policy profile defaults: virustotal is required locally.
    config = write_config(tmp_path, {"risk": {"required_plugins": None}})
    digest = hash_bytes(sample_file.read_bytes()).sha256

    result = invoke(
        runner, config, "scan", str(sample_file), "--plugin", "dummy", "--format", "json"
    )
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is True
    assert data["score"] == 0
    assert data["coverage"]["status"] == "partial"
    assert data["coverage"]["required_plugins"] == ["virustotal"]
    assert data["coverage"]["missing_plugins"] == ["virustotal"]
    assert any(reason.startswith("COVERAGE: coverage=partial") for reason in data["reasons"])

    refused = invoke(runner, config, "approve", digest, "--note", "looks fine")
    assert refused.exit_code == 3
    assert "coverage=partial" in refused.output
    forced = invoke(runner, config, "approve", digest, "--note", "looks fine", "--force")
    assert forced.exit_code == 3
    assert "coverage=partial" in forced.output
    assert db_for(config).get_latest_approval(digest) is None


def test_deterministic_verdict_and_score_across_repeated_scans(
    runner, tmp_path, sample_file, monkeypatch
):
    config = write_config(tmp_path, {"risk": {"required_plugins": ["yara"]}})
    findings = [
        make_finding(
            check="yara",
            severity=Severity.MEDIUM,
            title="Suspicious installer",
            details={"rule": "installer_powershell"},
        ),
        make_finding(check="yara", severity=Severity.LOW, title="Weak signal"),
    ]
    install_check(monkeypatch, *findings)

    first = json.loads(
        invoke(runner, config, "scan", str(sample_file), "--format", "json").stdout
    )
    second = json.loads(
        invoke(runner, config, "scan", str(sample_file), "--format", "json").stdout
    )
    for key in (
        "verdict",
        "complete",
        "reasons",
        "policy_version",
        "score",
        "score_breakdown",
        "coverage",
        "allow_block",
    ):
        assert first[key] == second[key]
    assert first["score"] == 6
    assert first["findings"] == second["findings"]
    assert len(db_for(config).list_scans()) == 2


def test_expired_allowlist_entry_is_ignored_during_scan(
    runner, tmp_path, sample_file, monkeypatch
):
    config = write_config(tmp_path, {"risk": {"required_plugins": ["yara"]}})
    digest = hash_bytes(sample_file.read_bytes()).sha256
    db_for(config).add_allowlist(
        digest,
        "expired",
        check="yara",
        expires_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    install_check(
        monkeypatch,
        make_finding(check="yara", severity=Severity.MEDIUM, title="Needs review"),
    )
    result = invoke(runner, config, "scan", str(sample_file), "--format", "json")
    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["score"] == 5
    assert data["allow_block"]["suppressions"] == []
