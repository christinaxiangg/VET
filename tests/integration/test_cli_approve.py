from __future__ import annotations

import json
from pathlib import Path

from helpers import make_artifact, make_finding, make_report
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import Severity
from vet.intake.hashing import hash_bytes
from vet.storage.db import Database


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def seed_report(config: Path, *, data: bytes = b"sample bytes", findings=None, name: str = "sample.bin") -> str:
    db = db_for(config)
    artifact = make_artifact(data, name=name)
    report = make_report(findings or [make_finding(title="clean")], artifact=artifact)
    db.save_report(report)
    return report.scan_id


def test_approve_requires_full_sha256(runner, app_config):
    seed_report(app_config)
    for bad in ("abc123", "a" * 63, "g" * 64, "sample.bin"):
        result = invoke(runner, app_config, "approve", bad, "--note", "x")
        assert result.exit_code == 3, result.output
        assert "64-character SHA-256" in result.output


def test_approve_requires_a_prior_scan(runner, app_config):
    unknown = "f" * 64
    result = invoke(runner, app_config, "approve", unknown, "--note", "verified")
    assert result.exit_code == 3
    assert "No scan found" in result.output
    assert db_for(app_config).get_latest_approval(unknown) is None


def test_approve_requires_a_note(runner, app_config):
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(app_config)
    blank = invoke(runner, app_config, "approve", digest, "--note", "   ")
    assert blank.exit_code == 3
    assert "note is required" in blank.output

    missing = invoke(runner, app_config, "approve", digest)
    assert missing.exit_code == 3
    assert db_for(app_config).get_latest_approval(digest) is None


def test_approve_records_decision_tied_to_exact_sha256(runner, app_config):
    data = b"sample bytes"
    digest = hash_bytes(data).sha256
    scan_id = seed_report(app_config, data=data)

    result = invoke(runner, app_config, "approve", digest.upper(), "--note", "Verified official release")
    assert result.exit_code == 0, result.output
    assert "Approved" in result.output
    assert digest in result.output
    assert "Based on scan" in result.output
    assert scan_id in result.output
    assert "Note: Verified official release" in result.output
    assert "Warning" not in result.output

    db = db_for(app_config)
    approval = db.get_latest_approval(digest)
    assert approval is not None
    assert approval.sha256 == digest
    assert approval.note == "Verified official release"
    assert approval.scan_id == scan_id
    assert approval.approved_at.tzinfo is not None

    report = invoke(runner, app_config, "report", scan_id, "--format", "json")
    assert json.loads(report.stdout)["approval"]["note"] == "Verified official release"


def test_approval_does_not_apply_to_a_different_hash(runner, app_config):
    approved_data = b"approved bytes"
    other_data = b"other bytes"
    seed_report(app_config, data=approved_data, name="tool.exe")
    other_scan = seed_report(app_config, data=other_data, name="tool.exe")
    approved_digest = hash_bytes(approved_data).sha256

    result = invoke(runner, app_config, "approve", approved_digest, "--note", "ok")
    assert result.exit_code == 0, result.output

    db = db_for(app_config)
    assert db.get_latest_approval(approved_digest) is not None
    assert db.get_latest_approval(hash_bytes(other_data).sha256) is None

    other_report = invoke(runner, app_config, "report", other_scan, "--format", "json")
    assert json.loads(other_report.stdout)["approval"] is None


def test_approve_review_scan_warns_but_records(runner, app_config):
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(
        app_config,
        findings=[make_finding(severity=Severity.LOW, title="weak signal")],
    )
    result = invoke(runner, app_config, "approve", digest, "--note", "I checked it myself")
    assert result.exit_code == 0, result.output
    assert "Warning: the latest verdict is REVIEW, not PASS" in result.output
    approval = db_for(app_config).get_latest_approval(digest)
    assert approval is not None
    assert approval.note == "I checked it myself"


def test_approve_reject_scan_is_refused_without_force(runner, app_config):
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(
        app_config,
        findings=[make_finding(severity=Severity.CRITICAL, title="malware detected")],
    )
    result = invoke(runner, app_config, "approve", digest, "--note", "looks fine to me")
    assert result.exit_code == 3, result.output
    assert "Refusing to approve" in result.output
    assert "REJECT" in result.output
    assert "--force" in result.output
    assert db_for(app_config).get_latest_approval(digest) is None


def test_approve_reject_scan_with_force_records(runner, app_config):
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(
        app_config,
        findings=[make_finding(severity=Severity.CRITICAL, title="malware detected")],
    )
    result = invoke(
        runner, app_config, "approve", digest, "--note", "independently verified", "--force"
    )
    assert result.exit_code == 0, result.output
    assert "Warning: the latest verdict is REJECT, not PASS" in result.output
    approval = db_for(app_config).get_latest_approval(digest)
    assert approval is not None
    assert approval.note == "independently verified"


def test_approval_uses_the_latest_scan_for_the_hash(runner, app_config):
    data = b"sample bytes"
    digest = hash_bytes(data).sha256
    first = seed_report(app_config, data=data)
    second = seed_report(
        app_config,
        data=data,
        findings=[make_finding(severity=Severity.LOW, title="changed result")],
    )
    assert first != second
    result = invoke(runner, app_config, "approve", digest, "--note", "reviewed")
    assert result.exit_code == 0, result.output
    assert second in result.output
    approval = db_for(app_config).get_latest_approval(digest)
    assert approval is not None
    assert approval.scan_id == second
