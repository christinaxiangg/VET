"""Tests for the shared scan workflow and human-approval service (CLI + GUI)."""

from __future__ import annotations

import logging
import threading
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from helpers import make_artifact, make_finding, make_report, write_config
from vet.core.approval import (
    ApprovalOutcome,
    normalize_sha256,
    record_approval,
)
from vet.core.config import load_config
from vet.core.errors import ApprovalError, IntakeError, StorageError, UnknownPluginError
from vet.core.models import (
    Artifact,
    PackageSubject,
    ProvenanceExpectation,
    Report,
    RepoSubject,
    Severity,
    Verdict,
)
from vet.core.workflow import (
    resolve_scan_plugins,
    scan_local,
    scan_package,
    scan_repo,
)
from vet.intake.hashing import hash_bytes
from vet.scanners.registry import (
    PACKAGE_PLUGIN_NAMES,
    REPO_PLUGIN_NAMES,
    default_plugin_names,
)
from vet.storage.db import Database

NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


# ------------------------------------------------------------------ helpers
def config_and_db(tmp_path: Path, overrides: dict | None = None):
    config = load_config(write_config(tmp_path, overrides))
    return config, Database(config.storage.db_path)


def package_artifact() -> Artifact:
    package = PackageSubject(
        registry="pypi",
        name="alpha",
        version="1.0.0",
        requested_name="alpha",
        source_url="https://pypi.org/pypi/alpha/1.0.0/json",
        download_url="https://files.pythonhosted.org/packages/alpha-1.0.0.tar.gz",
        filename="alpha-1.0.0.tar.gz",
        expected_sha256="a" * 64,
        integrity=f"sha256:{'a' * 64}",
        integrity_verified=True,
        integrity_detail="Downloaded SHA-256 matches the PyPI-provided digest.",
    )
    return replace(
        make_artifact(b"package bytes", name="alpha-1.0.0.tar.gz"),
        package=package,
        subject_kind="package",
        quarantined=True,
    )


def repo_artifact() -> Artifact:
    repository = RepoSubject(
        host="github.com",
        owner="acme",
        name="widget",
        url="https://github.com/acme/widget",
        commit_sha="c" * 40,
        default_branch="main",
        created_at="2020-01-01T00:00:00Z",
        pushed_at="2026-12-01T00:00:00Z",
        archived=False,
        license="MIT",
        maintainers=("alice",),
        metadata_complete=True,
    )
    return replace(
        make_artifact(b"repo bytes", name="widget-cccccccccccc.tar.gz"),
        repository=repository,
        subject_kind="repo",
        quarantined=True,
    )


class FakeEngine:
    instances: list[FakeEngine] = []
    report: Report | None = None

    def __init__(self, config, db, *, trust=None, clock=None):
        self.config = config
        self.db = db
        self.scan_path_calls: list[dict] = []
        self.scan_artifact_calls: list[dict] = []
        FakeEngine.instances.append(self)

    def scan_path(self, path, plugin_names=None, **kwargs):
        self.scan_path_calls.append(
            {"path": path, "plugin_names": list(plugin_names or ()), **kwargs}
        )
        return FakeEngine.report or make_report(
            [make_finding(check="dummy", title="clean")],
            artifact=make_artifact(b"local"),
        )

    def scan_artifact(self, artifact, plugin_names=None, **kwargs):
        self.scan_artifact_calls.append(
            {
                "artifact": artifact,
                "plugin_names": list(plugin_names or ()),
                **kwargs,
            }
        )
        return FakeEngine.report or make_report(
            [make_finding(check="dummy", title="clean")], artifact=artifact
        )


@pytest.fixture
def fake_engine(monkeypatch):
    FakeEngine.instances = []
    FakeEngine.report = None
    monkeypatch.setattr("vet.core.workflow.ScanEngine", FakeEngine)
    return FakeEngine


def seed_report(
    db: Database,
    *,
    data: bytes = b"sample bytes",
    findings: list | None = None,
) -> str:
    artifact = make_artifact(data, name="sample.bin", path="C:/quarantine/sample.bin")
    report = make_report(
        findings or [make_finding(title="clean")],
        artifact=artifact,
        created_at=NOW,
    )
    db.save_report(report)
    return report.scan_id


# ------------------------------------------------------- plugin resolution
def test_resolve_scan_plugins_defaults_to_registry_defaults():
    assert default_plugin_names() == ["virustotal"]
    assert resolve_scan_plugins() == ["virustotal"]
    assert resolve_scan_plugins(None) == ["virustotal"]
    assert resolve_scan_plugins([]) == ["virustotal"]


def test_resolve_scan_plugins_uses_recommended_profile_when_no_explicit_choice():
    assert resolve_scan_plugins(recommended=PACKAGE_PLUGIN_NAMES) == list(PACKAGE_PLUGIN_NAMES)
    assert resolve_scan_plugins(recommended=REPO_PLUGIN_NAMES) == list(REPO_PLUGIN_NAMES)


def test_resolve_scan_plugins_explicit_beats_recommended():
    assert resolve_scan_plugins(
        ["dummy"], recommended=PACKAGE_PLUGIN_NAMES
    ) == ["dummy"]
    assert resolve_scan_plugins(
        ["osv,typosquat"], recommended=REPO_PLUGIN_NAMES
    ) == ["osv", "typosquat"]


def test_resolve_scan_plugins_appends_archive_once():
    assert resolve_scan_plugins(["dummy"], scan_archives=True) == ["dummy", "archive"]
    assert resolve_scan_plugins(["archive", "dummy"], scan_archives=True) == [
        "archive",
        "dummy",
    ]
    assert resolve_scan_plugins(
        recommended=PACKAGE_PLUGIN_NAMES, scan_archives=True
    ) == [*PACKAGE_PLUGIN_NAMES, "archive"]
    assert resolve_scan_plugins(scan_archives=True) == ["virustotal", "archive"]


def test_resolve_scan_plugins_rejects_unknown_names():
    with pytest.raises(UnknownPluginError, match="Unknown plugin 'not-a-plugin'"):
        resolve_scan_plugins(["not-a-plugin"])


# ------------------------------------------------------------ scan_local
def test_scan_local_resolves_defaults_markers_and_forwards_options(
    tmp_path, fake_engine
):
    config, db = config_and_db(tmp_path)
    cancel = threading.Event()
    expectation = ProvenanceExpectation(expected_sha256="a" * 64)
    report = scan_local(
        config,
        db,
        tmp_path / "file.bin",
        plugin_names=["dummy"],
        expectation=expectation,
        snapshot=True,
        confidential=True,
        scan_archives=True,
        refresh_lookups=True,
        upload_to_virustotal=True,
        cancel_event=cancel,
    )
    engine = fake_engine.instances[-1]
    call = engine.scan_path_calls[-1]
    assert call["path"] == tmp_path / "file.bin"
    assert call["plugin_names"] == ["dummy", "archive"]
    assert call["snapshot"] is True
    assert call["confidential"] is True
    assert call["refresh_lookups"] is True
    assert call["upload_to_virustotal"] is True
    assert call["cancel_event"] is cancel
    assert call["expectation"] is expectation
    assert report.verdict is Verdict.PASS


def test_scan_local_uses_config_confidential_default_and_expectation_marker(
    tmp_path, fake_engine
):
    config, db = config_and_db(tmp_path, {"privacy": {"default_confidential": True}})
    scan_local(config, db, tmp_path / "file.bin", plugin_names=["dummy"])
    first_call = fake_engine.instances[-1].scan_path_calls[-1]
    assert first_call["confidential"] is None
    # Upload opt-in is off unless the caller explicitly asks for it.
    assert first_call["upload_to_virustotal"] is False

    # explicit False overrides the config default at the pipeline boundary.
    other_tmp = tmp_path / "other"
    other_tmp.mkdir()
    config2, db2 = config_and_db(other_tmp)
    expectation = ProvenanceExpectation(confidential=True)
    scan_local(
        config2,
        db2,
        other_tmp / "file.bin",
        plugin_names=["dummy"],
        expectation=expectation,
        confidential=False,
    )
    assert fake_engine.instances[-1].scan_path_calls[-1]["expectation"].confidential is True


def test_scan_local_uses_real_pipeline_and_persists_report(tmp_path, sample_file):
    config, db = config_and_db(tmp_path)
    report = scan_local(config, db, sample_file, plugin_names=["dummy"])
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [finding.check for finding in report.findings] == ["dummy"]
    assert db.get_report(report.scan_id) is not None


# ---------------------------------------------------------- scan_package
def test_scan_package_uses_recommended_profile_markers_and_logs(
    tmp_path, fake_engine, monkeypatch, caplog
):
    config, db = config_and_db(tmp_path)
    artifact = package_artifact()
    fetch_calls: list[dict] = []

    def fake_fetch_package(registry, name, version, *, config, quarantine):
        fetch_calls.append(
            {
                "registry": registry,
                "name": name,
                "version": version,
                "config": config,
                "quarantine": quarantine.root,
            }
        )
        return artifact

    monkeypatch.setattr("vet.core.workflow.fetch_package", fake_fetch_package)
    expectation = ProvenanceExpectation(release_page="https://alpha.example/releases")
    cancel = threading.Event()
    with caplog.at_level(logging.INFO, logger="vet"):
        report = scan_package(
            config,
            db,
            "pypi",
            "alpha",
            "1.0.0",
            plugin_names=None,
            scan_archives=True,
            confidential=True,
            refresh_lookups=True,
            upload_to_virustotal=True,
            cancel_event=cancel,
            expectation=expectation,
        )

    assert fetch_calls == [
        {
            "registry": "pypi",
            "name": "alpha",
            "version": "1.0.0",
            "config": config,
            "quarantine": config.quarantine.path,
        }
    ]
    engine = fake_engine.instances[-1]
    call = engine.scan_artifact_calls[-1]
    assert call["plugin_names"] == [*PACKAGE_PLUGIN_NAMES, "archive"]
    assert call["artifact"].sha256 == artifact.sha256
    assert call["artifact"].package == artifact.package
    assert call["artifact"].confidential is True
    assert call["artifact"].expectation == expectation
    assert call["refresh_lookups"] is True
    assert call["upload_to_virustotal"] is True
    assert call["cancel_event"] is cancel
    assert report.artifact.package.name == "alpha"
    assert "workflow package start registry=pypi name=alpha version=1.0.0" in caplog.text
    assert "upload_to_virustotal=True" in caplog.text
    assert "workflow package finish registry=pypi name=alpha version=1.0.0" in caplog.text
    assert f"sha256={artifact.sha256}" in caplog.text
    assert "verdict=PASS" in caplog.text


def test_scan_package_uses_package_recommended_profile_and_explicit_plugins_win(
    tmp_path, fake_engine, monkeypatch
):
    config, db = config_and_db(tmp_path)
    artifact = package_artifact()
    monkeypatch.setattr(
        "vet.core.workflow.fetch_package",
        lambda *args, **kwargs: artifact,
    )
    scan_package(config, db, "pypi", "alpha")
    default_call = fake_engine.instances[-1].scan_artifact_calls[-1]
    assert default_call["plugin_names"] == list(PACKAGE_PLUGIN_NAMES)
    assert default_call["artifact"].confidential is False
    assert default_call["upload_to_virustotal"] is False

    scan_package(config, db, "pypi", "alpha", plugin_names=["dummy"])
    assert fake_engine.instances[-1].scan_artifact_calls[-1]["plugin_names"] == ["dummy"]


def test_scan_package_sets_confidential_marker_from_config_default(
    tmp_path, fake_engine, monkeypatch
):
    config, db = config_and_db(tmp_path, {"privacy": {"default_confidential": True}})
    artifact = package_artifact()
    monkeypatch.setattr(
        "vet.core.workflow.fetch_package",
        lambda *args, **kwargs: artifact,
    )
    scan_package(config, db, "pypi", "alpha")
    assert fake_engine.instances[-1].scan_artifact_calls[-1]["artifact"].confidential is True


def test_scan_package_intake_failure_propagates_without_finish_log(
    tmp_path, fake_engine, monkeypatch, caplog
):
    config, db = config_and_db(tmp_path)

    def fail_fetch(*args, **kwargs):
        raise IntakeError("PyPI metadata request returned HTTP 500.")

    monkeypatch.setattr("vet.core.workflow.fetch_package", fail_fetch)
    with caplog.at_level(logging.INFO, logger="vet"):
        with pytest.raises(IntakeError, match="HTTP 500"):
            scan_package(config, db, "pypi", "alpha")
    assert "workflow package start" in caplog.text
    assert "workflow package finish" not in caplog.text
    assert fake_engine.instances == []


# ------------------------------------------------------------- scan_repo
def test_scan_repo_uses_repo_profile_forwards_ref_and_logs(
    tmp_path, fake_engine, monkeypatch, caplog
):
    config, db = config_and_db(tmp_path)
    artifact = repo_artifact()
    fetch_calls: list[dict] = []

    def fake_fetch_repo(url, *, config, quarantine, ref=None):
        fetch_calls.append(
            {
                "url": url,
                "config": config,
                "quarantine": quarantine.root,
                "ref": ref,
            }
        )
        return artifact

    monkeypatch.setattr("vet.core.workflow.fetch_repo", fake_fetch_repo)
    expectation = ProvenanceExpectation()
    with caplog.at_level(logging.INFO, logger="vet"):
        report = scan_repo(
            config,
            db,
            "https://github.com/acme/widget",
            ref="release/1.0",
            scan_archives=True,
            refresh_lookups=True,
            upload_to_virustotal=True,
            expectation=expectation,
        )

    assert fetch_calls == [
        {
            "url": "https://github.com/acme/widget",
            "config": config,
            "quarantine": config.quarantine.path,
            "ref": "release/1.0",
        }
    ]
    engine = fake_engine.instances[-1]
    call = engine.scan_artifact_calls[-1]
    assert call["plugin_names"] == [*REPO_PLUGIN_NAMES, "archive"]
    assert call["artifact"].repository == artifact.repository
    assert call["artifact"].confidential is False
    assert call["artifact"].expectation == expectation
    assert call["refresh_lookups"] is True
    assert call["upload_to_virustotal"] is True
    assert "workflow repo start url=https://github.com/acme/widget ref=release/1.0" in caplog.text
    assert "upload_to_virustotal=True" in caplog.text
    assert "workflow repo finish repo=acme/widget commit=" + "c" * 40 in caplog.text
    assert f"sha256={artifact.sha256}" in caplog.text
    assert report.artifact.repository.full_name == "acme/widget"


def test_scan_repo_explicit_plugins_and_confidential(tmp_path, fake_engine, monkeypatch):
    config, db = config_and_db(tmp_path)
    artifact = repo_artifact()
    monkeypatch.setattr(
        "vet.core.workflow.fetch_repo",
        lambda *args, **kwargs: artifact,
    )
    scan_repo(
        config,
        db,
        "https://github.com/acme/widget",
        plugin_names=["dummy"],
        confidential=True,
    )
    call = fake_engine.instances[-1].scan_artifact_calls[-1]
    assert call["plugin_names"] == ["dummy"]
    assert call["artifact"].confidential is True


def test_scan_repo_intake_failure_propagates_without_finish_log(
    tmp_path, fake_engine, monkeypatch, caplog
):
    config, db = config_and_db(tmp_path)

    def fail_fetch(*args, **kwargs):
        raise IntakeError("Repository metadata URL returned HTTP 404.")

    monkeypatch.setattr("vet.core.workflow.fetch_repo", fail_fetch)
    with caplog.at_level(logging.INFO, logger="vet"):
        with pytest.raises(IntakeError, match="HTTP 404"):
            scan_repo(config, db, "https://github.com/acme/widget")
    assert "workflow repo start" in caplog.text
    assert "workflow repo finish" not in caplog.text


# --------------------------------------------------------------- approval
def test_normalize_sha256_accepts_full_hex_and_normalizes_case():
    digest = "A" * 64
    assert normalize_sha256(digest) == "a" * 64
    assert normalize_sha256(f"  {digest}  ") == "a" * 64


@pytest.mark.parametrize("bad", ["", "abc", "a" * 63, "a" * 65, "g" * 64, "sample.bin"])
def test_normalize_sha256_rejects_non_digest_values(bad):
    with pytest.raises(ApprovalError, match="64-character SHA-256"):
        normalize_sha256(bad)


def test_record_approval_pass_has_no_warning_and_links_scan(tmp_path, caplog):
    config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    scan_id = seed_report(db)
    with caplog.at_level(logging.INFO, logger="vet"):
        outcome = record_approval(db, digest.upper(), "  Verified official release  ")
    assert isinstance(outcome, ApprovalOutcome)
    assert outcome.scan_id == scan_id
    assert outcome.scan_verdict is Verdict.PASS
    assert outcome.forced is False
    assert outcome.warning is None
    assert outcome.approval.sha256 == digest
    assert outcome.approval.note == "Verified official release"
    assert outcome.approval.scan_id == scan_id
    stored = db.get_latest_approval(digest)
    assert stored is not None
    assert stored.note == "Verified official release"
    assert "approval recorded" in caplog.text
    assert f"sha256={digest}" in caplog.text
    assert "verdict=PASS" in caplog.text


def test_record_approval_requires_note_and_rejects_invalid_sha(tmp_path, caplog):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(db)

    with caplog.at_level(logging.WARNING, logger="vet"):
        with pytest.raises(ApprovalError, match="note is required"):
            record_approval(db, digest, "   ")
        with pytest.raises(ApprovalError, match="64-character SHA-256"):
            record_approval(db, "sample.bin", "note")
    assert "approval rejected" in caplog.text
    assert "reason=missing note" in caplog.text
    assert "reason=invalid sha256 input" in caplog.text
    assert db.get_latest_approval(digest) is None


def test_record_approval_requires_a_prior_scan(tmp_path):
    _config, db = config_and_db(tmp_path)
    unknown = "f" * 64
    with pytest.raises(ApprovalError, match="No scan found"):
        record_approval(db, unknown, "verified")
    assert db.get_latest_approval(unknown) is None


def test_record_approval_review_warns_but_records(tmp_path):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(db, findings=[make_finding(severity=Severity.LOW, title="weak signal")])
    outcome = record_approval(db, digest, "checked myself")
    assert outcome.scan_verdict is Verdict.REVIEW
    assert outcome.forced is False
    assert outcome.warning is not None
    assert "the latest verdict is REVIEW, not PASS" in outcome.warning
    assert "--force" not in outcome.warning
    assert db.get_latest_approval(digest) is not None


def test_record_approval_reject_refused_without_force(tmp_path, caplog):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(
        db,
        findings=[make_finding(severity=Severity.CRITICAL, title="malware detected")],
    )
    with caplog.at_level(logging.WARNING, logger="vet"):
        with pytest.raises(ApprovalError, match="Refusing to approve") as excinfo:
            record_approval(db, digest, "looks fine")
    message = str(excinfo.value)
    assert "REJECT" in message
    assert "--force" in message
    assert db.get_latest_approval(digest) is None
    assert "REJECT verdict without force" in caplog.text


def test_record_approval_reject_with_force_records_and_warns(tmp_path):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(
        db,
        findings=[make_finding(severity=Severity.CRITICAL, title="malware detected")],
    )
    outcome = record_approval(db, digest, "independently verified", force=True)
    assert outcome.scan_verdict is Verdict.REJECT
    assert outcome.forced is True
    assert outcome.warning is not None
    assert "the latest verdict is REJECT, not PASS" in outcome.warning
    assert "(recorded with --force)" in outcome.warning
    assert db.get_latest_approval(digest) is not None


def test_record_approval_uses_latest_scan_and_force_flag_is_ignored_for_pass(tmp_path):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    first = seed_report(db)
    second = seed_report(
        db,
        findings=[make_finding(severity=Severity.LOW, title="changed result")],
    )
    assert first != second
    outcome = record_approval(db, digest, "reviewed", force=True)
    assert outcome.scan_id == second
    assert outcome.scan_verdict is Verdict.REVIEW
    # --force is only meaningful for REJECT and must not be echoed for REVIEW.
    assert outcome.forced is False
    assert "--force" not in (outcome.warning or "")


def test_record_approval_wraps_storage_errors_as_approval_errors(tmp_path, monkeypatch):
    _config, db = config_and_db(tmp_path)
    digest = hash_bytes(b"sample bytes").sha256
    seed_report(db)

    def explode(*args, **kwargs):
        raise StorageError("database is locked")

    monkeypatch.setattr(db, "add_approval", explode)
    with pytest.raises(ApprovalError, match="database is locked"):
        record_approval(db, digest, "note")


def test_approval_is_tied_to_exact_hash(tmp_path):
    _config, db = config_and_db(tmp_path)
    approved = seed_report(db, data=b"approved bytes")
    seed_report(db, data=b"other bytes")
    digest = hash_bytes(b"approved bytes").sha256
    outcome = record_approval(db, digest, "ok")
    assert outcome.scan_id == approved
    assert db.get_latest_approval(hash_bytes(b"other bytes").sha256) is None
