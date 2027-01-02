from __future__ import annotations

import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

from helpers import make_artifact, make_finding, make_report
from vet.core.approval import load_hash_decisions, record_allow, record_block
from vet.core.errors import HashListError
from vet.core.models import (
    POLICY_VERSION,
    CheckStatus,
    CoverageInfo,
    CoverageStatus,
    Severity,
    Suppression,
)
from vet.core.risk import AllowlistEntry, HashDecisionSet, evaluate
from vet.storage.db import SCHEMA_VERSION, Database

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
DIGEST = "b" * 64
OTHER = "c" * 64


def _db(tmp_path):
    return Database(tmp_path / "state" / "vet.db")


def test_v2_database_migrates_to_v3_and_keeps_legacy_schema_version(tmp_path):
    db_path = tmp_path / "v2.db"
    db = Database(db_path)
    legacy = make_report([make_finding(check="dummy", title="legacy")])
    db.save_report(legacy)
    with sqlite3.connect(db_path) as connection:
        connection.execute("UPDATE schema_meta SET value = '2' WHERE key = 'version'")
    # Simulate a v2 schema without the Phase 5 columns.
    with sqlite3.connect(db_path) as connection:
        connection.execute("ALTER TABLE scans RENAME TO scans_v3")
        connection.execute(
            """
            CREATE TABLE scans (
                id TEXT PRIMARY KEY, created_at TEXT NOT NULL, vet_version TEXT NOT NULL,
                verdict TEXT NOT NULL, complete INTEGER NOT NULL, target_name TEXT NOT NULL,
                artifact_sha256 TEXT NOT NULL, artifact_json TEXT NOT NULL,
                reasons_json TEXT NOT NULL, plugins_json TEXT NOT NULL,
                children_json TEXT NOT NULL DEFAULT '[]'
            )
            """
        )
        connection.execute(
            """
            INSERT INTO scans SELECT id, created_at, vet_version, verdict, complete,
                target_name, artifact_sha256, artifact_json, reasons_json, plugins_json,
                children_json FROM scans_v3
            """
        )
        connection.execute("DROP TABLE scans_v3")
        connection.execute("DROP TABLE blocklist")
        connection.execute("DROP TABLE allowlist")
        connection.execute("ALTER TABLE findings RENAME TO findings_v3")
        connection.execute(
            """
            CREATE TABLE findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
                position INTEGER NOT NULL, check_name TEXT NOT NULL, severity TEXT NOT NULL,
                status TEXT NOT NULL, title TEXT NOT NULL, evidence TEXT NOT NULL,
                details_json TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            INSERT INTO findings SELECT id, scan_id, position, check_name, severity, status,
                title, evidence, details_json FROM findings_v3
            """
        )
        connection.execute("DROP TABLE findings_v3")

    upgraded = Database(db_path)
    with sqlite3.connect(db_path) as connection:
        assert connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'version'"
        ).fetchone()[0] == str(SCHEMA_VERSION)
    restored = upgraded.get_report(legacy.scan_id)
    assert restored is not None
    assert restored.report_schema_version == 2
    assert restored.coverage is None
    assert restored.score_breakdown is None
    assert restored.allow_block is None
    assert restored.findings[0].fingerprint == legacy.findings[0].fingerprint

    # New reports saved to the migrated database carry schema version 3.
    modern = make_report([make_finding(check="virustotal", title="clean")])
    upgraded.save_report(modern)
    assert upgraded.get_report(modern.scan_id) == modern
    assert upgraded.get_report(modern.scan_id).report_schema_version == 3


def test_full_phase5_report_roundtrips_through_sqlite(tmp_path):
    db = _db(tmp_path)
    finding = make_finding(
        check="yara",
        severity=Severity.MEDIUM,
        status=CheckStatus.COMPLETE,
        title="Suspicious installer",
        details={"rule": "installer_powershell"},
    )
    coverage = CoverageInfo(
        status=CoverageStatus.FULL,
        profile="default",
        required_plugins=("virustotal", "yara"),
        selected_plugins=("virustotal", "yara"),
        reason="All required checks selected.",
    )
    suppression = Suppression(
        sha256=DIGEST,
        check="yara",
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        finding_title=finding.title,
        note="verified",
    )
    decision = evaluate(
        [finding],
        coverage=coverage,
        decisions=HashDecisionSet(
            allowlist=(AllowlistEntry(sha256=DIGEST, note="verified", created_at=NOW),)
        ),
        sha256=DIGEST,
    )
    report = replace(
        make_report([finding], artifact=make_artifact(data=b"phase5\n", name="p5.bin")),
        verdict=decision.verdict,
        reasons=decision.reasons,
        score=decision.score,
        score_breakdown=decision.score_breakdown,
        coverage=coverage,
        allow_block=decision.allow_block,
    )
    assert report.score_breakdown is not None
    assert report.allow_block is not None
    assert report.allow_block.suppressions == (suppression,)
    db.save_report(report)

    restored = db.get_report(report.scan_id)
    assert restored == report
    assert restored.report_schema_version == 3
    assert restored.policy_version == POLICY_VERSION
    assert restored.score == decision.score == 0
    assert restored.coverage == coverage
    assert restored.score_breakdown.contributions[0].rule_id == "installer_powershell"
    assert restored.score_breakdown.contributions[0].suppressed is True
    assert restored.allow_block.suppressions[0].fingerprint == finding.fingerprint
    assert db.latest_scan_for_hash(report.artifact.sha256) == report


def test_hash_list_storage_and_expiry_filtering(tmp_path):
    db = _db(tmp_path)
    assert db.list_blocklist() == []
    assert db.list_allowlist() == []

    block = record_block(db, OTHER.upper(), "known bad", created_at=NOW)
    assert block.sha256 == OTHER
    assert db.get_blocklist(OTHER).note == "known bad"
    assert db.list_blocklist() == [block]

    expired_allow = db.add_allowlist(
        DIGEST,
        "old scope",
        check="yara",
        rule_id="r1",
        expires_at=datetime(2026, 12, 30, tzinfo=UTC),
        created_at=NOW,
    )
    active_allow = record_allow(
        db,
        DIGEST,
        "current scope",
        check="virustotal",
        expires="2027-01-31",
        created_at=NOW,
    )
    assert len(db.list_allowlist(DIGEST)) == 2

    decisions = load_hash_decisions(db, now=NOW)
    assert OTHER in decisions.blocklist
    assert decisions.allowlist == (active_allow,)
    assert expired_allow not in decisions.allowlist
    # Loading for a different digest yields no allowlist entries.
    assert load_hash_decisions(db, now=NOW, sha256="d" * 64).allowlist == ()


def test_invalid_hash_list_entries_are_rejected(tmp_path):
    db = _db(tmp_path)
    for call in (
        lambda: record_block(db, "short", "note"),
        lambda: record_block(db, DIGEST, "   "),
        lambda: record_allow(db, "short", "note"),
        lambda: record_allow(db, DIGEST, "note", expires="not-a-date"),
        lambda: record_allow(db, DIGEST, "note", expires="2026-01-01"),
        lambda: record_allow(db, DIGEST, "note", check="no_such_plugin"),
    ):
        try:
            call()
        except HashListError:
            continue
        raise AssertionError("expected HashListError")
