from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from helpers import make_artifact, make_finding, make_report
from vet.core.errors import StorageError
from vet.core.models import CheckStatus, PluginRun, Severity, Verdict
from vet.storage.db import Database, SqlitePluginCache
from vet.trust.models import CheckResult, ToolVerification


def make_db(tmp_path) -> Database:
    return Database(tmp_path / "state" / "vet.db")


def test_initialize_creates_database_and_schema(tmp_path):
    db = make_db(tmp_path)
    assert db.path.is_file()
    import sqlite3

    with sqlite3.connect(db.path) as connection:
        tables = {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
        }
        version = connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'version'"
        ).fetchone()
    assert {
        "scans",
        "findings",
        "approvals",
        "reputation_cache",
        "tool_verifications",
        "kv",
        "blocklist",
        "allowlist",
        "schema_meta",
    } <= tables
    assert version == ("3",)


def test_save_and_get_report_roundtrip(tmp_path):
    db = make_db(tmp_path)
    report = make_report(
        [
            make_finding(check="dummy", title="Dummy check completed", evidence="ok"),
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="No record",
                evidence="hash unknown",
                details={"found": False, "nested": {"a": 1}},
            ),
        ],
        plugins=(PluginRun(name="dummy", version="1.0.0", duration_ms=2),),
    )
    db.save_report(report)
    restored = db.get_report(report.scan_id)
    assert restored == report
    assert restored.findings[1].details == {"found": False, "nested": {"a": 1}}


def test_get_missing_report_returns_none(tmp_path):
    assert make_db(tmp_path).get_report("does-not-exist") is None


def test_find_scan_ids_by_prefix(tmp_path):
    db = make_db(tmp_path)
    first = make_report([make_finding()])
    second = make_report([make_finding()])
    db.save_report(first)
    db.save_report(second)
    assert db.find_scan_ids("20261219-120000") == [second.scan_id, first.scan_id]
    assert db.find_scan_ids("nope") == []


def test_latest_scan_for_hash(tmp_path):
    db = make_db(tmp_path)
    artifact = make_artifact()
    older = make_report([make_finding()], artifact=artifact)
    newer = make_report([make_finding()], artifact=artifact)
    db.save_report(older)
    db.save_report(newer)
    latest = db.latest_scan_for_hash(artifact.sha256.upper())
    assert latest is not None
    assert latest.scan_id == newer.scan_id


def test_list_scans_is_newest_first_and_summarized(tmp_path):
    db = make_db(tmp_path)
    first = make_report([make_finding()])
    second = make_report([make_finding()])
    db.save_report(first)
    db.save_report(second)
    scans = db.list_scans()
    assert [scan.scan_id for scan in scans] == [second.scan_id, first.scan_id]
    assert scans[0].verdict is Verdict.PASS
    assert scans[0].origin == "local file"
    assert scans[0].sha256 == first.artifact.sha256
    assert db.list_scans(limit=1)[0].scan_id == second.scan_id


def test_approval_latest_wins(tmp_path):
    db = make_db(tmp_path)
    artifact = make_artifact()
    db.save_report(make_report([make_finding()], artifact=artifact))
    first = db.add_approval(
        artifact.sha256,
        "first",
        scan_id="scan-1",
        approved_at=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
    )
    second = db.add_approval(
        artifact.sha256,
        "second",
        scan_id="scan-2",
        approved_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
    )
    latest = db.get_latest_approval(artifact.sha256.upper())
    assert latest == second
    assert latest.sha256 == first.sha256
    assert db.get_latest_approval("f" * 64) is None
    assert [item.note for item in db.list_approvals()] == ["second", "first"]


def test_cache_set_get_and_expiry(tmp_path):
    db = make_db(tmp_path)
    now = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)
    db.cache_set("virustotal", "abc", {"found": True}, 60, now=now)
    assert db.cache_get("virustotal", "abc", now=now) == {"found": True}
    assert db.cache_get("virustotal", "abc", now=now + timedelta(seconds=61)) is None
    assert db.cache_get("virustotal", "abc", now=now) is None  # expired entry was deleted


def test_cache_is_namespaced_by_provider(tmp_path):
    db = make_db(tmp_path)
    db.cache_set("virustotal", "k", {"a": 1}, 60)
    assert db.cache_get("other", "k") is None


def test_cache_clear_results_preserves_metadata_and_other_providers(tmp_path):
    db = make_db(tmp_path)
    current = "virustotal:v1:abc:result:aaaa"
    legacy = "legacy-plain-sha-key"
    meta_current = "virustotal:v1:abc:_meta:last_request"
    meta_backoff = "virustotal:v1:abc:_meta:not_before"
    meta_legacy = "_meta:last_request"
    mb_key = "malwarebazaar:v1:abc:result:aaaa"
    osv_key = "osv:v1:abc:result:aaaa"

    db.cache_set("virustotal", current, {"found": False}, 600)
    db.cache_set("virustotal", legacy, {"found": False}, 600)
    db.cache_set("virustotal", meta_current, {"ts": 1.0}, 600)
    db.cache_set("virustotal", meta_backoff, {"ts": 2.0}, 600)
    db.cache_set("virustotal", meta_legacy, {"ts": 3.0}, 600)
    db.cache_set("malwarebazaar", mb_key, {"found": True}, 600)
    db.cache_set("osv", osv_key, {"found": True}, 600)

    assert db.cache_clear_results(["virustotal"]) == 2
    assert db.cache_get("virustotal", current) is None
    assert db.cache_get("virustotal", legacy) is None
    assert db.cache_get("virustotal", meta_current) == {"ts": 1.0}
    assert db.cache_get("virustotal", meta_backoff) == {"ts": 2.0}
    assert db.cache_get("virustotal", meta_legacy) == {"ts": 3.0}
    assert db.cache_get("malwarebazaar", mb_key) == {"found": True}
    assert db.cache_get("osv", osv_key) == {"found": True}

    # Metadata-only rows are not counted as cleared results.
    assert db.cache_clear_results(["virustotal"]) == 0
    assert db.cache_clear_results([]) == 0
    assert db.cache_clear_results(["malwarebazaar"]) == 1
    assert db.cache_get("malwarebazaar", mb_key) is None
    assert db.cache_get("osv", osv_key) == {"found": True}
    assert db.cache_get("virustotal", meta_current) == {"ts": 1.0}


def test_cache_ttl_zero_skips_writing(tmp_path):
    db = make_db(tmp_path)
    db.cache_set("virustotal", "k", {"a": 1}, 0)
    assert db.cache_get("virustotal", "k") is None


def test_plugin_cache_cannot_see_other_providers(tmp_path):
    db = make_db(tmp_path)
    cache = SqlitePluginCache(db, "virustotal")
    cache.set("k", {"x": 1}, 60)
    assert cache.get("k") == {"x": 1}
    assert SqlitePluginCache(db, "other").get("k") is None


def test_corrupt_stored_report_is_translated_to_storage_error(tmp_path):
    db = make_db(tmp_path)
    report = make_report([make_finding()])
    db.save_report(report)
    with sqlite3.connect(db.path) as connection:
        connection.execute(
            "UPDATE scans SET artifact_json = ? WHERE id = ?",
            ("not valid json", report.scan_id),
        )
    with pytest.raises(StorageError):
        db.get_report(report.scan_id)
    with pytest.raises(StorageError):
        db.list_scans()


def test_corrupt_cache_payload_is_translated_to_storage_error(tmp_path):
    db = make_db(tmp_path)
    db.cache_set("virustotal", "k", {"found": True}, 60)
    with sqlite3.connect(db.path) as connection:
        connection.execute(
            "UPDATE reputation_cache SET payload_json = ? WHERE provider = ? AND cache_key = ?",
            ("not valid json", "virustotal", "k"),
        )
    with pytest.raises(StorageError):
        db.cache_get("virustotal", "k")


def test_connections_set_busy_timeout(tmp_path):
    db = make_db(tmp_path)
    with db._connect() as connection:
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 5000


def test_tool_verification_audit_trail(tmp_path):
    db = make_db(tmp_path)
    first = ToolVerification(
        tool="scanner",
        status="trusted",
        trusted=True,
        pinned_version="1.0",
        observed_version="1.0",
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path="C:/tool.exe",
        checks=(CheckResult("file", True, "present"),),
        reasons=("all good",),
        verified_at=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
    )
    second = ToolVerification(
        tool="scanner",
        status="hash_mismatch",
        trusted=False,
        pinned_version="1.0",
        observed_version="1.1",
        expected_sha256="a" * 64,
        observed_sha256="b" * 64,
        path="C:/tool.exe",
        checks=(CheckResult("sha256", False, "mismatch"),),
        reasons=("sha256: mismatch",),
        verified_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
    )
    db.record_tool_verification(first)
    db.record_tool_verification(second)
    assert db.latest_tool_verification("scanner") == second
    assert db.list_tool_verifications("scanner") == [second, first]
    assert db.list_tool_verifications("other") == []


def test_kv_store(tmp_path):
    db = make_db(tmp_path)
    assert db.kv_get("k") is None
    db.kv_set("k", "v1")
    db.kv_set("k", "v2")
    assert db.kv_get("k") == "v2"
