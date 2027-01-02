from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime

import pytest

from helpers import make_artifact, make_finding, make_report
from vet.core.errors import StorageError
from vet.core.models import (
    CheckStatus,
    Finding,
    PluginRun,
    ProvenanceExpectation,
    Report,
    Severity,
    SignatureInfo,
    SourceInfo,
    Verdict,
)
from vet.storage.db import SCHEMA_VERSION, Database
from vet.trust.models import CheckResult, ToolVerification

NOW = datetime(2026, 12, 19, 20, 0, tzinfo=UTC)
LEGACY_SCAN_ID = "20261219-120000-legacy"

_LEGACY_SCHEMA = """
CREATE TABLE schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE scans (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    vet_version   TEXT NOT NULL,
    verdict       TEXT NOT NULL,
    complete      INTEGER NOT NULL,
    target_name   TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    reasons_json  TEXT NOT NULL,
    plugins_json  TEXT NOT NULL
);
CREATE INDEX idx_scans_sha256 ON scans(artifact_sha256);
CREATE INDEX idx_scans_created ON scans(created_at);
CREATE TABLE findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    position     INTEGER NOT NULL,
    check_name   TEXT NOT NULL,
    severity     TEXT NOT NULL,
    status       TEXT NOT NULL,
    title        TEXT NOT NULL,
    evidence     TEXT NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX idx_findings_scan ON findings(scan_id);
CREATE TABLE approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL,
    note        TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    scan_id     TEXT
);
CREATE INDEX idx_approvals_sha256 ON approvals(sha256);
CREATE TABLE reputation_cache (
    provider     TEXT NOT NULL,
    cache_key    TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    fetched_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    PRIMARY KEY (provider, cache_key)
);
CREATE TABLE tool_verifications (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    tool_name        TEXT NOT NULL,
    status           TEXT NOT NULL,
    trusted          INTEGER NOT NULL,
    pinned_version   TEXT,
    observed_version TEXT,
    expected_sha256  TEXT,
    observed_sha256  TEXT,
    path             TEXT,
    checks_json      TEXT NOT NULL,
    reasons_json     TEXT NOT NULL,
    verified_at      TEXT NOT NULL
);
CREATE INDEX idx_tool_verifications_tool ON tool_verifications(tool_name);
CREATE TABLE kv (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def legacy_artifact_dict() -> dict:
    data = make_artifact().to_dict()
    for key in (
        "expectation",
        "signature",
        "subject_kind",
        "parent_sha256",
        "container_path",
        "depth",
    ):
        data.pop(key)
    return data


def legacy_plugin_dict(name: str = "dummy") -> dict:
    return {
        "name": name,
        "version": "1.0.0",
        "duration_ms": 3,
        "kind": "check",
        "tool": None,
        "tool_version": None,
        "signature_db_version": None,
        "tool_verified": None,
    }


def create_legacy_db(
    path,
    *,
    version: str | None = "1",
    with_columns: bool = False,
) -> sqlite3.Connection:
    """Create a pre-Phase-2 database (schema v1) by hand."""
    connection = sqlite3.connect(path)
    connection.executescript(_LEGACY_SCHEMA)
    if with_columns:
        connection.execute(
            "ALTER TABLE scans ADD COLUMN children_json TEXT NOT NULL DEFAULT '[]'"
        )
        connection.execute(
            "ALTER TABLE tool_verifications ADD COLUMN verification_method "
            "TEXT NOT NULL DEFAULT 'authenticode'"
        )
    if version is not None:
        connection.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('version', ?)", (version,)
        )
    return connection


def insert_legacy_scan(connection: sqlite3.Connection, scan_id: str = LEGACY_SCAN_ID) -> None:
    artifact = legacy_artifact_dict()
    connection.execute(
        """
        INSERT INTO scans (
            id, created_at, vet_version, verdict, complete, target_name,
            artifact_sha256, artifact_json, reasons_json, plugins_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_id,
            "2026-12-19T12:00:00Z",
            "0.1.0",
            "REVIEW",
            0,
            artifact["name"],
            artifact["sha256"],
            json.dumps(artifact, ensure_ascii=False),
            json.dumps(["incomplete check: dummy"], ensure_ascii=False),
            json.dumps([legacy_plugin_dict()], ensure_ascii=False),
        ),
    )
    connection.execute(
        """
        INSERT INTO findings (
            scan_id, position, check_name, severity, status, title, evidence, details_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_id,
            0,
            "dummy",
            "low",
            "incomplete",
            "legacy finding",
            "legacy evidence",
            json.dumps({"source": "legacy"}, ensure_ascii=False),
        ),
    )


def insert_legacy_tool_verification(
    connection: sqlite3.Connection,
    *,
    tool: str = "legacy-tool",
    verified_at: str = "2026-12-19T12:00:00Z",
    status: str = "trusted",
) -> None:
    connection.execute(
        """
        INSERT INTO tool_verifications (
            tool_name, status, trusted, pinned_version, observed_version,
            expected_sha256, observed_sha256, path, checks_json, reasons_json,
            verified_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tool,
            status,
            1 if status == "trusted" else 0,
            "1.0.0",
            "1.0.0",
            "a" * 64,
            "a" * 64,
            "C:/tools/legacy.exe",
            json.dumps([{"name": "file", "passed": True, "detail": "present"}]),
            json.dumps(["all checks passed"]),
            verified_at,
        ),
    )


def schema_version(path) -> str | None:
    with sqlite3.connect(path) as connection:
        row = connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'version'"
        ).fetchone()
    return row[0] if row is not None else None


def table_columns(path, table: str) -> set[str]:
    with sqlite3.connect(path) as connection:
        return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}


def legacy_report_expected() -> Report:
    return Report(
        scan_id=LEGACY_SCAN_ID,
        created_at=datetime(2026, 12, 19, 12, 0, tzinfo=UTC),
        vet_version="0.1.0",
        artifact=make_artifact(),
        findings=(
            Finding(
                check="dummy",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="legacy finding",
                evidence="legacy evidence",
                details={"source": "legacy"},
            ),
        ),
        verdict=Verdict.REVIEW,
        complete=False,
        reasons=("incomplete check: dummy",),
        plugins=(PluginRun(name="dummy", version="1.0.0", duration_ms=3),),
        report_schema_version=2,
    )


def legacy_tool_verification_expected() -> ToolVerification:
    return ToolVerification(
        tool="legacy-tool",
        status="trusted",
        trusted=True,
        pinned_version="1.0.0",
        observed_version="1.0.0",
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path="C:/tools/legacy.exe",
        checks=(CheckResult(name="file", passed=True, detail="present"),),
        reasons=("all checks passed",),
        verified_at=datetime(2026, 12, 19, 12, 0, tzinfo=UTC),
    )


# ------------------------------------------------------------------ v1 -> v2
def test_v1_database_is_migrated_to_v2_preserving_existing_rows(tmp_path):
    db_path = tmp_path / "legacy.db"
    connection = create_legacy_db(db_path, version="1")
    insert_legacy_scan(connection)
    insert_legacy_tool_verification(connection)
    connection.execute(
        "INSERT INTO approvals (sha256, note, approved_at, scan_id) VALUES (?, ?, ?, ?)",
        ("a" * 64, "legacy approval", "2026-12-19T13:00:00Z", LEGACY_SCAN_ID),
    )
    connection.execute(
        "INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?)",
        ("legacy-key", "legacy-value", "2026-12-19T13:00:00Z"),
    )
    connection.commit()
    connection.close()

    def assert_migrated(db: Database) -> None:
        assert schema_version(db_path) == "3"
        assert SCHEMA_VERSION == 3
        assert "children_json" in table_columns(db_path, "scans")
        assert "coverage_json" in table_columns(db_path, "scans")
        assert "report_schema_version" in table_columns(db_path, "scans")
        assert "fingerprint" in table_columns(db_path, "findings")
        assert "verification_method" in table_columns(db_path, "tool_verifications")
        assert "sha256" in table_columns(db_path, "blocklist")
        assert "check_name" in table_columns(db_path, "allowlist")

        report = db.get_report(LEGACY_SCAN_ID)
        assert report == legacy_report_expected()
        assert report.children == ()
        assert report.artifact.expectation == ProvenanceExpectation()
        assert report.artifact.signature is None
        assert report.artifact.subject_kind == "file"
        assert report.artifact.parent_sha256 is None
        assert report.artifact.container_path is None
        assert report.artifact.depth == 0
        plugin = report.plugins[0]
        assert plugin.exit_code is None
        assert plugin.timed_out is False
        assert plugin.worker_version is None
        assert plugin.sandbox_mode is None

        verification = db.latest_tool_verification("legacy-tool")
        assert verification == legacy_tool_verification_expected()
        assert verification.verification_method == "authenticode"
        approval = db.get_latest_approval("a" * 64)
        assert approval is not None
        assert approval.note == "legacy approval"
        assert db.kv_get("legacy-key") == "legacy-value"

    first = Database(db_path)
    assert_migrated(first)
    # Re-opening is idempotent and does not alter data.
    second = Database(db_path)
    assert_migrated(second)


def test_missing_version_row_on_v1_schema_is_migrated_and_marked_v2(tmp_path):
    db_path = tmp_path / "unversioned.db"
    connection = create_legacy_db(db_path, version=None)
    insert_legacy_scan(connection)
    insert_legacy_tool_verification(connection)
    connection.commit()
    connection.close()

    db = Database(db_path)
    assert schema_version(db_path) == "3"
    assert "children_json" in table_columns(db_path, "scans")
    assert "coverage_json" in table_columns(db_path, "scans")
    assert "verification_method" in table_columns(db_path, "tool_verifications")
    assert db.get_report(LEGACY_SCAN_ID) == legacy_report_expected()
    verification = db.latest_tool_verification("legacy-tool")
    assert verification is not None
    assert verification.verification_method == "authenticode"


def test_missing_version_row_on_v2_schema_records_version(tmp_path):
    db_path = tmp_path / "noversion.db"
    Database(db_path)
    with sqlite3.connect(db_path) as connection:
        connection.execute("DELETE FROM schema_meta WHERE key = 'version'")
    assert schema_version(db_path) is None

    db = Database(db_path)
    assert schema_version(db_path) == "3"
    report = make_report([make_finding(title="still readable")])
    db.save_report(report)
    assert db.get_report(report.scan_id) == report


def test_version_2_database_missing_new_columns_is_repaired(tmp_path):
    db_path = tmp_path / "partial-v2.db"
    connection = create_legacy_db(db_path, version="2")
    insert_legacy_scan(connection)
    insert_legacy_tool_verification(connection)
    connection.commit()
    connection.close()

    db = Database(db_path)
    assert schema_version(db_path) == "3"
    assert "children_json" in table_columns(db_path, "scans")
    assert "coverage_json" in table_columns(db_path, "scans")
    assert "verification_method" in table_columns(db_path, "tool_verifications")
    assert db.get_report(LEGACY_SCAN_ID) == legacy_report_expected()
    verification = db.latest_tool_verification("legacy-tool")
    assert verification is not None
    assert verification.verification_method == "authenticode"


def test_version_2_database_with_columns_is_unchanged_on_reopen(tmp_path):
    db_path = tmp_path / "v2.db"
    db = Database(db_path)
    report = make_report([make_finding(title="v2 report")])
    db.record_tool_verification(
        ToolVerification(
            tool="gpgtool",
            status="trusted",
            trusted=True,
            pinned_version=None,
            observed_version=None,
            expected_sha256="b" * 64,
            observed_sha256="b" * 64,
            path="C:/tools/gpg.exe",
            checks=(CheckResult(name="signature", passed=True, detail="valid"),),
            reasons=("ok",),
            verified_at=NOW,
            verification_method="gpg",
        )
    )
    db.save_report(report)

    reopened = Database(db_path)
    assert schema_version(db_path) == "3"
    assert reopened.get_report(report.scan_id) == report
    verification = reopened.latest_tool_verification("gpgtool")
    assert verification is not None
    assert verification.verification_method == "gpg"


@pytest.mark.parametrize("version", ["0", "4", "next", "3.0", "v3"])
def test_unsupported_schema_version_is_rejected(tmp_path, version):
    db_path = tmp_path / "future.db"
    db = Database(db_path)
    report = make_report([make_finding()])
    db.save_report(report)
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE schema_meta SET value = ? WHERE key = 'version'", (version,)
        )

    with pytest.raises(StorageError, match="Unsupported database schema version") as excinfo:
        Database(db_path)
    assert repr(version) in str(excinfo.value)
    assert "supported: 1, 2, 3" in str(excinfo.value)
    # The rejected database is left untouched.
    assert schema_version(db_path) == version


def test_legacy_database_can_store_and_read_new_rows_after_migration(tmp_path):
    db_path = tmp_path / "legacy-then-new.db"
    connection = create_legacy_db(db_path, version="1")
    insert_legacy_scan(connection)
    connection.commit()
    connection.close()

    db = Database(db_path)
    new_artifact = make_artifact(
        b"new child bytes\n", name="child.txt", path="C:/quarantine/child.txt"
    )
    child_artifact = replace(
        new_artifact,
        quarantined=True,
        subject_kind="archive_member",
        parent_sha256="f" * 64,
        container_path="dir/child.txt",
        depth=1,
        expectation=ProvenanceExpectation(expected_sha256="c" * 64, expectation_source="cli"),
        signature=SignatureInfo(method="gpg", status="valid", verified=True),
    )
    child = make_report(
        [make_finding(check="archive", title="child clean")],
        artifact=child_artifact,
    )
    parent = replace(
        make_report(
            [
                make_finding(check="archive", title="Archive safely unpacked (1 file(s))"),
                make_finding(check="verdict", title="parent clean"),
            ],
            artifact=make_artifact(),
            plugins=(
                PluginRun(
                    name="archive",
                    version="1.0.0",
                    duration_ms=5,
                    kind="archive",
                ),
                PluginRun(
                    name="external",
                    version="1.0.0",
                    duration_ms=20,
                    kind="scanner",
                    tool="demo-scanner",
                    tool_version="2.1",
                    signature_db_version="2026-12-19",
                    tool_verified=True,
                    exit_code=0,
                    timed_out=False,
                    worker_version="1.0.0",
                    sandbox_mode="process-isolated",
                ),
            ),
        ),
        children=(child,),
    )
    db.save_report(parent)

    assert db.get_report(LEGACY_SCAN_ID) == legacy_report_expected()
    restored = db.get_report(parent.scan_id)
    assert restored == parent
    assert restored is not None
    assert len(restored.children) == 1
    assert restored.children[0].artifact.container_path == "dir/child.txt"
    assert restored.children[0].artifact.signature == SignatureInfo(
        method="gpg", status="valid", verified=True
    )
    assert restored.plugins[1].exit_code == 0
    assert restored.plugins[1].worker_version == "1.0.0"
    assert restored.plugins[1].sandbox_mode == "process-isolated"
    assert restored.plugins[1].timed_out is False


# ------------------------------------------------------- full v2 roundtrips
def full_phase2_report(scan_id: str = "20261219-210000-full") -> Report:
    artifact = make_artifact(
        b"outer archive bytes\n",
        name="bundle.zip",
        path="C:/quarantine/files/outer.zip",
        source=SourceInfo(
            original_url="https://downloads.example.test/bundle.zip",
            final_url="https://cdn.example.test/bundle.zip",
            final_domain="cdn.example.test",
            content_type="application/zip",
            downloaded_at=datetime(2026, 12, 19, 19, 0, tzinfo=UTC),
            local_path="C:/Users/demo/Downloads/bundle.zip",
        ),
    )

    signature = SignatureInfo(
        method="authenticode",
        status="Valid",
        signer_subject="CN=Acme Corporation, O=Acme Corporation, C=US",
        signer_thumbprint="ABCDEF0123456789",
        issuer="CN=Acme Root CA",
        chain_trusted=True,
        timestamp_present=True,
        publisher_company="Acme Corporation",
        signature_type="Authenticode",
        identity="CN=Acme Corporation, O=Acme Corporation, C=US",
        detail="The signature is valid.",
        verified=True,
    )
    expectation = ProvenanceExpectation(
        expected_sha256="d" * 64,
        expected_publisher="Acme Corporation",
        release_page="https://acme.example/releases/1.2.3",
        signature_path="C:/manifests/release.sig",
        signature_type="cosign",
        signing_identity="release@acme.example",
        signing_issuer="https://token.actions.githubusercontent.com",
        expectation_source="cli+manifest",
        manifest_source="C:/manifests/manifest.yaml",
    )
    outer = replace(
        artifact,
        quarantined=True,
        expectation=expectation,
        signature=signature,
        subject_kind="archive",
        depth=0,
    )
    child_artifact = replace(
        make_artifact(
            b"inner member bytes\n",
            name="readme.txt",
            path="C:/quarantine/.extracted/outer/readme.txt",
        ),
        quarantined=True,
        subject_kind="archive_member",
        parent_sha256=outer.sha256,
        container_path="docs/readme.txt",
        depth=1,
        expectation=ProvenanceExpectation(),
    )
    leaf_artifact = replace(
        make_artifact(
            b"leaf bytes\n",
            name="leaf.txt",
            path="C:/quarantine/.extracted/inner/leaf.txt",
        ),
        quarantined=True,
        subject_kind="archive_member",
        parent_sha256=child_artifact.sha256,
        container_path="nested/leaf.txt",
        depth=2,
    )
    leaf = Report(
        scan_id="child-leaf",
        created_at=NOW,
        vet_version="0.1.0",
        artifact=leaf_artifact,
        findings=(make_finding(check="dummy", title="leaf clean"),),
        verdict=Verdict.PASS,
        complete=True,
        reasons=(),
    )
    inner = Report(
        scan_id="child-inner",
        created_at=NOW,
        vet_version="0.1.0",
        artifact=replace(
            child_artifact,
            name="inner.zip",
            container_path="inner.zip",
        ),
        findings=(
            make_finding(check="archive", title="Archive safely unpacked (1 file(s))"),
            make_finding(check="dummy", title="inner clean"),
        ),
        verdict=Verdict.PASS,
        complete=True,
        reasons=(),
        plugins=(
            PluginRun(name="archive", version="1.0.0", duration_ms=4, kind="archive"),
            PluginRun(name="dummy", version="1.0.0", duration_ms=1, kind="check"),
        ),
        children=(leaf,),
    )
    external_run = PluginRun(
        name="external",
        version="2.0.0",
        duration_ms=25,
        kind="scanner",
        tool="demo-scanner",
        tool_version="2.1",
        signature_db_version="2026-12-19",
        tool_verified=True,
        exit_code=0,
        timed_out=False,
        worker_version="1.0.0",
        sandbox_mode="process-isolated",
    )
    timed_out_run = PluginRun(
        name="slow",
        version="1.0.0",
        duration_ms=30_000,
        kind="scanner",
        tool="slow-scanner",
        tool_verified=False,
        exit_code=None,
        timed_out=True,
        worker_version="1.0.0",
        sandbox_mode="process-isolated",
    )
    return Report(
        scan_id=scan_id,
        created_at=NOW,
        vet_version="0.1.0",
        artifact=outer,
        findings=(
            Finding(
                check="archive",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="Archive safely unpacked (1 file(s))",
                evidence="unpacked to C:/quarantine/.extracted/outer",
                details={
                    "check": "archive",
                    "entries": 1,
                    "extracted_dir": "C:/quarantine/.extracted/outer",
                    "unicode": "café",
                    "nested": {"a": [1, 2, 3]},
                },
            ),
            Finding(
                check="external",
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title="Worker detected a problem",
                evidence="worker output line",
                details={"verdict": "reject"},
            ),
        ),
        verdict=Verdict.REJECT,
        complete=True,
        reasons=("external: reject",),
        plugins=(
            PluginRun(name="archive", version="1.0.0", duration_ms=8, kind="archive"),
            external_run,
            timed_out_run,
        ),
        children=(inner,),
    )


def test_full_phase2_report_roundtrips_through_sqlite(tmp_path):
    db = Database(tmp_path / "state" / "vet.db")
    report = full_phase2_report()
    db.save_report(report)

    restored = db.get_report(report.scan_id)
    assert restored == report
    assert restored is not None
    assert restored.report_schema_version == 3
    assert restored.artifact.expectation == report.artifact.expectation
    assert restored.artifact.signature == report.artifact.signature
    assert restored.artifact.subject_kind == "archive"
    assert len(restored.children) == 1
    inner = restored.children[0]
    assert inner.artifact.parent_sha256 == report.artifact.sha256
    assert inner.artifact.depth == 1
    assert len(inner.children) == 1
    leaf = inner.children[0]
    assert leaf.artifact.depth == 2
    assert leaf.artifact.container_path == "nested/leaf.txt"
    assert leaf.artifact.parent_sha256 == inner.artifact.sha256
    assert restored.plugins[1].exit_code == 0
    assert restored.plugins[2].timed_out is True
    assert restored.plugins[2].exit_code is None

    assert db.latest_scan_for_hash(report.artifact.sha256) == report
    summaries = db.list_scans()
    assert [summary.scan_id for summary in summaries] == [report.scan_id]
    assert summaries[0].name == "bundle.zip"

    # The stored columns hold the children and extended fields, not empty defaults.
    with sqlite3.connect(db.path) as connection:
        raw = connection.execute(
            "SELECT children_json FROM scans WHERE id = ?", (report.scan_id,)
        ).fetchone()
    stored_children = json.loads(raw[0])
    assert len(stored_children) == 1
    assert stored_children[0]["children"][0]["artifact"]["depth"] == 2


def test_tool_verification_methods_roundtrip_through_sqlite(tmp_path):
    db = Database(tmp_path / "state" / "vet.db")

    def verification(tool: str, method: str, minute: int, *, trusted: bool) -> ToolVerification:
        return ToolVerification(
            tool=tool,
            status="trusted" if trusted else "signature_invalid",
            trusted=trusted,
            pinned_version="1.0.0",
            observed_version="1.0.0" if trusted else "1.0.1",
            expected_sha256="a" * 64,
            observed_sha256="a" * 64 if trusted else "b" * 64,
            path=f"C:/tools/{tool}.exe",
            checks=(CheckResult(name=method, passed=trusted, detail="detail"),),
            reasons=("checked",),
            verified_at=datetime(2026, 12, 19, 20, minute, tzinfo=UTC),
            verification_method=method,
        )

    methods = [
        ("tool-auth", "authenticode", 1, True),
        ("tool-pin", "sha256-pin", 2, True),
        ("tool-gpg", "gpg", 3, True),
        ("tool-mini", "minisign", 4, True),
        ("tool-cosign", "cosign", 5, True),
        ("tool-bad", "gpg", 6, False),
    ]
    records = [
        verification(tool, method, minute, trusted=trusted)
        for tool, method, minute, trusted in methods
    ]
    for record in records:
        db.record_tool_verification(record)

    for record in records[:-1]:
        assert db.latest_tool_verification(record.tool) == record
    candidates = db.list_tool_verifications("tool-bad")
    assert candidates == [records[-1]]

    all_rows = db.list_tool_verifications(limit=10)
    # list_tool_verifications is newest-insert first.
    assert [row.tool for row in all_rows] == [item[0] for item in reversed(methods)]
    assert [row.verification_method for row in all_rows] == [
        item[1] for item in reversed(methods)
    ]


def test_corrupt_children_json_is_translated_to_storage_error(tmp_path):
    db = Database(tmp_path / "state" / "vet.db")
    report = full_phase2_report()
    db.save_report(report)
    with sqlite3.connect(db.path) as connection:
        connection.execute(
            "UPDATE scans SET children_json = ? WHERE id = ?",
            ("not-json", report.scan_id),
        )

    with pytest.raises(StorageError, match="Storage failure while trying to load a scan"):
        db.get_report(report.scan_id)
