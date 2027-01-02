"""SQLite storage for scans, findings, approvals, caches and tool checks.

Only vet's core writes here. Plugins never receive a Database instance; the
only storage access a plugin gets is a PluginCache scoped to its own
provider name (see SqlitePluginCache).
"""

from __future__ import annotations

import functools
import json
import sqlite3
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

from vet.core.errors import StorageError
from vet.core.models import (
    POLICY_VERSION,
    AllowBlockInfo,
    Approval,
    Artifact,
    CheckStatus,
    CoverageInfo,
    Finding,
    PluginRun,
    Report,
    ScanSummary,
    ScoreBreakdown,
    Severity,
    Verdict,
    from_iso,
    to_iso,
    utc_now,
)
from vet.core.permissions import (
    PermissionHardeningError,
    harden_directory,
    harden_file,
)
from vet.core.risk import AllowlistEntry, BlocklistEntry
from vet.trust.models import CheckResult, ToolVerification

SCHEMA_VERSION = 3
_BUSY_TIMEOUT_MS = 5000
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
# Directories containing only these entries are treated as vet's dedicated
# state directory and restricted to the current user. A custom db_path placed
# in a shared directory has its database file(s) hardened without changing the
# permissions of unrelated files in that directory.
_STATE_DIR_EXTRA_ENTRIES = frozenset({"logs", "reports"})

_F = TypeVar("_F", bound=Callable[..., Any])

# Failures that mean "the database could not be read or written cleanly".
_STORAGE_FAILURES = (
    sqlite3.Error,
    OSError,
    json.JSONDecodeError,
    ValueError,
    TypeError,
    KeyError,
)


def _translate_storage_errors(action: str) -> Callable[[_F], _F]:
    """Map low-level storage and deserialization failures to StorageError."""

    def decorator(func: _F) -> _F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except StorageError:
                raise
            except _STORAGE_FAILURES as exc:
                raise StorageError(f"Storage failure while trying to {action}: {exc}") from exc

        return wrapper  # type: ignore[return-value]

    return decorator

_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    vet_version   TEXT NOT NULL,
    verdict       TEXT NOT NULL,
    complete      INTEGER NOT NULL,
    target_name   TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    reasons_json  TEXT NOT NULL,
    plugins_json  TEXT NOT NULL,
    children_json TEXT NOT NULL DEFAULT '[]',
    policy_version TEXT NOT NULL DEFAULT '1.0',
    score         INTEGER NOT NULL DEFAULT 0,
    score_breakdown_json TEXT,
    coverage_json TEXT,
    allow_block_json TEXT,
    report_schema_version INTEGER
);
CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(artifact_sha256);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);

CREATE TABLE IF NOT EXISTS findings (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    position     INTEGER NOT NULL,
    check_name   TEXT NOT NULL,
    severity     TEXT NOT NULL,
    status       TEXT NOT NULL,
    title        TEXT NOT NULL,
    evidence     TEXT NOT NULL,
    details_json TEXT NOT NULL,
    rule_id      TEXT NOT NULL DEFAULT '',
    fingerprint  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256      TEXT NOT NULL,
    note        TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    scan_id     TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_sha256 ON approvals(sha256);

CREATE TABLE IF NOT EXISTS reputation_cache (
    provider     TEXT NOT NULL,
    cache_key    TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    fetched_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    PRIMARY KEY (provider, cache_key)
);

CREATE TABLE IF NOT EXISTS tool_verifications (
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
    verified_at      TEXT NOT NULL,
    verification_method TEXT NOT NULL DEFAULT 'authenticode'
);
CREATE INDEX IF NOT EXISTS idx_tool_verifications_tool ON tool_verifications(tool_name);

CREATE TABLE IF NOT EXISTS kv (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocklist (
    sha256     TEXT PRIMARY KEY,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS allowlist (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256     TEXT NOT NULL,
    note       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    check_name TEXT NOT NULL DEFAULT '',
    rule_id    TEXT NOT NULL DEFAULT '',
    expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_allowlist_sha256 ON allowlist(sha256);
"""


class Database:
    """Thin SQLite repository. One short-lived connection per operation."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=_BUSY_TIMEOUT_MS / 1000)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute(f"PRAGMA busy_timeout = {_BUSY_TIMEOUT_MS}")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
        # table is always a constant internal name, never user input.
        return {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}

    def _migrate(self, connection: sqlite3.Connection) -> None:
        """Migrate supported schema versions forward idempotently."""
        row = connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'version'"
        ).fetchone()
        current = str(row["value"]).strip() if row is not None else None
        if current is None:
            connection.execute(
                "INSERT INTO schema_meta(key, value) VALUES ('version', ?)",
                (str(SCHEMA_VERSION),),
            )
            current = str(SCHEMA_VERSION)
        elif current not in {"1", "2", str(SCHEMA_VERSION)}:
            raise StorageError(
                f"Unsupported database schema version {current!r} in {self.path} "
                f"(supported: 1, 2, {SCHEMA_VERSION})."
            )

        scan_columns = self._table_columns(connection, "scans")
        for column, definition in (
            ("children_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("policy_version", "TEXT NOT NULL DEFAULT '1.0'"),
            ("score", "INTEGER NOT NULL DEFAULT 0"),
            ("score_breakdown_json", "TEXT"),
            ("coverage_json", "TEXT"),
            ("allow_block_json", "TEXT"),
            ("report_schema_version", "INTEGER"),
        ):
            if column not in scan_columns:
                connection.execute(f"ALTER TABLE scans ADD COLUMN {column} {definition}")
        finding_columns = self._table_columns(connection, "findings")
        for column, definition in (
            ("rule_id", "TEXT NOT NULL DEFAULT ''"),
            ("fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ):
            if column not in finding_columns:
                connection.execute(f"ALTER TABLE findings ADD COLUMN {column} {definition}")
        if "verification_method" not in self._table_columns(
            connection, "tool_verifications"
        ):
            connection.execute(
                "ALTER TABLE tool_verifications ADD COLUMN verification_method "
                "TEXT NOT NULL DEFAULT 'authenticode'"
            )
        if current in {"1", "2"}:
            connection.execute(
                "UPDATE schema_meta SET value = ? WHERE key = 'version'",
                (str(SCHEMA_VERSION),),
            )

    def _sidecar_paths(self) -> list[Path]:
        return [
            self.path.with_name(self.path.name + suffix)
            for suffix in _SQLITE_SIDECAR_SUFFIXES
        ]

    def _is_dedicated_state_dir(self, directory: Path) -> bool:
        allowed = {
            self.path.name,
            *_STATE_DIR_EXTRA_ENTRIES,
            *(self.path.name + suffix for suffix in _SQLITE_SIDECAR_SUFFIXES),
        }
        try:
            entries = list(directory.iterdir())
        except OSError:
            return False
        return all(entry.name in allowed for entry in entries)

    def _secure_permissions(self) -> None:
        """Restrict the state directory (when dedicated) and database files.

        Runs on every initialize so a replaced or re-ACLed database is verified
        again instead of being trusted just because it was hardened once.
        """
        directory = self.path.parent
        try:
            if directory.is_dir() and self._is_dedicated_state_dir(directory):
                harden_directory(directory)
            for candidate in (self.path, *self._sidecar_paths()):
                if candidate.is_file():
                    harden_file(candidate)
        except PermissionHardeningError as exc:
            raise StorageError(
                f"Cannot secure database storage {self.path}: {exc}"
            ) from exc

    @_translate_storage_errors("initialize the database")
    def initialize(self) -> None:
        """Create the schema if needed, migrate older databases and record the version."""
        try:
            with self._connect() as connection:
                connection.executescript(_SCHEMA)
                self._migrate(connection)
        except StorageError:
            raise
        except sqlite3.Error as exc:
            raise StorageError(f"Cannot initialize database {self.path}: {exc}") from exc
        self._secure_permissions()

    # ------------------------------------------------------------------ scans
    @_translate_storage_errors("save a scan")
    def save_report(self, report: Report) -> None:
        """Persist a report and its findings in a single transaction."""
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO scans (
                        id, created_at, vet_version, verdict, complete, target_name,
                        artifact_sha256, artifact_json, reasons_json, plugins_json,
                        children_json, policy_version, score, score_breakdown_json,
                        coverage_json, allow_block_json, report_schema_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.scan_id,
                        to_iso(report.created_at),
                        report.vet_version,
                        report.verdict.value,
                        1 if report.complete else 0,
                        report.artifact.name,
                        report.artifact.sha256,
                        json.dumps(report.artifact.to_dict(), ensure_ascii=False),
                        json.dumps(list(report.reasons), ensure_ascii=False),
                        json.dumps([plugin.to_dict() for plugin in report.plugins], ensure_ascii=False),
                        json.dumps(
                            [child.to_dict() for child in report.children],
                            ensure_ascii=False,
                        ),
                        report.policy_version,
                        report.score,
                        (
                            json.dumps(report.score_breakdown.to_dict(), ensure_ascii=False)
                            if report.score_breakdown is not None
                            else None
                        ),
                        (
                            json.dumps(report.coverage.to_dict(), ensure_ascii=False)
                            if report.coverage is not None
                            else None
                        ),
                        (
                            json.dumps(report.allow_block.to_dict(), ensure_ascii=False)
                            if report.allow_block is not None
                            else None
                        ),
                        report.report_schema_version,
                    ),
                )
                connection.executemany(
                    """
                    INSERT INTO findings (
                        scan_id, position, check_name, severity, status, title, evidence,
                        details_json, rule_id, fingerprint
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            report.scan_id,
                            position,
                            finding.check,
                            finding.severity.value,
                            finding.status.value,
                            finding.title,
                            finding.evidence,
                            json.dumps(finding.details, ensure_ascii=False),
                            finding.rule_id,
                            finding.fingerprint,
                        )
                        for position, finding in enumerate(report.findings)
                    ],
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Could not save scan {report.scan_id}: {exc}") from exc

    def _report_from_rows(
        self, scan_row: sqlite3.Row, finding_rows: list[sqlite3.Row]
    ) -> Report:
        scan = dict(scan_row)
        findings = tuple(
            Finding(
                check=row["check_name"],
                severity=Severity(row["severity"]),
                status=CheckStatus(row["status"]),
                title=row["title"],
                evidence=row["evidence"],
                details=json.loads(row["details_json"]),
                rule_id=row.get("rule_id", ""),
                fingerprint=row.get("fingerprint", ""),
            )
            for row in (dict(item) for item in finding_rows)
        )
        plugins = tuple(PluginRun.from_dict(item) for item in json.loads(scan["plugins_json"]))
        children = tuple(
            Report.from_dict(item) for item in json.loads(scan["children_json"] or "[]")
        )
        raw_breakdown = scan.get("score_breakdown_json")
        raw_coverage = scan.get("coverage_json")
        raw_allow_block = scan.get("allow_block_json")
        return Report(
            scan_id=scan["id"],
            created_at=from_iso(scan["created_at"]),
            vet_version=scan["vet_version"],
            artifact=Artifact.from_dict(json.loads(scan["artifact_json"])),
            findings=findings,
            verdict=Verdict(scan["verdict"]),
            complete=bool(scan["complete"]),
            reasons=tuple(json.loads(scan["reasons_json"])),
            plugins=plugins,
            children=children,
            report_schema_version=int(scan.get("report_schema_version") or 2),
            policy_version=str(scan.get("policy_version") or POLICY_VERSION),
            score=int(scan.get("score") or 0),
            score_breakdown=(
                ScoreBreakdown.from_dict(json.loads(raw_breakdown)) if raw_breakdown else None
            ),
            coverage=CoverageInfo.from_dict(json.loads(raw_coverage)) if raw_coverage else None,
            allow_block=(
                AllowBlockInfo.from_dict(json.loads(raw_allow_block)) if raw_allow_block else None
            ),
        )

    @_translate_storage_errors("load a scan")
    def get_report(self, scan_id: str) -> Report | None:
        """Fetch one report by exact scan id."""
        with self._connect() as connection:
            scan_row = connection.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan_row is None:
                return None
            finding_rows = connection.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY position", (scan_id,)
            ).fetchall()
        return self._report_from_rows(scan_row, finding_rows)

    @_translate_storage_errors("find scans")
    def find_scan_ids(self, prefix: str) -> list[str]:
        """Return scan ids starting with ``prefix``, newest first."""
        escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id FROM scans WHERE id LIKE ? ESCAPE '\\' ORDER BY created_at DESC, rowid DESC",
                (escaped + "%",),
            ).fetchall()
        return [row["id"] for row in rows]

    @_translate_storage_errors("load the latest scan")
    def latest_scan_for_hash(self, sha256: str) -> Report | None:
        """Return the most recent scan of an artifact with this SHA-256."""
        with self._connect() as connection:
            scan_row = connection.execute(
                "SELECT * FROM scans WHERE artifact_sha256 = ? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (sha256.lower(),),
            ).fetchone()
            if scan_row is None:
                return None
            finding_rows = connection.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY position", (scan_row["id"],)
            ).fetchall()
        return self._report_from_rows(scan_row, finding_rows)

    @_translate_storage_errors("list scans")
    def list_scans(self, limit: int = 20) -> list[ScanSummary]:
        """Return recent scans, newest first."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        summaries: list[ScanSummary] = []
        for row in rows:
            artifact = Artifact.from_dict(json.loads(row["artifact_json"]))
            summaries.append(
                ScanSummary(
                    scan_id=row["id"],
                    created_at=from_iso(row["created_at"]),
                    verdict=Verdict(row["verdict"]),
                    complete=bool(row["complete"]),
                    name=artifact.name,
                    sha256=artifact.sha256,
                    size_bytes=artifact.size_bytes,
                    origin=artifact.source.display_origin,
                )
            )
        return summaries

    # -------------------------------------------------------------- approvals
    @_translate_storage_errors("record an approval")
    def add_approval(
        self,
        sha256: str,
        note: str,
        *,
        scan_id: str | None = None,
        approved_at: datetime | None = None,
    ) -> Approval:
        digest = sha256.strip().lower()
        timestamp = approved_at or utc_now()
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO approvals (sha256, note, approved_at, scan_id) VALUES (?, ?, ?, ?)",
                    (digest, note, to_iso(timestamp), scan_id),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Could not record approval: {exc}") from exc
        return Approval(sha256=digest, note=note, approved_at=timestamp, scan_id=scan_id)

    @_translate_storage_errors("load the latest approval")
    def get_latest_approval(self, sha256: str) -> Approval | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE sha256 = ? ORDER BY approved_at DESC, id DESC LIMIT 1",
                (sha256.lower(),),
            ).fetchone()
        if row is None:
            return None
        return Approval(
            sha256=row["sha256"],
            note=row["note"],
            approved_at=from_iso(row["approved_at"]),
            scan_id=row["scan_id"],
        )

    @_translate_storage_errors("list approvals")
    def list_approvals(self, limit: int = 50) -> list[Approval]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM approvals ORDER BY approved_at DESC, id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            Approval(
                sha256=row["sha256"],
                note=row["note"],
                approved_at=from_iso(row["approved_at"]),
                scan_id=row["scan_id"],
            )
            for row in rows
        ]

    # ------------------------------------------------- hash allow/block lists
    @_translate_storage_errors("record a blocklist entry")
    def add_blocklist(
        self,
        sha256: str,
        note: str,
        *,
        created_at: datetime | None = None,
    ) -> BlocklistEntry:
        digest = sha256.strip().lower()
        timestamp = created_at or utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO blocklist (sha256, note, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(sha256) DO UPDATE SET
                    note = excluded.note, created_at = excluded.created_at
                """,
                (digest, note, to_iso(timestamp)),
            )
        return BlocklistEntry(sha256=digest, note=note, created_at=timestamp)

    @_translate_storage_errors("load a blocklist entry")
    def get_blocklist(self, sha256: str) -> BlocklistEntry | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM blocklist WHERE sha256 = ?", (sha256.strip().lower(),)
            ).fetchone()
        return (
            BlocklistEntry(
                sha256=row["sha256"],
                note=row["note"],
                created_at=from_iso(row["created_at"]),
            )
            if row is not None
            else None
        )

    @_translate_storage_errors("list blocklist entries")
    def list_blocklist(self, limit: int = 50) -> list[BlocklistEntry]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM blocklist ORDER BY created_at DESC, sha256 LIMIT ?", (limit,)
            ).fetchall()
        return [
            BlocklistEntry(
                sha256=row["sha256"],
                note=row["note"],
                created_at=from_iso(row["created_at"]),
            )
            for row in rows
        ]

    @_translate_storage_errors("record an allowlist entry")
    def add_allowlist(
        self,
        sha256: str,
        note: str,
        *,
        check: str = "",
        rule_id: str = "",
        expires_at: datetime | None = None,
        created_at: datetime | None = None,
    ) -> AllowlistEntry:
        digest = sha256.strip().lower()
        timestamp = created_at or utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO allowlist (sha256, note, created_at, check_name, rule_id, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    digest,
                    note,
                    to_iso(timestamp),
                    (check or "").strip().lower(),
                    (rule_id or "").strip(),
                    to_iso(expires_at) if expires_at is not None else None,
                ),
            )
        return AllowlistEntry(
            sha256=digest,
            note=note,
            created_at=timestamp,
            check=(check or "").strip().lower(),
            rule_id=(rule_id or "").strip(),
            expires_at=expires_at,
        )

    @_translate_storage_errors("list allowlist entries")
    def list_allowlist(
        self, sha256: str | None = None, *, limit: int = 100
    ) -> list[AllowlistEntry]:
        with self._connect() as connection:
            if sha256 is not None:
                rows = connection.execute(
                    "SELECT * FROM allowlist WHERE sha256 = ? ORDER BY id DESC LIMIT ?",
                    (sha256.strip().lower(), limit),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM allowlist ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            AllowlistEntry(
                sha256=row["sha256"],
                note=row["note"],
                created_at=from_iso(row["created_at"]),
                check=row["check_name"] or "",
                rule_id=row["rule_id"] or "",
                expires_at=from_iso(row["expires_at"]) if row["expires_at"] else None,
            )
            for row in rows
        ]

    # --------------------------------------------------------- reputation cache
    @_translate_storage_errors("read the reputation cache")
    def cache_get(self, provider: str, key: str, *, now: datetime | None = None) -> dict[str, Any] | None:
        """Return a cached payload if it exists and has not expired."""
        current = now or utc_now()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload_json, expires_at FROM reputation_cache WHERE provider = ? AND cache_key = ?",
                (provider, key),
            ).fetchone()
            if row is None:
                return None
            if from_iso(row["expires_at"]) <= current:
                connection.execute(
                    "DELETE FROM reputation_cache WHERE provider = ? AND cache_key = ?",
                    (provider, key),
                )
                return None
        payload = json.loads(row["payload_json"])
        return payload if isinstance(payload, dict) else None

    @_translate_storage_errors("write the reputation cache")
    def cache_set(
        self,
        provider: str,
        key: str,
        payload: dict[str, Any],
        ttl_seconds: int,
        *,
        now: datetime | None = None,
    ) -> None:
        """Store a payload until now + ttl_seconds (non-positive TTL skips caching)."""
        if ttl_seconds <= 0:
            return
        current = now or utc_now()
        expires = current + timedelta(seconds=ttl_seconds)
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO reputation_cache (provider, cache_key, payload_json, fetched_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(provider, cache_key) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    fetched_at = excluded.fetched_at,
                    expires_at = excluded.expires_at
                """,
                (
                    provider,
                    key,
                    json.dumps(payload, ensure_ascii=False),
                    to_iso(current),
                    to_iso(expires),
                ),
            )

    @_translate_storage_errors("clear cached reputation results")
    def cache_clear_results(self, providers: Sequence[str]) -> int:
        """Delete cached lookup results for providers, keeping rate-limit metadata.

        Both current version/config-scoped result keys and legacy plain keys
        are removed so the next lookup is fetched fresh. The ``last_request``
        and ``not_before`` metadata rows are retained so refreshing cannot
        bypass local throttling or a server-requested back-off.
        """
        names = sorted({str(provider) for provider in providers if str(provider)})
        if not names:
            return 0
        legacy_meta = {"_meta:last_request", "_meta:not_before"}
        meta_suffixes = (":_meta:last_request", ":_meta:not_before")
        with self._connect() as connection:
            placeholders = ",".join("?" for _ in names)
            rows = connection.execute(
                f"SELECT provider, cache_key FROM reputation_cache "
                f"WHERE provider IN ({placeholders})",
                names,
            ).fetchall()
            doomed = [
                (row["provider"], row["cache_key"])
                for row in rows
                if row["cache_key"] not in legacy_meta
                and not row["cache_key"].endswith(meta_suffixes)
            ]
            if doomed:
                connection.executemany(
                    "DELETE FROM reputation_cache WHERE provider = ? AND cache_key = ?",
                    doomed,
                )
        return len(doomed)

    # -------------------------------------------------------- tool verifications
    @_translate_storage_errors("record a tool verification")
    def record_tool_verification(self, result: ToolVerification) -> None:
        """Append a tool verification event to the audit trail."""
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO tool_verifications (
                        tool_name, status, trusted, pinned_version, observed_version,
                        expected_sha256, observed_sha256, path, checks_json, reasons_json,
                        verified_at, verification_method
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.tool,
                        result.status,
                        1 if result.trusted else 0,
                        result.pinned_version,
                        result.observed_version,
                        result.expected_sha256,
                        result.observed_sha256,
                        result.path,
                        json.dumps([check.to_dict() for check in result.checks], ensure_ascii=False),
                        json.dumps(list(result.reasons), ensure_ascii=False),
                        to_iso(result.verified_at),
                        result.verification_method,
                    ),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"Could not record tool verification: {exc}") from exc

    @staticmethod
    def _verification_from_row(row: sqlite3.Row) -> ToolVerification:
        checks = tuple(
            CheckResult(name=item["name"], passed=bool(item["passed"]), detail=item["detail"])
            for item in json.loads(row["checks_json"])
        )
        return ToolVerification(
            tool=row["tool_name"],
            status=row["status"],
            trusted=bool(row["trusted"]),
            pinned_version=row["pinned_version"],
            observed_version=row["observed_version"],
            expected_sha256=row["expected_sha256"],
            observed_sha256=row["observed_sha256"],
            path=row["path"],
            checks=checks,
            reasons=tuple(json.loads(row["reasons_json"])),
            verified_at=from_iso(row["verified_at"]),
            verification_method=row["verification_method"],
        )

    @_translate_storage_errors("load the latest tool verification")
    def latest_tool_verification(self, tool_name: str) -> ToolVerification | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM tool_verifications WHERE tool_name = ? ORDER BY verified_at DESC, id DESC LIMIT 1",
                (tool_name,),
            ).fetchone()
        return self._verification_from_row(row) if row is not None else None

    @_translate_storage_errors("list tool verifications")
    def list_tool_verifications(
        self, tool_name: str | None = None, limit: int = 50
    ) -> list[ToolVerification]:
        with self._connect() as connection:
            if tool_name is None:
                rows = connection.execute(
                    "SELECT * FROM tool_verifications ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM tool_verifications WHERE tool_name = ? ORDER BY id DESC LIMIT ?",
                    (tool_name, limit),
                ).fetchall()
        return [self._verification_from_row(row) for row in rows]

    # ---------------------------------------------------------------- key/value
    @_translate_storage_errors("read a key/value entry")
    def kv_get(self, key: str) -> str | None:
        with self._connect() as connection:
            row = connection.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row["value"] if row is not None else None

    @_translate_storage_errors("write a key/value entry")
    def kv_set(self, key: str, value: str, *, now: datetime | None = None) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, to_iso(now or utc_now())),
            )


class SqlitePluginCache:
    """The only storage handle a plugin receives: a namespaced, expiring cache.

    A plugin cannot read or write scans, findings, approvals or tool pins.
    """

    def __init__(self, db: Database, provider: str) -> None:
        self._db = db
        self._provider = provider

    def get(self, key: str) -> dict[str, Any] | None:
        return self._db.cache_get(self._provider, key)

    def set(self, key: str, payload: dict[str, Any], ttl_seconds: int) -> None:
        self._db.cache_set(self._provider, key, payload, ttl_seconds)
