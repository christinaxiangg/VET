"""GUI-independent scan orchestration.

The desktop window passes a dropped file path, a package or a repository URL to
:class:`GuiScanService` on a worker thread. This module reuses the same shared
core workflows as the CLI (intake, pipeline, risk engine, SQLite storage and
HTML renderer), so the GUI cannot produce a different verdict or bypass a
fail-closed rule.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from vet.core.approval import ApprovalOutcome, record_approval
from vet.core.config import Config, load_config
from vet.core.errors import IntakeError, StorageError, VetError
from vet.core.logging import setup_logging
from vet.core.models import Approval, ProvenanceExpectation, Report
from vet.core.workflow import scan_local, scan_package, scan_repo
from vet.reporting.html_report import render_html
from vet.scanners.registry import available_plugins as registered_plugins
from vet.storage.db import Database

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanOutcome:
    """A stored scan report plus what the GUI needs to present and export it."""

    report: Report
    approval: Approval | None
    reports_dir: Path

    @property
    def html_report_path(self) -> Path:
        return self.reports_dir / f"{self.report.scan_id}.html"

    def with_approval(self, approval: Approval | None) -> ScanOutcome:
        return replace(self, approval=approval)

    def write_html(self) -> Path:
        """Write the self-contained HTML report and return its path."""
        path = self.html_report_path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            rendered = render_html(self.report, self.approval)
            path.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            logger.warning(
                "GUI HTML report export failed scan_id=%s output=%s error=%s",
                self.report.scan_id,
                path,
                exc,
            )
            raise StorageError(f"Could not write HTML report to {path}: {exc}") from exc
        except Exception:
            logger.exception("GUI HTML report rendering failed scan_id=%s", self.report.scan_id)
            raise
        logger.info(
            "GUI HTML report exported scan_id=%s output=%s bytes=%d",
            self.report.scan_id,
            path,
            len(rendered.encode("utf-8")),
        )
        return path


class GuiScanService:
    """Scan local files, packages and repositories through the shared core workflows."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.config_path = Path(config_path) if config_path is not None else None

    def _bootstrap(self) -> tuple[Config, Database]:
        config = load_config(self.config_path)
        setup_logging(config.logging.level, config.logging.file)
        return config, Database(config.storage.db_path)

    @staticmethod
    def _outcome(config: Config, db: Database, report: Report) -> ScanOutcome:
        approval = db.get_latest_approval(report.artifact.sha256)
        return ScanOutcome(
            report=report,
            approval=approval,
            reports_dir=config.storage.db_path.parent / "reports",
        )

    def available_plugins(self) -> list[str]:
        return sorted(registered_plugins())

    def scan(
        self,
        path: str | Path,
        plugin_names: Sequence[str] | None = None,
        *,
        expectation: ProvenanceExpectation | None = None,
        snapshot: bool = False,
        confidential: bool | None = None,
        scan_archives: bool = False,
        refresh_lookups: bool = False,
        upload_to_virustotal: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> ScanOutcome:
        """Run the same steps as ``vet scan`` and return the stored outcome.

        Config is loaded on every scan so edits to the YAML file take effect the
        next time a file is dropped. Environment variables are process-wide and
        therefore need a restart after they change. ``upload_to_virustotal`` is
        the explicit per-scan opt-in for uploading missing files to VirusTotal;
        it is off by default and ignored for confidential scans.
        """
        config = load_config(self.config_path)
        setup_logging(config.logging.level, config.logging.file)
        logger.info(
            "GUI scan requested target=local path=%s plugins=%s confidential=%s archives=%s "
            "refresh=%s upload=%s",
            Path(path).name or path,
            list(plugin_names) if plugin_names else "default",
            confidential if confidential is not None else "config",
            scan_archives,
            refresh_lookups,
            upload_to_virustotal,
        )
        # Validate the local target before opening the database so a missing
        # file or folder never leaves an empty state database behind.
        candidate = Path(path).expanduser()
        if not candidate.exists():
            message = f"File not found: {candidate}"
            logger.warning("GUI scan failed target=local reason=%s", message)
            raise IntakeError(message)
        if not candidate.is_file():
            message = f"Not a regular file: {candidate}"
            logger.warning("GUI scan failed target=local reason=%s", message)
            raise IntakeError(message)
        db = Database(config.storage.db_path)
        try:
            report = scan_local(
                config,
                db,
                path,
                plugin_names=plugin_names,
                expectation=expectation,
                snapshot=snapshot,
                confidential=confidential,
                scan_archives=scan_archives,
                refresh_lookups=refresh_lookups,
                upload_to_virustotal=upload_to_virustotal,
                cancel_event=cancel_event,
            )
        except VetError as exc:
            logger.warning("GUI scan failed target=local reason=%s", exc)
            raise
        return self._outcome(config, db, report)

    def scan_package(
        self,
        registry: str,
        name: str,
        version: str | None = None,
        *,
        plugin_names: Sequence[str] | None = None,
        confidential: bool | None = None,
        scan_archives: bool = False,
        refresh_lookups: bool = False,
        upload_to_virustotal: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> ScanOutcome:
        """Fetch and statically scan one PyPI/npm package (never installs or runs it)."""
        config, db = self._bootstrap()
        logger.info(
            "GUI scan requested target=package registry=%s name=%s version=%s refresh=%s "
            "upload=%s",
            registry,
            name,
            version or "latest",
            refresh_lookups,
            upload_to_virustotal,
        )
        try:
            report = scan_package(
                config,
                db,
                registry,
                name,
                version,
                plugin_names=plugin_names,
                confidential=confidential,
                scan_archives=scan_archives,
                refresh_lookups=refresh_lookups,
                upload_to_virustotal=upload_to_virustotal,
                cancel_event=cancel_event,
            )
        except VetError as exc:
            logger.warning(
                "GUI package scan failed registry=%s name=%s version=%s reason=%s",
                registry,
                name,
                version or "latest",
                exc,
            )
            raise
        return self._outcome(config, db, report)

    def scan_repo(
        self,
        url: str,
        *,
        ref: str | None = None,
        plugin_names: Sequence[str] | None = None,
        confidential: bool | None = None,
        scan_archives: bool = False,
        refresh_lookups: bool = False,
        upload_to_virustotal: bool = False,
        cancel_event: threading.Event | None = None,
    ) -> ScanOutcome:
        """Fetch and statically scan one GitHub repository snapshot."""
        config, db = self._bootstrap()
        logger.info(
            "GUI scan requested target=repo url=%s ref=%s refresh=%s upload=%s",
            url,
            ref or "default",
            refresh_lookups,
            upload_to_virustotal,
        )
        try:
            report = scan_repo(
                config,
                db,
                url,
                ref=ref,
                plugin_names=plugin_names,
                confidential=confidential,
                scan_archives=scan_archives,
                refresh_lookups=refresh_lookups,
                upload_to_virustotal=upload_to_virustotal,
                cancel_event=cancel_event,
            )
        except VetError as exc:
            logger.warning(
                "GUI repository scan failed url=%s ref=%s reason=%s",
                url,
                ref or "default",
                exc,
            )
            raise
        return self._outcome(config, db, report)

    def approve(self, sha256: str, note: str, *, force: bool = False) -> ApprovalOutcome:
        """Record an explicit human approval using the shared approval service."""
        _config, db = self._bootstrap()
        return record_approval(db, sha256, note, force=force)
