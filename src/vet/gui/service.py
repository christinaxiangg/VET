"""GUI-independent scan orchestration.

The desktop window passes a dropped file path to :class:`GuiScanService` on a
worker thread. This module reuses the CLI's intake, pipeline, risk engine,
SQLite storage and HTML renderer, so the GUI cannot produce a different verdict
or bypass a fail-closed rule.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from vet.core.config import load_config
from vet.core.errors import StorageError
from vet.core.logging import setup_logging
from vet.core.models import Approval, Report
from vet.core.pipeline import ScanEngine
from vet.intake.local import build_local_artifact
from vet.reporting.html_report import render_html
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

    def write_html(self) -> Path:
        """Write the self-contained HTML report and return its path."""
        path = self.html_report_path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render_html(self.report, self.approval), encoding="utf-8")
        except OSError as exc:
            raise StorageError(f"Could not write HTML report to {path}: {exc}") from exc
        return path


class GuiScanService:
    """Scan one local file read-only using a fresh copy of the core pipeline."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.config_path = Path(config_path) if config_path is not None else None

    def scan(
        self, path: str | Path, plugin_names: Sequence[str] | None = None
    ) -> ScanOutcome:
        """Run the same steps as ``vet scan`` and return the stored outcome.

        Config is loaded on every scan so edits to the YAML file take effect the
        next time a file is dropped. Environment variables are process-wide and
        therefore need a restart after they change.
        """
        config = load_config(self.config_path)
        setup_logging(config.logging.level, config.logging.file)
        artifact = build_local_artifact(path)
        db = Database(config.storage.db_path)
        logger.info("GUI scan requested artifact=%s", artifact.name)
        report = ScanEngine(config, db).scan_artifact(artifact, plugin_names=plugin_names)
        approval = db.get_latest_approval(report.artifact.sha256)
        return ScanOutcome(
            report=report,
            approval=approval,
            reports_dir=config.storage.db_path.parent / "reports",
        )
