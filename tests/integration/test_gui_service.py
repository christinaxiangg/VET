from __future__ import annotations

from pathlib import Path

import pytest

from helpers import write_config
from vet.core.config import load_config
from vet.core.errors import ConfigError, IntakeError, StorageError
from vet.core.models import CheckStatus, Verdict
from vet.gui.service import GuiScanService
from vet.intake.hashing import hash_file
from vet.storage.db import Database


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def test_default_gui_scan_without_virustotal_key_is_review_incomplete(app_config, sample_file):
    original = sample_file.read_bytes()
    outcome = GuiScanService(app_config).scan(sample_file)
    report = outcome.report

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.findings[0].check == "virustotal"
    assert report.findings[0].status is CheckStatus.INCOMPLETE
    assert "VirusTotal API key not configured" in report.findings[0].title
    assert outcome.approval is None
    assert outcome.reports_dir == app_config.parent / "state" / "reports"
    assert outcome.html_report_path == outcome.reports_dir / f"{report.scan_id}.html"

    # The same report the CLI would store is persisted, and the file is untouched.
    stored = db_for(app_config).get_report(report.scan_id)
    assert stored is not None
    assert stored.verdict is Verdict.REVIEW
    assert stored.complete is False
    assert sample_file.read_bytes() == original
    assert (app_config.parent / "state" / "vet.log").is_file()


def test_gui_scan_with_dummy_plugin_passes_and_is_stored(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    report = outcome.report

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [finding.check for finding in report.findings] == ["dummy"]
    assert report.findings[0].status is CheckStatus.COMPLETE

    scans = db_for(app_config).list_scans()
    assert len(scans) == 1
    assert scans[0].scan_id == report.scan_id
    assert scans[0].verdict is Verdict.PASS
    assert scans[0].sha256 == hash_file(sample_file).sha256


def test_gui_scan_includes_an_existing_approval_for_the_exact_sha256(app_config, sample_file):
    service = GuiScanService(app_config)
    first = service.scan(sample_file, plugin_names=("dummy",))
    digest = first.report.artifact.sha256
    assert first.approval is None

    db_for(app_config).add_approval(digest, "Verified against vendor hash", scan_id=first.report.scan_id)

    second = service.scan(sample_file, plugin_names=("dummy",))
    assert second.report.artifact.sha256 == digest
    assert second.approval is not None
    assert second.approval.sha256 == digest
    assert second.approval.note == "Verified against vendor hash"
    assert second.approval.scan_id == first.report.scan_id


def test_gui_scan_write_html_creates_the_full_report(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    path = outcome.write_html()

    assert path == outcome.html_report_path
    assert path.is_file()
    html = path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html
    assert outcome.report.scan_id in html
    assert outcome.report.artifact.sha256 in html
    assert "sample.txt" in html
    assert "Dummy check completed" in html
    assert "A PASS means vet found no known problems" in html


def test_gui_scan_write_html_wraps_filesystem_errors(app_config, sample_file):
    outcome = GuiScanService(app_config).scan(sample_file, plugin_names=("dummy",))
    outcome.reports_dir.parent.mkdir(parents=True, exist_ok=True)
    outcome.reports_dir.write_text("this is a file, not a directory", encoding="utf-8")

    with pytest.raises(StorageError, match="Could not write HTML report"):
        outcome.write_html()


def test_gui_scan_rejects_missing_files_and_directories(app_config, tmp_path):
    service = GuiScanService(app_config)

    with pytest.raises(IntakeError, match="File not found"):
        service.scan(tmp_path / "missing-setup.exe")
    with pytest.raises(IntakeError, match="Not a regular file"):
        service.scan(tmp_path)
    assert not (app_config.parent / "state" / "vet.db").exists()


def test_gui_scan_reloads_config_on_every_scan(tmp_path, sample_file):
    config = write_config(tmp_path)
    service = GuiScanService(config)

    first = service.scan(sample_file, plugin_names=("dummy",))
    assert first.report.verdict is Verdict.PASS
    first_db = tmp_path / "state" / "vet.db"
    assert len(Database(first_db).list_scans()) == 1

    second_db = tmp_path / "second" / "vet.db"
    write_config(tmp_path, {"storage": {"db_path": second_db.as_posix()}})
    second = service.scan(sample_file, plugin_names=("dummy",))
    assert second.report.verdict is Verdict.PASS
    assert second.reports_dir == tmp_path / "second" / "reports"
    assert len(Database(second_db).list_scans()) == 1
    assert len(Database(first_db).list_scans()) == 1
    assert first.report.scan_id != second.report.scan_id


def test_gui_scan_raises_clean_errors_for_bad_config(tmp_path, sample_file):
    missing = tmp_path / "does-not-exist.yaml"
    with pytest.raises(ConfigError, match="Config file not found"):
        GuiScanService(missing).scan(sample_file)

    invalid = write_config(tmp_path)
    invalid.write_text("storage: [not closed", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        GuiScanService(invalid).scan(sample_file)
