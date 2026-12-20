from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from helpers import make_artifact, make_finding, make_report
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import CheckStatus, Severity
from vet.storage.db import Database


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def seed_scans(config: Path) -> tuple[str, str]:
    db = db_for(config)
    first = make_report(
        [make_finding(check="dummy", title="Dummy check completed")],
        scan_id="20261219-120000-aaaaaa",
        created_at=datetime(2026, 12, 19, 12, 0, tzinfo=UTC),
    )
    second = make_report(
        [
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                title="No VirusTotal record",
                status=CheckStatus.INCOMPLETE,
            )
        ],
        artifact=make_artifact(b"other bytes", name="other.bin"),
        scan_id="20261219-130000-bbbbbb",
        created_at=datetime(2026, 12, 19, 13, 0, tzinfo=UTC),
    )
    db.save_report(first)
    db.save_report(second)
    return first.scan_id, second.scan_id


def test_report_by_exact_id_as_json(runner, app_config):
    scan_id, _ = seed_scans(app_config)
    result = invoke(runner, app_config, "report", scan_id, "--format", "json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["scan_id"] == scan_id
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert data["approval"] is None


def test_report_by_unique_prefix(runner, app_config):
    scan_id, _ = seed_scans(app_config)
    result = invoke(runner, app_config, "report", "20261219-120000-a", "--format", "json")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["scan_id"] == scan_id


def test_report_with_ambiguous_prefix_is_an_error(runner, app_config):
    seed_scans(app_config)
    result = invoke(runner, app_config, "report", "20261219-")
    assert result.exit_code == 3
    assert "ambiguous" in result.output
    assert "20261219-120000-aaaaaa" in result.output
    assert "20261219-130000-bbbbbb" in result.output


def test_report_not_found_is_an_error(runner, app_config):
    seed_scans(app_config)
    result = invoke(runner, app_config, "report", "does-not-exist")
    assert result.exit_code == 3
    assert "Scan not found" in result.output


def test_report_terminal_shows_incomplete_review(runner, app_config):
    _, second = seed_scans(app_config)
    result = invoke(runner, app_config, "report", second)
    assert result.exit_code == 0, result.output
    assert "REVIEW (incomplete)" in result.output
    assert "No VirusTotal record" in result.output


def test_report_html_to_file(runner, app_config, tmp_path):
    scan_id, _ = seed_scans(app_config)
    output = tmp_path / "reports" / "scan.html"
    result = invoke(runner, app_config, "report", scan_id, "--format", "html", "--output", str(output))
    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "PASS" in html
    assert scan_id in html
    assert "sample.txt" in html


def test_report_shows_latest_approval(runner, app_config):
    scan_id, _ = seed_scans(app_config)
    db = db_for(app_config)
    first = db.get_report(scan_id)
    assert first is not None
    db.add_approval(first.artifact.sha256, "looks good", scan_id=scan_id)
    result = invoke(runner, app_config, "report", scan_id, "--format", "json")
    data = json.loads(result.stdout)
    assert data["approval"]["note"] == "looks good"
    assert data["approval"]["sha256"] == first.artifact.sha256
    assert data["approval"]["scan_id"] == scan_id


def test_history_terminal_lists_newest_first(runner, app_config):
    first, second = seed_scans(app_config)
    result = invoke(runner, app_config, "history")
    assert result.exit_code == 0, result.output
    assert first in result.output
    assert second in result.output
    assert result.output.index(second) < result.output.index(first)
    assert "PASS" in result.output
    assert "REVIEW (incomplete)" in result.output


def test_history_json_and_limit(runner, app_config):
    first, second = seed_scans(app_config)
    result = invoke(runner, app_config, "history", "--json")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert [item["scan_id"] for item in data] == [second, first]
    assert data[0]["verdict"] == "REVIEW"
    assert data[0]["name"] == "other.bin"
    assert data[1]["origin"] == "local file"

    limited = invoke(runner, app_config, "history", "--json", "--limit", "1")
    assert [item["scan_id"] for item in json.loads(limited.stdout)] == [second]


def test_history_empty(runner, app_config):
    result = invoke(runner, app_config, "history")
    assert result.exit_code == 0
    assert "No scans recorded yet" in result.output
    empty_json = invoke(runner, app_config, "history", "--json")
    assert json.loads(empty_json.stdout) == []


def test_scan_then_history_roundtrip(runner, app_config, sample_file):
    scan = invoke(runner, app_config, "scan", str(sample_file), "--plugin", "dummy", "--format", "json")
    scan_id = json.loads(scan.stdout)["scan_id"]
    history = invoke(runner, app_config, "history", "--json")
    assert [item["scan_id"] for item in json.loads(history.stdout)] == [scan_id]
    assert json.loads(history.stdout)[0]["verdict"] == "PASS"
    report = invoke(runner, app_config, "report", scan_id, "--format", "json")
    assert json.loads(report.stdout)["artifact"]["name"] == "sample.txt"
