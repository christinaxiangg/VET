from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from helpers import make_artifact, make_finding
from vet.core.models import (
    POLICY_VERSION,
    AllowBlockInfo,
    Approval,
    BlocklistHit,
    CheckStatus,
    Finding,
    Report,
    Severity,
    Suppression,
)
from vet.core.risk import evaluate, resolve_coverage
from vet.reporting import render_html, render_terminal, report_to_json

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
DIGEST = "d" * 64
GOLDEN_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "golden"


def phase5_report() -> tuple[Report, Approval]:
    """Fixed, deterministic report used for golden JSON/HTML tests."""
    clean = make_finding(check="virustotal", severity=Severity.INFO, title="VirusTotal: no detections")
    weak = make_finding(
        check="yara",
        severity=Severity.LOW,
        title="Suspicious installer behaviour",
        evidence="matched rule installer_powershell",
        details={"rule": "installer_powershell"},
    )
    incomplete = make_finding(
        check="clamav",
        severity=Severity.LOW,
        status=CheckStatus.INCOMPLETE,
        title="Skipped: required tool 'clamav-clamscan' is not trusted",
        evidence="Pin has no approval date (approved_at); the tool is pending.",
    )
    coverage = resolve_coverage("default", ["virustotal", "yara", "clamav"])
    approval = Approval(sha256=DIGEST, note="Reviewed installer", approved_at=NOW, scan_id="20261231-120000-golden")
    decision = evaluate(
        [clean, weak, incomplete],
        coverage=coverage,
        sha256=DIGEST,
    )
    report = Report(
        scan_id="20261231-120000-golden",
        created_at=NOW,
        vet_version="0.1.0",
        artifact=make_artifact(data=b"golden fixture\n", name="golden-installer.exe"),
        findings=tuple(sorted([clean, weak, incomplete], key=lambda f: (f.check, f.fingerprint))),
        verdict=decision.verdict,
        complete=decision.complete,
        reasons=decision.reasons,
        coverage=coverage,
        score=decision.score,
        score_breakdown=decision.score_breakdown,
        allow_block=AllowBlockInfo(
            blocklist_hit=BlocklistHit(sha256="e" * 64, note="other hash"),
            suppressions=(
                Suppression(
                    sha256=DIGEST,
                    check="yara",
                    fingerprint=weak.fingerprint,
                    rule_id=weak.rule_id,
                    finding_title=weak.title,
                    note="pending",
                ),
            ),
        ),
        policy_version=POLICY_VERSION,
    )
    return report, approval


def test_golden_json_report():
    report, approval = phase5_report()
    rendered = report_to_json(report, approval)
    golden = (GOLDEN_DIR / "phase5_report.json").read_text(encoding="utf-8")
    assert rendered + "\n" == golden
    assert Report.from_dict(json.loads(rendered)) == report


def test_golden_html_report():
    report, approval = phase5_report()
    rendered = render_html(report, approval)
    golden = (GOLDEN_DIR / "phase5_report.html").read_text(encoding="utf-8")
    assert rendered == golden


def test_html_escapes_all_artifact_derived_text():
    report, _approval = phase5_report()
    hostile = Finding(
        check="<script>alert(1)</script>",
        severity=Severity.MEDIUM,
        status=CheckStatus.COMPLETE,
        title='<img src=x onerror="alert(2)">',
        evidence="</td><script>alert(3)</script>",
        details={"rule": "<b>rule</b>"},
    )
    hostile_report = replace_report_findings(report, (hostile,))
    html = render_html(hostile_report)
    assert "<script>" not in html
    assert "<img " not in html
    assert "&lt;script&gt;" in html
    assert "&lt;img src=x onerror=" in html


def replace_report_findings(report: Report, findings: tuple[Finding, ...]) -> Report:
    from dataclasses import replace

    decision = evaluate(findings, coverage=report.coverage, sha256=report.artifact.sha256)
    return replace(
        report,
        findings=findings,
        verdict=decision.verdict,
        complete=decision.complete,
        reasons=decision.reasons,
        score=decision.score,
        score_breakdown=decision.score_breakdown,
    )


def test_terminal_report_shows_policy_coverage_score_and_decisions(capsys):
    from rich.console import Console

    report, approval = phase5_report()
    console = Console(highlight=False, width=120, record=True)
    render_terminal(report, approval, console)
    text = console.export_text()
    assert "Risk policy and coverage" in text
    assert f"Policy version: {POLICY_VERSION}" in text
    assert "Coverage: full (profile default)" in text
    assert "BLOCKLIST hit" in text
    assert "SUPPRESSED yara" in text
    assert "installer_powershell" in text
