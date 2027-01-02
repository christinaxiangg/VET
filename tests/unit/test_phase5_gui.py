from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from helpers import make_finding, make_report
from vet.core.models import (
    AllowBlockInfo,
    BlocklistHit,
    CoverageInfo,
    CoverageStatus,
    ScoreBreakdown,
    ScoreContribution,
    Severity,
    Suppression,
    Verdict,
)
from vet.gui.presentation import (
    approval_eligible,
    coverage_rows,
    decision_lines,
    reason_tone,
    score_rows,
)

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)


def _phase5_report(*, partial: bool = False):
    finding = make_finding(
        check="yara",
        severity=Severity.MEDIUM,
        title="Suspicious installer",
        details={"rule": "installer_powershell"},
    )
    coverage = CoverageInfo(
        status=CoverageStatus.PARTIAL if partial else CoverageStatus.FULL,
        profile="default",
        required_plugins=("virustotal", "yara"),
        selected_plugins=("yara",),
        missing_plugins=("virustotal",) if partial else (),
        reason="Diagnostic subset" if partial else "All required checks selected.",
    )
    breakdown = ScoreBreakdown(
        policy_version="1.0",
        score=0,
        max_score=100,
        contributions=(
            ScoreContribution(
                check="yara",
                severity=Severity.MEDIUM,
                weight=0,
                rule_id="installer_powershell",
                fingerprint=finding.fingerprint,
                suppressed=True,
                reason="suppressed by allowlist",
            ),
        ),
    )
    allow_block = AllowBlockInfo(
        blocklist_hit=BlocklistHit(sha256="e" * 64, note="other hash"),
        suppressions=(
            Suppression(
                sha256="a" * 64,
                check="yara",
                fingerprint=finding.fingerprint,
                rule_id="installer_powershell",
                finding_title=finding.title,
                note="reviewed",
            ),
        ),
    )
    return replace(
        make_report([finding]),
        verdict=Verdict.REVIEW if partial else Verdict.PASS,
        complete=True,
        coverage=coverage,
        score=0,
        score_breakdown=breakdown,
        allow_block=allow_block,
    )


def test_coverage_rows_and_approval_eligibility():
    full = _phase5_report()
    rows = dict(coverage_rows(full))
    assert rows["Policy version"] == "1.0"
    assert rows["Risk score"] == "0 / 100"
    assert rows["Coverage"] == "full"
    assert rows["Required checks"] == "virustotal, yara"
    assert "Missing required checks" not in rows
    assert approval_eligible(full) is True

    partial = _phase5_report(partial=True)
    partial_rows = dict(coverage_rows(partial))
    assert partial_rows["Coverage"] == "partial"
    assert partial_rows["Missing required checks"] == "virustotal (approval disabled)"
    assert approval_eligible(partial) is False
    assert approval_eligible(make_report()) is True  # legacy report


def test_score_rows_and_decision_lines():
    report = _phase5_report()
    rows = score_rows(report)
    assert len(rows) == 1
    label, detail = rows[0]
    assert label == "yara (medium)"
    assert "installer_powershell" in detail
    assert "[suppressed by allowlist]" in detail

    lines = decision_lines(report)
    assert lines[0].startswith("BLOCKLIST hit " + "e" * 64)
    assert lines[1].startswith("SUPPRESSED yara")
    assert "reviewed" in lines[1]


def test_reason_tone_classifies_phase5_prefixes():
    assert reason_tone("BLOCKLIST: SHA-256 is blocklisted") == "reject"
    assert reason_tone("COVERAGE: coverage=partial; missing checks") == "review"
    assert reason_tone("SUPPRESSED: allowlist suppressed yara") == "review"
    assert reason_tone("SCORE: 0/100 (policy 1.0)") == "neutral"
