from __future__ import annotations

from helpers import make_finding
from vet.core.models import CheckStatus, Finding, Severity, Verdict
from vet.core.risk import evaluate


def test_no_findings_is_review_and_incomplete():
    decision = evaluate([])
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is False
    assert "incomplete" in decision.reasons[0].lower()


def test_info_only_and_complete_is_pass():
    decision = evaluate([make_finding(severity=Severity.INFO)])
    assert decision.verdict is Verdict.PASS
    assert decision.complete is True


def test_one_low_finding_is_review():
    decision = evaluate([make_finding(severity=Severity.LOW, title="weak signal")])
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is True
    assert any("weak signal" in reason for reason in decision.reasons)


def test_one_medium_finding_is_review():
    decision = evaluate([make_finding(severity=Severity.MEDIUM, title="two engines")])
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is True


def test_high_finding_is_reject():
    decision = evaluate(
        [make_finding(severity=Severity.INFO), make_finding(severity=Severity.HIGH, title="bad")]
    )
    assert decision.verdict is Verdict.REJECT
    assert decision.complete is True
    assert any(reason.startswith("REJECT:") for reason in decision.reasons)


def test_critical_finding_is_reject():
    decision = evaluate([make_finding(severity=Severity.CRITICAL)])
    assert decision.verdict is Verdict.REJECT


def test_incomplete_check_never_passes_even_when_clean():
    decision = evaluate(
        [
            make_finding(check="virustotal", severity=Severity.INFO),
            make_finding(
                check="defender",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="scanner unavailable",
            ),
        ]
    )
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is False
    assert any(reason.startswith("INCOMPLETE: defender") for reason in decision.reasons)


def test_only_incomplete_finding_is_review_incomplete():
    decision = evaluate(
        [make_finding(severity=Severity.LOW, status=CheckStatus.INCOMPLETE, title="no api key")]
    )
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is False
    assert not any(reason.startswith("REVIEW:") for reason in decision.reasons)
    assert any("INCOMPLETE" in reason for reason in decision.reasons)


def test_reject_outranks_incomplete_and_lists_both():
    decision = evaluate(
        [
            make_finding(check="virustotal", severity=Severity.CRITICAL, title="many engines"),
            make_finding(
                check="other",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="offline",
            ),
        ]
    )
    assert decision.verdict is Verdict.REJECT
    assert decision.complete is False
    assert any(reason.startswith("REJECT: virustotal") for reason in decision.reasons)
    assert any(reason.startswith("INCOMPLETE: other") for reason in decision.reasons)


def test_review_worthy_finding_is_also_noted_after_reject():
    decision = evaluate(
        [
            make_finding(check="a", severity=Severity.CRITICAL, title="malware"),
            make_finding(check="b", severity=Severity.MEDIUM, title="weak"),
        ]
    )
    assert decision.verdict is Verdict.REJECT
    assert any(reason.startswith("Also noted: b") for reason in decision.reasons)


def test_same_findings_always_give_same_decision():
    findings = [
        make_finding(check="a", severity=Severity.INFO),
        make_finding(check="b", severity=Severity.LOW, title="x"),
    ]
    assert evaluate(findings) == evaluate(list(findings))


def test_string_status_incomplete_cannot_contribute_to_pass():
    finding = Finding(
        check="scanner", severity="info", status="incomplete", title="tool unavailable"
    )
    decision = evaluate([finding])
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is False
    assert any(reason.startswith("INCOMPLETE: scanner") for reason in decision.reasons)
