from __future__ import annotations

from datetime import UTC, datetime

from helpers import make_artifact, make_finding, make_report
from vet.core.models import Approval, CheckStatus, Severity, Verdict
from vet.gui.presentation import (
    approval_summary,
    choose_drop_target,
    file_type_text,
    reason_tone,
    verdict_badge_text,
    verdict_detail,
    verdict_meta,
    verdict_title,
)


def test_choose_drop_target_rejects_empty_drop():
    selection = choose_drop_target(["", "   "])
    assert selection.path is None
    assert selection.notice == "No file was found in the drop."
    assert choose_drop_target([]).path is None


def test_choose_drop_target_keeps_a_single_path_without_notice():
    selection = choose_drop_target([r"C:\Users\Jane Doe\Downloads\tool setup.exe"])
    assert selection.path == r"C:\Users\Jane Doe\Downloads\tool setup.exe"
    assert selection.notice is None


def test_choose_drop_target_picks_first_file_from_mixed_drop(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    first_file = tmp_path / "first.bin"
    second_file = tmp_path / "second.bin"
    first_file.write_text("first", encoding="utf-8")
    second_file.write_text("second", encoding="utf-8")

    selection = choose_drop_target([str(folder), str(first_file), str(second_file)])
    assert selection.path == str(first_file)
    assert selection.notice == (
        "One file at a time: scanning first.bin; ignored 2 other dropped item(s)."
    )


def test_choose_drop_target_falls_back_to_first_item_when_no_file_exists(tmp_path):
    folder = tmp_path / "folder"
    folder.mkdir()
    missing = tmp_path / "missing.exe"
    selection = choose_drop_target([str(folder), str(missing)])
    assert selection.path == str(folder)
    assert selection.notice == (
        "One file at a time: scanning folder; ignored 1 other dropped item(s)."
    )


def test_incomplete_scan_is_always_labelled_incomplete():
    report = make_report(
        [
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="VirusTotal API key not configured",
            )
        ]
    )
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert verdict_badge_text(report) == "REVIEW (incomplete)"
    assert verdict_title(report) == "Scan incomplete — file not cleared"
    detail = verdict_detail(report)
    assert "did not finish" in detail
    assert "never count as a pass" in detail
    meta = verdict_meta(report)
    assert f"Scan {report.scan_id}" in meta
    assert "UTC" in meta
    assert f"vet {report.vet_version}" in meta
    for reason in report.reasons:
        assert reason_tone(reason) == "review"


def test_complete_scan_verdict_copy_matches_each_verdict():
    passing = make_report(
        [make_finding(check="virustotal", severity=Severity.INFO, title="No detections")]
    )
    assert passing.verdict is Verdict.PASS
    assert verdict_badge_text(passing) == "PASS"
    assert verdict_title(passing) == "No known problems found"
    assert "PASS is not a guarantee" in verdict_detail(passing)

    review = make_report(
        [make_finding(check="virustotal", severity=Severity.MEDIUM, title="1 engine flagged")]
    )
    assert review.verdict is Verdict.REVIEW
    assert review.complete is True
    assert verdict_badge_text(review) == "REVIEW"
    assert verdict_title(review) == "Needs your review"
    assert "worth your attention" in verdict_detail(review)

    rejected = make_report(
        [make_finding(check="virustotal", severity=Severity.CRITICAL, title="Malware")]
    )
    assert rejected.verdict is Verdict.REJECT
    assert verdict_badge_text(rejected) == "REJECT"
    assert verdict_title(rejected) == "High-confidence problem found"
    assert "Do not run or install" in verdict_detail(rejected)


def test_approval_summary_distinguishes_missing_and_recorded_approval():
    assert approval_summary(None).startswith("Not approved.")
    digest = "a" * 64
    approval = Approval(
        sha256=digest,
        note="Checked against the vendor's published hash",
        approved_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
        scan_id="20261219-120000-aaaaaa",
    )
    summary = approval_summary(approval)
    assert summary == (
        "Approved 2026-12-19 21:00:00 UTC — Checked against the vendor's published hash"
    )


def test_file_type_text_reports_real_type_and_extension_mismatch():
    normal = make_report([make_finding()])
    assert file_type_text(normal) == "text [text]"

    mismatch_artifact = make_artifact(
        b"not really a pdf",
        name="invoice.pdf.exe",
        kind="pdf",
        extension=".exe",
        extension_mismatch=True,
    )
    report = make_report([make_finding()], artifact=mismatch_artifact)
    text = file_type_text(report)
    assert text == "pdf [pdf] — EXTENSION MISMATCH: .exe suggests pdf"


def test_reason_tone_classifies_reason_prefixes():
    assert reason_tone("REJECT: malware detected") == "reject"
    assert reason_tone("reject: malware detected") == "reject"
    assert reason_tone("REVIEW: 1 engine flagged the file") == "review"
    assert reason_tone("INCOMPLETE: virustotal did not complete") == "review"
    assert reason_tone("No known problems found.") == "neutral"
    assert reason_tone("NOTE: something else") == "neutral"
