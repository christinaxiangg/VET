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




# ------------------------------------------- subjects, signatures, tools, archives
from dataclasses import replace  # noqa: E402

from vet.core.models import (  # noqa: E402
    PackageSubject,
    PluginRun,
    RepoSubject,
    SignatureInfo,
)
from vet.gui.presentation import (  # noqa: E402
    archive_children,
    scanner_notices,
    scanner_run_text,
    signature_text,
    subject_rows,
)


def test_subject_rows_describe_package_provenance():
    package = PackageSubject(
        registry="pypi",
        name="alpha",
        version="1.0.0",
        integrity="sha256:" + "a" * 64,
        integrity_verified=True,
        integrity_detail="Downloaded SHA-256 matches the PyPI-provided digest.",
        install_scripts={"setup.py": "from setuptools import setup"},
        maintainers=("Alice", "Bob"),
        published_at="2026-01-02T03:04:05Z",
        repository_url="https://github.com/acme/alpha",
        license="MIT",
    )
    artifact = replace(make_artifact(), package=package, subject_kind="package")
    rows = dict(subject_rows(artifact))
    assert rows["Registry"] == "pypi"
    assert rows["Package"] == "alpha 1.0.0"
    assert rows["Registry integrity"] == "verified"
    assert rows["Integrity detail"] == "Downloaded SHA-256 matches the PyPI-provided digest."
    assert rows["Registry digest"] == "sha256:" + "a" * 64
    assert rows["Install/build scripts (static)"] == "setup.py: from setuptools import setup"
    assert rows["Maintainers"] == "Alice, Bob"
    assert rows["Published at"] == "2026-01-02T03:04:05Z"
    assert rows["Repository"] == "https://github.com/acme/alpha"
    assert rows["License"] == "MIT"
    assert "Host" not in rows


def test_subject_rows_flag_unverified_package_integrity():
    package = PackageSubject(registry="npm", name="gamma", version="1.0.0", integrity_verified=False)
    artifact = replace(make_artifact(), package=package, subject_kind="package")
    rows = dict(subject_rows(artifact))
    assert rows["Registry"] == "npm"
    assert rows["Registry integrity"] == "NOT VERIFIED"
    assert "Integrity detail" not in rows
    assert "Registry digest" not in rows
    assert "Install/build scripts (static)" not in rows


def test_subject_rows_describe_repository_and_missing_metadata():
    complete = RepoSubject(
        host="github.com",
        owner="acme",
        name="widget",
        url="https://github.com/acme/widget",
        commit_sha="c" * 40,
        requested_ref="release/1.0",
        default_branch="main",
        created_at="2020-01-01T00:00:00Z",
        pushed_at="2026-12-01T00:00:00Z",
        archived=False,
        license="MIT",
        maintainers=("alice", "bob"),
        metadata_complete=True,
    )
    rows = dict(subject_rows(replace(make_artifact(), repository=complete, subject_kind="repo")))
    assert rows["Host"] == "github.com"
    assert rows["Repository"] == "acme/widget"
    assert rows["Repository URL"] == "https://github.com/acme/widget"
    assert rows["Commit SHA"] == "c" * 40
    assert rows["Requested ref"] == "release/1.0"
    assert rows["Default branch"] == "main"
    assert rows["Created at"] == "2020-01-01T00:00:00Z"
    assert rows["Last push"] == "2026-12-01T00:00:00Z"
    assert rows["Archived"] == "no"
    assert rows["License"] == "MIT"
    assert rows["Maintainers"] == "alice, bob"
    assert rows["Metadata complete"] == "yes"
    assert "Missing metadata" not in rows

    incomplete = RepoSubject(
        host="github.com",
        owner="acme",
        name="widget",
        url="https://github.com/acme/widget",
        commit_sha="",
        metadata_complete=False,
        missing_metadata=("commit_sha", "repository metadata"),
    )
    rows = dict(subject_rows(replace(make_artifact(), repository=incomplete, subject_kind="repo")))
    assert rows["Commit SHA"] == "NOT RESOLVED"
    assert rows["Archived"] == "unknown"
    assert rows["Maintainers"] == "none reported"
    assert rows["Metadata complete"] == "no"
    assert rows["Missing metadata"] == "commit_sha, repository metadata"


def test_signature_text_none_without_signature_and_summary_when_present():
    assert signature_text(make_report([make_finding()])) is None
    artifact = replace(
        make_artifact(),
        signature=SignatureInfo(
            method="Authenticode",
            status="Valid",
            signer_subject="CN=Acme, O=Acme Corporation",
            publisher_company="Acme Corporation",
            issuer="CN=Acme Issuer",
            chain_trusted=True,
            verified=True,
            detail="countersigned",
        ),
    )
    text = signature_text(make_report([make_finding()], artifact=artifact))
    assert text == (
        "Authenticode: Valid | signer CN=Acme, O=Acme Corporation | "
        "publisher Acme Corporation | issuer CN=Acme Issuer | "
        "chain trusted: yes | verified: yes | countersigned"
    )


def test_scanner_run_text_covers_builtin_verified_and_unavailable_tools():
    assert scanner_run_text(PluginRun(name="dummy", version="1.0.0", duration_ms=1)) == (
        "built-in check; no external tool"
    )
    verified = PluginRun(
        name="clamav",
        version="1.0.0",
        duration_ms=5,
        tool="clamav-clamscan",
        tool_version="1.5.5",
        signature_db_version="28222",
        tool_verified=True,
        exit_code=0,
        sandbox_mode="none",
    )
    assert scanner_run_text(verified) == (
        "clamav-clamscan 1.5.5 (verified), signature db 28222, sandbox none, exit 0"
    )
    failed = PluginRun(
        name="defender",
        version="1.0.0",
        duration_ms=5,
        tool="microsoft-defender-mpcmdrun",
        tool_verified=False,
        timed_out=True,
    )
    assert scanner_run_text(failed) == (
        "microsoft-defender-mpcmdrun version unknown (NOT VERIFIED), TIMED OUT"
    )


def test_scanner_notices_cover_unavailable_pending_and_required_tool_checks():
    report = make_report(
        [
            make_finding(
                check="clamav",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="ClamAV signature database unavailable",
                evidence="clamscan failed",
            ),
            make_finding(
                check="yara",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Tool pin pending",
                evidence="yara-yara64 is pending human approval",
            ),
            make_finding(
                check="defender",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Skipped: required tool microsoft-defender-mpcmdrun",
                evidence="not trusted",
            ),
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="VirusTotal API key not configured",
                evidence="Set VET_VIRUSTOTAL_API_KEY to enable hash-only lookups.",
            ),
            make_finding(check="dummy", title="clean"),
        ]
    )
    notices = scanner_notices(report)
    assert any(notice.startswith("clamav: ClamAV signature database unavailable") for notice in notices)
    assert any(notice.startswith("yara: Tool pin pending") for notice in notices)
    assert any(notice.startswith("defender: Skipped: required tool") for notice in notices)
    assert not any("virustotal" in notice for notice in notices)
    assert not any("dummy" in notice for notice in notices)
    assert len(notices) == len(set(notices))


def test_scanner_notices_deduplicate_identical_notices():
    finding = make_finding(
        check="defender",
        severity=Severity.LOW,
        status=CheckStatus.INCOMPLETE,
        title="Defender unavailable",
        evidence="tool is pending",
    )
    report = make_report([finding, replace(finding)])
    assert len(scanner_notices(report)) == 1


def test_archive_children_yield_nested_reports_with_depth():
    root = make_report([make_finding()])
    grandchild = make_report(
        [make_finding()],
        artifact=replace(make_artifact(b"grandchild", name="inner.dll"), depth=2),
    )
    child = make_report(
        [make_finding(check="dummy")],
        artifact=replace(make_artifact(b"child", name="inner.py"), depth=1),
    )
    child = replace(child, children=(grandchild,))
    report = replace(root, children=(child,))
    items = list(archive_children(report))
    assert [(depth, item.artifact.name) for depth, item in items] == [
        (1, "inner.py"),
        (2, "inner.dll"),
    ]
