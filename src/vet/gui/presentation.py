"""Pure presentation helpers for the desktop GUI (no Tk imports)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from vet.core.models import (
    Approval,
    Artifact,
    CheckStatus,
    PluginRun,
    Report,
    Verdict,
    to_iso,
)

_SCANNER_CHECKS = frozenset(
    {
        "defender",
        "clamav",
        "yara",
        "guarddog",
        "capa",
        "floss",
        "die",
        "semgrep",
        "bandit",
        "gitleaks",
        "osv_scanner",
        "syft",
        "grype",
    }
)


@dataclass(frozen=True)
class DropTarget:
    """The single file selected from a drop plus an optional user notice."""

    path: str | None
    notice: str | None = None


def choose_drop_target(paths: Sequence[str]) -> DropTarget:
    """Pick one file from dropped paths; folders or extras are never scanned."""
    cleaned = [str(item) for item in paths if str(item).strip()]
    if not cleaned:
        return DropTarget(None, "No file was found in the drop.")
    target = cleaned[0]
    if len(cleaned) > 1:
        for candidate in cleaned:
            if Path(candidate).is_file():
                target = candidate
                break
        ignored = len(cleaned) - 1
        return DropTarget(
            target,
            f"One file at a time: scanning {Path(target).name}; "
            f"ignored {ignored} other dropped item(s).",
        )
    return DropTarget(target)


def verdict_badge_text(report: Report) -> str:
    """Badge label; an incomplete scan is always marked as such."""
    if report.complete:
        return report.verdict.value
    return f"{report.verdict.value} (incomplete)"


def verdict_title(report: Report) -> str:
    """Short plain-language headline for the verdict."""
    if report.verdict is Verdict.REJECT:
        return "High-confidence problem found"
    if report.verdict is Verdict.REVIEW:
        if not report.complete:
            return "Scan incomplete — file not cleared"
        return "Needs your review"
    return "No known problems found"


def verdict_detail(report: Report) -> str:
    """Explanation that never overstates a PASS."""
    if report.verdict is Verdict.REJECT:
        return (
            "A check reported a high-confidence problem. Do not run or install this file "
            "unless you have independently verified it."
        )
    if report.verdict is Verdict.REVIEW:
        if not report.complete:
            return (
                "At least one required check did not finish. Missing results never count "
                "as a pass, so this file is not cleared. Read the reasons and checks below."
            )
        return (
            "A check reported something worth your attention. Read the reasons and checks "
            "below before you run this file."
        )
    return (
        "Every required check completed and none reported a problem. PASS is not a "
        "guarantee that the file is safe."
    )


def verdict_meta(report: Report) -> str:
    """Scan id, UTC timestamp and vet version shown under the verdict."""
    timestamp = to_iso(report.created_at).replace("T", " ").replace("Z", " UTC")
    return f"Scan {report.scan_id}  ·  {timestamp}  ·  vet {report.vet_version}"


def approval_summary(approval: Approval | None) -> str:
    """Approval line for the file-details panel."""
    if approval is None:
        return "Not approved. Approval is a separate human decision tied to this SHA-256."
    timestamp = to_iso(approval.approved_at).replace("T", " ").replace("Z", " UTC")
    return f"Approved {timestamp} — {approval.note}"


def file_type_text(report: Report) -> str:
    """Real file type plus an explicit extension-mismatch warning."""
    info = report.artifact.file_type
    text = f"{info.description} [{info.kind}]"
    if info.extension_mismatch:
        text += (
            f" — EXTENSION MISMATCH: {info.extension} suggests {info.expected_kind}"
        )
    return text


def reason_tone(reason: str) -> str:
    """Classify a verdict reason for coloring in the GUI."""
    prefix = reason.split(":", 1)[0].strip().upper()
    if prefix in {"REJECT", "BLOCKLIST"}:
        return "reject"
    if prefix in {"REVIEW", "INCOMPLETE", "COVERAGE", "SUPPRESSED"}:
        return "review"
    return "neutral"


def subject_rows(artifact: Artifact) -> list[tuple[str, str]]:
    """Rows describing a package or repository subject for the file-details card."""
    rows: list[tuple[str, str]] = []
    package = artifact.package
    if package is not None:
        rows.append(("Registry", package.registry or "unknown"))
        rows.append(("Package", f"{package.name} {package.version}".strip()))
        rows.append(("Registry integrity", "verified" if package.integrity_verified else "NOT VERIFIED"))
        if package.integrity_detail:
            rows.append(("Integrity detail", package.integrity_detail))
        if package.integrity:
            rows.append(("Registry digest", package.integrity))
        if package.install_scripts:
            scripts = "; ".join(
                f"{name}: {value}" for name, value in sorted(package.install_scripts.items())
            )
            rows.append(("Install/build scripts (static)", scripts))
        if package.maintainers:
            rows.append(("Maintainers", ", ".join(package.maintainers)))
        if package.published_at:
            rows.append(("Published at", package.published_at))
        if package.repository_url:
            rows.append(("Repository", package.repository_url))
        if package.license:
            rows.append(("License", package.license))
    repository = artifact.repository
    if repository is not None:
        rows.append(("Host", repository.host or "unknown"))
        rows.append(("Repository", repository.full_name))
        rows.append(("Repository URL", repository.url))
        rows.append(("Commit SHA", repository.commit_sha or "NOT RESOLVED"))
        if repository.requested_ref:
            rows.append(("Requested ref", repository.requested_ref))
        if repository.default_branch:
            rows.append(("Default branch", repository.default_branch))
        if repository.created_at:
            rows.append(("Created at", repository.created_at))
        if repository.pushed_at:
            rows.append(("Last push", repository.pushed_at))
        archived = (
            "unknown" if repository.archived is None else ("yes" if repository.archived else "no")
        )
        rows.append(("Archived", archived))
        if repository.license:
            rows.append(("License", repository.license))
        rows.append(
            (
                "Maintainers",
                ", ".join(repository.maintainers) if repository.maintainers else "none reported",
            )
        )
        rows.append(("Metadata complete", "yes" if repository.metadata_complete else "no"))
        if repository.missing_metadata:
            rows.append(("Missing metadata", ", ".join(repository.missing_metadata)))
    return rows


def signature_text(report: Report) -> str | None:
    """One-line signature summary when the core recorded signature evidence."""
    info = report.artifact.signature
    if info is None:
        return None
    parts = [f"{info.method or 'signature'}: {info.status or 'unknown'}"]
    if info.signer_subject:
        parts.append(f"signer {info.signer_subject}")
    if info.publisher_company:
        parts.append(f"publisher {info.publisher_company}")
    if info.issuer:
        parts.append(f"issuer {info.issuer}")
    parts.append(f"chain trusted: {'yes' if info.chain_trusted else 'no'}")
    parts.append(f"verified: {'yes' if info.verified else 'no'}")
    if info.detail:
        parts.append(info.detail)
    return " | ".join(parts)


def scanner_run_text(run: PluginRun) -> str:
    """Tool and verification status for one plugin run."""
    if run.tool:
        state = "verified" if run.tool_verified else "NOT VERIFIED"
        summary = f"{run.tool} {run.tool_version or 'version unknown'} ({state})"
        if run.signature_db_version:
            summary += f", signature db {run.signature_db_version}"
    else:
        summary = "built-in check; no external tool"
    if run.sandbox_mode:
        summary += f", sandbox {run.sandbox_mode}"
    if run.exit_code is not None:
        summary += f", exit {run.exit_code}"
    if run.timed_out:
        summary += ", TIMED OUT"
    return summary


def scanner_notices(report: Report) -> list[str]:
    """Clear, user-facing notices for unavailable or pending scanners/tools."""
    notices: list[str] = []
    for finding in report.findings:
        if finding.status is not CheckStatus.INCOMPLETE:
            continue
        evidence = finding.evidence or ""
        pending_or_untrusted = (
            finding.title.startswith("Skipped: required tool")
            or "pending" in evidence.lower()
            or "not trusted" in evidence.lower()
            or "not approved" in evidence.lower()
        )
        if finding.check in _SCANNER_CHECKS or pending_or_untrusted:
            detail = f"{finding.title}. {evidence}".strip()
            notice = f"{finding.check}: {detail}"
            if notice not in notices:
                notices.append(notice)
    return notices


def approval_eligible(report: Report) -> bool:
    """Partial-coverage reports are never approval-eligible."""
    coverage = report.coverage
    return coverage is None or coverage.status.value != "partial"


def coverage_rows(report: Report) -> list[tuple[str, str]]:
    """Policy version, score and coverage rows for the file-details panel."""
    coverage = report.coverage
    rows = [
        ("Policy version", report.policy_version),
        ("Risk score", f"{report.score} / 100"),
    ]
    if coverage is not None:
        rows.append(("Coverage", coverage.status.value))
        rows.append(("Profile", coverage.profile))
        rows.append(("Required checks", ", ".join(coverage.required_plugins) or "none"))
        if coverage.missing_plugins:
            rows.append(
                (
                    "Missing required checks",
                    f"{', '.join(coverage.missing_plugins)} (approval disabled)",
                )
            )
        rows.append(("Coverage detail", coverage.reason))
    return rows


def score_rows(report: Report) -> list[tuple[str, str]]:
    """One row per weighted finding contribution in the score breakdown."""
    breakdown = report.score_breakdown
    if breakdown is None:
        return []
    rows: list[tuple[str, str]] = []
    for item in breakdown.contributions:
        label = f"{item.check} ({item.severity.value})"
        detail = f"+{item.weight}" if item.weight else "0"
        if item.rule_id:
            detail += f"  rule {item.rule_id}"
        detail += f"  fp {item.fingerprint}"
        if item.suppressed:
            detail += "  [suppressed by allowlist]"
        rows.append((label, detail))
    return rows


def decision_lines(report: Report) -> list[str]:
    """Human-readable allowlist/blocklist decisions applied to this report."""
    info = report.allow_block
    if info is None:
        return []
    lines: list[str] = []
    if info.blocklist_hit is not None:
        hit = info.blocklist_hit
        lines.append(f"BLOCKLIST hit {hit.sha256}: {hit.note}")
    for suppression in info.suppressions:
        lines.append(
            f"SUPPRESSED {suppression.check} [{suppression.fingerprint}]: "
            f"{suppression.finding_title} (allowlist note: {suppression.note})"
        )
    return lines


def archive_children(report: Report, depth: int = 1) -> Iterator[tuple[int, Report]]:
    """Yield ``(depth, child_report)`` for every nested archive member."""
    for child in report.children:
        yield depth, child
        yield from archive_children(child, depth + 1)
