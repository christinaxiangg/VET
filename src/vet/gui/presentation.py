"""Pure presentation helpers for the desktop GUI (no Tk imports)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from vet.core.models import Approval, Report, Verdict, to_iso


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
    if prefix == "REJECT":
        return "reject"
    if prefix in {"REVIEW", "INCOMPLETE"}:
        return "review"
    return "neutral"
