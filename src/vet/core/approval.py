"""Shared human-approval service used by the CLI and the desktop GUI.

An approval is always tied to an exact 64-character SHA-256 hex digest, requires
a non-empty note, and is recorded only when vet has already scanned that exact
artifact. A REJECT scan is refused unless the caller explicitly forces it; a
REVIEW scan is recorded with a warning that the approval is the human's own
judgement, not a clean result.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from vet.core.errors import ApprovalError, VetError
from vet.core.models import Approval, Report, Verdict
from vet.storage.db import Database

logger = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class ApprovalOutcome:
    """Result of recording an approval, including the scan it was based on."""

    approval: Approval
    scan_id: str
    scan_verdict: Verdict
    forced: bool = False

    @property
    def warning(self) -> str | None:
        if self.scan_verdict is Verdict.PASS:
            return None
        suffix = " (recorded with --force)" if self.forced else ""
        return (
            f"Warning: the latest verdict is {self.scan_verdict.value}, not PASS. The approval "
            f"records your own judgement, not a clean result.{suffix}"
        )


def normalize_sha256(sha256: str) -> str:
    digest = (sha256 or "").strip().lower()
    if not _SHA256_RE.match(digest):
        raise ApprovalError(
            "Approval must use the full 64-character SHA-256 hex digest, not a file name."
        )
    return digest


def record_approval(
    db: Database,
    sha256: str,
    note: str,
    *,
    force: bool = False,
) -> ApprovalOutcome:
    """Validate and persist a human approval for an exact SHA-256.

    Raises :class:`ApprovalError` with a user-facing message when validation
    fails. The exact messages are shared with the CLI tests.
    """
    try:
        digest = normalize_sha256(sha256)
    except ApprovalError:
        logger.warning("approval rejected: reason=invalid sha256 input")
        raise
    cleaned_note = (note or "").strip()
    if not cleaned_note:
        logger.warning("approval rejected sha256=%s reason=missing note", digest)
        raise ApprovalError("An approval note is required (--note).")
    try:
        latest: Report | None = db.latest_scan_for_hash(digest)
        if latest is None:
            logger.warning("approval rejected sha256=%s reason=no prior scan", digest)
            raise ApprovalError(
                f"No scan found for SHA-256 {digest}. Scan the file first; approvals are only "
                "recorded for artifacts vet has seen."
            )
        if latest.verdict is Verdict.REJECT and not force:
            logger.warning(
                "approval rejected sha256=%s scan_id=%s reason=REJECT verdict without force",
                digest,
                latest.scan_id,
            )
            raise ApprovalError(
                f"Refusing to approve {digest[:16]}...: the latest scan ({latest.scan_id}) "
                "verdict is REJECT. Use --force only if you have independently verified the "
                "file."
            )
        approval = db.add_approval(digest, cleaned_note, scan_id=latest.scan_id)
    except ApprovalError:
        raise
    except VetError as exc:
        logger.warning(
            "approval storage failed sha256=%s reason=%s", digest, type(exc).__name__
        )
        raise ApprovalError(str(exc)) from exc
    logger.info(
        "approval recorded sha256=%s scan_id=%s verdict=%s forced=%s",
        digest,
        latest.scan_id,
        latest.verdict.value,
        bool(force and latest.verdict is Verdict.REJECT),
    )
    return ApprovalOutcome(
        approval=approval,
        scan_id=latest.scan_id,
        scan_verdict=latest.verdict,
        forced=bool(force and latest.verdict is Verdict.REJECT),
    )


__all__ = ["ApprovalOutcome", "normalize_sha256", "record_approval"]
