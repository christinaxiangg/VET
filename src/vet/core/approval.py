"""Shared human-approval and hash-list service used by the CLI and desktop GUI.

An approval is always tied to an exact 64-character SHA-256 hex digest, requires
a non-empty note, and is recorded only when vet has already scanned that exact
artifact with full coverage. Partial-coverage scans cannot be approved; a REJECT
scan is refused unless the caller explicitly forces it; a REVIEW scan is recorded
with a warning that the approval is the human's own judgement, not a clean result.

Blocklist and allowlist entries are also human decisions keyed by SHA-256. The
blocklist is a hard REJECT; an allowlist may suppress only scoped REVIEW-level
findings and never overrides REJECT, incomplete checks, signature failures or
partial coverage. Expired allowlist entries are ignored.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from vet.core.errors import ApprovalError, HashListError, VetError
from vet.core.models import Approval, CoverageStatus, Report, Verdict, utc_now
from vet.core.risk import AllowlistEntry, BlocklistEntry, HashDecisionSet
from vet.scanners.registry import available_plugins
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
        if (
            latest.coverage is not None
            and latest.coverage.status is CoverageStatus.PARTIAL
        ):
            logger.warning(
                "approval rejected sha256=%s scan_id=%s reason=partial coverage",
                digest,
                latest.scan_id,
            )
            raise ApprovalError(
                f"Refusing to approve {digest[:16]}...: scan {latest.scan_id} has "
                f"coverage=partial (missing required checks: "
                f"{', '.join(latest.coverage.missing_plugins)}). Run the full required "
                "check set before approving; --force does not override partial coverage."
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


def _validated_digest(sha256: str) -> str:
    try:
        return normalize_sha256(sha256)
    except ApprovalError as exc:
        raise HashListError(str(exc)) from exc


def _validated_note(note: str) -> str:
    cleaned = (note or "").strip()
    if not cleaned:
        raise HashListError("A note is required for hash-list entries (--note).")
    return cleaned


def _parse_expires(expires: str | None, *, now: datetime) -> datetime | None:
    raw = (expires or "").strip()
    if not raw:
        return None
    try:
        parsed = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError as exc:
        raise HashListError(
            f"Invalid --expires date {raw!r}; use YYYY-MM-DD."
        ) from exc
    if parsed <= now:
        raise HashListError(f"--expires date {raw!r} is not in the future.")
    return parsed


def record_block(
    db: Database,
    sha256: str,
    note: str,
    *,
    created_at: datetime | None = None,
) -> BlocklistEntry:
    """Record a hard REJECT decision for an exact SHA-256."""
    digest = _validated_digest(sha256)
    cleaned = _validated_note(note)
    try:
        entry = db.add_blocklist(digest, cleaned, created_at=created_at)
    except VetError as exc:
        raise HashListError(str(exc)) from exc
    logger.warning("blocklist entry recorded sha256=%s note=%s", digest, cleaned)
    return entry


def record_allow(
    db: Database,
    sha256: str,
    note: str,
    *,
    check: str = "",
    rule_id: str = "",
    expires: str | None = None,
    created_at: datetime | None = None,
) -> AllowlistEntry:
    """Record a scoped, optionally expiring allowlist entry for one SHA-256."""
    digest = _validated_digest(sha256)
    cleaned = _validated_note(note)
    now = created_at or utc_now()
    expiry = _parse_expires(expires, now=now)
    cleaned_check = (check or "").strip().lower()
    if cleaned_check and cleaned_check not in available_plugins():
        raise HashListError(
            f"Unknown --check {check!r}. Available: {', '.join(sorted(available_plugins()))}"
        )
    cleaned_rule = (rule_id or "").strip()
    try:
        entry = db.add_allowlist(
            digest,
            cleaned,
            check=cleaned_check,
            rule_id=cleaned_rule,
            expires_at=expiry,
            created_at=now,
        )
    except VetError as exc:
        raise HashListError(str(exc)) from exc
    logger.info(
        "allowlist entry recorded sha256=%s check=%r rule=%r expires=%s",
        digest,
        cleaned_check,
        cleaned_rule,
        expiry,
    )
    return entry


def load_hash_decisions(
    db: Database,
    *,
    now: datetime | None = None,
    sha256: str | None = None,
) -> HashDecisionSet:
    """Load non-expired hash decisions for the risk engine."""
    current = now or utc_now()
    digest = sha256.strip().lower() if sha256 else None
    try:
        blocked = {
            entry.sha256: entry
            for entry in db.list_blocklist()
            if digest is None or entry.sha256 == digest
        }
        allowed = tuple(
            entry
            for entry in db.list_allowlist(digest)
            if not entry.is_expired(current)
        )
    except VetError as exc:
        logger.warning("hash decisions unavailable reason=%s", type(exc).__name__)
        raise
    return HashDecisionSet(blocklist=blocked, allowlist=allowed)


__all__ = [
    "ApprovalOutcome",
    "load_hash_decisions",
    "normalize_sha256",
    "record_allow",
    "record_approval",
    "record_block",
]
