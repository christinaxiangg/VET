"""Risk engine: turns normalized findings into a deterministic verdict and score.

Severity scale (shared by every plugin):

    info      Informational. No known problem. Does not affect the verdict.
    low       Weak signal or uncertainty. Verdict REVIEW.
    medium    Notable signal (for example, 1-2 VirusTotal engines flagging a
              file). Verdict REVIEW.
    high      High-confidence unwanted behaviour. Verdict REJECT.
    critical  Confirmed malware-level detection. Verdict REJECT.

Hard rules always run before the numeric score:
  * A blocklist hit or a high/critical finding (including a mandatory signature
    failure) determines REJECT regardless of the score or any allowlist entry.
  * An INCOMPLETE check can never contribute to PASS, and can never be
    suppressed by an allowlist entry.
  * A partial-coverage (diagnostic subset) scan is capped at REVIEW and is not
    approval-eligible.
  * No findings at all means no checks ran, which is REVIEW (incomplete).

The weighted score is a pure function of the sorted findings, the frozen
:class:`RiskPolicy` and any applicable allowlist suppressions. Neither wall-clock
time nor plugin iteration order influences the verdict or score.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType

from vet.core.models import (
    POLICY_VERSION,
    AllowBlockInfo,
    BlocklistHit,
    CheckStatus,
    CoverageInfo,
    CoverageStatus,
    Finding,
    ScoreBreakdown,
    ScoreContribution,
    Severity,
    Suppression,
    Verdict,
)

_REJECTING = (Severity.HIGH, Severity.CRITICAL)
_REVIEW_WORTHY = (Severity.LOW, Severity.MEDIUM)

DEFAULT_WEIGHTS: Mapping[Severity, int] = MappingProxyType(
    {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 5,
        Severity.HIGH: 20,
        Severity.CRITICAL: 50,
    }
)

# Required-check profiles used when computing coverage. The default local
# profile matches default_plugin_names() (the default-enabled registry set);
# package/repo profiles match the recommended profiles in the registry.
DEFAULT_REQUIRED_CHECK_PROFILES: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "default": ("virustotal",),
        "package": (
            "virustotal",
            "malwarebazaar",
            "package_provenance",
            "typosquat",
            "osv",
        ),
        "repo": (
            "virustotal",
            "malwarebazaar",
            "repo_provenance",
            "scorecard",
            "osv",
        ),
    }
)


@dataclass(frozen=True)
class HardRuleFlags:
    """Explicit switches for the hard rules applied before the score."""

    reject_high_critical: bool = True
    reject_blocklist: bool = True
    reject_mandatory_signature: bool = True
    reject_incomplete_checks: bool = True
    cap_partial_coverage_at_review: bool = True


@dataclass(frozen=True)
class RiskPolicy:
    """Frozen risk policy: weights, per-check caps, thresholds and hard rules.

    Changing weights or thresholds bumps ``version`` deterministically so every
    report records which policy produced its score and verdict.
    """

    version: str = POLICY_VERSION
    weights: Mapping[Severity, int] = field(default_factory=lambda: DEFAULT_WEIGHTS)
    max_score: int = 100
    review_threshold: int = 1
    required_check_profiles: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: DEFAULT_REQUIRED_CHECK_PROFILES
    )
    hard_rules: HardRuleFlags = field(default_factory=HardRuleFlags)

    def __post_init__(self) -> None:
        object.__setattr__(self, "weights", MappingProxyType(dict(self.weights)))
        object.__setattr__(
            self, "required_check_profiles", MappingProxyType(dict(self.required_check_profiles))
        )
        custom = (
            dict(self.weights) != dict(DEFAULT_WEIGHTS)
            or self.max_score != 100
            or self.review_threshold != 1
        )
        if custom and self.version == POLICY_VERSION:
            fingerprint = hashlib.sha256(
                json.dumps(
                    {
                        "weights": {k.value: v for k, v in sorted(self.weights.items())},
                        "max_score": self.max_score,
                        "review_threshold": self.review_threshold,
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()[:8]
            object.__setattr__(self, "version", f"{POLICY_VERSION}+{fingerprint}")


DEFAULT_POLICY = RiskPolicy()


@dataclass(frozen=True)
class BlocklistEntry:
    """A human blocklist decision keyed by an exact SHA-256."""

    sha256: str
    note: str
    created_at: datetime

    @property
    def hit(self) -> BlocklistHit:
        return BlocklistHit(sha256=self.sha256, note=self.note)


@dataclass(frozen=True)
class AllowlistEntry:
    """A scoped, optionally expiring human allowlist decision."""

    sha256: str
    note: str
    created_at: datetime
    check: str = ""
    rule_id: str = ""
    expires_at: datetime | None = None

    @property
    def scope(self) -> str:
        parts = [f"sha256 {self.sha256}"]
        if self.check:
            parts.append(f"check {self.check}")
        if self.rule_id:
            parts.append(f"rule {self.rule_id}")
        return ", ".join(parts)

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now


@dataclass(frozen=True)
class HashDecisionSet:
    """Non-expired human hash decisions supplied to the risk engine.

    This is a pure value object: the caller is responsible for loading and
    filtering expired entries against a clock so that :func:`evaluate` never
    reads wall-clock time.
    """

    blocklist: Mapping[str, BlocklistEntry] = field(default_factory=dict)
    allowlist: tuple[AllowlistEntry, ...] = ()


@dataclass(frozen=True)
class VerdictDecision:
    verdict: Verdict
    complete: bool
    reasons: tuple[str, ...]
    score: int = 0
    score_breakdown: ScoreBreakdown | None = None
    coverage: CoverageInfo | None = None
    allow_block: AllowBlockInfo | None = None
    policy_version: str = POLICY_VERSION


def _sort_key(finding: Finding) -> tuple[str, int, str, str, str, str, str]:
    return (
        finding.check,
        finding.severity.rank,
        finding.status.value,
        finding.rule_id,
        finding.fingerprint,
        finding.title,
        finding.evidence,
    )


def resolve_coverage(
    profile: str,
    selected_plugins: Sequence[str],
    *,
    policy: RiskPolicy = DEFAULT_POLICY,
    required_override: Sequence[str] | None = None,
) -> CoverageInfo:
    """Compare selected plugins with the required set for a scan profile."""
    cleaned_profile = profile.strip().lower() or "default"
    if required_override is not None:
        required = tuple(dict.fromkeys(str(name).strip().lower() for name in required_override))
    else:
        required = policy.required_check_profiles.get(
            cleaned_profile, policy.required_check_profiles["default"]
        )
    selected = tuple(dict.fromkeys(str(name).strip().lower() for name in selected_plugins))
    missing = tuple(name for name in required if name not in selected)
    if missing:
        status = CoverageStatus.PARTIAL
        reason = (
            f"Diagnostic subset of profile '{cleaned_profile}': missing required check(s) "
            f"{', '.join(missing)}. Verdict is capped at REVIEW and approval is not allowed."
        )
    else:
        status = CoverageStatus.FULL
        reason = (
            f"All {len(required)} required check(s) for profile '{cleaned_profile}' were selected."
        )
    return CoverageInfo(
        status=status,
        profile=cleaned_profile,
        required_plugins=required,
        selected_plugins=selected,
        missing_plugins=missing,
        reason=reason,
    )


def _signature_failure(finding: Finding) -> bool:
    return (
        finding.severity in _REJECTING
        and (
            finding.details.get("check") == "signature"
            or finding.details.get("signature_type") not in (None, "")
        )
    )


def _allowlist_matches(entry: AllowlistEntry, finding: Finding) -> bool:
    return not (
        (entry.check and entry.check.strip().lower() != finding.check.strip().lower())
        or (entry.rule_id and entry.rule_id.strip().lower() != finding.rule_id.strip().lower())
    )


def _eligible_for_suppression(finding: Finding) -> bool:
    """Allowlisting may only suppress REVIEW-level, complete, non-signature findings."""
    return (
        finding.status is CheckStatus.COMPLETE
        and finding.severity in _REVIEW_WORTHY
        and finding.details.get("check") != "signature"
        and not _signature_failure(finding)
    )


def apply_hash_decisions(
    findings: Sequence[Finding],
    decisions: HashDecisionSet | None,
    *,
    sha256: str | None = None,
    policy: RiskPolicy = DEFAULT_POLICY,
) -> tuple[AllowBlockInfo, dict[str, Suppression]]:
    """Resolve blocklist hits and scoped allowlist suppressions.

    Returns the report-facing ``AllowBlockInfo`` and a fingerprint -> suppression
    map used by scoring and verdict reasons.
    """
    if decisions is None:
        return AllowBlockInfo(), {}
    digest = (sha256 or "").strip().lower()
    hit: BlocklistHit | None = None
    if digest and policy.hard_rules.reject_blocklist:
        entry = decisions.blocklist.get(digest)
        if entry is not None:
            hit = entry.hit

    suppressions: dict[str, Suppression] = {}
    entries = tuple(entry for entry in decisions.allowlist if entry.sha256 == digest)
    for finding in sorted(findings, key=_sort_key):
        if finding.fingerprint in suppressions or not _eligible_for_suppression(finding):
            continue
        for entry in entries:
            if _allowlist_matches(entry, finding):
                suppressions[finding.fingerprint] = Suppression(
                    sha256=digest,
                    check=finding.check,
                    fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    finding_title=finding.title,
                    note=entry.note,
                    expires_at=entry.expires_at,
                )
                break
    info = AllowBlockInfo(
        blocklist_hit=hit,
        suppressions=tuple(suppressions[key] for key in sorted(suppressions)),
    )
    return info, suppressions


def compute_score(
    findings: Sequence[Finding],
    *,
    policy: RiskPolicy = DEFAULT_POLICY,
    suppressions: Mapping[str, Suppression] | None = None,
) -> ScoreBreakdown:
    """Deterministically sum severity weights for unsuppressed complete findings."""
    suppressed = suppressions or {}
    contributions: list[ScoreContribution] = []
    total = 0
    for finding in sorted(findings, key=_sort_key):
        is_suppressed = finding.fingerprint in suppressed
        if finding.status is CheckStatus.INCOMPLETE:
            weight = 0
            reason = "incomplete finding"
        elif is_suppressed:
            weight = 0
            reason = "suppressed by allowlist"
        else:
            weight = int(policy.weights.get(finding.severity, 0))
            total += weight
            reason = f"{finding.severity.value} weight"
        contributions.append(
            ScoreContribution(
                check=finding.check,
                severity=finding.severity,
                weight=weight,
                rule_id=finding.rule_id,
                fingerprint=finding.fingerprint,
                suppressed=is_suppressed,
                reason=reason,
            )
        )
    capped = total > policy.max_score
    score = min(total, policy.max_score)
    return ScoreBreakdown(
        policy_version=policy.version,
        score=score,
        max_score=policy.max_score,
        capped=capped,
        contributions=tuple(contributions),
    )


def evaluate(
    findings: Sequence[Finding],
    *,
    policy: RiskPolicy = DEFAULT_POLICY,
    coverage: CoverageInfo | None = None,
    decisions: HashDecisionSet | None = None,
    sha256: str | None = None,
) -> VerdictDecision:
    """Apply hard rules and the weighted score to a sequence of findings."""
    items = tuple(sorted(findings, key=_sort_key))
    allow_block, suppressions = apply_hash_decisions(
        items, decisions, sha256=sha256, policy=policy
    )
    breakdown = compute_score(items, policy=policy, suppressions=suppressions)
    base = {
        "score": breakdown.score,
        "score_breakdown": breakdown,
        "coverage": coverage,
        "allow_block": allow_block,
        "policy_version": policy.version,
    }
    if not items:
        return VerdictDecision(
            verdict=Verdict.REVIEW,
            complete=False,
            reasons=("No checks produced a result; the scan is incomplete.",),
            **base,
        )

    incomplete = [f for f in items if f.status == CheckStatus.INCOMPLETE]
    rejecting = [f for f in items if f.severity in _REJECTING]
    review_worthy = [
        f
        for f in items
        if f.severity in _REVIEW_WORTHY
        and f.status == CheckStatus.COMPLETE
        and f.fingerprint not in suppressions
    ]
    complete = not incomplete

    reasons: list[str] = []
    hard_reject = False
    if allow_block.blocklist_hit is not None and policy.hard_rules.reject_blocklist:
        hard_reject = True
        hit = allow_block.blocklist_hit
        reasons.append(
            f"BLOCKLIST: SHA-256 {hit.sha256} is blocklisted by a human decision: {hit.note}"
        )
    if rejecting and policy.hard_rules.reject_high_critical:
        hard_reject = True
        for finding in rejecting:
            prefix = (
                "REJECT: mandatory signature failure"
                if policy.hard_rules.reject_mandatory_signature and _signature_failure(finding)
                else "REJECT:"
            )
            reasons.append(
                f"{prefix} {finding.check} reported a {finding.severity.value} finding: "
                f"{finding.title}"
            )
        for finding in review_worthy:
            reasons.append(
                f"Also noted: {finding.check} reported a {finding.severity.value} finding: "
                f"{finding.title}"
            )

    if hard_reject:
        verdict = Verdict.REJECT
    elif review_worthy or breakdown.score >= policy.review_threshold:
        verdict = Verdict.REVIEW
        for finding in review_worthy:
            reasons.append(
                f"REVIEW: {finding.check} reported a {finding.severity.value} finding: "
                f"{finding.title}"
            )
    elif (
        (incomplete and policy.hard_rules.reject_incomplete_checks)
        or (
            coverage is not None
            and coverage.status is CoverageStatus.PARTIAL
            and policy.hard_rules.cap_partial_coverage_at_review
        )
    ):
        verdict = Verdict.REVIEW
    else:
        verdict = Verdict.PASS
        reasons.append(
            "No findings above informational severity, and every required check completed."
        )

    for finding in incomplete:
        reasons.append(
            f"INCOMPLETE: {finding.check} did not produce a complete result: {finding.title}"
        )
    for suppression in allow_block.suppressions:
        reasons.append(
            f"SUPPRESSED: allowlist ({suppression.note}) suppressed {suppression.check} "
            f"[fingerprint {suppression.fingerprint}]: {suppression.finding_title}"
        )
    if coverage is not None:
        reasons.append(f"COVERAGE: coverage={coverage.status.value}; {coverage.reason}")
    if coverage is not None or allow_block.suppressions or allow_block.blocklist_hit is not None:
        reason_count = sum(
            1 for item in breakdown.contributions if not item.suppressed and item.weight > 0
        )
        reasons.append(
            f"SCORE: {breakdown.score}/{breakdown.max_score} (policy {policy.version}) "
            f"from {reason_count} weighted finding(s)"
            + (", capped" if breakdown.capped else "")
            + "."
        )

    return VerdictDecision(
        verdict=verdict,
        complete=complete,
        reasons=tuple(reasons),
        **base,
    )


__all__ = [
    "DEFAULT_POLICY",
    "DEFAULT_REQUIRED_CHECK_PROFILES",
    "DEFAULT_WEIGHTS",
    "AllowlistEntry",
    "BlocklistEntry",
    "HardRuleFlags",
    "HashDecisionSet",
    "RiskPolicy",
    "VerdictDecision",
    "apply_hash_decisions",
    "compute_score",
    "evaluate",
    "resolve_coverage",
]
