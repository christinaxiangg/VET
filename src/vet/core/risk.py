"""Risk engine: turns normalized findings into a verdict.

Severity scale (shared by every plugin):

    info      Informational. No known problem. Does not affect the verdict.
    low       Weak signal or uncertainty. Verdict REVIEW.
    medium    Notable signal (for example, 1-2 VirusTotal engines flagging a
              file). Verdict REVIEW.
    high      High-confidence unwanted behaviour. Verdict REJECT.
    critical  Confirmed malware-level detection. Verdict REJECT.

Hard rules on top of the score:
  * A check that did not complete (INCOMPLETE) can never contribute to PASS.
  * No findings at all means no checks ran, which is REVIEW (incomplete).
  * REJECT outranks REVIEW; incomplete checks are always listed.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from vet.core.models import CheckStatus, Finding, Severity, Verdict

_REJECTING = (Severity.HIGH, Severity.CRITICAL)
_REVIEW_WORTHY = (Severity.LOW, Severity.MEDIUM)


@dataclass(frozen=True)
class VerdictDecision:
    verdict: Verdict
    complete: bool
    reasons: tuple[str, ...]


def evaluate(findings: Sequence[Finding]) -> VerdictDecision:
    """Apply the verdict rules to a sequence of findings."""
    items = tuple(findings)
    if not items:
        return VerdictDecision(
            verdict=Verdict.REVIEW,
            complete=False,
            reasons=("No checks produced a result; the scan is incomplete.",),
        )

    incomplete = [f for f in items if f.status is CheckStatus.INCOMPLETE]
    rejecting = [f for f in items if f.severity in _REJECTING]
    review_worthy = [
        f
        for f in items
        if f.severity in _REVIEW_WORTHY and f.status is CheckStatus.COMPLETE
    ]
    complete = not incomplete

    reasons: list[str] = []
    if rejecting:
        verdict = Verdict.REJECT
        for f in rejecting:
            reasons.append(
                f"REJECT: {f.check} reported a {f.severity.value} finding: {f.title}"
            )
        for f in review_worthy:
            reasons.append(f"Also noted: {f.check} reported a {f.severity.value} finding: {f.title}")
    elif review_worthy:
        verdict = Verdict.REVIEW
        for f in review_worthy:
            reasons.append(
                f"REVIEW: {f.check} reported a {f.severity.value} finding: {f.title}"
            )
    elif incomplete:
        verdict = Verdict.REVIEW
    else:
        verdict = Verdict.PASS
        reasons.append(
            "No findings above informational severity, and every required check completed."
        )

    for f in incomplete:
        reasons.append(f"INCOMPLETE: {f.check} did not produce a complete result: {f.title}")

    return VerdictDecision(verdict=verdict, complete=complete, reasons=tuple(reasons))
