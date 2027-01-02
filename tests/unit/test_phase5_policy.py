from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime

from helpers import make_finding
from vet.core.models import (
    POLICY_VERSION,
    CheckStatus,
    CoverageStatus,
    Finding,
    Severity,
    Verdict,
)
from vet.core.risk import (
    DEFAULT_POLICY,
    DEFAULT_WEIGHTS,
    AllowlistEntry,
    BlocklistEntry,
    HashDecisionSet,
    RiskPolicy,
    apply_hash_decisions,
    compute_score,
    evaluate,
    resolve_coverage,
)

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
DIGEST = "a" * 64


def _finding(**kwargs):
    return make_finding(**kwargs)


# ------------------------------------------------------------------- policy
def test_default_policy_version_and_weights():
    assert DEFAULT_POLICY.version == POLICY_VERSION
    assert dict(DEFAULT_POLICY.weights) == dict(DEFAULT_WEIGHTS)
    assert DEFAULT_POLICY.max_score == 100
    assert DEFAULT_POLICY.review_threshold == 1


def test_custom_weights_or_thresholds_bump_policy_version():
    custom = RiskPolicy(weights={**DEFAULT_WEIGHTS, Severity.LOW: 3})
    assert custom.version.startswith(f"{POLICY_VERSION}+")
    assert custom.version != DEFAULT_POLICY.version
    threshold = RiskPolicy(review_threshold=5)
    assert threshold.version != DEFAULT_POLICY.version
    assert threshold.version.startswith(f"{POLICY_VERSION}+")


def test_finding_rule_id_and_fingerprint_are_deterministic_and_stable():
    first = _finding(
        check="yara",
        title="Persistence rule matched",
        details={"rule": "persistence_run_key"},
    )
    second = _finding(
        check="yara",
        title="Persistence rule matched",
        evidence="different path / timestamp / length",
        details={"rule": "persistence_run_key", "extra": 1},
    )
    assert first.rule_id == "persistence_run_key"
    assert first.fingerprint == second.fingerprint
    assert len(first.fingerprint) == 16
    assert Finding.from_dict(first.to_dict()) == first
    other = replace(first, title="Another rule matched", fingerprint="")
    assert other.fingerprint != first.fingerprint


# -------------------------------------------------------------------- score
def test_weighted_score_sums_only_unsuppressed_complete_findings():
    findings = [
        _finding(check="a", severity=Severity.INFO),
        _finding(check="b", severity=Severity.LOW),
        _finding(check="c", severity=Severity.MEDIUM),
        _finding(check="d", severity=Severity.HIGH),
        _finding(check="e", severity=Severity.CRITICAL),
    ]
    breakdown = compute_score(findings, policy=DEFAULT_POLICY)
    assert breakdown.score == 76  # 1 + 5 + 20 + 50
    assert breakdown.max_score == 100
    assert breakdown.capped is False
    assert [item.weight for item in breakdown.contributions] == [0, 1, 5, 20, 50]
    assert breakdown.policy_version == POLICY_VERSION


def test_score_is_capped_at_max_score():
    findings = [_finding(check=f"c{i}", severity=Severity.CRITICAL) for i in range(4)]
    breakdown = compute_score(findings)
    assert breakdown.score == 100
    assert breakdown.capped is True


def test_incomplete_and_suppressed_findings_contribute_zero():
    incomplete = _finding(
        check="offline", severity=Severity.HIGH, status=CheckStatus.INCOMPLETE
    )
    suppressed = _finding(check="heuristic", severity=Severity.MEDIUM)
    allow = AllowlistEntry(
        sha256=DIGEST, note="reviewed", created_at=NOW, check="heuristic"
    )
    decisions = HashDecisionSet(allowlist=(allow,))
    _info, suppressions = apply_hash_decisions(
        [incomplete, suppressed], decisions, sha256=DIGEST
    )
    breakdown = compute_score([incomplete, suppressed], suppressions=suppressions)
    assert breakdown.score == 0
    assert [item.weight for item in breakdown.contributions] == [0, 0]
    by_check = {item.check: item for item in breakdown.contributions}
    assert by_check["heuristic"].suppressed is True
    assert by_check["offline"].suppressed is False


# -------------------------------------------------------------- hard rules
def test_blocklist_hit_is_hard_reject_and_cannot_be_suppressed():
    allow = AllowlistEntry(sha256=DIGEST, note="allowed", created_at=NOW)
    decisions = HashDecisionSet(
        blocklist={DIGEST: BlocklistEntry(DIGEST, "known bad", NOW)},
        allowlist=(allow,),
    )
    decision = evaluate(
        [_finding(check="dummy", severity=Severity.INFO)],
        decisions=decisions,
        sha256=DIGEST,
        coverage=resolve_coverage("default", ["dummy"]),
    )
    assert decision.verdict is Verdict.REJECT
    assert decision.score == 0
    assert any(reason.startswith("BLOCKLIST:") for reason in decision.reasons)
    assert decision.allow_block is not None
    assert decision.allow_block.blocklist_hit is not None
    assert decision.allow_block.blocklist_hit.note == "known bad"


def test_mandatory_signature_failure_names_hard_rule():
    decision = evaluate(
        [
            _finding(
                check="artifact",
                severity=Severity.CRITICAL,
                title="Authenticode signature is not valid (status HashMismatch)",
                details={"check": "signature", "signature_type": "authenticode"},
            )
        ]
    )
    assert decision.verdict is Verdict.REJECT
    assert any(
        reason.startswith("REJECT: mandatory signature failure")
        for reason in decision.reasons
    )


def test_partial_coverage_caps_verdict_at_review_and_explains_missing_checks():
    coverage = resolve_coverage("default", ["dummy"])
    assert coverage.status is CoverageStatus.PARTIAL
    assert coverage.missing_plugins == ("virustotal",)
    decision = evaluate([_finding(check="dummy", severity=Severity.INFO)], coverage=coverage)
    assert decision.verdict is Verdict.REVIEW
    assert decision.complete is True
    assert any(reason.startswith("COVERAGE: coverage=partial") for reason in decision.reasons)
    assert any(reason.startswith("SCORE: 0/100 (policy 1.0)") for reason in decision.reasons)


def test_partial_coverage_does_not_hide_reject():
    coverage = resolve_coverage("default", ["dummy"])
    decision = evaluate(
        [_finding(check="dummy", severity=Severity.CRITICAL, title="malware")],
        coverage=coverage,
    )
    assert decision.verdict is Verdict.REJECT
    assert any(reason.startswith("COVERAGE: coverage=partial") for reason in decision.reasons)


def test_full_coverage_clean_scan_is_pass():
    coverage = resolve_coverage("default", ["virustotal"])
    assert coverage.status is CoverageStatus.FULL
    decision = evaluate(
        [_finding(check="virustotal", severity=Severity.INFO)],
        coverage=coverage,
    )
    assert decision.verdict is Verdict.PASS
    assert decision.score == 0
    assert any(reason.startswith("COVERAGE: coverage=full") for reason in decision.reasons)


def test_resolve_coverage_profiles_and_overrides():
    default = resolve_coverage("default", ["virustotal"])
    assert default.required_plugins == ("virustotal",)
    package = resolve_coverage("package", ["virustotal", "dummy"], required_override=None)
    assert package.status is CoverageStatus.PARTIAL
    assert "package_provenance" in package.missing_plugins
    explicit = resolve_coverage(
        "default", ["dummy"], required_override=("dummy", "virustotal")
    )
    assert explicit.status is CoverageStatus.PARTIAL
    assert explicit.missing_plugins == ("virustotal",)
    disabled = resolve_coverage("default", ["dummy"], required_override=())
    assert disabled.status is CoverageStatus.FULL
    assert disabled.required_plugins == ()


def test_allowlist_scoped_suppression_by_check_and_rule():
    review = _finding(
        check="yara",
        severity=Severity.MEDIUM,
        title="Suspicious installer behaviour",
        details={"rule": "installer_powershell"},
    )
    unrelated = _finding(check="virustotal", severity=Severity.LOW, title="1 engine")
    allow = AllowlistEntry(
        sha256=DIGEST,
        note="verified installer",
        created_at=NOW,
        check="yara",
        rule_id="installer_powershell",
    )
    decisions = HashDecisionSet(allowlist=(allow,))
    decision = evaluate([review, unrelated], decisions=decisions, sha256=DIGEST)
    assert decision.verdict is Verdict.REVIEW
    assert decision.score == 1
    assert decision.allow_block is not None
    assert len(decision.allow_block.suppressions) == 1
    suppression = decision.allow_block.suppressions[0]
    assert suppression.check == "yara"
    assert suppression.rule_id == "installer_powershell"
    assert suppression.fingerprint == review.fingerprint
    assert any(reason.startswith("SUPPRESSED:") for reason in decision.reasons)
    assert not any("Suspicious installer behaviour" in reason and reason.startswith("REVIEW:") for reason in decision.reasons)

    # Different check/rule scope does not match.
    other = replace(allow, check="semgrep")
    decision2 = evaluate([review], decisions=HashDecisionSet(allowlist=(other,)), sha256=DIGEST)
    assert decision2.verdict is Verdict.REVIEW
    assert decision2.score == 5
    assert decision2.allow_block is not None
    assert decision2.allow_block.suppressions == ()


def test_allowlist_cannot_suppress_reject_or_incomplete_or_signature_failure():
    allow = AllowlistEntry(sha256=DIGEST, note="allow all", created_at=NOW)
    decisions = HashDecisionSet(allowlist=(allow,))
    high = _finding(check="defender", severity=Severity.HIGH, title="Trojan")
    incomplete = _finding(
        check="clamav", severity=Severity.LOW, status=CheckStatus.INCOMPLETE, title="offline"
    )
    signature = _finding(
        check="artifact",
        severity=Severity.CRITICAL,
        title="Invalid signature",
        details={"check": "signature"},
    )
    decision = evaluate([high, incomplete, signature], decisions=decisions, sha256=DIGEST)
    assert decision.verdict is Verdict.REJECT
    assert decision.complete is False
    assert decision.allow_block is not None
    assert decision.allow_block.suppressions == ()
    assert any("INCOMPLETE: clamav" in reason for reason in decision.reasons)
    assert any("mandatory signature failure" in reason for reason in decision.reasons)


def test_allowlist_can_clear_review_when_only_low_medium_findings_suppressed():
    allow = AllowlistEntry(sha256=DIGEST, note="accepted", created_at=NOW, check="yara")
    decisions = HashDecisionSet(allowlist=(allow,))
    coverage = resolve_coverage("default", ["virustotal", "yara"], required_override=("yara",))
    decision = evaluate(
        [
            _finding(check="virustotal", severity=Severity.INFO),
            _finding(check="yara", severity=Severity.LOW, title="weak signal"),
        ],
        decisions=decisions,
        sha256=DIGEST,
        coverage=coverage,
    )
    assert decision.verdict is Verdict.PASS
    assert decision.score == 0
    assert decision.allow_block is not None
    assert len(decision.allow_block.suppressions) == 1


def test_expired_allowlist_entry_is_marked_expired():
    entry = AllowlistEntry(
        sha256=DIGEST,
        note="expired",
        created_at=NOW,
        expires_at=datetime(2026, 12, 30, tzinfo=UTC),
    )
    assert entry.is_expired(NOW) is True
    assert entry.is_expired(datetime(2026, 12, 29, tzinfo=UTC)) is False


# ------------------------------------------------------------- determinism
def test_verdict_and_score_are_independent_of_finding_order():
    findings = [
        _finding(check="z", severity=Severity.MEDIUM, title="one"),
        _finding(check="a", severity=Severity.LOW, title="two"),
        _finding(check="m", severity=Severity.INFO, title="three"),
        _finding(check="b", severity=Severity.HIGH, title="four"),
        _finding(check="c", severity=Severity.LOW, status=CheckStatus.INCOMPLETE, title="five"),
    ]
    coverage = resolve_coverage("default", ["virustotal", "yara"], required_override=("virustotal",))
    decisions = HashDecisionSet(
        blocklist={DIGEST: BlocklistEntry(DIGEST, "bad", NOW)},
        allowlist=(
            AllowlistEntry(
                sha256=DIGEST, note="review", created_at=NOW, check="z", rule_id="r1"
            ),
        ),
    )
    first = evaluate(findings, coverage=coverage, decisions=decisions, sha256=DIGEST)
    for permutation in (list(reversed(findings)), sorted(findings, key=lambda f: f.title)):
        other = evaluate(permutation, coverage=coverage, decisions=decisions, sha256=DIGEST)
        assert other == first
