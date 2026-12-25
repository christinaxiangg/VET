"""Artifact provenance plugin: checksums, signatures and release-page evidence.

This built-in plugin only runs when the caller supplied explicit expectations
(``Artifact.expectation``). Every finding has ``check="artifact"`` and a
``details["check"]`` naming the individual check (``checksum``, ``signature``,
``signature_expectation`` or ``release_page``).

Mapping:
  * supplied SHA-256 match -> INFO COMPLETE; mismatch -> CRITICAL COMPLETE REJECT
  * missing SHA-256 -> LOW INCOMPLETE (no supplied checksum is not a pass)
  * release page -> INFO COMPLETE, labelled evidence only, never proof
  * Authenticode: Valid + matching publisher -> INFO COMPLETE; Valid + publisher
    mismatch or any non-Valid/non-NotSigned status -> CRITICAL COMPLETE REJECT;
    NotSigned -> MEDIUM COMPLETE REVIEW; unavailable -> LOW INCOMPLETE
  * detached (gpg/minisign/cosign): valid -> INFO COMPLETE;
    invalid/identity_mismatch -> CRITICAL COMPLETE REJECT;
    unavailable/missing -> LOW INCOMPLETE

The plugin never executes the artifact. Signature checks use the PowerShell
inspector or a detached-signature verifier binary; this is evidence for the
risk engine, not a verdict.
"""

from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from vet.core.models import (
    Artifact,
    CheckStatus,
    Finding,
    ProvenanceExpectation,
    Severity,
    SignatureInfo,
)
from vet.intake.expectations import DETACHED_SIGNATURE_TYPES
from vet.scanners.base import PluginMetadata, ScannerPlugin
from vet.trust.authenticode import (
    INSPECTION_ERROR,
    FileSignatureInfo,
    inspect_pe_windows,
)
from vet.trust.signatures import DetachedSignatureResult

_UNUSABLE_STATUSES = frozenset({"", "Unsupported", "Error", "UnknownError"})
_VERIFIER_TIMEOUT = 30.0


def _normalize(value: str) -> str:
    return " ".join(str(value).split()).casefold()


def _signature_dict(info: SignatureInfo) -> dict[str, Any]:
    return info.to_dict()


class ArtifactProvenancePlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="artifact",
        version="1.0.0",
        description=(
            "Verifies supplied checksums, Authenticode or detached signatures and records "
            "release-page expectations."
        ),
        kind="provenance",
        default_enabled=False,
    )

    def __init__(
        self,
        cache: Any = None,
        *,
        timeout: float = _VERIFIER_TIMEOUT,
        inspector: Any = None,
        signature_verifier: Any = None,
    ) -> None:
        super().__init__(cache)
        self._timeout = timeout
        self._inspector = inspector
        self._signature_verifier = signature_verifier

    def run(self, artifact: Artifact) -> list[Finding]:
        expectation = artifact.expectation
        findings: list[Finding] = []
        findings.append(self._check_checksum(artifact, expectation))
        if expectation.release_page:
            findings.append(self._release_page_finding(expectation))
        findings.append(self._check_signature(artifact, expectation))
        return findings

    # ---------------------------------------------------------------- checksum
    @staticmethod
    def _check_checksum(artifact: Artifact, expectation: ProvenanceExpectation) -> Finding:
        observed = artifact.sha256.lower()
        expected = expectation.expected_sha256.lower()
        if not expected:
            return Finding(
                check="artifact",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="No expected SHA-256 checksum supplied",
                evidence=(
                    "No supplied checksum means checksum verification could not be completed; "
                    "a missing checksum is not a pass."
                ),
                details={
                    "check": "checksum",
                    "expected_sha256": None,
                    "observed_sha256": observed,
                },
            )
        if hmac.compare_digest(observed, expected):
            return Finding(
                check="artifact",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="SHA-256 matches the supplied checksum",
                evidence=f"Expected {expected}, observed {observed}.",
                details={
                    "check": "checksum",
                    "expected_sha256": expected,
                    "observed_sha256": observed,
                    "matched": True,
                },
            )
        return Finding(
            check="artifact",
            severity=Severity.CRITICAL,
            status=CheckStatus.COMPLETE,
            title="SHA-256 does not match the supplied checksum",
            evidence=f"Expected {expected}, observed {observed}.",
            details={
                "check": "checksum",
                "expected_sha256": expected,
                "observed_sha256": observed,
                "matched": False,
            },
        )

    # ------------------------------------------------------------ release page
    @staticmethod
    def _release_page_finding(expectation: ProvenanceExpectation) -> Finding:
        return Finding(
            check="artifact",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title="Release page recorded as evidence (not proof)",
            evidence=(
                f"Release page {expectation.release_page} came from "
                f"{expectation.expectation_source or 'caller input'}; vet does not infer "
                "that a page is official from its domain."
            ),
            details={
                "check": "release_page",
                "release_page": expectation.release_page,
                "evidence_only": True,
                "proof": False,
            },
        )

    # --------------------------------------------------------------- signatures
    def _check_signature(
        self, artifact: Artifact, expectation: ProvenanceExpectation
    ) -> Finding:
        sig_type = (expectation.signature_type or "").strip().lower()
        if sig_type == "authenticode" or (
            not sig_type and expectation.expected_publisher
        ):
            return self._check_authenticode(artifact, expectation)
        if sig_type in DETACHED_SIGNATURE_TYPES:
            return self._check_detached(artifact, expectation, sig_type)
        if not sig_type:
            return Finding(
                check="artifact",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="No signature or publisher expectation supplied",
                evidence=(
                    "Neither a signature type nor an expected publisher was supplied, so "
                    "signature verification could not be performed."
                ),
                details={"check": "signature_expectation", "signature_type": ""},
            )
        return Finding(
            check="artifact",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="Unknown signature type expectation",
            evidence=(
                f"Unknown signature_type {expectation.signature_type!r}; no signature check "
                "was performed."
            ),
            details={
                "check": "signature_expectation",
                "signature_type": expectation.signature_type,
            },
        )

    @staticmethod
    def _authenticode_info(info: FileSignatureInfo) -> SignatureInfo:
        return SignatureInfo(
            method="authenticode",
            status=info.status,
            signer_subject=info.signer_subject,
            signer_thumbprint=info.signer_thumbprint,
            issuer=info.signer_issuer,
            chain_trusted=info.status == "Valid",
            timestamp_present=bool(info.timestamper_subject),
            publisher_company=info.company,
            signature_type=info.signature_type,
            identity=info.signer_subject,
            detail=info.error or info.status_message or info.status,
            verified=info.status == "Valid",
        )

    def _check_authenticode(
        self, artifact: Artifact, expectation: ProvenanceExpectation
    ) -> Finding:
        inspector = self._inspector if self._inspector is not None else inspect_pe_windows
        try:
            info: FileSignatureInfo | None = inspector(artifact.path, timeout=self._timeout)
        except Exception as exc:  # a broken inspector must fail closed
            info = FileSignatureInfo(
                status=INSPECTION_ERROR,
                error=f"Inspector raised {type(exc).__name__}: {exc}",
            )
        if not isinstance(info, FileSignatureInfo):
            info = FileSignatureInfo(
                status=INSPECTION_ERROR,
                error="Inspector returned an unexpected result type.",
            )

        signature = self._authenticode_info(info)
        base_details: dict[str, Any] = {
            "check": "signature",
            "signature_type": "authenticode",
            "expected_publisher": expectation.expected_publisher or None,
            "signature": _signature_dict(signature),
        }

        status = (info.status or "").strip()
        if status in _UNUSABLE_STATUSES:
            detail = info.error or info.status_message or "no signature status"
            return Finding(
                check="artifact",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="Authenticode inspection could not complete",
                evidence=f"Authenticode inspection unavailable: {detail}",
                details=base_details,
            )

        if status == "NotSigned":
            return Finding(
                check="artifact",
                severity=Severity.MEDIUM,
                status=CheckStatus.COMPLETE,
                title="Artifact is not Authenticode-signed",
                evidence=(
                    "Windows reports the artifact has no Authenticode signature"
                    + (f" ({info.status_message})" if info.status_message else "")
                    + "."
                ),
                details=base_details,
            )

        if status == "Valid":
            expected_publisher = expectation.expected_publisher.strip()
            if not expected_publisher:
                return Finding(
                    check="artifact",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="No expected publisher supplied for the valid Authenticode signature",
                    evidence=(
                        "The signature is valid, but without a supplied expected publisher vet "
                        f"cannot match it. Observed publisher: {info.company or 'none'!r}."
                    ),
                    details=base_details,
                )
            matched = bool(info.company) and _normalize(info.company) == _normalize(
                expected_publisher
            )
            if matched:
                return Finding(
                    check="artifact",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="Authenticode signature is valid and publisher matches expectation",
                    evidence=(
                        f"Publisher {info.company!r} matches expected {expected_publisher!r}; "
                        f"signer {info.signer_subject or 'unknown'} "
                        f"(thumbprint {info.signer_thumbprint or 'none'})."
                    ),
                    details={**base_details, "publisher_matched": True},
                )
            return Finding(
                check="artifact",
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title="Authenticode signer publisher does not match expectation",
                evidence=(
                    f"Expected publisher {expected_publisher!r}, observed "
                    f"{info.company or 'none'!r}."
                ),
                details={**base_details, "publisher_matched": False},
            )

        # HashMismatch, NotTrusted, UnknownError and every other non-Valid status.
        detail = info.status_message or info.error or "no status message"
        return Finding(
            check="artifact",
            severity=Severity.CRITICAL,
            status=CheckStatus.COMPLETE,
            title=f"Authenticode signature is not valid (status {status})",
            evidence=(
                f"Windows reported Authenticode status {status}: {detail}. "
                f"Signer {info.signer_subject or 'unknown'}."
            ),
            details=base_details,
        )

    def _detached_signature_info(
        self,
        sig_type: str,
        result: DetachedSignatureResult,
        expectation: ProvenanceExpectation,
    ) -> SignatureInfo:
        outcome = (result.status or "").strip().lower()
        return SignatureInfo(
            method=sig_type,
            status=outcome,
            signer_subject="",
            signer_thumbprint="",
            issuer=result.issuer or expectation.signing_issuer,
            chain_trusted=False,
            timestamp_present=False,
            publisher_company="",
            signature_type=sig_type,
            identity=result.identity or expectation.signing_identity,
            detail=result.detail,
            verified=outcome == "valid" and result.valid,
        )

    def _check_detached(
        self, artifact: Artifact, expectation: ProvenanceExpectation, sig_type: str
    ) -> Finding:
        base_details: dict[str, Any] = {
            "check": "signature",
            "signature_type": sig_type,
            "signature_path": expectation.signature_path or None,
            "signing_identity": expectation.signing_identity or None,
            "signing_issuer": expectation.signing_issuer or None,
        }
        signature_path = Path(expectation.signature_path) if expectation.signature_path else None
        if signature_path is None or not signature_path.is_file():
            return Finding(
                check="artifact",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title=f"{sig_type} detached signature file is missing",
                evidence=(
                    f"Signature file not found: {expectation.signature_path or '(none supplied)'}."
                ),
                details=base_details,
            )
        if not expectation.signing_identity.strip():
            return Finding(
                check="artifact",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title=f"{sig_type} signing identity is missing",
                evidence=(
                    f"No expected signing identity was supplied for the {sig_type} signature."
                ),
                details=base_details,
            )

        verifier = self._signature_verifier
        if verifier is None:
            # Resolve at call time so callers/tests can patch the verifier module.
            from vet.trust import signatures as signature_module

            verifier = signature_module.verify_detached_signature
        try:
            result = verifier(
                sig_type,
                artifact.path,
                str(signature_path),
                identity=expectation.signing_identity,
                issuer=expectation.signing_issuer,
                timeout=self._timeout,
            )
        except Exception as exc:
            result = DetachedSignatureResult(
                method=sig_type,
                status="unavailable",
                valid=False,
                detail=f"Signature verifier raised {type(exc).__name__}: {exc}",
            )
        if not isinstance(result, DetachedSignatureResult):
            result = DetachedSignatureResult(
                method=sig_type,
                status="unavailable",
                valid=False,
                detail="Signature verifier returned an unexpected result type.",
            )

        signature = self._detached_signature_info(sig_type, result, expectation)
        outcome = (result.status or "").strip().lower()
        details = {**base_details, "signature": _signature_dict(signature)}
        detail = result.detail.strip() or f"{sig_type} signature status: {outcome or 'unknown'}"

        if outcome == "valid" and result.valid:
            return Finding(
                check="artifact",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title=f"{sig_type} detached signature is valid for the expected identity",
                evidence=detail,
                details=details,
            )
        if outcome == "identity_mismatch":
            return Finding(
                check="artifact",
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title=f"{sig_type} signature was made by a different identity than expected",
                evidence=detail,
                details=details,
            )
        if outcome == "invalid":
            return Finding(
                check="artifact",
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title=f"{sig_type} detached signature is invalid",
                evidence=detail,
                details=details,
            )
        return Finding(
            check="artifact",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title=f"{sig_type} signature verification unavailable",
            evidence=detail,
            details=details,
        )
