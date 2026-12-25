"""Trust manager: verify a tool against its pin before it may be used.

A tool is trusted only when every check for its verification method passes.

Authenticode pins (the default) keep the original nine checks:
  file        the pinned path exists
  sha256      the file's SHA-256 equals the pinned digest
  inspection  signature and version metadata could be read
  signature   Authenticode status is Valid with the expected signature type
  version     the version resource equals the pinned version
  signer      certificate subject and thumbprint equal the pin
  publisher   version-resource company equals the pinned publisher
  checklist   all seven review-checklist answers are present
  approval    approved_at is set (a human signed off)

Generalized methods:
  sha256-pin  a weak, content-hash-only pin: file, sha256, method, checklist,
              approval. It proves bytes, not who published them, and the
              ``method`` check says so explicitly.
  gpg / minisign / cosign
              file, sha256, signature (detached signature checked against the
              pinned signing identity / issuer), checklist, approval.

An unpinned tool is "pending" and can never contribute to a PASS. Any mismatch
(for example, after a scanner self-updates) makes the tool untrusted until a
human re-verifies and updates tools.lock. Unknown methods fail closed.
"""

from __future__ import annotations

import hmac
import logging
import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from vet.core.models import utc_now
from vet.intake.hashing import hash_file
from vet.trust.authenticode import (
    INSPECTION_ERROR,
    INSPECTION_UNSUPPORTED,
    FileSignatureInfo,
    inspect_pe_windows,
)
from vet.trust.models import (
    CHECKLIST_INCOMPLETE,
    DETACHED_SIGNATURE_METHODS,
    FILE_MISSING,
    HASH_MISMATCH,
    INSPECTION_FAILED,
    PENDING,
    SIGNATURE_INVALID,
    SIGNER_MISMATCH,
    TRUSTED,
    VERIFICATION_AUTHENTICODE,
    VERIFICATION_SHA256_PIN,
    VERSION_MISMATCH,
    CheckResult,
    Lockfile,
    ToolPin,
    ToolVerification,
)
from vet.trust.signatures import DetachedSignatureResult

logger = logging.getLogger(__name__)

Inspector = Callable[..., FileSignatureInfo]
SignatureVerifier = Callable[..., DetachedSignatureResult]

# First failing check (in this order) decides the reported status for an
# Authenticode pin. File integrity problems outrank paperwork problems so
# tampering is never hidden behind "pending".
_AUTHENTICODE_PRIORITY: tuple[tuple[str, str], ...] = (
    ("file", FILE_MISSING),
    ("sha256", HASH_MISMATCH),
    ("inspection", INSPECTION_FAILED),
    ("signature", SIGNATURE_INVALID),
    ("version", VERSION_MISMATCH),
    ("signer", SIGNER_MISMATCH),
    ("publisher", SIGNER_MISMATCH),
    ("checklist", CHECKLIST_INCOMPLETE),
    ("approval", PENDING),
)

_HASH_ONLY_PRIORITY: tuple[tuple[str, str], ...] = (
    ("file", FILE_MISSING),
    ("sha256", HASH_MISMATCH),
    ("method", INSPECTION_FAILED),
    ("checklist", CHECKLIST_INCOMPLETE),
    ("approval", PENDING),
)

_DETACHED_STATUS = {
    "valid": INSPECTION_FAILED,  # never used when the check passed
    "invalid": SIGNATURE_INVALID,
    "identity_mismatch": SIGNER_MISMATCH,
    "unavailable": INSPECTION_FAILED,
}


def _normalize(value: str) -> str:
    return " ".join(value.split()).casefold()


def _normalize_thumbprint(value: str) -> str:
    return value.replace(" ", "").upper()


class TrustManager:
    """Verifies pinned tools listed in a loaded tools.lock."""

    def __init__(
        self,
        lockfile: Lockfile,
        *,
        inspector: Inspector = inspect_pe_windows,
        timeout: float = 30.0,
        signature_verifier: SignatureVerifier | None = None,
    ) -> None:
        self.lockfile = lockfile
        self._inspector = inspector
        self._timeout = timeout
        self._signature_verifier = signature_verifier

    @property
    def pinned_names(self) -> list[str]:
        return sorted(self.lockfile.tools)

    def get_pin(self, tool_name: str) -> ToolPin | None:
        return self.lockfile.tools.get(tool_name)

    def verify(self, tool_name: str, *, now: datetime | None = None) -> ToolVerification:
        verified_at = now or utc_now()
        pin = self.lockfile.tools.get(tool_name)
        if pin is None:
            return ToolVerification(
                tool=tool_name,
                status=PENDING,
                trusted=False,
                pinned_version=None,
                observed_version=None,
                expected_sha256=None,
                observed_sha256=None,
                path=None,
                checks=(),
                reasons=(
                    f"Tool '{tool_name}' is not pinned in {self.lockfile.path.name}; "
                    "it is pending and cannot contribute to a PASS.",
                ),
                verified_at=verified_at,
            )

        method = (pin.verification_method or "").strip().lower()
        if method == VERIFICATION_AUTHENTICODE:
            return self._verify_authenticode(tool_name, pin, verified_at)
        if method == VERIFICATION_SHA256_PIN:
            return self._verify_sha256_pin(tool_name, pin, verified_at)
        if method in DETACHED_SIGNATURE_METHODS:
            return self._verify_detached(tool_name, pin, method, verified_at)
        return self._unknown_method(tool_name, pin, pin.verification_method, verified_at)

    def verify_all(self, *, now: datetime | None = None) -> list[ToolVerification]:
        stamp = now or utc_now()
        return [self.verify(name, now=stamp) for name in self.pinned_names]

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _target(pin: ToolPin) -> Path:
        return Path(os.path.expandvars(os.path.expanduser(pin.path)))

    def _file_and_hash_checks(self, pin: ToolPin, target: Path) -> tuple[list[CheckResult], bool, str | None]:
        checks: list[CheckResult] = []
        exists = target.is_file()
        checks.append(
            CheckResult(
                "file",
                exists,
                f"Pinned file present at {target}" if exists else f"Pinned file not found: {target}",
            )
        )
        observed_sha256: str | None = None
        if exists:
            try:
                observed_sha256 = hash_file(target).sha256
            except OSError as exc:
                checks.append(CheckResult("sha256", False, f"Could not hash file: {exc}"))
            else:
                matched = hmac.compare_digest(observed_sha256, pin.sha256)
                checks.append(
                    CheckResult(
                        "sha256",
                        matched,
                        f"SHA-256 matches pin ({pin.sha256[:16]}...)"
                        if matched
                        else f"SHA-256 mismatch: expected {pin.sha256}, observed {observed_sha256}",
                    )
                )
        else:
            checks.append(CheckResult("sha256", False, "File is not available to hash."))
        return checks, exists, observed_sha256

    @staticmethod
    def _paperwork_checks(pin: ToolPin) -> list[CheckResult]:
        checks: list[CheckResult] = []
        missing = pin.checklist.missing_fields()
        checks.append(
            CheckResult(
                "checklist",
                not missing,
                "All checklist answers are present"
                if not missing
                else f"Checklist is missing: {', '.join(missing)}",
            )
        )
        approved = bool(pin.approved_at)
        checks.append(
            CheckResult(
                "approval",
                approved,
                f"Approved {pin.approved_at}"
                + (f" by {pin.approved_by}" if pin.approved_by else "")
                if approved
                else "Pin has no approval date (approved_at); the tool is pending.",
            )
        )
        return checks

    def _finalize(
        self,
        tool_name: str,
        pin: ToolPin,
        *,
        method: str,
        checks: list[CheckResult],
        priority: tuple[tuple[str, str], ...],
        verified_at: datetime,
        observed_sha256: str | None,
        observed_version: str | None,
        path: str | None,
    ) -> ToolVerification:
        failed = {check.name: check for check in checks if not check.passed}
        if not failed:
            status = TRUSTED
            reasons: tuple[str, ...] = (
                f"All {len(checks)} trust checks passed for {tool_name} {pin.pinned_version}.",
            )
        else:
            status = PENDING
            for check_name, failure_status in priority:
                if check_name in failed:
                    status = failure_status
                    break
            reasons = tuple(f"{check.name}: {check.detail}" for check in checks if not check.passed)

        trusted = status == TRUSTED
        if trusted:
            logger.info("tool trusted: %s %s (%s)", tool_name, pin.pinned_version, pin.sha256[:16])
        else:
            logger.warning("tool NOT trusted: %s status=%s reasons=%s", tool_name, status, reasons)
        return ToolVerification(
            tool=tool_name,
            status=status,
            trusted=trusted,
            pinned_version=pin.pinned_version,
            observed_version=observed_version,
            expected_sha256=pin.sha256,
            observed_sha256=observed_sha256,
            path=path,
            checks=tuple(checks),
            reasons=reasons,
            verified_at=verified_at,
            verification_method=method,
        )

    # ---------------------------------------------------------- authenticode
    def _verify_authenticode(
        self, tool_name: str, pin: ToolPin, verified_at: datetime
    ) -> ToolVerification:
        target = self._target(pin)
        checks, exists, observed_sha256 = self._file_and_hash_checks(pin, target)

        # --- signature and version metadata --------------------------------
        info: FileSignatureInfo | None = None
        if exists:
            try:
                info = self._inspector(target, timeout=self._timeout)
            except Exception as exc:  # inspector must never crash verification
                info = FileSignatureInfo(
                    status=INSPECTION_ERROR, error=f"Inspector raised {type(exc).__name__}: {exc}"
                )

        observed_version = self._observed_version(info)

        if info is None:
            checks.append(CheckResult("inspection", False, "File is not available to inspect."))
        elif info.status in (INSPECTION_ERROR, INSPECTION_UNSUPPORTED):
            checks.append(
                CheckResult("inspection", False, info.error or f"Inspection status: {info.status}")
            )
        else:
            checks.append(
                CheckResult(
                    "inspection",
                    True,
                    f"Signature status {info.status}; product version {observed_version or 'unknown'}",
                )
            )

        # signature
        if info is None:
            checks.append(CheckResult("signature", False, "File is not available to inspect."))
        else:
            expected_type = pin.signature_type.strip().casefold()
            # Fail closed: an empty expected signature type must never act as
            # a wildcard that accepts any valid Authenticode signature.
            type_ok = (
                bool(expected_type)
                and str(info.signature_type or "").strip().casefold() == expected_type
            )
            sig_ok = info.status == "Valid" and type_ok
            if sig_ok:
                detail = f"Authenticode signature is Valid ({info.signature_type})"
            elif info.status != "Valid":
                detail = (
                    f"Signature is not valid: status {info.status or 'unknown'}"
                    f"{' - ' + info.status_message if info.status_message else ''}"
                    f"{' - ' + info.error if info.error else ''}"
                )
            else:
                detail = (
                    f"Signature type mismatch: expected {pin.signature_type}, "
                    f"observed {info.signature_type or 'none'}"
                )
            checks.append(CheckResult("signature", sig_ok, detail))

        # version
        if observed_version is None:
            checks.append(
                CheckResult(
                    "version",
                    False,
                    "Version metadata unavailable."
                    if exists
                    else "File is not available to inspect.",
                )
            )
        else:
            version_ok = observed_version == pin.pinned_version
            checks.append(
                CheckResult(
                    "version",
                    version_ok,
                    f"Version {observed_version} matches pin"
                    if version_ok
                    else f"Version mismatch: pinned {pin.pinned_version}, observed {observed_version}",
                )
            )

        # signer (certificate subject + thumbprint)
        if info is None or not info.signer_subject:
            checks.append(CheckResult("signer", False, "No signer certificate available."))
        else:
            subject_ok = _normalize(info.signer_subject) == _normalize(pin.signer_subject)
            thumb_ok = _normalize_thumbprint(info.signer_thumbprint) == _normalize_thumbprint(
                pin.signer_thumbprint
            )
            signer_ok = subject_ok and thumb_ok
            if signer_ok:
                detail = f"Signer {info.signer_subject} (thumbprint {info.signer_thumbprint})"
            else:
                problems = []
                if not subject_ok:
                    problems.append(
                        f"subject expected {pin.signer_subject!r}, observed {info.signer_subject!r}"
                    )
                if not thumb_ok:
                    problems.append(
                        f"thumbprint expected {pin.signer_thumbprint}, observed {info.signer_thumbprint or 'none'}"
                    )
                detail = "Signer mismatch: " + "; ".join(problems)
            checks.append(CheckResult("signer", signer_ok, detail))

        # publisher (version resource company)
        if info is None:
            checks.append(CheckResult("publisher", False, "File is not available to inspect."))
        else:
            publisher_ok = bool(info.company) and _normalize(info.company) == _normalize(pin.publisher)
            checks.append(
                CheckResult(
                    "publisher",
                    publisher_ok,
                    f"Publisher {info.company!r} matches pin"
                    if publisher_ok
                    else f"Publisher mismatch: pinned {pin.publisher!r}, observed {info.company or 'none'!r}",
                )
            )

        checks.extend(self._paperwork_checks(pin))
        return self._finalize(
            tool_name,
            pin,
            method=VERIFICATION_AUTHENTICODE,
            checks=checks,
            priority=_AUTHENTICODE_PRIORITY,
            verified_at=verified_at,
            observed_sha256=observed_sha256,
            observed_version=observed_version,
            path=str(target),
        )

    # -------------------------------------------------------------- sha256-pin
    def _verify_sha256_pin(
        self, tool_name: str, pin: ToolPin, verified_at: datetime
    ) -> ToolVerification:
        target = self._target(pin)
        checks, _exists, observed_sha256 = self._file_and_hash_checks(pin, target)
        checks.append(
            CheckResult(
                "method",
                True,
                "verification_method 'sha256-pin' is a WEAK content-hash-only pin: it proves "
                "the pinned bytes match, not who published or signed them. Checklist, evidence "
                "and human approval are still required.",
            )
        )
        checks.extend(self._paperwork_checks(pin))
        return self._finalize(
            tool_name,
            pin,
            method=VERIFICATION_SHA256_PIN,
            checks=checks,
            priority=_HASH_ONLY_PRIORITY,
            verified_at=verified_at,
            observed_sha256=observed_sha256,
            observed_version=None,
            path=str(target),
        )

    # -------------------------------------------------------- detached methods
    def _signature_path(self, pin: ToolPin) -> Path:
        raw = os.path.expandvars(os.path.expanduser(pin.detached_signature.strip()))
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.lockfile.path.parent / candidate
        return candidate

    def _run_signature_verifier(
        self,
        method: str,
        target: Path,
        signature_path: Path,
        pin: ToolPin,
    ) -> DetachedSignatureResult:
        verifier = self._signature_verifier
        if verifier is None:
            # Resolve at call time so tests and callers can inject or patch
            # the detached verifier without rebuilding the TrustManager.
            from vet.trust import signatures as signature_module

            verifier = signature_module.verify_detached_signature
        try:
            result = verifier(
                method,
                target,
                signature_path,
                identity=pin.signing_identity,
                issuer=pin.signing_issuer,
                timeout=self._timeout,
            )
        except Exception as exc:  # a broken verifier must never crash verification
            return DetachedSignatureResult(
                method=method,
                status="unavailable",
                valid=False,
                detail=f"Signature verifier raised {type(exc).__name__}: {exc}",
            )
        if not isinstance(result, DetachedSignatureResult):
            return DetachedSignatureResult(
                method=method,
                status="unavailable",
                valid=False,
                detail="Signature verifier returned an unexpected result type.",
            )
        return result

    def _verify_detached(
        self, tool_name: str, pin: ToolPin, method: str, verified_at: datetime
    ) -> ToolVerification:
        target = self._target(pin)
        checks, exists, observed_sha256 = self._file_and_hash_checks(pin, target)
        signature_status = INSPECTION_FAILED

        if not exists:
            checks.append(CheckResult("signature", False, "File is not available to verify."))
        else:
            result = self._run_signature_verifier(method, target, self._signature_path(pin), pin)
            outcome = (result.status or "").strip().lower()
            signature_status = _DETACHED_STATUS.get(outcome, INSPECTION_FAILED)
            passed = outcome == "valid" and result.valid
            if passed:
                signature_status = SIGNATURE_INVALID  # unused when the check passes
            detail = result.detail.strip() if result.detail else ""
            if not detail:
                if passed:
                    detail = f"{method} signature verified for the expected identity."
                else:
                    detail = f"{method} signature verification failed ({outcome or 'unknown'})."
            checks.append(CheckResult("signature", passed, detail))

        checks.extend(self._paperwork_checks(pin))
        priority = (
            ("file", FILE_MISSING),
            ("sha256", HASH_MISMATCH),
            ("signature", signature_status),
            ("checklist", CHECKLIST_INCOMPLETE),
            ("approval", PENDING),
        )
        return self._finalize(
            tool_name,
            pin,
            method=method,
            checks=checks,
            priority=priority,
            verified_at=verified_at,
            observed_sha256=observed_sha256,
            observed_version=None,
            path=str(target),
        )

    def _unknown_method(
        self, tool_name: str, pin: ToolPin, method: str, verified_at: datetime
    ) -> ToolVerification:
        checks = (
            CheckResult(
                "method",
                False,
                f"Unknown verification_method {method!r}; failing closed.",
            ),
        )
        reasons = (f"method: Unknown verification_method {method!r}; failing closed.",)
        logger.warning("tool NOT trusted: %s status=%s reasons=%s", tool_name, INSPECTION_FAILED, reasons)
        return ToolVerification(
            tool=tool_name,
            status=INSPECTION_FAILED,
            trusted=False,
            pinned_version=pin.pinned_version,
            observed_version=None,
            expected_sha256=pin.sha256,
            observed_sha256=None,
            path=None,
            checks=checks,
            reasons=reasons,
            verified_at=verified_at,
            verification_method=method,
        )

    @staticmethod
    def _observed_version(info: FileSignatureInfo | None) -> str | None:
        if info is None:
            return None
        product = info.product_version.strip()
        if product:
            return product
        file_version = info.file_version.strip()
        if file_version:
            return file_version.split(" ", 1)[0]
        return None
