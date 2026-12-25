"""Trust data model: tool pins, the lockfile, and verification results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from vet.core.models import to_iso

CHECKLIST_FIELDS = (
    "official_source",
    "maintainers",
    "active_maintenance",
    "security_policy",
    "known_vulnerabilities",
    "permissions_required",
    "network_behaviour",
)

# ToolVerification.status values.
TRUSTED = "trusted"
PENDING = "pending"  # not pinned, or pinned but not yet approved
APPROVAL_MISSING = "approval_missing"
CHECKLIST_INCOMPLETE = "checklist_incomplete"
FILE_MISSING = "file_missing"
HASH_MISMATCH = "hash_mismatch"
VERSION_MISMATCH = "version_mismatch"
SIGNATURE_INVALID = "signature_invalid"
SIGNER_MISMATCH = "signer_mismatch"
INSPECTION_FAILED = "inspection_failed"

VERIFICATION_AUTHENTICODE = "authenticode"
VERIFICATION_SHA256_PIN = "sha256-pin"
VERIFICATION_GPG = "gpg"
VERIFICATION_MINISIGN = "minisign"
VERIFICATION_COSIGN = "cosign"
VERIFICATION_METHODS = (
    VERIFICATION_AUTHENTICODE,
    VERIFICATION_SHA256_PIN,
    VERIFICATION_GPG,
    VERIFICATION_MINISIGN,
    VERIFICATION_COSIGN,
)
DETACHED_SIGNATURE_METHODS = (VERIFICATION_GPG, VERIFICATION_MINISIGN, VERIFICATION_COSIGN)


@dataclass(frozen=True)
class ToolChecklist:
    """The per-tool review checklist every pinned tool must answer."""

    official_source: str = ""
    maintainers: str = ""
    active_maintenance: str = ""
    security_policy: str = ""
    known_vulnerabilities: str = ""
    permissions_required: str = ""
    network_behaviour: str = ""

    def missing_fields(self) -> tuple[str, ...]:
        return tuple(name for name in CHECKLIST_FIELDS if not str(getattr(self, name)).strip())


@dataclass(frozen=True)
class ToolPin:
    """One pinned tool from tools.lock."""

    name: str
    kind: str
    pinned_version: str
    sha256: str
    path: str
    publisher: str = ""
    signer_subject: str = ""
    signer_thumbprint: str = ""
    signature_type: str = "Authenticode"
    approved_at: str | None = None
    approved_by: str | None = None
    checklist: ToolChecklist = field(default_factory=ToolChecklist)
    evidence: tuple[str, ...] = ()
    verification_method: str = VERIFICATION_AUTHENTICODE
    signing_identity: str = ""
    signing_issuer: str = ""
    detached_signature: str = ""


@dataclass(frozen=True)
class Lockfile:
    version: int
    tools: dict[str, ToolPin]
    path: Path


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True)
class ToolVerification:
    """The outcome of checking a tool against its pin."""

    tool: str
    status: str
    trusted: bool
    pinned_version: str | None
    observed_version: str | None
    expected_sha256: str | None
    observed_sha256: str | None
    path: str | None
    checks: tuple[CheckResult, ...]
    reasons: tuple[str, ...]
    verified_at: datetime
    verification_method: str = VERIFICATION_AUTHENTICODE

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "trusted": self.trusted,
            "verification_method": self.verification_method,
            "pinned_version": self.pinned_version,
            "observed_version": self.observed_version,
            "expected_sha256": self.expected_sha256,
            "observed_sha256": self.observed_sha256,
            "path": self.path,
            "checks": [check.to_dict() for check in self.checks],
            "reasons": list(self.reasons),
            "verified_at": to_iso(self.verified_at),
        }
