"""Core data model: Artifact, Finding, Report and supporting value objects.

Everything here is a frozen dataclass so that a stored report can never be
mutated by a plugin or by later code. Plugins receive an Artifact and return
Findings; only vet's core decides the verdict and writes to storage.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

REPORT_SCHEMA_VERSION = 3
POLICY_VERSION = "1.0"


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime.

    Truncated to whole seconds so that stored and in-memory timestamps are
    identical after a JSON/SQLite round trip.
    """
    return datetime.now(UTC).replace(microsecond=0)


def to_iso(value: datetime) -> str:
    """Serialize a datetime as UTC ISO-8601 with a trailing Z."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def from_iso(value: str) -> datetime:
    """Parse a datetime produced by :func:`to_iso`."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class CheckStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


class Verdict(StrEnum):
    PASS = "PASS"
    REVIEW = "REVIEW"
    REJECT = "REJECT"


@dataclass(frozen=True)
class RedirectHop:
    """One redirect that was followed while downloading an artifact."""

    url: str
    status_code: int
    location: str

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "status_code": self.status_code, "location": self.location}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RedirectHop:
        return cls(
            url=str(data["url"]),
            status_code=int(data["status_code"]),
            location=str(data["location"]),
        )


@dataclass(frozen=True)
class SourceInfo:
    """Where an artifact came from.

    For downloads: original_url, redirect_chain, final_url and final_domain are
    populated. For local files: local_path is populated.
    """

    original_url: str | None = None
    redirect_chain: tuple[RedirectHop, ...] = ()
    final_url: str | None = None
    final_domain: str | None = None
    content_type: str | None = None
    downloaded_at: datetime | None = None
    local_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "original_url": self.original_url,
            "redirect_chain": [hop.to_dict() for hop in self.redirect_chain],
            "final_url": self.final_url,
            "final_domain": self.final_domain,
            "content_type": self.content_type,
            "downloaded_at": to_iso(self.downloaded_at) if self.downloaded_at else None,
            "local_path": self.local_path,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceInfo:
        raw_chain = data.get("redirect_chain") or []
        downloaded = data.get("downloaded_at")
        return cls(
            original_url=data.get("original_url"),
            redirect_chain=tuple(RedirectHop.from_dict(hop) for hop in raw_chain),
            final_url=data.get("final_url"),
            final_domain=data.get("final_domain"),
            content_type=data.get("content_type"),
            downloaded_at=from_iso(downloaded) if downloaded else None,
            local_path=data.get("local_path"),
        )

    @property
    def display_origin(self) -> str:
        """Short human description of where the artifact came from."""
        if self.original_url:
            return self.final_domain or self.original_url
        if self.local_path:
            return "local file"
        return "unknown"


@dataclass(frozen=True)
class FileTypeInfo:
    """What the bytes of a file actually are, independent of its extension."""

    kind: str
    description: str
    extension: str | None = None
    extension_mismatch: bool = False
    expected_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "description": self.description,
            "extension": self.extension,
            "extension_mismatch": self.extension_mismatch,
            "expected_kind": self.expected_kind,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FileTypeInfo:
        return cls(
            kind=str(data.get("kind", "unknown")),
            description=str(data.get("description", "")),
            extension=data.get("extension"),
            extension_mismatch=bool(data.get("extension_mismatch", False)),
            expected_kind=data.get("expected_kind"),
        )


@dataclass(frozen=True)
class ProvenanceExpectation:
    """Explicit expectations supplied by a human (CLI flags or YAML manifest).

    These are inputs to verification, never proof: a release page is shown as
    evidence to the user and a checksum only proves the bytes match.
    """

    expected_sha256: str = ""
    expected_publisher: str = ""
    release_page: str = ""
    signature_path: str = ""
    signature_type: str = ""
    signing_identity: str = ""
    signing_issuer: str = ""
    expectation_source: str = ""
    manifest_source: str = ""
    # A privacy marker, not a provenance expectation: it skips external
    # lookups without making the artifact expectation non-empty.
    confidential: bool = False

    @property
    def is_empty(self) -> bool:
        return not any(
            (
                self.expected_sha256,
                self.expected_publisher,
                self.release_page,
                self.signature_path,
                self.signature_type,
                self.signing_identity,
                self.signing_issuer,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "expected_sha256": self.expected_sha256,
            "expected_publisher": self.expected_publisher,
            "release_page": self.release_page,
            "signature_path": self.signature_path,
            "signature_type": self.signature_type,
            "signing_identity": self.signing_identity,
            "signing_issuer": self.signing_issuer,
            "expectation_source": self.expectation_source,
            "manifest_source": self.manifest_source,
            "confidential": self.confidential,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ProvenanceExpectation:
        return cls(
            expected_sha256=str(data.get("expected_sha256") or ""),
            expected_publisher=str(data.get("expected_publisher") or ""),
            release_page=str(data.get("release_page") or ""),
            signature_path=str(data.get("signature_path") or ""),
            signature_type=str(data.get("signature_type") or ""),
            signing_identity=str(data.get("signing_identity") or ""),
            signing_issuer=str(data.get("signing_issuer") or ""),
            expectation_source=str(data.get("expectation_source") or ""),
            manifest_source=str(data.get("manifest_source") or ""),
            confidential=bool(data.get("confidential", False)),
        )


@dataclass(frozen=True)
class SignatureInfo:
    """What vet observed about an artifact's signature (never a trust proof alone)."""

    method: str = ""
    status: str = ""
    signer_subject: str = ""
    signer_thumbprint: str = ""
    issuer: str = ""
    chain_trusted: bool = False
    timestamp_present: bool = False
    publisher_company: str = ""
    signature_type: str = ""
    identity: str = ""
    detail: str = ""
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "status": self.status,
            "signer_subject": self.signer_subject,
            "signer_thumbprint": self.signer_thumbprint,
            "issuer": self.issuer,
            "chain_trusted": self.chain_trusted,
            "timestamp_present": self.timestamp_present,
            "publisher_company": self.publisher_company,
            "signature_type": self.signature_type,
            "identity": self.identity,
            "detail": self.detail,
            "verified": self.verified,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignatureInfo:
        return cls(
            method=str(data.get("method") or ""),
            status=str(data.get("status") or ""),
            signer_subject=str(data.get("signer_subject") or ""),
            signer_thumbprint=str(data.get("signer_thumbprint") or ""),
            issuer=str(data.get("issuer") or ""),
            chain_trusted=bool(data.get("chain_trusted", False)),
            timestamp_present=bool(data.get("timestamp_present", False)),
            publisher_company=str(data.get("publisher_company") or ""),
            signature_type=str(data.get("signature_type") or ""),
            identity=str(data.get("identity") or ""),
            detail=str(data.get("detail") or ""),
            verified=bool(data.get("verified", False)),
        )


@dataclass(frozen=True)
class PackageSubject:
    """Typed package identity for ``vet package`` artifacts.

    The downloaded archive remains the artifact under inspection; this object
    records which registry package/version it claims to be and the registry
    integrity evidence observed at intake time.
    """

    registry: str
    name: str
    version: str
    requested_name: str = ""
    source_url: str = ""
    download_url: str = ""
    filename: str = ""
    expected_sha256: str = ""
    integrity: str = ""
    integrity_verified: bool = False
    integrity_detail: str = ""
    install_scripts: dict[str, str] = field(default_factory=dict)
    maintainers: tuple[str, ...] = ()
    published_at: str = ""
    repository_url: str = ""
    license: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "registry": self.registry,
            "name": self.name,
            "version": self.version,
            "requested_name": self.requested_name,
            "source_url": self.source_url,
            "download_url": self.download_url,
            "filename": self.filename,
            "expected_sha256": self.expected_sha256,
            "integrity": self.integrity,
            "integrity_verified": self.integrity_verified,
            "integrity_detail": self.integrity_detail,
            "install_scripts": copy.deepcopy(self.install_scripts),
            "maintainers": list(self.maintainers),
            "published_at": self.published_at,
            "repository_url": self.repository_url,
            "license": self.license,
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PackageSubject:
        raw_scripts = data.get("install_scripts") or {}
        scripts = (
            {str(key): str(value) for key, value in raw_scripts.items()}
            if isinstance(raw_scripts, dict)
            else {}
        )
        raw_maintainers = data.get("maintainers") or []
        maintainers = (
            tuple(str(item) for item in raw_maintainers)
            if isinstance(raw_maintainers, list)
            else ()
        )
        metadata = data.get("metadata")
        return cls(
            registry=str(data.get("registry") or ""),
            name=str(data.get("name") or ""),
            version=str(data.get("version") or ""),
            requested_name=str(data.get("requested_name") or ""),
            source_url=str(data.get("source_url") or ""),
            download_url=str(data.get("download_url") or ""),
            filename=str(data.get("filename") or ""),
            expected_sha256=str(data.get("expected_sha256") or ""),
            integrity=str(data.get("integrity") or ""),
            integrity_verified=bool(data.get("integrity_verified", False)),
            integrity_detail=str(data.get("integrity_detail") or ""),
            install_scripts=scripts,
            maintainers=maintainers,
            published_at=str(data.get("published_at") or ""),
            repository_url=str(data.get("repository_url") or ""),
            license=str(data.get("license") or ""),
            metadata=copy.deepcopy(metadata) if isinstance(metadata, dict) else {},
        )


@dataclass(frozen=True)
class RepoSubject:
    """Typed repository identity for ``vet repo`` artifacts."""

    host: str
    owner: str
    name: str
    url: str
    commit_sha: str
    requested_ref: str = ""
    default_branch: str = ""
    created_at: str = ""
    pushed_at: str = ""
    archived: bool | None = None
    license: str = ""
    maintainers: tuple[str, ...] = ()
    metadata_complete: bool = False
    missing_metadata: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "owner": self.owner,
            "name": self.name,
            "url": self.url,
            "commit_sha": self.commit_sha,
            "requested_ref": self.requested_ref,
            "default_branch": self.default_branch,
            "created_at": self.created_at,
            "pushed_at": self.pushed_at,
            "archived": self.archived,
            "license": self.license,
            "maintainers": list(self.maintainers),
            "metadata_complete": self.metadata_complete,
            "missing_metadata": list(self.missing_metadata),
            "metadata": copy.deepcopy(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RepoSubject:
        raw_maintainers = data.get("maintainers") or []
        maintainers = (
            tuple(str(item) for item in raw_maintainers)
            if isinstance(raw_maintainers, list)
            else ()
        )
        raw_missing = data.get("missing_metadata") or []
        missing = (
            tuple(str(item) for item in raw_missing) if isinstance(raw_missing, list) else ()
        )
        metadata = data.get("metadata")
        archived = data.get("archived")
        return cls(
            host=str(data.get("host") or ""),
            owner=str(data.get("owner") or ""),
            name=str(data.get("name") or ""),
            url=str(data.get("url") or ""),
            commit_sha=str(data.get("commit_sha") or ""),
            requested_ref=str(data.get("requested_ref") or ""),
            default_branch=str(data.get("default_branch") or ""),
            created_at=str(data.get("created_at") or ""),
            pushed_at=str(data.get("pushed_at") or ""),
            archived=archived if isinstance(archived, bool) else None,
            license=str(data.get("license") or ""),
            maintainers=maintainers,
            metadata_complete=bool(data.get("metadata_complete", False)),
            missing_metadata=missing,
            metadata=copy.deepcopy(metadata) if isinstance(metadata, dict) else {},
        )


@dataclass(frozen=True)
class Artifact:
    """A file under inspection, with its identity and provenance."""

    path: str
    name: str
    size_bytes: int
    sha256: str
    sha1: str
    md5: str
    file_type: FileTypeInfo
    source: SourceInfo = field(default_factory=SourceInfo)
    quarantined: bool = False
    expectation: ProvenanceExpectation = field(default_factory=ProvenanceExpectation)
    signature: SignatureInfo | None = None
    subject_kind: str = "file"
    parent_sha256: str | None = None
    container_path: str | None = None
    depth: int = 0
    confidential: bool = False
    package: PackageSubject | None = None
    repository: RepoSubject | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "file_type": self.file_type.to_dict(),
            "source": self.source.to_dict(),
            "quarantined": self.quarantined,
            "expectation": self.expectation.to_dict(),
            "signature": self.signature.to_dict() if self.signature is not None else None,
            "subject_kind": self.subject_kind,
            "parent_sha256": self.parent_sha256,
            "container_path": self.container_path,
            "depth": self.depth,
            "confidential": self.confidential,
            "package": self.package.to_dict() if self.package is not None else None,
            "repository": self.repository.to_dict() if self.repository is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Artifact:
        raw_signature = data.get("signature")
        raw_package = data.get("package")
        raw_repository = data.get("repository")
        return cls(
            path=str(data["path"]),
            name=str(data["name"]),
            size_bytes=int(data["size_bytes"]),
            sha256=str(data["sha256"]),
            sha1=str(data["sha1"]),
            md5=str(data["md5"]),
            file_type=FileTypeInfo.from_dict(data.get("file_type") or {}),
            source=SourceInfo.from_dict(data.get("source") or {}),
            quarantined=bool(data.get("quarantined", False)),
            expectation=ProvenanceExpectation.from_dict(data.get("expectation") or {}),
            signature=(
                SignatureInfo.from_dict(raw_signature)
                if isinstance(raw_signature, dict)
                else None
            ),
            subject_kind=str(data.get("subject_kind") or "file"),
            parent_sha256=data.get("parent_sha256"),
            container_path=data.get("container_path"),
            depth=int(data.get("depth") or 0),
            confidential=bool(data.get("confidential", False)),
            package=(
                PackageSubject.from_dict(raw_package) if isinstance(raw_package, dict) else None
            ),
            repository=(
                RepoSubject.from_dict(raw_repository)
                if isinstance(raw_repository, dict)
                else None
            ),
        )


def compute_finding_fingerprint(
    check: str, rule_id: str, severity: Severity, status: CheckStatus, title: str
) -> str:
    """Stable, artifact-independent fingerprint for one finding.

    Evidence and details are deliberately excluded: they can contain paths,
    timestamps or lengths that change between scans of equivalent results,
    which would break scoped allowlist entries and deterministic verdicts.
    """
    payload = json.dumps(
        [check, rule_id, severity.value, status.value, title],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Finding:
    """A single result reported by a check or scanner plugin.

    status=COMPLETE means the check finished and its result is in severity.
    status=INCOMPLETE means no reliable result was obtained (scanner missing,
    plugin disabled, network error, no record, ...). Incomplete results can
    never contribute to a PASS.

    ``rule_id`` is populated from ``details["rule_id"]`` or ``details["rule"]``
    when adapters supply rule metadata; ``fingerprint`` is derived from the
    stable identity of the finding and is used by scoped allowlist entries.
    """

    check: str
    severity: Severity
    status: CheckStatus
    title: str
    evidence: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    rule_id: str = ""
    fingerprint: str = ""

    def __post_init__(self) -> None:
        # Coerce string values to the enums at the boundary. Plugins are free to
        # build findings from JSON or literal strings; an unrecognized value must
        # fail loudly instead of silently bypassing the verdict rules.
        object.__setattr__(self, "severity", Severity(self.severity))
        object.__setattr__(self, "status", CheckStatus(self.status))
        # Keep a private copy so a plugin that retains its Finding cannot mutate
        # the details after evaluation but before the report is persisted.
        object.__setattr__(self, "details", copy.deepcopy(self.details))
        rule_id = str(self.rule_id or "").strip()
        if not rule_id:
            for key in ("rule_id", "rule"):
                raw = self.details.get(key)
                if raw not in (None, ""):
                    rule_id = str(raw).strip()
                    break
        object.__setattr__(self, "rule_id", rule_id)
        fingerprint = str(self.fingerprint or "").strip()
        if not fingerprint:
            fingerprint = compute_finding_fingerprint(
                self.check, rule_id, self.severity, self.status, self.title
            )
        object.__setattr__(self, "fingerprint", fingerprint)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity.value,
            "status": self.status.value,
            "title": self.title,
            "evidence": self.evidence,
            "details": copy.deepcopy(self.details),
            "rule_id": self.rule_id,
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        return cls(
            check=str(data["check"]),
            severity=Severity(data["severity"]),
            status=CheckStatus(data["status"]),
            title=str(data["title"]),
            evidence=str(data.get("evidence", "")),
            details=copy.deepcopy(data.get("details") or {}),
            rule_id=str(data.get("rule_id") or ""),
            fingerprint=str(data.get("fingerprint") or ""),
        )


@dataclass(frozen=True)
class PluginRun:
    """Bookkeeping for one plugin execution within a scan."""

    name: str
    version: str
    duration_ms: int
    kind: str = "check"
    tool: str | None = None
    tool_version: str | None = None
    signature_db_version: str | None = None
    tool_verified: bool | None = None
    exit_code: int | None = None
    timed_out: bool = False
    worker_version: str | None = None
    sandbox_mode: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "duration_ms": self.duration_ms,
            "kind": self.kind,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "signature_db_version": self.signature_db_version,
            "tool_verified": self.tool_verified,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "worker_version": self.worker_version,
            "sandbox_mode": self.sandbox_mode,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginRun:
        return cls(
            name=str(data["name"]),
            version=str(data["version"]),
            duration_ms=int(data.get("duration_ms", 0)),
            kind=str(data.get("kind", "check")),
            tool=data.get("tool"),
            tool_version=data.get("tool_version"),
            signature_db_version=data.get("signature_db_version"),
            tool_verified=data.get("tool_verified"),
            exit_code=data.get("exit_code"),
            timed_out=bool(data.get("timed_out", False)),
            worker_version=data.get("worker_version"),
            sandbox_mode=data.get("sandbox_mode"),
        )


class CoverageStatus(StrEnum):
    FULL = "full"
    PARTIAL = "partial"


@dataclass(frozen=True)
class CoverageInfo:
    """Which required checks a scan covered under its policy profile."""

    status: CoverageStatus
    profile: str
    required_plugins: tuple[str, ...] = ()
    selected_plugins: tuple[str, ...] = ()
    missing_plugins: tuple[str, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "profile": self.profile,
            "required_plugins": list(self.required_plugins),
            "selected_plugins": list(self.selected_plugins),
            "missing_plugins": list(self.missing_plugins),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CoverageInfo:
        return cls(
            status=CoverageStatus(data.get("status", CoverageStatus.FULL.value)),
            profile=str(data.get("profile", "default")),
            required_plugins=tuple(str(item) for item in data.get("required_plugins") or ()),
            selected_plugins=tuple(str(item) for item in data.get("selected_plugins") or ()),
            missing_plugins=tuple(str(item) for item in data.get("missing_plugins") or ()),
            reason=str(data.get("reason") or ""),
        )


@dataclass(frozen=True)
class ScoreContribution:
    """One finding's contribution to the deterministic weighted score."""

    check: str
    severity: Severity
    weight: int
    rule_id: str = ""
    fingerprint: str = ""
    suppressed: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity.value,
            "weight": self.weight,
            "rule_id": self.rule_id,
            "fingerprint": self.fingerprint,
            "suppressed": self.suppressed,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoreContribution:
        return cls(
            check=str(data["check"]),
            severity=Severity(data["severity"]),
            weight=int(data.get("weight", 0)),
            rule_id=str(data.get("rule_id") or ""),
            fingerprint=str(data.get("fingerprint") or ""),
            suppressed=bool(data.get("suppressed", False)),
            reason=str(data.get("reason") or ""),
        )


@dataclass(frozen=True)
class ScoreBreakdown:
    """Frozen, explainable score produced by one version of the risk policy."""

    policy_version: str
    score: int
    max_score: int
    capped: bool = False
    contributions: tuple[ScoreContribution, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "score": self.score,
            "max_score": self.max_score,
            "capped": self.capped,
            "contributions": [item.to_dict() for item in self.contributions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScoreBreakdown:
        return cls(
            policy_version=str(data.get("policy_version") or POLICY_VERSION),
            score=int(data.get("score", 0)),
            max_score=int(data.get("max_score", 100)),
            capped=bool(data.get("capped", False)),
            contributions=tuple(
                ScoreContribution.from_dict(item) for item in data.get("contributions") or ()
            ),
        )


@dataclass(frozen=True)
class BlocklistHit:
    """A hard REJECT decision keyed by the exact SHA-256 of the artifact."""

    sha256: str
    note: str = ""
    source: str = "blocklist"

    def to_dict(self) -> dict[str, Any]:
        return {"sha256": self.sha256, "note": self.note, "source": self.source}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BlocklistHit:
        return cls(
            sha256=str(data.get("sha256") or ""),
            note=str(data.get("note") or ""),
            source=str(data.get("source") or "blocklist"),
        )


@dataclass(frozen=True)
class Suppression:
    """One allowlist suppression actually applied to a finding in this report."""

    sha256: str
    check: str
    fingerprint: str
    rule_id: str = ""
    finding_title: str = ""
    note: str = ""
    expires_at: datetime | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "check": self.check,
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "finding_title": self.finding_title,
            "note": self.note,
            "expires_at": to_iso(self.expires_at) if self.expires_at else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Suppression:
        raw_expires = data.get("expires_at")
        return cls(
            sha256=str(data.get("sha256") or ""),
            check=str(data.get("check") or ""),
            fingerprint=str(data.get("fingerprint") or ""),
            rule_id=str(data.get("rule_id") or ""),
            finding_title=str(data.get("finding_title") or ""),
            note=str(data.get("note") or ""),
            expires_at=from_iso(raw_expires) if raw_expires else None,
        )


@dataclass(frozen=True)
class AllowBlockInfo:
    """Allowlist/blocklist hits and every suppression applied to a verdict."""

    blocklist_hit: BlocklistHit | None = None
    suppressions: tuple[Suppression, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocklist_hit": self.blocklist_hit.to_dict() if self.blocklist_hit else None,
            "suppressions": [item.to_dict() for item in self.suppressions],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AllowBlockInfo:
        raw_hit = data.get("blocklist_hit")
        return cls(
            blocklist_hit=(
                BlocklistHit.from_dict(raw_hit) if isinstance(raw_hit, dict) else None
            ),
            suppressions=tuple(
                Suppression.from_dict(item) for item in data.get("suppressions") or ()
            ),
        )


@dataclass(frozen=True)
class Report:
    """The complete, immutable outcome of one scan."""

    scan_id: str
    created_at: datetime
    vet_version: str
    artifact: Artifact
    findings: tuple[Finding, ...]
    verdict: Verdict
    complete: bool
    reasons: tuple[str, ...]
    plugins: tuple[PluginRun, ...] = ()
    children: tuple[Report, ...] = ()
    report_schema_version: int = REPORT_SCHEMA_VERSION
    policy_version: str = POLICY_VERSION
    score: int = 0
    score_breakdown: ScoreBreakdown | None = None
    coverage: CoverageInfo | None = None
    allow_block: AllowBlockInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_schema_version": self.report_schema_version,
            "scan_id": self.scan_id,
            "created_at": to_iso(self.created_at),
            "vet_version": self.vet_version,
            "verdict": self.verdict.value,
            "complete": self.complete,
            "reasons": list(self.reasons),
            "artifact": self.artifact.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
            "plugins": [plugin.to_dict() for plugin in self.plugins],
            "children": [child.to_dict() for child in self.children],
            "policy_version": self.policy_version,
            "score": self.score,
            "score_breakdown": (
                self.score_breakdown.to_dict() if self.score_breakdown is not None else None
            ),
            "coverage": self.coverage.to_dict() if self.coverage is not None else None,
            "allow_block": self.allow_block.to_dict() if self.allow_block is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Report:
        raw_breakdown = data.get("score_breakdown")
        raw_coverage = data.get("coverage")
        raw_allow_block = data.get("allow_block")
        return cls(
            scan_id=str(data["scan_id"]),
            created_at=from_iso(str(data["created_at"])),
            vet_version=str(data["vet_version"]),
            artifact=Artifact.from_dict(data["artifact"]),
            findings=tuple(Finding.from_dict(item) for item in data.get("findings", [])),
            verdict=Verdict(data["verdict"]),
            complete=bool(data["complete"]),
            reasons=tuple(str(item) for item in data.get("reasons", [])),
            plugins=tuple(PluginRun.from_dict(item) for item in data.get("plugins", [])),
            children=tuple(Report.from_dict(item) for item in data.get("children", [])),
            # Legacy v1/v2 reports without the key keep their original schema
            # version; newly generated reports always carry v3.
            report_schema_version=int(data.get("report_schema_version", 2)),
            policy_version=str(data.get("policy_version") or POLICY_VERSION),
            score=int(data.get("score", 0)),
            score_breakdown=(
                ScoreBreakdown.from_dict(raw_breakdown)
                if isinstance(raw_breakdown, dict)
                else None
            ),
            coverage=(
                CoverageInfo.from_dict(raw_coverage) if isinstance(raw_coverage, dict) else None
            ),
            allow_block=(
                AllowBlockInfo.from_dict(raw_allow_block)
                if isinstance(raw_allow_block, dict)
                else None
            ),
        )


@dataclass(frozen=True)
class Approval:
    """A human decision tied to an exact SHA-256, never to a filename."""

    sha256: str
    note: str
    approved_at: datetime
    scan_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "note": self.note,
            "approved_at": to_iso(self.approved_at),
            "scan_id": self.scan_id,
        }


@dataclass(frozen=True)
class ScanSummary:
    """A compact row for `vet history`."""

    scan_id: str
    created_at: datetime
    verdict: Verdict
    complete: bool
    name: str
    sha256: str
    size_bytes: int
    origin: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "created_at": to_iso(self.created_at),
            "verdict": self.verdict.value,
            "complete": self.complete,
            "name": self.name,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "origin": self.origin,
        }
