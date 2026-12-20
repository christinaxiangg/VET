"""Core data model: Artifact, Finding, Report and supporting value objects.

Everything here is a frozen dataclass so that a stored report can never be
mutated by a plugin or by later code. Plugins receive an Artifact and return
Findings; only vet's core decides the verdict and writes to storage.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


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
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Artifact:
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
        )


@dataclass(frozen=True)
class Finding:
    """A single result reported by a check or scanner plugin.

    status=COMPLETE means the check finished and its result is in severity.
    status=INCOMPLETE means no reliable result was obtained (scanner missing,
    plugin disabled, network error, no record, ...). Incomplete results can
    never contribute to a PASS.
    """

    check: str
    severity: Severity
    status: CheckStatus
    title: str
    evidence: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Coerce string values to the enums at the boundary. Plugins are free to
        # build findings from JSON or literal strings; an unrecognized value must
        # fail loudly instead of silently bypassing the verdict rules.
        object.__setattr__(self, "severity", Severity(self.severity))
        object.__setattr__(self, "status", CheckStatus(self.status))
        # Keep a private copy so a plugin that retains its Finding cannot mutate
        # the details after evaluation but before the report is persisted.
        object.__setattr__(self, "details", copy.deepcopy(self.details))

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "severity": self.severity.value,
            "status": self.status.value,
            "title": self.title,
            "evidence": self.evidence,
            "details": copy.deepcopy(self.details),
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "created_at": to_iso(self.created_at),
            "vet_version": self.vet_version,
            "verdict": self.verdict.value,
            "complete": self.complete,
            "reasons": list(self.reasons),
            "artifact": self.artifact.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
            "plugins": [plugin.to_dict() for plugin in self.plugins],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Report:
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
