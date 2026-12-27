"""Repository provenance: age, maintainers, archive status and metadata completeness.

The plugin only evaluates the typed ``RepoSubject`` recorded by ``vet repo``.
Missing hosting metadata is INCOMPLETE, never clean.  It does not perform any
network access itself; the intake layer owns the optional, rate-limited API
lookups.
"""

from __future__ import annotations

from datetime import UTC, datetime

from vet.core.models import Artifact, CheckStatus, Finding, RepoSubject, Severity
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin


def _parse_iso(value: str) -> datetime | None:
    text = (value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _not_applicable() -> list[Finding]:
    return [
        Finding(
            check="repo_provenance",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title="Repository provenance not applicable",
            evidence=(
                "The artifact is not a repository snapshot fetched by 'vet repo', so "
                "there is no repository age or maintainer metadata to evaluate."
            ),
            details={"applicable": False},
        )
    ]


class RepoProvenancePlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="repo_provenance",
        version="1.0.0",
        description=(
            "Repository age, maintainers, archived status and metadata completeness "
            "for repositories fetched by 'vet repo'"
        ),
        kind="provenance",
        default_enabled=False,
        execution="builtin",
        applicability="repository",
    )

    def __init__(self, cache: PluginCache | None = None) -> None:
        super().__init__(cache)

    def run(self, artifact: Artifact) -> list[Finding]:
        repository = artifact.repository
        if repository is None:
            return _not_applicable()
        return self._evaluate(repository)

    def _evaluate(self, repository: RepoSubject) -> list[Finding]:
        findings: list[Finding] = []
        details_base = {
            "applicable": True,
            "host": repository.host,
            "full_name": repository.full_name,
            "commit_sha": repository.commit_sha,
            "created_at": repository.created_at,
            "pushed_at": repository.pushed_at,
            "archived": repository.archived,
            "maintainers": list(repository.maintainers),
            "license": repository.license,
            "metadata_complete": repository.metadata_complete,
            "missing_metadata": list(repository.missing_metadata),
        }
        if not repository.commit_sha:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Repository commit SHA could not be resolved",
                    evidence=(
                        "The repository snapshot is not tied to a resolved commit SHA, so the "
                        "scanned bytes cannot be attributed to an exact revision."
                    ),
                    details=details_base,
                )
            )
        missing = list(repository.missing_metadata)
        if not repository.metadata_complete or missing:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Repository metadata is incomplete",
                    evidence=(
                        "Missing repository metadata: "
                        + (", ".join(missing) if missing else "hosting API metadata unavailable")
                        + ". Missing metadata is never treated as clean."
                    ),
                    details={**details_base, "missing": missing},
                )
            )
        if repository.archived is True:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.COMPLETE,
                    title="Repository is archived",
                    evidence=(
                        f"{repository.full_name} is marked archived by the hosting service; "
                        "archived projects are less likely to receive security fixes."
                    ),
                    details=details_base,
                )
            )

        created = _parse_iso(repository.created_at)
        if repository.created_at and created is None:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Repository creation date could not be parsed",
                    evidence=f"Hosting metadata reported an unreadable created_at value: {repository.created_at!r}.",
                    details=details_base,
                )
            )
        elif created is not None:
            age_days = max(0, (datetime.now(UTC) - created).days)
            if age_days < 30:
                findings.append(
                    Finding(
                        check="repo_provenance",
                        severity=Severity.MEDIUM,
                        status=CheckStatus.COMPLETE,
                        title="Repository is very new",
                        evidence=(
                            f"{repository.full_name} was created {age_days} day(s) ago "
                            f"({repository.created_at}). A very new repository has little "
                            "history to establish trust."
                        ),
                        details={**details_base, "age_days": age_days},
                    )
                )
            else:
                findings.append(
                    Finding(
                        check="repo_provenance",
                        severity=Severity.INFO,
                        status=CheckStatus.COMPLETE,
                        title=f"Repository age: {age_days} day(s)",
                        evidence=(
                            f"{repository.full_name} was created {repository.created_at} "
                            f"and last pushed {repository.pushed_at or 'unknown'}."
                        ),
                        details={**details_base, "age_days": age_days},
                    )
                )

        if repository.maintainers:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title=f"Repository maintainers: {len(repository.maintainers)}",
                    evidence="Maintainers reported by hosting metadata: " + ", ".join(
                        repository.maintainers
                    ),
                    details=details_base,
                )
            )
        elif repository.metadata_complete and "maintainers" not in missing:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="No repository maintainers listed",
                    evidence=(
                        "Hosting metadata returned an empty maintainer/owner list. No "
                        "maintainer identity could be confirmed."
                    ),
                    details=details_base,
                )
            )

        if not findings:
            findings.append(
                Finding(
                    check="repo_provenance",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="Repository metadata complete",
                    evidence=(
                        f"{repository.full_name} at commit {repository.commit_sha}: metadata "
                        "was retrieved and evaluated without finding a provenance concern."
                    ),
                    details=details_base,
                )
            )
        return findings
