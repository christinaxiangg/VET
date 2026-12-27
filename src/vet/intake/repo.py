"""GitHub repository intake: metadata, commit resolution and tarball download.

Only HTTPS GitHub repository URLs are accepted.  The snapshot is fetched as a
codeload tarball (no git clone, no hooks, no submodules, no build) into
quarantine, and the resolved commit SHA plus hosting metadata are recorded in a
typed :class:`RepoSubject`.

Missing hosting metadata is recorded in ``missing_metadata`` and left for the
``repo_provenance`` plugin to turn into an INCOMPLETE finding: missing metadata
is never clean.  An optional GitHub token is read from configuration (normally
an environment variable), sent only to the API host, and never logged.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from vet.core.config import Config
from vet.core.errors import IntakeError, RepoError, UnsafeUrlError
from vet.core.models import Artifact, RepoSubject
from vet.intake.download import download_to_quarantine, validate_download_url
from vet.intake.quarantine import Quarantine

logger = logging.getLogger(__name__)

SUPPORTED_HOST = "github.com"
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,99})$")
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_MAX_METADATA_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True)
class RepoRef:
    """Validated identity of a GitHub repository URL."""

    host: str
    owner: str
    name: str
    ref: str | None = None

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def html_url(self) -> str:
        return f"https://{self.host}/{self.owner}/{self.name}"


def _validate_ref(ref: str | None) -> str | None:
    if ref is None:
        return None
    cleaned = ref.strip()
    if not cleaned:
        return None
    if (
        not _REF_RE.match(cleaned)
        or ".." in cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or "//" in cleaned
    ):
        raise RepoError(
            "Invalid repository ref. Use only letters, digits, '.', '_', '-' and '/' "
            "without '..' or empty path segments."
        )
    return cleaned


def parse_repo_url(url: str, *, ref: str | None = None) -> RepoRef:
    """Parse ``https://github.com/owner/repo[.git][/tree/<ref>]`` strictly."""
    candidate = (url or "").strip()
    try:
        validated = validate_download_url(candidate)
    except UnsafeUrlError as exc:
        raise RepoError(
            f"Repository URL must be an absolute HTTPS GitHub URL: {exc}"
        ) from exc
    parsed = urlsplit(validated)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if host != SUPPORTED_HOST:
        raise RepoError(
            f"Unsupported repository host '{parsed.hostname or ''}'. Only "
            f"https://{SUPPORTED_HOST}/owner/repo URLs are supported."
        )
    if parsed.port not in (None, 443):
        raise RepoError("Repository URL must not specify a non-standard port.")
    trimmed_path = parsed.path.strip("/")
    parts = trimmed_path.split("/") if trimmed_path else []
    if any(not part for part in parts):
        if len(parts) > 2 and parts[2] == "tree":
            raise RepoError(
                "Invalid repository ref. Use only letters, digits, '.', '_', '-' and '/' "
                "without '..' or empty path segments."
            )
        raise RepoError(
            "Repository URL must look like https://github.com/owner/repo."
        )
    if len(parts) < 2:
        raise RepoError(
            "Repository URL must look like https://github.com/owner/repo."
        )
    owner = parts[0]
    name = parts[1]
    if name.lower().endswith(".git"):
        name = name[:-4]
    if owner in {".", ".."} or not _OWNER_RE.match(owner):
        raise RepoError(
            "Invalid GitHub owner name. Use only letters, digits, '.', '_' and '-'."
        )
    if name in {".", ".."} or not _NAME_RE.match(name):
        raise RepoError(
            "Invalid GitHub repository name. Use only letters, digits, '.', '_' and '-'."
        )
    embedded_ref: str | None = None
    if len(parts) > 2:
        if parts[2] != "tree" or len(parts) < 4:
            raise RepoError(
                "Repository URL must look like https://github.com/owner/repo "
                "(optionally /tree/<ref>)."
            )
        embedded_ref = "/".join(parts[3:])
    chosen_ref = _validate_ref(ref) if ref else _validate_ref(embedded_ref)
    return RepoRef(host=SUPPORTED_HOST, owner=owner, name=name, ref=chosen_ref)


def _build_client(config: Config) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(config.repo.timeout_seconds, connect=min(10.0, config.repo.timeout_seconds)),
        follow_redirects=False,
        headers={"accept": "application/vnd.github+json", "user-agent": config.download.user_agent},
    )


def _require_https(url: str, what: str) -> str:
    try:
        return validate_download_url(url)
    except UnsafeUrlError as exc:
        raise RepoError(f"{what} must be an HTTPS URL: {exc}") from exc


def _api_get(
    http: httpx.Client,
    url: str,
    *,
    token: str,
    what: str,
) -> tuple[int | None, Any, str | None]:
    """Perform one GitHub API GET; return (status, json, error detail)."""
    _require_https(url, what)
    headers: dict[str, str] = {
        "accept": "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
    }
    if token:
        headers["authorization"] = f"Bearer {token}"
    try:
        response = http.get(url, headers=headers)
    except httpx.HTTPError as exc:
        return None, None, f"request failed ({type(exc).__name__})"
    if response.status_code != 200:
        return response.status_code, None, f"HTTP {response.status_code}"
    if len(response.content) > _MAX_METADATA_BYTES:
        return response.status_code, None, "metadata exceeds the size limit"
    try:
        body = response.json()
    except ValueError:
        return response.status_code, None, "unreadable JSON"
    return response.status_code, body, None


def _license_name(raw: Any) -> str:
    if isinstance(raw, dict):
        spdx = raw.get("spdx_id")
        if isinstance(spdx, str) and spdx.strip() and spdx.strip().upper() != "NOASSERTION":
            return spdx.strip()
        name = raw.get("name")
        if isinstance(name, str):
            return name.strip()
    return ""


def _extract_metadata(body: Any, expected_full_name: str) -> dict[str, Any] | None:
    if not isinstance(body, dict):
        return None
    full_name = body.get("full_name")
    if not isinstance(full_name, str) or full_name.lower() != expected_full_name.lower():
        return None
    archived = body.get("archived")
    return {
        "full_name": full_name,
        "default_branch": str(body.get("default_branch") or "").strip(),
        "created_at": str(body.get("created_at") or "").strip(),
        "pushed_at": str(body.get("pushed_at") or "").strip(),
        "archived": archived if isinstance(archived, bool) else None,
        "license": _license_name(body.get("license")),
        "description": str(body.get("description") or "")[:500],
    }


def fetch_repo(
    url: str,
    *,
    config: Config,
    quarantine: Quarantine,
    ref: str | None = None,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> Artifact:
    """Resolve, download and describe one GitHub repository tarball snapshot.

    The returned Artifact has ``quarantined=True``, ``subject_kind="repo"`` and
    a populated :class:`RepoSubject`.  No git command, hook, build or package
    manager is ever run.
    """
    parsed = parse_repo_url(url, ref=ref)
    logger.info(
        "repo intake start host=%s repo=%s requested_ref=%s",
        parsed.host,
        parsed.full_name,
        parsed.ref or "default",
    )
    own_client = client is None
    http = client if client is not None else _build_client(config)
    missing: list[str] = []
    metadata_warnings: list[str] = []
    try:
        api_base = config.repo.github_api_base_url.rstrip("/")
        repo_api = f"{api_base}/repos/{quote(parsed.owner, safe='')}/{quote(parsed.name, safe='')}"
        meta: dict[str, Any] = {}
        _status, body, error = _api_get(
            http, repo_api, token=config.repo.token, what="Repository metadata URL"
        )
        if error is not None:
            metadata_warnings.append(f"repository metadata: {error}")
            missing.append("repository metadata")
        else:
            extracted = _extract_metadata(body, parsed.full_name)
            if extracted is None:
                metadata_warnings.append("repository metadata: unexpected repository identity")
                missing.append("repository metadata")
            else:
                meta = extracted
        for key in ("default_branch", "created_at", "pushed_at"):
            if key not in missing and not str(meta.get(key) or ""):
                missing.append(key)
        if "repository metadata" not in missing and meta.get("archived") is None:
            missing.append("archived")

        target_ref = parsed.ref or meta.get("default_branch") or "HEAD"
        commit_sha = ""
        if target_ref != "HEAD":
            commit_url = f"{repo_api}/commits/{quote(target_ref, safe='/')}"
            _c_status, c_body, c_error = _api_get(
                http, commit_url, token=config.repo.token, what="Repository commit URL"
            )
            if c_error is None and isinstance(c_body, dict) and isinstance(c_body.get("sha"), str):
                candidate = c_body["sha"].strip().lower()
                if _COMMIT_RE.match(candidate):
                    commit_sha = candidate
                else:
                    metadata_warnings.append("commit lookup: invalid commit SHA in response")
            else:
                metadata_warnings.append(f"commit lookup: {c_error or 'unexpected response'}")
        if not commit_sha:
            missing.append("commit_sha")

        maintainers: list[str] = []
        contributors_url = f"{repo_api}/contributors?per_page=10"
        _m_status, m_body, m_error = _api_get(
            http, contributors_url, token=config.repo.token, what="Repository contributors URL"
        )
        if m_error is not None:
            metadata_warnings.append(f"contributors: {m_error}")
            missing.append("maintainers")
        elif isinstance(m_body, list):
            for item in m_body:
                if isinstance(item, dict):
                    login = item.get("login")
                    if isinstance(login, str) and login.strip() and login.strip() not in maintainers:
                        maintainers.append(login.strip())
        else:
            metadata_warnings.append("contributors: unexpected response")
            missing.append("maintainers")

        codeload_base = config.repo.codeload_base_url.rstrip("/")
        archive_ref = commit_sha or target_ref
        archive_url = (
            f"{codeload_base}/{quote(parsed.owner, safe='')}/{quote(parsed.name, safe='')}"
            f"/tar.gz/{quote(archive_ref, safe='/')}"
        )
        artifact = download_to_quarantine(
            archive_url,
            quarantine=quarantine,
            config=config.download,
            client=http,
            now=now,
        )
    except IntakeError as exc:
        logger.warning(
            "repo intake failed repo=%s requested_ref=%s reason=%s",
            parsed.full_name,
            parsed.ref or "default",
            exc,
        )
        raise
    except RepoError as exc:
        logger.warning(
            "repo intake failed repo=%s requested_ref=%s reason=%s",
            parsed.full_name,
            parsed.ref or "default",
            exc,
        )
        raise
    except Exception as exc:
        logger.exception("repo intake failed repo=%s", parsed.full_name)
        raise RepoError(f"Repository intake failed: {type(exc).__name__}: {exc}") from exc
    finally:
        if own_client:
            http.close()

    metadata_complete = (
        not missing
        and bool(meta.get("default_branch"))
        and bool(meta.get("created_at"))
        and bool(meta.get("pushed_at"))
        and isinstance(meta.get("archived"), bool)
        and bool(commit_sha)
    )
    metadata: dict[str, Any] = {
        "description": meta.get("description", ""),
        "requested_ref": parsed.ref or "",
        "download_ref": archive_ref,
        "metadata_warnings": metadata_warnings[:10],
    }
    subject = RepoSubject(
        host=parsed.host,
        owner=parsed.owner,
        name=parsed.name,
        url=parsed.html_url,
        commit_sha=commit_sha,
        requested_ref=parsed.ref or "",
        default_branch=str(meta.get("default_branch") or ""),
        created_at=str(meta.get("created_at") or ""),
        pushed_at=str(meta.get("pushed_at") or ""),
        archived=meta.get("archived") if isinstance(meta.get("archived"), bool) else None,
        license=str(meta.get("license") or ""),
        maintainers=tuple(maintainers),
        metadata_complete=metadata_complete,
        missing_metadata=tuple(missing),
        metadata=metadata,
    )
    short = (commit_sha or archive_ref)[:12]
    named = replace(
        artifact,
        name=f"{parsed.name}-{short}.tar.gz",
        subject_kind="repo",
        repository=subject,
    )
    if metadata_warnings:
        logger.warning(
            "repo metadata incomplete repo=%s missing=%s warnings=%s",
            parsed.full_name,
            list(missing),
            metadata_warnings[:5],
        )
    logger.info(
        "repo intake complete repo=%s commit=%s sha256=%s size=%d metadata_complete=%s "
        "missing=%s path=%s",
        parsed.full_name,
        commit_sha or "unknown",
        named.sha256,
        named.size_bytes,
        metadata_complete,
        list(missing),
        named.path,
    )
    return named


__all__ = ["RepoRef", "fetch_repo", "parse_repo_url"]
