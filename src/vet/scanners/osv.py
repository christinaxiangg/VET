"""OSV.dev dependency vulnerability checks for lockfiles.

The plugin recognizes common lockfiles, parses exact dependency versions
without running any package manager, and queries the public OSV.dev API
(``/v1/querybatch`` + ``/v1/vulns/{id}``).  Only package names and versions
leave the machine; file bytes are never uploaded.

Fail-closed rules:
  * a recognized but unreadable/malformed lockfile is INCOMPLETE;
  * a disabled lookup is INCOMPLETE;
  * malformed API responses, auth/HTTP/network errors and unknown detail
    failures are INCOMPLETE and are never cached;
  * vulnerability IDs from a valid batch response are cached, while detail
    payloads are cached separately.
  * a non-lockfile artifact is a complete neutral "not applicable" finding.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from vet.core.config import OsvConfig
from vet.core.models import Artifact, CheckStatus, Finding, Severity, utc_now
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin
from vet.scanners.lockfiles import (
    Dependency,
    LockfileParseError,
    lockfile_kind,
    parse_lockfile,
)
from vet.scanners.provider_cache import ProviderCache, config_fingerprint

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}


def _build_client(config: OsvConfig) -> httpx.Client:
    return httpx.Client(
        timeout=config.timeout_seconds,
        follow_redirects=False,
        headers={"accept": "application/json", "user-agent": "vet/0.1.0"},
    )


def _dependency_digest(deps: list[Dependency]) -> str:
    canonical = "\n".join(sorted(dep.key() for dep in deps))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_severity(detail: dict[str, Any]) -> tuple[Severity, str]:
    """Map OSV database/ecosystem severity labels to vet's common scale."""
    raw_labels: list[str] = []

    def add(value: Any) -> None:
        if isinstance(value, str) and value.strip():
            raw_labels.append(value.strip().lower())

    database_specific = detail.get("database_specific")
    if isinstance(database_specific, dict):
        add(database_specific.get("severity"))
    affected = detail.get("affected")
    if isinstance(affected, list):
        for item in affected:
            if not isinstance(item, dict):
                continue
            eco = item.get("ecosystem_specific")
            if isinstance(eco, dict):
                add(eco.get("severity"))
            db = item.get("database_specific")
            if isinstance(db, dict):
                add(db.get("severity"))
    for label in raw_labels:
        if label in _SEVERITY_MAP:
            return _SEVERITY_MAP[label], label
    return Severity.MEDIUM, "unknown (weak REVIEW default)"


def _validate_vuln_brief(item: Any) -> dict[str, str] | None:
    if not isinstance(item, dict):
        return None
    vuln_id = item.get("id")
    if not isinstance(vuln_id, str) or not vuln_id.strip():
        return None
    modified = item.get("modified")
    return {
        "id": vuln_id.strip(),
        "modified": str(modified) if isinstance(modified, str) else "",
    }


class OsvPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="osv",
        version="1.0.0",
        description=(
            "OSV.dev dependency vulnerability check for lockfiles (static parsing; "
            "no package manager or package code is executed)"
        ),
        kind="reputation",
        default_enabled=False,
        external_lookup=True,
    )

    def __init__(
        self,
        config: OsvConfig,
        cache: PluginCache | None = None,
        *,
        http_client: httpx.Client | None = None,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        super().__init__(cache)
        self._config = config
        self._client = http_client
        self._now = now_fn
        self._store = ProviderCache(
            cache,
            provider="osv",
            cache_version=config.cache_version,
            config_digest=config_fingerprint(base_url=config.base_url),
            now_fn=now_fn,
        )

    # ------------------------------------------------------------------ public
    def run(self, artifact: Artifact) -> list[Finding]:
        filename = artifact.name or Path(artifact.path).name
        kind = lockfile_kind(filename)
        if kind is None:
            return [
                Finding(
                    check=self.metadata.name,
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="OSV dependency check is not applicable to this artifact",
                    evidence=(
                        f"{filename} is not a recognized dependency lockfile, so no "
                        "dependency lookup was performed. This is not a clean dependency "
                        "result."
                    ),
                    details={"applicable": False, "lockfile_kind": None},
                )
            ]
        config = self._config
        if artifact.size_bytes > config.max_lockfile_bytes:
            return [
                self._incomplete(
                    "OSV lockfile check incomplete: file is too large",
                    f"Lockfile size {artifact.size_bytes} bytes exceeds osv.max_lockfile_bytes="
                    f"{config.max_lockfile_bytes}; no dependency lookup was performed.",
                )
            ]
        try:
            with Path(artifact.path).open("rb") as handle:
                raw = handle.read(config.max_lockfile_bytes + 1)
        except OSError as exc:
            return [
                self._incomplete(
                    "OSV lockfile check incomplete: lockfile could not be read",
                    f"{type(exc).__name__}: {exc}",
                )
            ]
        if len(raw) > config.max_lockfile_bytes:
            return [
                self._incomplete(
                    "OSV lockfile check incomplete: file is too large",
                    f"Lockfile exceeds osv.max_lockfile_bytes={config.max_lockfile_bytes}.",
                )
            ]
        try:
            text = raw.decode("utf-8")
        except UnicodeError as exc:
            return [
                self._incomplete(
                    "OSV lockfile check incomplete: lockfile is not valid UTF-8",
                    str(exc),
                )
            ]
        try:
            deps = parse_lockfile(filename, text)
        except LockfileParseError as exc:
            logger.warning("osv lockfile parse failed manifest=%s error=%s", filename, exc)
            return [
                self._incomplete(
                    "OSV lockfile check incomplete: lockfile could not be parsed",
                    str(exc),
                    details={"lockfile_kind": kind},
                )
            ]
        logger.info(
            "osv lockfile parsed manifest=%s kind=%s dependencies=%d sha256=%s",
            filename,
            kind,
            len(deps),
            artifact.sha256,
        )
        if not config.enabled:
            return [
                self._incomplete(
                    "OSV lookup disabled",
                    "osv.enabled is false in the configuration; no dependency lookup was "
                    "performed.",
                    details={"lockfile_kind": kind, "dependencies": len(deps)},
                )
            ]
        if not deps:
            return [
                Finding(
                    check=self.metadata.name,
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="OSV lockfile contains no exact dependencies to check",
                    evidence=(
                        f"Parsed {filename} as {kind} but found no exact pinned dependencies; "
                        "no OSV query was needed."
                    ),
                    details={
                        "applicable": True,
                        "lockfile_kind": kind,
                        "dependencies": 0,
                        "vulnerabilities": 0,
                    },
                )
            ]
        return self._check_dependencies(artifact, filename, kind, deps)

    # --------------------------------------------------------------- internals
    def _check_dependencies(
        self,
        artifact: Artifact,
        filename: str,
        kind: str,
        deps: list[Dependency],
    ) -> list[Finding]:
        config = self._config
        digest = _dependency_digest(deps)
        batch_key = f"batch:{digest}"
        by_dependency: dict[str, list[dict[str, str]]] | None = None
        cached_batch = self._store.get_result(batch_key)
        if cached_batch is not None and isinstance(cached_batch.get("by_dependency"), dict):
            by_dependency = cached_batch["by_dependency"]
            logger.info(
                "osv batch lookup cache hit manifest=%s dependencies=%d", filename, len(deps)
            )
        else:
            throttled = self._throttle_message()
            if throttled is not None:
                return [
                    self._incomplete(
                        "OSV lookup skipped by local rate limit",
                        throttled,
                        details={"lockfile_kind": kind, "dependencies": len(deps)},
                    )
                ]
            self._store.note_request(min_interval_seconds=config.min_interval_seconds)
            payload = {
                "queries": [
                    {"package": {"name": dep.name, "ecosystem": dep.ecosystem}, "version": dep.version}
                    for dep in deps
                ]
            }
            logger.info(
                "osv batch lookup start manifest=%s dependencies=%d", filename, len(deps)
            )
            try:
                response = self._post_json("/v1/querybatch", payload)
            except httpx.HTTPError as exc:
                logger.warning(
                    "osv batch lookup failed manifest=%s error=%s", filename, type(exc).__name__
                )
                return [
                    self._incomplete(
                        "OSV request failed",
                        f"Network error while contacting OSV.dev ({type(exc).__name__}). "
                        "No dependency result was obtained.",
                        details={"lockfile_kind": kind, "dependencies": len(deps)},
                    )
                ]
            failure = self._response_failure(response, "OSV", "batch lookup")
            if failure is not None:
                if response.status_code == 429:
                    self._remember_retry_after(response)
                return [
                    self._incomplete(
                        failure[0],
                        failure[1],
                        details={"lockfile_kind": kind, "dependencies": len(deps)},
                    )
                ]
            try:
                body = response.json()
            except ValueError:
                return [
                    self._incomplete(
                        "OSV returned an unexpected response",
                        "HTTP 200 response did not contain readable JSON.",
                        details={"lockfile_kind": kind, "dependencies": len(deps)},
                    )
                ]
            results = body.get("results") if isinstance(body, dict) else None
            if not isinstance(results, list) or len(results) != len(deps):
                return [
                    self._incomplete(
                        "OSV returned an unexpected batch response",
                        "HTTP 200 response did not contain one result per queried dependency.",
                        details={"lockfile_kind": kind, "dependencies": len(deps)},
                    )
                ]
            by_dependency = {}
            for dep, result in zip(deps, results, strict=True):
                if not isinstance(result, dict):
                    return [
                        self._incomplete(
                            "OSV returned a malformed batch result",
                            "A batch result entry was not a JSON object.",
                            details={"lockfile_kind": kind, "dependencies": len(deps)},
                        )
                    ]
                raw_vulns = result.get("vulns") or []
                if not isinstance(raw_vulns, list):
                    return [
                        self._incomplete(
                            "OSV returned a malformed batch result",
                            "A batch result 'vulns' value was not a list.",
                            details={"lockfile_kind": kind, "dependencies": len(deps)},
                        )
                    ]
                briefs: list[dict[str, str]] = []
                for item in raw_vulns:
                    brief = _validate_vuln_brief(item)
                    if brief is None:
                        return [
                            self._incomplete(
                                "OSV returned a malformed vulnerability entry",
                                "A vulnerability entry had no usable 'id'.",
                                details={"lockfile_kind": kind, "dependencies": len(deps)},
                            )
                        ]
                    briefs.append(brief)
                if briefs:
                    by_dependency[dep.key()] = briefs
            self._store.set_result(
                batch_key,
                {"by_dependency": by_dependency, "dependency_count": len(deps)},
                ttl_seconds=config.cache_ttl_seconds,
            )
            logger.info(
                "osv batch lookup complete manifest=%s dependencies=%d vulnerable=%d cached=false",
                filename,
                len(deps),
                sum(1 for value in by_dependency.values() if value),
            )

        if not by_dependency:
            return [
                Finding(
                    check=self.metadata.name,
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title=f"OSV found no known vulnerabilities ({len(deps)} dependencies)",
                    evidence=(
                        f"Queried OSV.dev for {len(deps)} exact dependencies from {filename}; "
                        "none matched a known vulnerability. Only package names and versions "
                        "were sent."
                    ),
                    details={
                        "applicable": True,
                        "lockfile_kind": kind,
                        "dependencies": len(deps),
                        "vulnerabilities": 0,
                        "cached": cached_batch is not None,
                    },
                )
            ]

        findings: list[Finding] = []
        dep_by_key = {dep.key(): dep for dep in deps}
        for dep_key, briefs in by_dependency.items():
            dep = dep_by_key.get(dep_key)
            if dep is None:
                continue
            for brief in briefs:
                findings.append(self._vulnerability_finding(filename, kind, dep, brief))
        return findings

    def _vulnerability_finding(
        self, filename: str, kind: str, dep: Dependency, brief: dict[str, str]
    ) -> Finding:
        config = self._config
        vuln_id = brief["id"]
        modified = brief.get("modified") or ""
        detail_key = f"vuln:{vuln_id}:{modified}" if modified else f"vuln:{vuln_id}"
        detail: dict[str, Any] | None = None
        cached_detail = False
        cache_entry = self._store.get_result(detail_key)
        if cache_entry is not None and isinstance(cache_entry.get("detail"), dict):
            detail = cache_entry["detail"]
            cached_detail = True
        detail_error = ""
        if detail is None:
            logger.info(
                "osv vulnerability detail lookup start advisory=%s dependency=%s",
                vuln_id,
                dep.key(),
            )
            try:
                response = self._get_json(f"/v1/vulns/{vuln_id}")
            except httpx.HTTPError as exc:
                detail_error = f"network error ({type(exc).__name__})"
            else:
                if response.status_code == 200:
                    try:
                        body = response.json()
                    except ValueError:
                        detail_error = "malformed JSON"
                    else:
                        if isinstance(body, dict) and str(body.get("id") or "") == vuln_id:
                            detail = body
                            self._store.set_result(
                                detail_key,
                                {"detail": detail},
                                ttl_seconds=config.cache_ttl_seconds,
                            )
                        else:
                            detail_error = "unexpected detail payload"
                elif response.status_code == 429:
                    self._remember_retry_after(response)
                    detail_error = "rate limited (HTTP 429)"
                else:
                    detail_error = f"HTTP {response.status_code}"

        if detail is None:
            logger.warning(
                "osv vulnerability detail unavailable advisory=%s dependency=%s error=%s",
                vuln_id,
                dep.key(),
                detail_error,
            )
            return Finding(
                check=self.metadata.name,
                severity=Severity.MEDIUM,
                status=CheckStatus.INCOMPLETE,
                title=(
                    f"OSV: {vuln_id} affects {dep.name} {dep.version} "
                    "(severity details unavailable)"
                ),
                evidence=(
                    f"OSV.dev reported {vuln_id} for {dep.ecosystem} package {dep.name} "
                    f"{dep.version}, but the advisory details could not be loaded "
                    f"({detail_error}). The match is still reported as incomplete."
                ),
                details={
                    "applicable": True,
                    "lockfile_kind": kind,
                    "manifest": filename,
                    "advisory": vuln_id,
                    "dependency": {
                        "ecosystem": dep.ecosystem,
                        "name": dep.name,
                        "version": dep.version,
                        "manifest": dep.manifest,
                    },
                    "detail_available": False,
                    "cached": False,
                    "advisory_url": f"https://osv.dev/vulnerability/{vuln_id}",
                },
            )

        severity, severity_label = _extract_severity(detail)
        summary = str(detail.get("summary") or "").strip()
        details_text = str(detail.get("details") or "").strip()
        aliases = [
            str(alias) for alias in (detail.get("aliases") or []) if isinstance(alias, str)
        ]
        evidence = (
            f"OSV.dev advisory {vuln_id} matches {dep.ecosystem} package {dep.name} "
            f"{dep.version} from {filename}."
        )
        if summary:
            evidence += f" Summary: {summary}."
        if aliases:
            evidence += f" Aliases: {', '.join(aliases[:10])}."
        if details_text:
            evidence += f" Details: {details_text[:400]}."
        logger.info(
            "osv vulnerability reported advisory=%s dependency=%s severity=%s cached=%s",
            vuln_id,
            dep.key(),
            severity.value,
            cached_detail,
        )
        return Finding(
            check=self.metadata.name,
            severity=severity,
            status=CheckStatus.COMPLETE,
            title=(
                f"OSV: {vuln_id} affects {dep.name} {dep.version} "
                f"({severity_label} severity)"
                + (" (cached advisory)" if cached_detail else "")
            ),
            evidence=evidence,
            details={
                "applicable": True,
                "lockfile_kind": kind,
                "manifest": filename,
                "advisory": vuln_id,
                "aliases": aliases,
                "summary": summary,
                "severity_label": severity_label,
                "dependency": {
                    "ecosystem": dep.ecosystem,
                    "name": dep.name,
                    "version": dep.version,
                    "manifest": dep.manifest,
                },
                "detail_available": True,
                "cached": cached_detail,
                "advisory_url": f"https://osv.dev/vulnerability/{vuln_id}",
            },
        )

    # ------------------------------------------------------------------ HTTP
    def _post_json(self, path: str, payload: dict[str, Any]) -> httpx.Response:
        url = f"{self._config.base_url.rstrip('/')}{path}"
        headers = {"accept": "application/json", "content-type": "application/json"}
        if self._client is not None:
            return self._client.post(url, json=payload, headers=headers)
        with _build_client(self._config) as client:
            return client.post(url, json=payload, headers=headers)

    def _get_json(self, path: str) -> httpx.Response:
        url = f"{self._config.base_url.rstrip('/')}{path}"
        headers = {"accept": "application/json"}
        if self._client is not None:
            return self._client.get(url, headers=headers)
        with _build_client(self._config) as client:
            return client.get(url, headers=headers)

    def _response_failure(
        self, response: httpx.Response, label: str, operation: str
    ) -> tuple[str, str] | None:
        status = response.status_code
        if status == 200:
            return None
        if status == 429:
            retry_after = (response.headers.get("retry-after") or "").strip()
            suffix = f" Retry-After: {retry_after}." if retry_after else " Retry later."
            return (
                f"{label} rate limit exceeded (HTTP 429)",
                f"{label} throttled the {operation}.{suffix} The result is incomplete.",
            )
        if status in (401, 403):
            return (
                f"{label} rejected the request (HTTP {status})",
                f"{label} refused the {operation}; no result was obtained.",
            )
        if 500 <= status < 600:
            return (
                f"{label} server error (HTTP {status})",
                f"{label} is temporarily unavailable; the {operation} is incomplete.",
            )
        return (
            f"{label} returned HTTP {status}",
            f"Unexpected response status for the {operation}; the result is incomplete.",
        )

    def _remember_retry_after(self, response: httpx.Response) -> None:
        self._store.record_retry_after((response.headers.get("retry-after") or "").strip())

    def _throttle_message(self) -> str | None:
        remaining = self._store.backoff_remaining()
        if remaining > 0:
            return (
                "OSV.dev asked vet to wait after a rate-limit response. "
                f"Try again in about {remaining:.0f}s."
            )
        config = self._config
        wait = self._store.local_rate_limit_remaining(config.min_interval_seconds)
        if wait > 0:
            return (
                f"Local rate limit: keeping {config.min_interval_seconds:g}s between OSV.dev "
                f"requests. Try again in about {wait:.0f}s."
            )
        return None

    def _incomplete(
        self, title: str, evidence: str, *, details: dict[str, Any] | None = None
    ) -> Finding:
        return Finding(
            check=self.metadata.name,
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title=title,
            evidence=evidence,
            details=details or {},
        )
