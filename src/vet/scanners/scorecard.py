"""OpenSSF Scorecard lookup for repository artifacts.

Only the public repository identity (host/owner/name) is sent to the Scorecard
API; repository contents never leave the machine.  The Scorecard API is a
hosted service rather than a pinned local binary, which is a documented design
exception (see docs/trusted-computing-base.md).

Fail-closed rules:
  * disabled lookup, network/HTTP/auth errors, malformed payloads and a
    mismatched repository identity are INCOMPLETE and never cached;
  * an explicit 404 is INCOMPLETE (there is no separate negative TTL setting);
  * 429/503 ``Retry-After`` back-off is remembered by the provider cache;
  * score mapping: >=7.0 INFO, 4.0-6.9 LOW (REVIEW), <4.0 MEDIUM (REVIEW).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from vet.core.config import ScorecardConfig
from vet.core.models import Artifact, CheckStatus, Finding, Severity, utc_now
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin
from vet.scanners.provider_cache import ProviderCache, config_fingerprint

logger = logging.getLogger(__name__)

_MAX_CHECKS = 30


def _build_client(config: ScorecardConfig) -> httpx.Client:
    return httpx.Client(
        timeout=config.timeout_seconds,
        follow_redirects=False,
        headers={"accept": "application/json", "user-agent": "vet/0.1.0"},
    )


class ScorecardPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="scorecard",
        version="1.0.0",
        description=(
            "OpenSSF Scorecard repository score lookup through the hosted API "
            "(repository identity only; never uploads contents)"
        ),
        kind="reputation",
        default_enabled=False,
        external_lookup=True,
        execution="builtin",
        applicability="repository",
    )

    def __init__(
        self,
        config: ScorecardConfig,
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
            provider="scorecard",
            cache_version=config.cache_version,
            config_digest=config_fingerprint(base_url=config.base_url),
            now_fn=now_fn,
        )

    # ------------------------------------------------------------------ public
    def run(self, artifact: Artifact) -> list[Finding]:
        repository = artifact.repository
        if repository is None:
            return [
                Finding(
                    check="scorecard",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="OpenSSF Scorecard not applicable",
                    evidence=(
                        "The artifact is not a repository fetched by 'vet repo', so no "
                        "Scorecard lookup was made."
                    ),
                    details={"applicable": False},
                )
            ]
        config = self._config
        if not config.enabled:
            return [
                self._incomplete(
                    "OpenSSF Scorecard lookup disabled",
                    "scorecard.enabled is false in the configuration; no lookup was performed.",
                )
            ]
        host = repository.host or "github.com"
        owner = repository.owner
        name = repository.name
        if not owner or not name:
            return [
                self._incomplete(
                    "OpenSSF Scorecard lookup skipped",
                    "The repository subject has no owner/name identity to query.",
                )
            ]
        identifier = f"{host.lower()}/{owner}/{name}".lower()
        cache_key = f"{identifier}@{repository.commit_sha or 'HEAD'}".lower()
        cached = self._store.get_result(cache_key)
        if cached is not None:
            logger.info("scorecard cache hit repo=%s", identifier)
            return [self._finding_from_payload(cached, repository, cached=True)]

        throttled = self._throttle_message()
        if throttled is not None:
            logger.warning("scorecard lookup skipped by local rate limit repo=%s", identifier)
            return [
                self._incomplete("OpenSSF Scorecard lookup skipped by local rate limit", throttled)
            ]

        self._store.note_request(min_interval_seconds=config.min_interval_seconds)
        url = (
            f"{config.base_url.rstrip('/')}/projects/"
            f"{quote(host, safe='')}/{quote(owner, safe='')}/{quote(name, safe='')}"
        )
        logger.info("scorecard lookup start repo=%s", identifier)
        try:
            if self._client is not None:
                response = self._client.get(url)
            else:
                with _build_client(config) as client:
                    response = client.get(url)
        except httpx.HTTPError as exc:
            logger.warning(
                "scorecard lookup failed repo=%s error=%s", identifier, type(exc).__name__
            )
            return [
                self._incomplete(
                    "OpenSSF Scorecard request failed",
                    f"Network error while contacting the Scorecard API ({type(exc).__name__}). "
                    "No result was obtained.",
                )
            ]
        return [self._handle_response(response, repository, identifier, cache_key)]

    # --------------------------------------------------------------- internals
    def _throttle_message(self) -> str | None:
        remaining = self._store.backoff_remaining()
        if remaining > 0:
            return (
                "The Scorecard API asked vet to wait after a rate-limit response. "
                f"Try again in about {remaining:.0f}s."
            )
        config = self._config
        wait = self._store.local_rate_limit_remaining(config.min_interval_seconds)
        if wait > 0:
            return (
                f"Local rate limit: keeping {config.min_interval_seconds:g}s between Scorecard "
                f"requests. Try again in about {wait:.0f}s."
            )
        return None

    def _handle_response(
        self,
        response: httpx.Response,
        repository: Any,
        identifier: str,
        cache_key: str,
    ) -> Finding:
        status = response.status_code
        if status == 200:
            try:
                body = response.json()
            except ValueError:
                return self._incomplete(
                    "OpenSSF Scorecard returned an unexpected response",
                    "HTTP 200 response did not contain readable JSON.",
                )
            if not isinstance(body, dict):
                return self._incomplete(
                    "OpenSSF Scorecard returned an unexpected response",
                    "HTTP 200 response was not a JSON object.",
                )
            raw_score = body.get("score")
            scorecard = body.get("scorecard")
            if raw_score is None and isinstance(scorecard, dict):
                raw_score = scorecard.get("score")
            if (
                isinstance(raw_score, bool)
                or not isinstance(raw_score, (int, float))
                or raw_score != raw_score
                or not 0.0 <= float(raw_score) <= 10.0
            ):
                return self._incomplete(
                    "OpenSSF Scorecard returned an incomplete report",
                    "HTTP 200 response did not include a numeric score between 0 and 10.",
                )
            repo_info = body.get("repo")
            repo_name = repo_info.get("name") if isinstance(repo_info, dict) else None
            if isinstance(repo_name, str) and repo_name.strip():
                normalized_repo = repo_name.strip().lower().removesuffix(".git")
                if normalized_repo != identifier.lower():
                    return self._incomplete(
                        "OpenSSF Scorecard returned a mismatched report",
                        f"HTTP 200 response was for {repo_name!r}, not the requested repository "
                        f"{identifier!r}.",
                    )
            checks: list[dict[str, Any]] = []
            raw_checks = scorecard.get("checks") if isinstance(scorecard, dict) else None
            if isinstance(raw_checks, list):
                for item in raw_checks:
                    if not isinstance(item, dict):
                        continue
                    check_name = item.get("name")
                    check_score = item.get("score")
                    if not isinstance(check_name, str) or not check_name.strip():
                        continue
                    if isinstance(check_score, bool) or not isinstance(
                        check_score, (int, float)
                    ):
                        continue
                    checks.append(
                        {
                            "name": check_name.strip(),
                            "score": float(check_score),
                            "reason": str(item.get("reason") or "")[:500],
                        }
                    )
            checks = checks[:_MAX_CHECKS]
            payload = {
                "found": True,
                "score": float(raw_score),
                "repo": str(repo_name or identifier),
                "date": str(body.get("date") or ""),
                "scorecard_version": str(
                    scorecard.get("version") if isinstance(scorecard, dict) else ""
                ),
                "commit": str(scorecard.get("commit") if isinstance(scorecard, dict) else ""),
                "checks": checks,
            }
            self._store.set_result(
                cache_key, payload, ttl_seconds=self._config.cache_ttl_seconds
            )
            logger.info(
                "scorecard lookup complete repo=%s score=%.1f cached=false",
                identifier,
                payload["score"],
            )
            return self._finding_from_payload(payload, repository, cached=False)

        if status in (429, 503):
            deadline, wait = self._store.record_retry_after(
                response.headers.get("retry-after", "")
            )
            detail = (
                f"Try again in about {wait}s."
                if wait is not None
                else "The API did not provide a usable Retry-After value."
            )
            logger.warning("scorecard lookup rate limited repo=%s http=%d", identifier, status)
            return self._incomplete(
                f"OpenSSF Scorecard rate limit (HTTP {status})",
                "The Scorecard API refused the request; no result was cached. " + detail,
            )

        if status == 404:
            logger.info("scorecard lookup complete repo=%s found=false", identifier)
            return self._incomplete(
                "OpenSSF Scorecard has no result for this repository",
                "The Scorecard API returned HTTP 404: no published score exists for this "
                "repository. This is incomplete, not clean.",
            )

        logger.warning("scorecard lookup failed repo=%s http=%d", identifier, status)
        return self._incomplete(
            f"OpenSSF Scorecard request failed (HTTP {status})",
            "The Scorecard API returned an error response; no result was cached.",
        )

    def _finding_from_payload(
        self, payload: dict[str, Any], repository: Any, *, cached: bool
    ) -> Finding:
        score = float(payload["score"])
        if score >= 7.0:
            severity = Severity.INFO
        elif score >= 4.0:
            severity = Severity.LOW
        else:
            severity = Severity.MEDIUM
        checks = payload.get("checks") or []
        check_summary = ", ".join(
            f"{item.get('name')}={item.get('score'):g}"
            for item in checks[:8]
            if isinstance(item, dict) and isinstance(item.get("score"), (int, float))
        )
        evidence = f"OpenSSF Scorecard score {score:.1f}/10 for {payload.get('repo') or repository.full_name}."
        if payload.get("date"):
            evidence += f" Evaluated {payload['date']}."
        if payload.get("scorecard_version"):
            evidence += f" Scorecard version {payload['scorecard_version']}."
        if check_summary:
            evidence += f" Checks: {check_summary}."
        evidence += " Cached result." if cached else ""
        return Finding(
            check="scorecard",
            severity=severity,
            status=CheckStatus.COMPLETE,
            title=f"OpenSSF Scorecard score: {score:.1f}/10",
            evidence=evidence,
            details={
                "applicable": True,
                "found": True,
                "score": score,
                "repo": payload.get("repo") or repository.full_name,
                "date": payload.get("date") or "",
                "scorecard_version": payload.get("scorecard_version") or "",
                "commit": payload.get("commit") or "",
                "checks": checks,
                "cached": cached,
            },
        )

    @staticmethod
    def _incomplete(title: str, evidence: str) -> Finding:
        return Finding(
            check="scorecard",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title=title,
            evidence=evidence,
            details={"applicable": True},
        )
