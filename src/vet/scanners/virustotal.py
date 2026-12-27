"""VirusTotal reputation lookup - hash only, never uploads the file.

Only ``GET /files/{sha256}`` is ever called. The file's bytes never leave
the machine. Every failure mode (missing key, throttle, network error, no
record) is reported as an INCOMPLETE finding so it cannot contribute to PASS.

Severity mapping:
  malicious >= 3 engines      CRITICAL -> REJECT
  malicious 1-2 engines       MEDIUM   -> REVIEW (weak signal, may be false positives)
  suspicious >= 1 engines     LOW      -> REVIEW
  no detections               INFO     -> neutral
  no record / any failure     LOW, INCOMPLETE -> REVIEW (incomplete)
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any

import httpx

from vet.core.config import VirusTotalConfig
from vet.core.models import Artifact, CheckStatus, Finding, Severity, utc_now
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin
from vet.scanners.provider_cache import ProviderCache, config_fingerprint

logger = logging.getLogger(__name__)

_DETECTION_PREVIEW = 10

_STAT_KEYS = (
    "malicious",
    "suspicious",
    "undetected",
    "harmless",
    "timeout",
    "confirmed-timeout",
    "failure",
    "type-unsupported",
)


def _build_client(config: VirusTotalConfig) -> httpx.Client:
    """Create the HTTP client used for VirusTotal requests."""
    return httpx.Client(
        timeout=config.timeout_seconds,
        follow_redirects=False,
        headers={"accept": "application/json"},
    )


def _to_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _valid_stats(raw: Any) -> bool:
    """A usable report must carry every counter as a plain integer."""
    if not isinstance(raw, dict):
        return False
    return all(
        key in raw and isinstance(raw[key], int) and not isinstance(raw[key], bool)
        for key in _STAT_KEYS
    )


def _normalize_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    """Reduce a VirusTotal file object to the fields vet stores and caches."""
    raw_stats = attributes.get("last_analysis_stats") or {}
    if not isinstance(raw_stats, dict):
        raw_stats = {}
    stats = {key: _to_int(raw_stats.get(key)) for key in _STAT_KEYS}

    detections: list[dict[str, str]] = []
    raw_results = attributes.get("last_analysis_results") or {}
    if isinstance(raw_results, dict):
        for engine_key, result in raw_results.items():
            if not isinstance(result, dict):
                continue
            category = str(result.get("category") or "")
            if category in ("malicious", "suspicious"):
                detections.append(
                    {
                        "engine": str(result.get("engine_name") or engine_key),
                        "category": category,
                        "result": str(result.get("result") or ""),
                    }
                )
    detections.sort(key=lambda item: (item["category"], item["engine"].casefold()))

    raw_names = attributes.get("names")
    names = [str(item) for item in raw_names[:10]] if isinstance(raw_names, list) else []
    reputation = attributes.get("reputation")
    last_analysis_date = attributes.get("last_analysis_date")
    return {
        "found": True,
        "stats": stats,
        "detections": detections,
        "names": names,
        "meaningful_name": str(attributes.get("meaningful_name") or ""),
        "reputation": reputation if isinstance(reputation, (int, float)) else None,
        "last_analysis_date": last_analysis_date
        if isinstance(last_analysis_date, (int, float))
        else None,
        "type_description": str(attributes.get("type_description") or ""),
    }


class VirusTotalPlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="virustotal",
        version="1.0.0",
        description="VirusTotal hash-only reputation lookup (never uploads files).",
        kind="reputation",
        default_enabled=True,
        external_lookup=True,
    )

    def __init__(
        self,
        config: VirusTotalConfig,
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
            provider="virustotal",
            cache_version=config.cache_version,
            config_digest=config_fingerprint(base_url=config.base_url),
            now_fn=now_fn,
        )

    # ------------------------------------------------------------------ public
    def run(self, artifact: Artifact) -> list[Finding]:
        config = self._config
        if not config.enabled:
            return [
                self._incomplete(
                    "VirusTotal lookup disabled",
                    "virustotal.enabled is false in the configuration; no reputation lookup was performed.",
                )
            ]
        api_key = (config.api_key or "").strip()
        if not api_key:
            return [
                self._incomplete(
                    "VirusTotal API key not configured",
                    "Set the VET_VIRUSTOTAL_API_KEY environment variable (or virustotal.api_key) "
                    "to enable hash lookups. vet only sends the SHA-256 hash and never uploads files.",
                )
            ]

        sha256 = artifact.sha256.lower()
        cached = self._store.get_result(sha256)
        if cached is not None:
            logger.info("virustotal lookup cache hit sha256=%s", sha256)
            return [self._finding_from_payload(cached, artifact, cached=True)]

        throttled = self._throttle_message()
        if throttled is not None:
            logger.warning(
                "virustotal lookup skipped by local rate limit sha256=%s", sha256
            )
            return [self._incomplete("VirusTotal lookup skipped by local rate limit", throttled)]

        self._store.note_request(min_interval_seconds=config.min_interval_seconds)
        logger.info("virustotal hash lookup start sha256=%s", sha256)

        headers = {"x-apikey": api_key, "accept": "application/json"}
        url = f"{config.base_url.rstrip('/')}/files/{sha256}"
        try:
            if self._client is not None:
                response = self._client.get(url, headers=headers)
            else:
                with _build_client(config) as client:
                    response = client.get(url, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning(
                "virustotal lookup failed sha256=%s error=%s", sha256, type(exc).__name__
            )
            return [
                self._incomplete(
                    "VirusTotal request failed",
                    f"Network error while contacting VirusTotal ({type(exc).__name__}). "
                    "No result was obtained.",
                )
            ]

        return [self._handle_response(response, artifact, sha256)]

    # --------------------------------------------------------------- internals
    def _throttle_message(self) -> str | None:
        remaining = self._store.backoff_remaining()
        if remaining > 0:
            return (
                "VirusTotal asked vet to wait after a rate-limit response. "
                f"Try again in about {remaining:.0f}s."
            )
        config = self._config
        wait = self._store.local_rate_limit_remaining(config.min_interval_seconds)
        if wait > 0:
            return (
                f"Local rate limit: keeping {config.min_interval_seconds:g}s between VirusTotal "
                f"requests. Try again in about {wait:.0f}s."
            )
        return None

    def _handle_response(
        self, response: httpx.Response, artifact: Artifact, sha256: str
    ) -> Finding:
        status = response.status_code
        config = self._config
        if status == 200:
            try:
                body = response.json()
            except ValueError:
                return self._incomplete(
                    "VirusTotal returned an unexpected response",
                    "HTTP 200 response did not contain readable JSON.",
                )
            data = body.get("data") if isinstance(body, dict) else None
            if not isinstance(data, dict):
                return self._incomplete(
                    "VirusTotal returned an unexpected response",
                    "HTTP 200 response did not contain a file report object.",
                )
            if str(data.get("id") or "").lower() != sha256 or data.get("type") != "file":
                return self._incomplete(
                    "VirusTotal returned a mismatched report",
                    "HTTP 200 response was not a file report for the requested SHA-256.",
                )
            attributes = data.get("attributes")
            if not isinstance(attributes, dict):
                return self._incomplete(
                    "VirusTotal returned an unexpected response",
                    "HTTP 200 response had an unexpected shape.",
                )
            if not _valid_stats(attributes.get("last_analysis_stats")):
                return self._incomplete(
                    "VirusTotal returned an incomplete report",
                    "HTTP 200 response did not include complete analysis statistics.",
                )
            payload = _normalize_attributes(attributes)
            self._store.set_result(sha256, payload, ttl_seconds=config.cache_ttl_seconds)
            logger.info("virustotal lookup complete sha256=%s found=true cached=false", sha256)
            return self._finding_from_payload(payload, artifact, cached=False)

        if status == 404:
            # An explicit "no record" answer is definitive and cached with the
            # shorter negative TTL; malformed/5xx/auth failures are never cached.
            self._store.set_result(
                sha256, {"found": False}, ttl_seconds=config.not_found_cache_ttl_seconds
            )
            logger.info("virustotal lookup complete sha256=%s found=false cached=false", sha256)
            return self._not_found_finding(artifact, cached=False)

        if status in (401, 403):
            return self._incomplete(
                f"VirusTotal rejected the API key (HTTP {status})",
                "Check that VET_VIRUSTOTAL_API_KEY holds a valid VirusTotal API key.",
            )

        if status == 429:
            retry_after = (response.headers.get("retry-after") or "").strip()
            deadline, wait = self._store.record_retry_after(retry_after)
            if deadline is not None and wait is not None:
                retry_note = f" VirusTotal asks to retry after {wait} seconds."
            elif retry_after:
                retry_note = f" VirusTotal asks to retry after {retry_after}."
            else:
                retry_note = " Retry later."
            logger.warning(
                "virustotal lookup rate limited sha256=%s retry_after=%s",
                sha256,
                retry_after or "none",
            )
            return self._incomplete(
                "VirusTotal rate limit exceeded (HTTP 429)",
                f"VirusTotal throttled the request.{retry_note} The result is incomplete.",
            )

        if 500 <= status < 600:
            return self._incomplete(
                f"VirusTotal server error (HTTP {status})",
                "VirusTotal is temporarily unavailable; the lookup is incomplete.",
            )

        return self._incomplete(
            f"VirusTotal returned HTTP {status}",
            "Unexpected response status; the lookup is incomplete.",
        )

    def _not_found_finding(self, artifact: Artifact, *, cached: bool) -> Finding:
        if cached:
            evidence = (
                "This is a cached VirusTotal 'no record' answer from an earlier lookup. It "
                "may be stale if the file was uploaded to VirusTotal afterwards. Run again "
                "with --refresh-lookups (GUI: Refresh cached lookups) to query VirusTotal "
                "again. vet only looks up hashes and never uploads files."
            )
        else:
            evidence = (
                "VirusTotal has no report for this SHA-256. The file may be new or has never "
                "been submitted. If it was uploaded recently, run again with "
                "--refresh-lookups (GUI: Refresh cached lookups) to bypass an earlier cached "
                "answer. vet only looks up hashes and never uploads files."
            )
        return Finding(
            check=self.metadata.name,
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="No VirusTotal record for this hash" + (" (cached)" if cached else ""),
            evidence=evidence,
            details={
                "found": False,
                "cached": cached,
                "permalink": f"https://www.virustotal.com/gui/file/{artifact.sha256}",
            },
        )

    def _finding_from_payload(
        self, payload: dict[str, Any], artifact: Artifact, *, cached: bool
    ) -> Finding:
        if not payload.get("found"):
            return self._not_found_finding(artifact, cached=cached)

        stats = {key: _to_int((payload.get("stats") or {}).get(key)) for key in _STAT_KEYS}
        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        total = sum(stats.values())
        detections = payload.get("detections") or []
        cached_note = " (cached result)" if cached else ""

        detection_text = "; ".join(
            f"{item.get('engine', '?')}: {item.get('result') or item.get('category') or 'detected'}"
            for item in detections[:_DETECTION_PREVIEW]
            if isinstance(item, dict)
        )
        if len(detections) > _DETECTION_PREVIEW:
            detection_text += f"; ... and {len(detections) - _DETECTION_PREVIEW} more"

        details: dict[str, Any] = {
            "found": True,
            "cached": cached,
            "stats": stats,
            "total_engines": total,
            "detections": detections,
            "names": payload.get("names") or [],
            "meaningful_name": payload.get("meaningful_name") or "",
            "reputation": payload.get("reputation"),
            "last_analysis_date": payload.get("last_analysis_date"),
            "type_description": payload.get("type_description") or "",
            "permalink": f"https://www.virustotal.com/gui/file/{artifact.sha256}",
        }

        if malicious >= 3:
            return Finding(
                check=self.metadata.name,
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title=(
                    f"VirusTotal: {malicious} of {total} engines flag this file as malicious"
                    f"{cached_note}"
                ),
                evidence=f"Detections: {detection_text}",
                details=details,
            )
        if malicious >= 1:
            return Finding(
                check=self.metadata.name,
                severity=Severity.MEDIUM,
                status=CheckStatus.COMPLETE,
                title=(
                    f"VirusTotal: {malicious} of {total} engines flag this file as malicious "
                    f"(weak signal){cached_note}"
                ),
                evidence=(
                    f"Detections: {detection_text}. A small number of detections can be false "
                    "positives; treat this as a reason to review, not proof of malware."
                ),
                details=details,
            )
        if suspicious >= 1:
            return Finding(
                check=self.metadata.name,
                severity=Severity.LOW,
                status=CheckStatus.COMPLETE,
                title=(
                    f"VirusTotal: no malicious detections, {suspicious} of {total} engines report "
                    f"suspicious{cached_note}"
                ),
                evidence=f"Suspicious: {detection_text}",
                details=details,
            )
        return Finding(
            check=self.metadata.name,
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title=f"VirusTotal: no detections{cached_note}",
            evidence=(
                f"0 of {total} engines flagged this file (harmless: {stats['harmless']}, "
                f"undetected: {stats['undetected']}, type-unsupported: {stats['type-unsupported']})."
            ),
            details=details,
        )

    def _incomplete(self, title: str, evidence: str) -> Finding:
        return Finding(
            check=self.metadata.name,
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title=title,
            evidence=evidence,
            details={},
        )
