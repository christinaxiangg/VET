"""VirusTotal reputation lookup - hash-only by default, opt-in upload on request.

By default only ``GET /files/{sha256}`` is ever called and the file's bytes
never leave the machine. When the caller explicitly opts in (the per-scan
``--upload-to-virustotal`` flag or the GUI checkbox), a *confirmed* 404
(``NotFoundError`` naming the exact SHA-256) causes vet to upload the local
file, poll the analysis until it completes and fetch the resulting report.
Uploaded files are added to VirusTotal's dataset. Confidential artifacts are
never looked up or uploaded. Every failure mode (missing key, throttle,
network error, no record, failed upload, cancelled/timed-out analysis) is
reported as an INCOMPLETE finding so it cannot contribute to PASS, and failed
uploads/analyses are never cached.

Severity mapping:
  malicious >= 3 engines      CRITICAL -> REJECT
  malicious 1-2 engines       MEDIUM   -> REVIEW (weak signal, may be false positives)
  suspicious >= 1 engines     LOW      -> REVIEW
  no detections               INFO     -> neutral
  no record / any failure     LOW, INCOMPLETE -> REVIEW (incomplete)
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from vet.core.config import VirusTotalConfig
from vet.core.models import Artifact, CheckStatus, Finding, Severity, to_iso, utc_now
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

# VirusTotal accepts direct POST /files uploads up to 32 MB and larger files
# (up to 650 MB) through a one-time upload URL returned by /files/upload_url.
_DIRECT_UPLOAD_MAX_BYTES = 32 * 1024 * 1024
_HASH_CHUNK_SIZE = 1024 * 1024
_MAX_ANALYSIS_ID_LENGTH = 512
_WAIT_SLICE_SECONDS = 1.0

# Optional provenance fields stored in the cache payload and shown in details.
_UPLOAD_PROVENANCE_KEYS = (
    "analysis_id",
    "uploaded_at",
    "upload_endpoint",
    "analysis_attempts",
    "queried_sha256",
    "lookup_http_status",
    "lookup_error_code",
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


def _confirmed_not_found_code(response: httpx.Response, sha256: str) -> str | None:
    """Return the provider error code only for a confirmed missing-file answer.

    A bare HTTP 404 is not enough: proxies, wrong paths or malformed responses
    can also return 404. The body must be VirusTotal's JSON ``NotFoundError``
    whose message names the exact SHA-256 that was queried.
    """
    try:
        body = response.json()
    except ValueError:
        return None
    if not isinstance(body, dict):
        return None
    error = body.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    message = error.get("message")
    if (
        code != "NotFoundError"
        or not isinstance(message, str)
        or sha256.casefold() not in message.casefold()
    ):
        return None
    return code


def _safe_upload_url(upload_url: str, base_url: str) -> bool:
    """Only accept an HTTPS upload URL on the configured VirusTotal host.

    The API key and the file bytes must never be sent to an arbitrary host; a
    downgraded or cross-host upload URL is rejected and nothing is uploaded.
    """
    try:
        candidate = httpx.URL(upload_url)
        base = httpx.URL(base_url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return False
    if candidate.scheme != "https" or base.scheme != "https":
        return False
    if not candidate.host or not base.host:
        return False
    if candidate.userinfo or base.userinfo:
        return False
    if candidate.host.lower() != base.host.lower():
        return False
    candidate_port = candidate.port or 443
    base_port = base.port or 443
    return candidate_port == base_port


def _valid_analysis_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= _MAX_ANALYSIS_ID_LENGTH
        and not any(char.isspace() for char in value)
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
        version="1.1.0",
        description=(
            "VirusTotal reputation lookup (hash-only by default; explicit opt-in upload "
            "when requested)."
        ),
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
        upload: bool = False,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        super().__init__(cache)
        self._config = config
        self._client = http_client
        self._now = now_fn
        self._upload = bool(upload)
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._cancel_event: threading.Event | None = None
        self._store = ProviderCache(
            cache,
            provider="virustotal",
            cache_version=config.cache_version,
            config_digest=config_fingerprint(base_url=config.base_url),
            now_fn=now_fn,
        )

    # ------------------------------------------------------------------ public
    def bind_cancel_event(self, cancel_event: threading.Event | None) -> None:
        """Remember the scan's cancellation event so upload polling can stop."""
        self._cancel_event = cancel_event

    def run(self, artifact: Artifact) -> list[Finding]:
        config = self._config
        if not config.enabled:
            return [
                self._incomplete(
                    "VirusTotal lookup disabled",
                    "virustotal.enabled is false in the configuration; no reputation lookup was performed.",
                )
            ]
        # Defense in depth: the pipeline skips external_lookup plugins for
        # confidential artifacts before calling run(), and the plugin refuses
        # them itself so a direct caller can never upload or query them.
        if artifact.confidential:
            logger.info(
                "virustotal lookup skipped sha256=%s reason=confidential",
                artifact.sha256.lower(),
            )
            return [
                self._incomplete(
                    "External lookup skipped: virustotal",
                    "The artifact is marked confidential, so every external lookup plugin "
                    "was skipped. No file bytes, hashes or metadata were sent to an "
                    "external service.",
                    details={
                        "confidential": True,
                        "skipped": True,
                        "external_lookup": True,
                    },
                )
            ]
        api_key = (config.api_key or "").strip()
        if not api_key:
            return [
                self._incomplete(
                    "VirusTotal API key not configured",
                    "Set the VET_VIRUSTOTAL_API_KEY environment variable (or virustotal.api_key) "
                    "to enable VirusTotal checks. By default vet only sends the SHA-256 hash. "
                    "Uploading a missing file to VirusTotal is opt-in with "
                    "--upload-to-virustotal (GUI: Upload missing files to VirusTotal).",
                )
            ]

        sha256 = artifact.sha256.lower()
        cached = self._store.get_result(sha256)
        if cached is not None and (cached.get("found") or not self._upload):
            logger.info("virustotal lookup cache hit sha256=%s", sha256)
            return [self._finding_from_payload(cached, artifact, cached=True)]
        if cached is not None:
            # The user explicitly asked vet to upload this file when VirusTotal
            # has no record, so a cached "no record" answer is not enough.
            logger.info(
                "virustotal cached no-record ignored for opt-in upload sha256=%s", sha256
            )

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
            response = self._request("GET", url, headers=headers)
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

        return [self._handle_response(response, artifact, sha256, api_key)]

    # --------------------------------------------------------------- internals
    def _request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Send one HTTP request with the injected client or a fresh client."""
        if self._client is not None:
            return self._client.request(method, url, **kwargs)
        with _build_client(self._config) as client:
            return client.request(method, url, **kwargs)

    def _is_cancelled(self) -> bool:
        return self._cancel_event is not None and self._cancel_event.is_set()

    def _wait(self, seconds: float) -> bool:
        """Wait up to ``seconds``; return False if the scan was cancelled."""
        remaining = max(0.0, seconds)
        while True:
            if self._is_cancelled():
                return False
            if remaining <= 0:
                return True
            chunk = min(remaining, _WAIT_SLICE_SECONDS)
            self._sleep(chunk)
            remaining -= chunk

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

    def _parse_file_report(
        self, response: httpx.Response, sha256: str
    ) -> tuple[dict[str, Any] | None, tuple[str, str] | None]:
        """Validate a 200 ``GET /files/{sha256}`` body and normalize it."""
        try:
            body = response.json()
        except ValueError:
            return None, (
                "VirusTotal returned an unexpected response",
                "HTTP 200 response did not contain readable JSON.",
            )
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            return None, (
                "VirusTotal returned an unexpected response",
                "HTTP 200 response did not contain a file report object.",
            )
        if str(data.get("id") or "").lower() != sha256 or data.get("type") != "file":
            return None, (
                "VirusTotal returned a mismatched report",
                "HTTP 200 response was not a file report for the requested SHA-256.",
            )
        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return None, (
                "VirusTotal returned an unexpected response",
                "HTTP 200 response had an unexpected shape.",
            )
        if not _valid_stats(attributes.get("last_analysis_stats")):
            return None, (
                "VirusTotal returned an incomplete report",
                "HTTP 200 response did not include complete analysis statistics.",
            )
        return _normalize_attributes(attributes), None

    def _handle_response(
        self, response: httpx.Response, artifact: Artifact, sha256: str, api_key: str
    ) -> Finding:
        status = response.status_code
        config = self._config
        if status == 200:
            payload, error = self._parse_file_report(response, sha256)
            if error is not None or payload is None:
                title, evidence = error or (
                    "VirusTotal returned an unexpected response",
                    "HTTP 200 response could not be validated.",
                )
                return self._incomplete(title, evidence)
            self._store.set_result(sha256, payload, ttl_seconds=config.cache_ttl_seconds)
            logger.info("virustotal lookup complete sha256=%s found=true cached=false", sha256)
            return self._finding_from_payload(payload, artifact, cached=False)

        if status == 404:
            error_code = _confirmed_not_found_code(response, sha256)
            if error_code is None:
                logger.warning(
                    "virustotal lookup unexpected 404 sha256=%s (not a confirmed NotFoundError)",
                    sha256,
                )
                return self._incomplete(
                    "VirusTotal returned an unexpected 404 response",
                    "HTTP 404 did not contain VirusTotal's NotFoundError confirmation "
                    "for this exact SHA-256. The lookup is incomplete and nothing was cached.",
                    details={"http_status": status, "cached": False},
                )
            if self._upload:
                logger.info(
                    "virustotal confirmed no record; opt-in upload requested sha256=%s",
                    sha256,
                )
                return self._upload_and_analyze(
                    artifact, sha256, api_key, error_code=error_code
                )
            # A confirmed "no record" answer is definitive and cached with the
            # shorter negative TTL; malformed/5xx/auth failures are never cached.
            payload = {
                "found": False,
                "http_status": status,
                "provider_error_code": error_code,
                "queried_sha256": sha256,
                "queried_at": to_iso(self._now()),
            }
            self._store.set_result(
                sha256, payload, ttl_seconds=config.not_found_cache_ttl_seconds
            )
            logger.info(
                "virustotal lookup complete sha256=%s found=false cached=false "
                "http_status=%s error_code=%s",
                sha256,
                status,
                error_code,
            )
            return self._not_found_finding(artifact, cached=False, payload=payload)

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

    # ------------------------------------------------------ opt-in upload flow
    def _upload_and_analyze(
        self,
        artifact: Artifact,
        sha256: str,
        api_key: str,
        *,
        error_code: str,
    ) -> Finding:
        """Upload a local file after a confirmed 404, then poll its analysis."""
        config = self._config
        base_details: dict[str, Any] = {
            "uploaded_by_vet": False,
            "cached": False,
            "queried_sha256": sha256,
            "lookup_http_status": 404,
            "lookup_error_code": error_code,
        }
        if artifact.confidential:
            return self._incomplete(
                "VirusTotal upload refused: artifact is confidential",
                "The artifact is marked confidential, so it was not uploaded to VirusTotal.",
                details={**base_details, "confidential": True},
            )
        if self._is_cancelled():
            return self._incomplete(
                "VirusTotal upload cancelled",
                "The scan was cancelled before the file was uploaded. Nothing was uploaded "
                "and the result is incomplete.",
                details={**base_details, "cancelled": True},
            )
        try:
            # Entered into contextlib.closing immediately below; kept outside
            # the with-body so open failures are reported separately from
            # verification/upload failures.
            file_handle = Path(artifact.path).open("rb")  # noqa: SIM115
        except OSError as exc:
            logger.warning(
                "virustotal upload skipped sha256=%s reason=file_unreadable error=%s",
                sha256,
                type(exc).__name__,
            )
            return self._incomplete(
                "VirusTotal upload skipped: file could not be read",
                f"The local file could not be opened for upload ({type(exc).__name__}). "
                "Nothing was uploaded and the result is incomplete.",
                details=base_details,
            )
        with contextlib.closing(file_handle) as handle:
            verified = self._verify_upload_source(handle, sha256, base_details)
            if isinstance(verified, Finding):
                return verified
            size = verified
            if size == 0:
                return self._incomplete(
                    "VirusTotal upload skipped: file is empty",
                    "VirusTotal cannot analyse an empty file. Nothing was uploaded and the "
                    "result is incomplete.",
                    details={**base_details, "size_bytes": 0},
                )
            if size > config.upload_max_file_bytes:
                logger.warning(
                    "virustotal upload skipped sha256=%s reason=too_large size=%d max=%d",
                    sha256,
                    size,
                    config.upload_max_file_bytes,
                )
                return self._incomplete(
                    "VirusTotal upload skipped: file is too large",
                    f"The file is {size} bytes, larger than the configured VirusTotal upload "
                    f"limit of {config.upload_max_file_size_mb} MB. Nothing was uploaded and "
                    "the result is incomplete.",
                    details={
                        **base_details,
                        "size_bytes": size,
                        "max_upload_bytes": config.upload_max_file_bytes,
                    },
                )
            logger.info("virustotal upload start sha256=%s size_bytes=%d", sha256, size)
            return self._perform_upload(
                handle,
                artifact,
                sha256,
                api_key,
                size=size,
                base_details=base_details,
            )

    def _verify_upload_source(
        self, handle: Any, sha256: str, base_details: dict[str, Any]
    ) -> int | Finding:
        """Re-hash the exact file handle that will be uploaded; return its size."""
        digest = hashlib.sha256()
        size = 0
        try:
            while True:
                chunk = handle.read(_HASH_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
        except OSError as exc:
            return self._incomplete(
                "VirusTotal upload skipped: file could not be read",
                f"The local file could not be read before upload ({type(exc).__name__}). "
                "Nothing was uploaded and the result is incomplete.",
                details=base_details,
            )
        observed = digest.hexdigest()
        if not hmac.compare_digest(observed, sha256):
            logger.warning(
                "virustotal upload refused sha256=%s reason=local_hash_mismatch", sha256
            )
            return self._incomplete(
                "VirusTotal upload cancelled: the local file changed",
                "The local file's SHA-256 no longer matches the scanned artifact, so nothing "
                "was uploaded to VirusTotal. The result is incomplete and was not cached.",
                details={
                    **base_details,
                    "reason": "local_hash_mismatch",
                    "expected_sha256": sha256,
                    "observed_sha256": observed,
                },
            )
        handle.seek(0)
        return size

    def _perform_upload(
        self,
        handle: Any,
        artifact: Artifact,
        sha256: str,
        api_key: str,
        *,
        size: int,
        base_details: dict[str, Any],
    ) -> Finding:
        config = self._config
        base = config.base_url.rstrip("/")
        headers = {"x-apikey": api_key, "accept": "application/json"}
        if size <= _DIRECT_UPLOAD_MAX_BYTES:
            upload_url = f"{base}/files"
            endpoint = "files"
        else:
            endpoint = "files/upload_url"
            try:
                url_response = self._request(
                    "GET", f"{base}/files/upload_url", headers=headers
                )
            except httpx.HTTPError as exc:
                logger.warning(
                    "virustotal upload URL request failed sha256=%s error=%s",
                    sha256,
                    type(exc).__name__,
                )
                return self._incomplete(
                    "VirusTotal upload failed",
                    "Network error while requesting a VirusTotal upload URL "
                    f"({type(exc).__name__}). Nothing was uploaded and the result is incomplete.",
                    details={**base_details, "upload_endpoint": endpoint},
                )
            if url_response.status_code != 200:
                return self._upload_http_failure(
                    url_response,
                    sha256,
                    stage="requesting an upload URL",
                    base_details={**base_details, "upload_endpoint": endpoint},
                )
            try:
                url_body = url_response.json()
            except ValueError:
                url_body = None
            upload_url = url_body.get("data") if isinstance(url_body, dict) else None
            if not isinstance(upload_url, str) or not _safe_upload_url(upload_url, base):
                logger.warning(
                    "virustotal upload URL rejected sha256=%s reason=untrusted_or_malformed",
                    sha256,
                )
                return self._incomplete(
                    "VirusTotal returned an unexpected upload URL",
                    "VirusTotal did not return a valid HTTPS upload URL on the configured "
                    "VirusTotal host. Nothing was uploaded and the result is incomplete.",
                    details={**base_details, "upload_endpoint": endpoint},
                )
        try:
            upload_response = self._request(
                "POST",
                upload_url,
                headers=headers,
                files={
                    "file": (
                        artifact.name or "artifact",
                        handle,
                        "application/octet-stream",
                    )
                },
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "virustotal upload failed sha256=%s error=%s",
                sha256,
                type(exc).__name__,
            )
            return self._incomplete(
                "VirusTotal upload failed",
                f"Network error while uploading the file to VirusTotal ({type(exc).__name__}). "
                "Nothing was cached and the result is incomplete.",
                details={**base_details, "upload_endpoint": endpoint},
            )
        if upload_response.status_code not in (200, 201):
            return self._upload_http_failure(
                upload_response,
                sha256,
                stage="uploading the file",
                base_details={**base_details, "upload_endpoint": endpoint},
            )
        try:
            body = upload_response.json()
        except ValueError:
            body = None
        data = body.get("data") if isinstance(body, dict) else None
        analysis_id = data.get("id") if isinstance(data, dict) else None
        if (
            not isinstance(data, dict)
            or data.get("type") != "analysis"
            or not _valid_analysis_id(analysis_id)
        ):
            return self._incomplete(
                "VirusTotal returned an unexpected upload response",
                "The upload response did not contain a valid VirusTotal analysis ID. The "
                "result is incomplete and was not cached.",
                details={
                    **base_details,
                    "upload_endpoint": endpoint,
                    "upload_http_status": upload_response.status_code,
                },
            )
        uploaded_at = to_iso(self._now())
        upload_details: dict[str, Any] = {
            "uploaded_by_vet": True,
            "analysis_id": analysis_id,
            "uploaded_at": uploaded_at,
            "upload_endpoint": endpoint,
            "queried_sha256": sha256,
            "lookup_http_status": base_details.get("lookup_http_status", 404),
            "lookup_error_code": base_details.get("lookup_error_code"),
        }
        logger.info(
            "virustotal upload accepted sha256=%s analysis_id=%s endpoint=%s",
            sha256,
            analysis_id,
            endpoint,
        )
        return self._poll_analysis(artifact, sha256, api_key, analysis_id, upload_details)

    def _upload_http_failure(
        self,
        response: httpx.Response,
        sha256: str,
        *,
        stage: str,
        base_details: dict[str, Any],
    ) -> Finding:
        status = response.status_code
        details = {**base_details, "upload_http_status": status}
        if status in (401, 403):
            return self._incomplete(
                f"VirusTotal rejected the API key (HTTP {status})",
                f"VirusTotal rejected the API key while {stage}. Check that "
                "VET_VIRUSTOTAL_API_KEY holds a valid VirusTotal API key. The result "
                "is incomplete and was not cached.",
                details=details,
            )
        if status == 429:
            retry_after = (response.headers.get("retry-after") or "").strip()
            _deadline, wait = self._store.record_retry_after(retry_after)
            if wait is not None:
                retry_note = f" VirusTotal asks to retry after {wait} seconds."
            elif retry_after:
                retry_note = f" VirusTotal asks to retry after {retry_after}."
            else:
                retry_note = " Retry later."
            logger.warning(
                "virustotal upload rate limited sha256=%s stage=%s retry_after=%s",
                sha256,
                stage,
                retry_after or "none",
            )
            return self._incomplete(
                "VirusTotal rate limit exceeded (HTTP 429)",
                f"VirusTotal throttled the request while {stage}.{retry_note} "
                "The result is incomplete and was not cached.",
                details=details,
            )
        if 500 <= status < 600:
            return self._incomplete(
                f"VirusTotal server error (HTTP {status})",
                f"VirusTotal is temporarily unavailable (error while {stage}); the result is "
                "incomplete and was not cached.",
                details=details,
            )
        return self._incomplete(
            f"VirusTotal returned HTTP {status}",
            f"Unexpected response status while {stage}; the result is incomplete and was not "
            "cached.",
            details=details,
        )

    def _poll_analysis(
        self,
        artifact: Artifact,
        sha256: str,
        api_key: str,
        analysis_id: str,
        upload_details: dict[str, Any],
    ) -> Finding:
        config = self._config
        headers = {"x-apikey": api_key, "accept": "application/json"}
        url = f"{config.base_url.rstrip('/')}/analyses/{quote(analysis_id, safe='')}"
        deadline = self._monotonic() + max(0.0, config.upload_poll_timeout_seconds)
        attempts = 0
        analysis_status = "unknown"
        while True:
            if self._is_cancelled():
                return self._upload_cancelled(
                    sha256, analysis_id, upload_details, analysis_status, attempts
                )
            attempts += 1
            try:
                response = self._request("GET", url, headers=headers)
            except httpx.HTTPError as exc:
                logger.warning(
                    "virustotal analysis poll failed sha256=%s analysis_id=%s error=%s",
                    sha256,
                    analysis_id,
                    type(exc).__name__,
                )
                return self._incomplete(
                    "VirusTotal analysis request failed",
                    "Network error while checking the VirusTotal analysis "
                    f"({type(exc).__name__}). The file was uploaded but the result is "
                    "incomplete and was not cached.",
                    details={
                        **upload_details,
                        "analysis_status": analysis_status,
                        "poll_attempts": attempts,
                    },
                )
            status = response.status_code
            details = {
                **upload_details,
                "analysis_status": analysis_status,
                "poll_attempts": attempts,
                "poll_http_status": status,
            }
            if status != 200:
                if status == 429:
                    retry_after = (response.headers.get("retry-after") or "").strip()
                    _deadline, wait = self._store.record_retry_after(retry_after)
                    if wait is not None:
                        retry_note = f" VirusTotal asks to retry after {wait} seconds."
                    elif retry_after:
                        retry_note = f" VirusTotal asks to retry after {retry_after}."
                    else:
                        retry_note = " Retry later."
                    logger.warning(
                        "virustotal analysis poll rate limited sha256=%s analysis_id=%s "
                        "retry_after=%s",
                        sha256,
                        analysis_id,
                        retry_after or "none",
                    )
                    return self._incomplete(
                        "VirusTotal rate limit exceeded (HTTP 429)",
                        "The file was uploaded but VirusTotal throttled the analysis poll."
                        f"{retry_note} The result is incomplete and was not cached.",
                        details=details,
                    )
                if status in (401, 403):
                    return self._incomplete(
                        f"VirusTotal rejected the API key (HTTP {status})",
                        "The file was uploaded but VirusTotal rejected the API key while "
                        "checking the analysis. The result is incomplete and was not cached.",
                        details=details,
                    )
                if 500 <= status < 600:
                    return self._incomplete(
                        f"VirusTotal server error (HTTP {status})",
                        "The file was uploaded but VirusTotal is temporarily unavailable while "
                        "checking the analysis; the result is incomplete and was not cached.",
                        details=details,
                    )
                return self._incomplete(
                    f"VirusTotal returned HTTP {status}",
                    "The file was uploaded but VirusTotal returned an unexpected status while "
                    "checking the analysis; the result is incomplete and was not cached.",
                    details=details,
                )
            try:
                body = response.json()
            except ValueError:
                body = None
            data = body.get("data") if isinstance(body, dict) else None
            attributes = data.get("attributes") if isinstance(data, dict) else None
            if (
                not isinstance(data, dict)
                or data.get("type") != "analysis"
                or str(data.get("id") or "") != analysis_id
                or not isinstance(attributes, dict)
            ):
                return self._incomplete(
                    "VirusTotal returned an unexpected analysis response",
                    "The VirusTotal analysis response had an unexpected shape. The file was "
                    "uploaded but the result is incomplete and was not cached.",
                    details={
                        **upload_details,
                        "analysis_status": analysis_status,
                        "poll_attempts": attempts,
                        "poll_http_status": status,
                    },
                )
            raw_status = attributes.get("status")
            analysis_status = str(raw_status) if isinstance(raw_status, str) else "unknown"
            if raw_status == "completed":
                if not _valid_stats(attributes.get("stats")) or not isinstance(
                    attributes.get("results"), dict
                ):
                    return self._incomplete(
                        "VirusTotal returned an incomplete analysis report",
                        "The VirusTotal analysis reported completion without complete "
                        "statistics or results. The result is incomplete and was not cached.",
                        details={
                            **upload_details,
                            "analysis_status": analysis_status,
                            "poll_attempts": attempts,
                        },
                    )
                logger.info(
                    "virustotal analysis complete sha256=%s analysis_id=%s attempts=%d",
                    sha256,
                    analysis_id,
                    attempts,
                )
                return self._fetch_report_after_analysis(
                    artifact,
                    sha256,
                    api_key,
                    {**upload_details, "analysis_attempts": attempts},
                )
            if raw_status not in ("queued", "in-progress"):
                return self._incomplete(
                    "VirusTotal returned an unexpected analysis status",
                    f"The VirusTotal analysis reported status {analysis_status!r}. The file was "
                    "uploaded but the result is incomplete and was not cached.",
                    details={
                        **upload_details,
                        "analysis_status": analysis_status,
                        "poll_attempts": attempts,
                    },
                )
            now = self._monotonic()
            if now >= deadline:
                return self._incomplete(
                    "VirusTotal analysis did not complete in time",
                    f"The file was uploaded to VirusTotal (analysis {analysis_id}) but the "
                    f"analysis was still {analysis_status} after "
                    f"{config.upload_poll_timeout_seconds:g}s. The result is incomplete and was "
                    "not cached; run the scan again later to fetch the finished report.",
                    details={
                        **upload_details,
                        "analysis_status": analysis_status,
                        "poll_attempts": attempts,
                    },
                )
            wait = min(
                max(0.0, config.upload_poll_interval_seconds),
                max(0.0, deadline - now),
            )
            if not self._wait(wait):
                return self._upload_cancelled(
                    sha256, analysis_id, upload_details, analysis_status, attempts
                )

    def _upload_cancelled(
        self,
        sha256: str,
        analysis_id: str,
        upload_details: dict[str, Any],
        analysis_status: str,
        attempts: int,
    ) -> Finding:
        logger.info(
            "virustotal analysis polling cancelled sha256=%s analysis_id=%s",
            sha256,
            analysis_id,
        )
        return self._incomplete(
            "VirusTotal upload analysis cancelled",
            f"The file was uploaded to VirusTotal (analysis {analysis_id}), but the scan was "
            "cancelled before the analysis finished. The result is incomplete and was not "
            "cached.",
            details={
                **upload_details,
                "analysis_status": analysis_status,
                "poll_attempts": attempts,
                "cancelled": True,
            },
        )

    def _fetch_report_after_analysis(
        self,
        artifact: Artifact,
        sha256: str,
        api_key: str,
        upload_details: dict[str, Any],
    ) -> Finding:
        config = self._config
        headers = {"x-apikey": api_key, "accept": "application/json"}
        url = f"{config.base_url.rstrip('/')}/files/{sha256}"
        try:
            response = self._request("GET", url, headers=headers)
        except httpx.HTTPError as exc:
            logger.warning(
                "virustotal report fetch after upload failed sha256=%s error=%s",
                sha256,
                type(exc).__name__,
            )
            return self._incomplete(
                "VirusTotal report request failed after upload",
                "The file was uploaded and analysed, but a network error occurred while "
                f"fetching the final report ({type(exc).__name__}). The result is incomplete "
                "and was not cached.",
                details={**upload_details, "report_http_status": None},
            )
        status = response.status_code
        details = {**upload_details, "report_http_status": status}
        if status != 200:
            if status == 429:
                retry_after = (response.headers.get("retry-after") or "").strip()
                _deadline, wait = self._store.record_retry_after(retry_after)
                if wait is not None:
                    retry_note = f" VirusTotal asks to retry after {wait} seconds."
                elif retry_after:
                    retry_note = f" VirusTotal asks to retry after {retry_after}."
                else:
                    retry_note = " Retry later."
                return self._incomplete(
                    "VirusTotal rate limit exceeded (HTTP 429)",
                    "The file was uploaded and analysed, but VirusTotal throttled the report "
                    f"request.{retry_note} The result is incomplete and was not cached.",
                    details=details,
                )
            if status in (401, 403):
                return self._incomplete(
                    f"VirusTotal rejected the API key (HTTP {status})",
                    "The file was uploaded and analysed, but VirusTotal rejected the API key "
                    "while fetching the final report. The result is incomplete and was not "
                    "cached.",
                    details=details,
                )
            if 500 <= status < 600:
                return self._incomplete(
                    f"VirusTotal server error (HTTP {status})",
                    "The file was uploaded and analysed, but VirusTotal is temporarily "
                    "unavailable while fetching the final report; the result is incomplete and "
                    "was not cached.",
                    details=details,
                )
            return self._incomplete(
                f"VirusTotal returned HTTP {status}",
                "The file was uploaded and analysed, but VirusTotal returned an unexpected "
                "status while fetching the final report; the result is incomplete and was not "
                "cached.",
                details=details,
            )
        payload, error = self._parse_file_report(response, sha256)
        if error is not None or payload is None:
            return self._incomplete(
                "VirusTotal returned an invalid final report after upload",
                "The file was uploaded and the analysis completed, but the final file report "
                "could not be validated. The result is incomplete and was not cached.",
                details=details,
            )
        payload = {**payload, **upload_details}
        self._store.set_result(sha256, payload, ttl_seconds=config.cache_ttl_seconds)
        logger.info(
            "virustotal upload analysis complete sha256=%s analysis_id=%s cached=false",
            sha256,
            upload_details.get("analysis_id"),
        )
        return self._finding_from_payload(payload, artifact, cached=False)

    # -------------------------------------------------------------- findings
    def _not_found_finding(
        self, artifact: Artifact, *, cached: bool, payload: dict[str, Any] | None = None
    ) -> Finding:
        payload = payload or {}
        queried_at = payload.get("queried_at")
        queried_sha256 = str(payload.get("queried_sha256") or artifact.sha256)
        error_code = payload.get("provider_error_code")
        query_label = "HTTP 404"
        if error_code:
            query_label += f" {error_code}"
        if queried_at:
            query_label += f" at {queried_at}"
        if cached:
            evidence = (
                f"This is a cached VirusTotal {query_label} 'no record' answer for "
                f"SHA-256 {queried_sha256}. It may be stale if the file was uploaded to "
                "VirusTotal afterwards. Run again with --refresh-lookups (GUI: Refresh "
                "cached lookups) to query VirusTotal again, or with --upload-to-virustotal "
                "(GUI: Upload missing files to VirusTotal) to let vet upload this file. For "
                "this scan vet only looked up the hash and did not upload the file."
            )
        else:
            evidence = (
                f"VirusTotal returned {query_label} for SHA-256 {queried_sha256} on a fresh "
                "lookup (not from cache). Check that the file uploaded to VirusTotal has the "
                "same SHA-256; if it was uploaded just now, VirusTotal may still be analysing "
                "it. Run again with --refresh-lookups (GUI: Refresh cached lookups) after it "
                "completes, or re-run with --upload-to-virustotal (GUI: Upload missing files "
                "to VirusTotal) to let vet upload this file. For this scan vet only looked up "
                "the hash and did not upload the file."
            )
        details: dict[str, Any] = {
            "found": False,
            "cached": cached,
            "queried_sha256": queried_sha256,
            "permalink": f"https://www.virustotal.com/gui/file/{artifact.sha256}",
        }
        if payload.get("http_status") is not None:
            details["http_status"] = payload.get("http_status")
        if error_code:
            details["provider_error_code"] = error_code
        if queried_at:
            details["queried_at"] = queried_at
        return Finding(
            check=self.metadata.name,
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="No VirusTotal record for this hash" + (" (cached)" if cached else ""),
            evidence=evidence,
            details=details,
        )

    def _finding_from_payload(
        self, payload: dict[str, Any], artifact: Artifact, *, cached: bool
    ) -> Finding:
        if not payload.get("found"):
            return self._not_found_finding(artifact, cached=cached, payload=payload)

        stats = {key: _to_int((payload.get("stats") or {}).get(key)) for key in _STAT_KEYS}
        malicious = stats["malicious"]
        suspicious = stats["suspicious"]
        total = sum(stats.values())
        detections = payload.get("detections") or []
        cached_note = " (cached result)" if cached else ""

        uploaded_by_vet = bool(payload.get("uploaded_by_vet"))
        analysis_id = payload.get("analysis_id")
        upload_sentence = ""
        if uploaded_by_vet:
            if cached:
                upload_sentence = (
                    "This cached report came from a VirusTotal upload that vet performed at "
                    "the user's explicit request"
                    + (f" (analysis {analysis_id})" if analysis_id else "")
                    + "."
                )
            else:
                upload_sentence = (
                    "VET uploaded this file to VirusTotal at the user's explicit request"
                    + (f" (analysis {analysis_id})" if analysis_id else "")
                    + " because VirusTotal had no record of this SHA-256; this report is from "
                    "that analysis."
                )
        upload_note = f" {upload_sentence}" if upload_sentence else ""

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
            "uploaded_by_vet": uploaded_by_vet,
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
        for key in _UPLOAD_PROVENANCE_KEYS:
            if key in payload and payload[key] is not None:
                details[key] = payload[key]

        if malicious >= 3:
            return Finding(
                check=self.metadata.name,
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title=(
                    f"VirusTotal: {malicious} of {total} engines flag this file as malicious"
                    f"{cached_note}"
                ),
                evidence=f"Detections: {detection_text}.{upload_note}",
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
                    f"positives; treat this as a reason to review, not proof of malware."
                    f"{upload_note}"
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
                evidence=f"Suspicious: {detection_text}.{upload_note}",
                details=details,
            )
        return Finding(
            check=self.metadata.name,
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title=f"VirusTotal: no detections{cached_note}",
            evidence=(
                f"0 of {total} engines flagged this file (harmless: {stats['harmless']}, "
                f"undetected: {stats['undetected']}, type-unsupported: "
                f"{stats['type-unsupported']}).{upload_note}"
            ),
            details=details,
        )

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
