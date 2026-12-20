"""HTTPS-only downloads into quarantine with full redirect provenance.

Policy:
  * Only https:// URLs are accepted, and every redirect target must be https.
  * Redirects are followed manually so each hop can be recorded.
  * Bodies are streamed to a temporary file; the size limit is enforced on
    both Content-Length and the actual bytes received.
  * Hashes are computed while streaming. Nothing is ever executed.
"""

from __future__ import annotations

import contextlib
import logging
import re
from datetime import datetime
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

import httpx

from vet.core.errors import DownloadError, DownloadTooLargeError, UnsafeUrlError
from vet.core.models import Artifact, RedirectHop, SourceInfo, utc_now
from vet.intake.filetype import detect_file_type
from vet.intake.hashing import Hasher
from vet.intake.quarantine import Quarantine

logger = logging.getLogger(__name__)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_STREAM_CHUNK = 64 * 1024
_UNSAFE_NAME_CHARS = set('<>:"/\\|?*')


def validate_download_url(url: str) -> str:
    """Accept only absolute HTTPS URLs without embedded credentials."""
    candidate = url.strip()
    try:
        parsed = urlsplit(candidate)
        port = parsed.port  # noqa: F841 - raises ValueError for malformed ports
    except ValueError as exc:
        raise UnsafeUrlError(f"Invalid URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise UnsafeUrlError(
            f"Refusing URL with scheme '{scheme or 'none'}': downloads must use HTTPS."
        )
    if not parsed.hostname:
        raise UnsafeUrlError("Refusing URL without a host.")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("Refusing URL with embedded credentials.")
    return candidate


def _sanitize_url(url: str) -> str:
    """Strip query, fragment and userinfo before a URL reaches the logs."""
    parsed = urlsplit(url)
    netloc = parsed.hostname or ""
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>]+")


def _sanitize_text(text: str) -> str:
    """Redact URL secrets inside free-form error text before logging or raising."""
    for match in reversed(list(_URL_IN_TEXT.finditer(text))):
        raw = match.group(0)
        trimmed = raw.rstrip(").,;:")
        suffix = raw[len(trimmed) :]
        try:
            cleaned = _sanitize_url(trimmed)
        except ValueError:
            cleaned = trimmed
        text = text[: match.start()] + cleaned + suffix + text[match.end() :]
    return text


def _safe_filename(url: str) -> str:
    path = urlsplit(url).path
    raw = unquote(path.rsplit("/", 1)[-1]) if path else ""
    cleaned = "".join(
        ch for ch in raw if ch.isprintable() and ch not in _UNSAFE_NAME_CHARS
    ).strip(" .")
    cleaned = cleaned[:200].rstrip(" .")
    return cleaned or "download.bin"


def _build_client(config) -> httpx.Client:
    timeout = httpx.Timeout(config.timeout_seconds, connect=min(10.0, config.timeout_seconds))
    return httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": config.user_agent},
    )


def download_to_quarantine(
    url: str,
    *,
    quarantine: Quarantine,
    config,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> Artifact:
    """Download ``url`` into quarantine and return the resulting Artifact."""
    original_url = validate_download_url(url)
    quarantine.ensure()
    max_bytes = config.max_bytes
    max_mb = config.max_size_mb
    own_client = client is None
    http = client if client is not None else _build_client(config)
    if getattr(http, "follow_redirects", False):
        # Redirects must be observed hop by hop to record provenance and
        # enforce HTTPS on every hop.
        http.follow_redirects = False

    logger.info("download start url=%s quarantine=%s", _sanitize_url(original_url), quarantine.root)
    try:
        current_url = original_url
        chain: list[RedirectHop] = []

        while True:
            next_url: str | None = None
            try:
                with http.stream("GET", current_url) as response:
                    status_code = response.status_code
                    if status_code in _REDIRECT_STATUSES:
                        location = response.headers.get("location")
                        if not location:
                            raise DownloadError(
                                f"HTTP {status_code} redirect from "
                                f"{_sanitize_url(current_url)} has no Location header."
                            )
                        target = validate_download_url(urljoin(current_url, location))
                        chain.append(
                            RedirectHop(url=current_url, status_code=status_code, location=target)
                        )
                        if len(chain) > config.max_redirects:
                            raise UnsafeUrlError(
                                f"Too many redirects (limit is {config.max_redirects})."
                            )
                        next_url = target
                    elif status_code >= 400:
                        raise DownloadError(
                            f"HTTP {status_code} while downloading {_sanitize_url(current_url)}."
                        )
                    elif not 200 <= status_code < 300:
                        raise DownloadError(
                            f"Unexpected HTTP {status_code} while downloading "
                            f"{_sanitize_url(current_url)}."
                        )
                    else:
                        artifact = _stream_to_quarantine(
                            response,
                            original_url=original_url,
                            current_url=current_url,
                            chain=chain,
                            quarantine=quarantine,
                            config=config,
                            max_bytes=max_bytes,
                            max_mb=max_mb,
                            now=now,
                        )
                        logger.info(
                            "download complete url=%s final_url=%s final_domain=%s "
                            "sha256=%s size=%d redirects=%d",
                            _sanitize_url(original_url),
                            _sanitize_url(artifact.source.final_url or ""),
                            artifact.source.final_domain,
                            artifact.sha256,
                            artifact.size_bytes,
                            len(chain),
                        )
                        return artifact
            except httpx.HTTPError as exc:
                raise DownloadError(
                    f"Request to {_sanitize_url(current_url)} failed: {_sanitize_text(str(exc))}"
                ) from exc

            if next_url is None:  # pragma: no cover - defensive; branches above always return/raise
                raise DownloadError(
                    f"Download of {_sanitize_url(current_url)} ended without a result."
                )
            current_url = next_url
    except DownloadError as exc:
        logger.warning(
            "download failed url=%s reason=%s",
            _sanitize_url(original_url),
            _sanitize_text(str(exc)),
        )
        raise
    finally:
        if own_client:
            http.close()


def _stream_to_quarantine(
    response: httpx.Response,
    *,
    original_url: str,
    current_url: str,
    chain: list[RedirectHop],
    quarantine: Quarantine,
    config,
    max_bytes: int,
    max_mb: int,
    now: datetime | None,
) -> Artifact:
    headers = response.headers
    content_type = headers.get("content-type")
    declared_raw = headers.get("content-length")
    if declared_raw is not None:
        try:
            declared = int(declared_raw)
        except ValueError:
            declared = None
        if declared is not None and declared > max_bytes:
            raise DownloadTooLargeError(
                f"Declared size {declared} bytes exceeds the limit of {max_mb} MB."
            )

    incoming = quarantine.new_incoming_path()
    hasher = Hasher()
    size = 0
    try:
        with incoming.open("wb") as handle:
            for chunk in response.iter_bytes(chunk_size=_STREAM_CHUNK):
                if not chunk:
                    continue
                size += len(chunk)
                if size > max_bytes:
                    raise DownloadTooLargeError(
                        f"Download exceeded the limit of {max_mb} MB; aborted and removed."
                    )
                hasher.update(chunk)
                handle.write(chunk)

        hashes = hasher.hexdigests()
        timestamp = now or utc_now()
        final_domain = (urlsplit(current_url).hostname or "").lower()
        source = SourceInfo(
            original_url=original_url,
            redirect_chain=tuple(chain),
            final_url=current_url,
            final_domain=final_domain,
            content_type=content_type,
            downloaded_at=timestamp,
        )
        name = _safe_filename(current_url)
        destination, already_present = quarantine.commit(
            incoming,
            hashes=hashes,
            size_bytes=size,
            name=name,
            source=source,
            now=timestamp,
        )
    except BaseException:
        # Never leave partial downloads behind, whatever went wrong.
        with contextlib.suppress(OSError):  # pragma: no cover - best effort cleanup
            incoming.unlink(missing_ok=True)
        raise

    if already_present:
        logger.info("artifact already quarantined sha256=%s", hashes.sha256)
        entry = quarantine.read_entry(hashes.sha256)
        if entry is not None:
            # The sidecar records the first provenance for these exact bytes.
            # Report that rather than the URL of this duplicate download.
            source = entry.source
            name = entry.name
            size = entry.size_bytes
    file_type = detect_file_type(destination, name)
    return Artifact(
        path=str(destination),
        name=name,
        size_bytes=size,
        sha256=hashes.sha256,
        sha1=hashes.sha1,
        md5=hashes.md5,
        file_type=file_type,
        source=source,
        quarantined=True,
    )
