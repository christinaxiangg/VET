"""Package intake for PyPI and npm: metadata, integrity and static inspection.

Everything here is read-only and static:

  * registry metadata is fetched over HTTPS;
  * the exact version's archive (sdist/wheel for PyPI, tarball for npm) is
    downloaded into quarantine through :func:`download_to_quarantine`;
  * registry-provided digests are verified against the downloaded bytes
    (PyPI SHA-256, npm SRI integrity with sha1 shasum fallback);
  * npm lifecycle scripts and Python setup/build files are inspected as text
    inside the downloaded archive without extracting or executing anything.

Nothing is ever installed, built, imported or executed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import tarfile
import zipfile
from dataclasses import replace
from datetime import datetime
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from vet.core.config import Config
from vet.core.errors import IntakeError, UnsafeUrlError
from vet.core.models import Artifact, PackageSubject
from vet.intake.download import download_to_quarantine, validate_download_url
from vet.intake.quarantine import Quarantine

logger = logging.getLogger(__name__)

SUPPORTED_REGISTRIES = ("pypi", "npm")

_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?$")
_NPM_PART_RE = re.compile(r"^[a-z0-9][a-z0-9._~-]*$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]{0,127}$")

_NPM_LIFECYCLE_SCRIPTS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "preuninstall",
    "uninstall",
    "postuninstall",
)

_STATIC_MAX_FILE_BYTES = 64 * 1024
_STATIC_MAX_ENTRIES = 5000
_STATIC_FILES = ("setup.py", "setup.cfg", "pyproject.toml")
_SRI_ALGORITHMS = (
    ("sha512", hashlib.sha512),
    ("sha384", hashlib.sha384),
    ("sha256", hashlib.sha256),
    ("sha1", hashlib.sha1),
)


def normalize_registry(registry: str) -> str:
    value = (registry or "").strip().lower()
    aliases = {"pypi": "pypi", "python": "pypi", "pip": "pypi", "npm": "npm", "node": "npm"}
    if value not in aliases:
        raise IntakeError(
            f"Unsupported package registry '{registry}'. Supported registries: pypi, npm."
        )
    return aliases[value]


def validate_package_name(registry: str, name: str) -> str:
    cleaned = (name or "").strip()
    if not cleaned:
        raise IntakeError("Package name is required.")
    if registry == "pypi":
        if not _PYPI_NAME_RE.match(cleaned):
            raise IntakeError(
                "Invalid PyPI package name. Use only letters, digits, '.', '_' and '-', "
                "starting and ending with a letter or digit."
            )
        return cleaned
    if registry == "npm":
        parts = cleaned.split("/")
        if cleaned.startswith("@"):
            if len(parts) != 2 or not _NPM_PART_RE.match(parts[0][1:]):
                raise IntakeError(
                    "Invalid npm package name. Scoped names must look like '@scope/name'."
                )
        elif len(parts) != 1:
            raise IntakeError(
                "Invalid npm package name. Unscoped names cannot contain '/'."
            )
        if not _NPM_PART_RE.match(parts[-1]):
            raise IntakeError(
                "Invalid npm package name. Use lowercase letters, digits, '.', '_', '~' and '-'."
            )
        return cleaned
    raise IntakeError(f"Unsupported package registry '{registry}'.")


def validate_package_version(version: str | None) -> str | None:
    if version is None:
        return None
    cleaned = version.strip()
    if not cleaned:
        raise IntakeError("Package version must not be blank.")
    if not _VERSION_RE.match(cleaned):
        raise IntakeError(
            "Invalid package version. Use only letters, digits, '.', '_', '+', '!' and '-'."
        )
    return cleaned


def _build_client(config) -> httpx.Client:
    return httpx.Client(
        timeout=httpx.Timeout(config.timeout_seconds, connect=min(10.0, config.timeout_seconds)),
        follow_redirects=False,
        headers={"accept": "application/json", "user-agent": "vet/0.1.0"},
    )


def _require_https(url: str, what: str) -> str:
    try:
        return validate_download_url(url)
    except UnsafeUrlError as exc:
        raise IntakeError(f"{what} must be an HTTPS URL: {exc}") from exc


def _get_json(
    http: httpx.Client,
    url: str,
    *,
    max_bytes: int,
    what: str,
    not_found_ok: bool = False,
) -> dict[str, Any] | None:
    _require_https(url, what)
    try:
        response = http.get(url, headers={"accept": "application/json"})
    except httpx.HTTPError as exc:
        raise IntakeError(
            f"{what} failed ({type(exc).__name__}). Check the network and try again."
        ) from exc
    if response.status_code == 404 and not_found_ok:
        return None
    if response.status_code != 200:
        raise IntakeError(f"{what} returned HTTP {response.status_code}.")
    declared = response.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > max_bytes:
                raise IntakeError(f"{what} metadata exceeds the configured size limit.")
        except ValueError:
            pass
    if len(response.content) > max_bytes:
        raise IntakeError(f"{what} metadata exceeds the configured size limit.")
    try:
        body = response.json()
    except ValueError as exc:
        raise IntakeError(f"{what} returned unreadable JSON.") from exc
    if not isinstance(body, dict):
        raise IntakeError(f"{what} returned an unexpected JSON shape.")
    return body


def _safe_filename(raw: str, fallback: str) -> str:
    base = unquote(urlsplit(raw).path.rsplit("/", 1)[-1]) if raw else ""
    cleaned = "".join(
        ch for ch in (raw or base) if ch.isprintable() and ch not in '<>:"/\\|?*'
    ).strip(" .")
    cleaned = cleaned[:180].rstrip(" .")
    return cleaned or fallback


# --------------------------------------------------------------------- PyPI
def _pypi_select_file(files: Any) -> dict[str, Any] | None:
    if not isinstance(files, list):
        return None
    usable = [item for item in files if isinstance(item, dict) and isinstance(item.get("url"), str)]
    if not usable:
        return None
    not_yanked = [item for item in usable if not item.get("yanked")]
    pool = not_yanked or usable
    for packagetype in ("sdist", "bdist_wheel"):
        for item in pool:
            if item.get("packagetype") == packagetype:
                return item
    return pool[0]


def _pypi_repository_url(info: dict[str, Any]) -> str:
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        preferred = ("Source", "Source Code", "Repository", "Code", "Homepage", "Home")
        lowered = {str(key).lower(): value for key, value in project_urls.items()}
        for key in preferred:
            value = lowered.get(key.lower())
            if isinstance(value, str) and value.strip():
                return value.strip()
        for value in project_urls.values():
            if isinstance(value, str) and value.strip():
                return value.strip()
    home = info.get("home_page")
    return home.strip() if isinstance(home, str) and home.strip() else ""


def _pypi_maintainers(info: dict[str, Any]) -> tuple[str, ...]:
    names: list[str] = []
    for key in ("maintainer", "author"):
        value = info.get(key)
        if isinstance(value, str) and value.strip() and value.strip() not in names:
            names.append(value.strip())
    return tuple(names)


def _inspect_python_archive(path: str, filename: str) -> dict[str, str]:
    """Read setup.py/setup.cfg/pyproject.toml as text without extracting."""
    found: dict[str, tuple[int, str]] = {}
    lowered = filename.lower()
    try:
        if lowered.endswith(".zip") or lowered.endswith(".whl"):
            with zipfile.ZipFile(path, "r") as archive:
                for index, member in enumerate(archive.infolist()):
                    if index >= _STATIC_MAX_ENTRIES:
                        break
                    if member.is_dir():
                        continue
                    base = member.filename.rsplit("/", 1)[-1]
                    if base not in _STATIC_FILES or member.file_size > 4 * 1024 * 1024:
                        continue
                    depth = member.filename.count("/")
                    current = found.get(base)
                    if current is not None and current[0] <= depth:
                        continue
                    with archive.open(member, "r") as handle:
                        data = handle.read(_STATIC_MAX_FILE_BYTES)
                    found[base] = (depth, data.decode("utf-8", errors="replace"))
        else:
            with tarfile.open(path, "r:*") as archive:
                for index, member in enumerate(archive):
                    if index >= _STATIC_MAX_ENTRIES:
                        break
                    if not member.isfile():
                        continue
                    base = member.name.rsplit("/", 1)[-1]
                    if base not in _STATIC_FILES or member.size > 4 * 1024 * 1024:
                        continue
                    depth = member.name.count("/")
                    current = found.get(base)
                    if current is not None and current[0] <= depth:
                        continue
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        continue
                    data = extracted.read(_STATIC_MAX_FILE_BYTES)
                    found[base] = (depth, data.decode("utf-8", errors="replace"))
    except (OSError, tarfile.TarError, zipfile.BadZipFile, EOFError) as exc:
        logger.warning("package archive static inspection failed file=%s reason=%s", filename, type(exc).__name__)
        return {}
    result: dict[str, str] = {}
    for name in _STATIC_FILES:
        if name in found:
            text = found[name][1]
            if len(text) >= _STATIC_MAX_FILE_BYTES:
                text += "\n[truncated by vet static inspection]"
            result[name] = text
    return result


def _fetch_pypi(
    http: httpx.Client,
    config: Config,
    name: str,
    version: str | None,
) -> dict[str, Any]:
    package = config.package
    encoded_name = quote(name, safe="")
    if version is not None:
        url = f"{package.pypi_base_url}/{encoded_name}/{quote(version, safe='')}/json"
    else:
        url = f"{package.pypi_base_url}/{encoded_name}/json"
    body = _get_json(
        http,
        url,
        max_bytes=package.max_metadata_bytes,
        what="PyPI metadata request",
        not_found_ok=False,
    )
    assert body is not None
    info = body.get("info")
    if not isinstance(info, dict):
        raise IntakeError("PyPI metadata response is missing the package info object.")
    resolved_name = str(info.get("name") or "").strip()
    resolved_version = str(info.get("version") or "").strip()
    if not resolved_name or not resolved_version:
        raise IntakeError("PyPI metadata did not include a package name and version.")
    if resolved_name.lower() != name.lower():
        raise IntakeError(
            f"PyPI metadata returned package '{resolved_name}' instead of '{name}'."
        )
    if version is not None and resolved_version != version:
        raise IntakeError(
            f"PyPI metadata returned version '{resolved_version}' instead of '{version}'."
        )
    selected = _pypi_select_file(body.get("urls"))
    if selected is None:
        raise IntakeError(
            f"PyPI metadata for {resolved_name} {resolved_version} has no downloadable files."
        )
    download_url = _require_https(str(selected["url"]), "PyPI package download URL")
    digests = selected.get("digests")
    expected_sha256 = ""
    if isinstance(digests, dict):
        raw = digests.get("sha256")
        if isinstance(raw, str) and re.fullmatch(r"[0-9a-fA-F]{64}", raw.strip()):
            expected_sha256 = raw.strip().lower()
    filename = _safe_filename(str(selected.get("filename") or ""), f"{resolved_name}-{resolved_version}.tar.gz")
    project_urls = info.get("project_urls")
    repository_url = _pypi_repository_url(info)
    license_value = info.get("license")
    return {
        "registry": "pypi",
        "name": resolved_name,
        "version": resolved_version,
        "source_url": url,
        "download_url": download_url,
        "filename": filename,
        "expected_sha256": expected_sha256,
        "integrity": f"sha256:{expected_sha256}" if expected_sha256 else "",
        "packagetype": str(selected.get("packagetype") or ""),
        "yanked": bool(selected.get("yanked", False)),
        "maintainers": _pypi_maintainers(info),
        "published_at": str(
            selected.get("upload_time_iso_8601")
            or info.get("upload_time_iso_8601")
            or selected.get("upload_time")
            or ""
        ),
        "repository_url": repository_url,
        "license": str(license_value if isinstance(license_value, str) else "").strip()[:200],
        "metadata": {
            "requires_python": str(info.get("requires_python") or ""),
            "summary": str(info.get("summary") or "")[:500],
            "packagetype": str(selected.get("packagetype") or ""),
            "yanked": bool(selected.get("yanked", False)),
            "has_project_urls": isinstance(project_urls, dict),
        },
    }


# ---------------------------------------------------------------------- npm
def _npm_author_names(raw: Any) -> list[str]:
    names: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            names.extend(_npm_author_names(item))
    elif isinstance(raw, dict):
        name = raw.get("name")
        if isinstance(name, str) and name.strip():
            names.append(name.strip())
    elif isinstance(raw, str) and raw.strip():
        names.append(raw.strip())
    return names


def _npm_repository_url(raw: Any) -> str:
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        value = raw.get("url")
        if isinstance(value, str):
            return value.strip()
    return ""


def _npm_select_version(body: dict[str, Any], name: str, version: str | None) -> dict[str, Any]:
    # Exact-version endpoint returns the version metadata directly.
    if isinstance(body.get("dist"), dict) and isinstance(body.get("version"), str):
        metadata = body
    else:
        versions = body.get("versions")
        if not isinstance(versions, dict):
            raise IntakeError("npm metadata response is missing the versions map.")
        if version is not None:
            selected = versions.get(version)
            if not isinstance(selected, dict):
                available = ", ".join(sorted(str(key) for key in versions)[:20])
                raise IntakeError(
                    f"npm package {name} has no version '{version}'. Available versions: {available or 'none'}."
                )
            metadata = selected
        else:
            dist_tags = body.get("dist-tags")
            latest = dist_tags.get("latest") if isinstance(dist_tags, dict) else None
            if not isinstance(latest, str) or not latest:
                raise IntakeError("npm metadata does not declare a latest version.")
            selected = versions.get(latest)
            if not isinstance(selected, dict):
                raise IntakeError("npm metadata is missing the latest version record.")
            metadata = selected
    resolved_name = str(metadata.get("name") or name).strip()
    resolved_version = str(metadata.get("version") or "").strip()
    if not resolved_name or not resolved_version:
        raise IntakeError("npm metadata did not include a package name and version.")
    if resolved_name.lower() != name.lower():
        raise IntakeError(
            f"npm metadata returned package '{resolved_name}' instead of '{name}'."
        )
    if version is not None and resolved_version != version:
        raise IntakeError(
            f"npm metadata returned version '{resolved_version}' instead of '{version}'."
        )
    return metadata


def _fetch_npm(
    http: httpx.Client,
    config: Config,
    name: str,
    version: str | None,
) -> dict[str, Any]:
    package = config.package
    encoded = quote(name, safe="@")
    if version is not None:
        url = f"{package.npm_base_url}/{encoded}/{quote(version, safe='')}"
    else:
        url = f"{package.npm_base_url}/{encoded}"
    body = _get_json(
        http,
        url,
        max_bytes=package.max_metadata_bytes,
        what="npm metadata request",
        not_found_ok=version is not None,
    )
    if body is None:
        # The exact-version endpoint has no such version; fetch the package
        # document so the error can list the versions that do exist.
        body = _get_json(
            http,
            f"{package.npm_base_url}/{encoded}",
            max_bytes=package.max_metadata_bytes,
            what="npm metadata request",
            not_found_ok=False,
        )
        assert body is not None
        if "dist-tags" not in body and "versions" not in body:
            raise IntakeError(f"npm package {name} has no version '{version}'.")
    metadata = _npm_select_version(body, name, version)
    resolved_name = str(metadata.get("name") or name).strip()
    resolved_version = str(metadata.get("version") or "").strip()
    dist = metadata.get("dist")
    if not isinstance(dist, dict):
        raise IntakeError("npm metadata is missing the dist object with the tarball URL.")
    tarball = dist.get("tarball")
    if not isinstance(tarball, str) or not tarball.strip():
        raise IntakeError("npm metadata has no tarball URL.")
    download_url = _require_https(tarball, "npm package download URL")
    integrity = dist.get("integrity")
    integrity = integrity.strip() if isinstance(integrity, str) else ""
    shasum = dist.get("shasum")
    shasum = shasum.strip().lower() if isinstance(shasum, str) else ""

    raw_scripts = metadata.get("scripts")
    scripts: dict[str, str] = {}
    if isinstance(raw_scripts, dict):
        for key in _NPM_LIFECYCLE_SCRIPTS:
            value = raw_scripts.get(key)
            if isinstance(value, str) and value.strip():
                scripts[key] = value
    maintainers: list[str] = []
    for candidate in _npm_author_names(metadata.get("maintainers")) + _npm_author_names(
        metadata.get("author")
    ):
        if candidate not in maintainers:
            maintainers.append(candidate)
    license_raw = metadata.get("license")
    if isinstance(license_raw, dict):
        license_value = str(license_raw.get("type") or "")
    else:
        license_value = str(license_raw or "")
    published_at = ""
    time_map = body.get("time")
    if isinstance(time_map, dict):
        candidate_time = time_map.get(resolved_version)
        if isinstance(candidate_time, str):
            published_at = candidate_time
    return {
        "registry": "npm",
        "name": resolved_name,
        "version": resolved_version,
        "source_url": url,
        "download_url": download_url,
        "filename": _safe_filename(
            tarball, f"{resolved_name.replace('/', '-')}-{resolved_version}.tgz"
        ),
        "expected_sha256": "",
        "integrity": integrity or (f"shasum:{shasum}" if shasum else ""),
        "sri": integrity,
        "shasum": shasum,
        "maintainers": tuple(maintainers),
        "published_at": published_at,
        "repository_url": _npm_repository_url(metadata.get("repository")),
        "license": license_value.strip()[:200],
        "install_scripts": scripts,
        "metadata": {
            "deprecated": bool(metadata.get("deprecated")),
            "summary": str(metadata.get("description") or "")[:500],
            "engines": metadata.get("engines") if isinstance(metadata.get("engines"), dict) else {},
            "has_install_script": bool(scripts),
        },
    }


# --------------------------------------------------------------- verification
def _verify_pypi_integrity(artifact: Artifact, expected_sha256: str) -> tuple[bool, str]:
    if not expected_sha256:
        return False, "PyPI metadata did not provide a SHA-256 digest for this file."
    if hmac.compare_digest(artifact.sha256.lower(), expected_sha256.lower()):
        return True, (
            f"Downloaded SHA-256 {artifact.sha256} matches the PyPI-provided digest."
        )
    return False, (
        f"Downloaded SHA-256 {artifact.sha256} does NOT match the PyPI-provided digest "
        f"{expected_sha256}."
    )


def _compute_digest(path: str, algorithm: str) -> bytes:
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.digest()


def _verify_npm_integrity(
    artifact: Artifact, integrity: str, shasum: str
) -> tuple[bool, str]:
    if integrity:
        parsed: list[tuple[str, str]] = []
        for token in integrity.split():
            if "-" not in token:
                continue
            algorithm, _, encoded = token.partition("-")
            algorithm = algorithm.lower()
            if algorithm in {name for name, _ in _SRI_ALGORITHMS} and encoded:
                parsed.append((algorithm, encoded))
        if not parsed:
            return False, (
                "npm integrity value uses no supported SRI algorithm "
                "(supported: sha512, sha384, sha256, sha1)."
            )
        strongest = next(name for name, _ in _SRI_ALGORITHMS if any(alg == name for alg, _ in parsed))
        entries = [encoded for algorithm, encoded in parsed if algorithm == strongest]
        observed = base64.b64encode(_compute_digest(artifact.path, strongest)).decode("ascii")
        if any(hmac.compare_digest(observed, encoded) for encoded in entries):
            return True, f"Downloaded tarball matches the npm {strongest} SRI integrity value."
        return False, (
            f"Downloaded tarball {strongest} integrity {observed} does NOT match the "
            f"npm-provided SRI value."
        )
    if shasum:
        if hmac.compare_digest(artifact.sha1.lower(), shasum.lower()):
            return True, (
                "Downloaded tarball SHA-1 matches the npm dist.shasum value (weaker than SRI)."
            )
        return False, (
            f"Downloaded tarball SHA-1 {artifact.sha1} does NOT match the npm shasum {shasum}."
        )
    return False, "npm metadata did not provide an integrity or shasum value."


# ----------------------------------------------------------------- public API
def fetch_package(
    registry: str,
    name: str,
    version: str | None = None,
    *,
    config: Config,
    quarantine: Quarantine,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> Artifact:
    """Resolve, download, verify and describe one package archive.

    The returned Artifact has ``quarantined=True``, ``subject_kind="package"``
    and a populated :class:`PackageSubject`.  No package code is executed.
    """
    normalized_registry = normalize_registry(registry)
    validated_name = validate_package_name(normalized_registry, name)
    validated_version = validate_package_version(version)
    logger.info(
        "package intake start registry=%s name=%s requested_version=%s",
        normalized_registry,
        validated_name,
        validated_version or "latest",
    )
    own_client = client is None
    http = client if client is not None else _build_client(config.package)
    try:
        if normalized_registry == "pypi":
            info = _fetch_pypi(http, config, validated_name, validated_version)
        else:
            info = _fetch_npm(http, config, validated_name, validated_version)

        artifact = download_to_quarantine(
            info["download_url"],
            quarantine=quarantine,
            config=config.download,
            client=http,
            now=now,
        )
    except IntakeError as exc:
        logger.warning(
            "package intake failed registry=%s name=%s version=%s reason=%s",
            normalized_registry,
            validated_name,
            validated_version or "latest",
            exc,
        )
        raise
    except Exception as exc:
        logger.exception(
            "package intake failed registry=%s name=%s", normalized_registry, validated_name
        )
        raise IntakeError(f"Package intake failed: {type(exc).__name__}: {exc}") from exc
    finally:
        if own_client:
            http.close()

    resolved_name = info["name"]
    resolved_version = info["version"]
    install_scripts: dict[str, str] = dict(info.get("install_scripts") or {})
    integrity = info.get("integrity", "")
    expected_sha256 = info.get("expected_sha256", "")
    if normalized_registry == "pypi":
        verified, detail = _verify_pypi_integrity(artifact, expected_sha256)
        install_scripts.update(_inspect_python_archive(artifact.path, info["filename"]))
    else:
        verified, detail = _verify_npm_integrity(
            artifact, info.get("sri", ""), info.get("shasum", "")
        )

    subject = PackageSubject(
        registry=normalized_registry,
        name=resolved_name,
        version=resolved_version,
        requested_name=validated_name,
        source_url=info["source_url"],
        download_url=info["download_url"],
        filename=info["filename"],
        expected_sha256=expected_sha256,
        integrity=integrity,
        integrity_verified=verified,
        integrity_detail=detail,
        install_scripts=install_scripts,
        maintainers=tuple(info.get("maintainers") or ()),
        published_at=str(info.get("published_at") or ""),
        repository_url=str(info.get("repository_url") or ""),
        license=str(info.get("license") or ""),
        metadata=dict(info.get("metadata") or {}),
    )
    named = replace(
        artifact,
        name=info["filename"] or artifact.name,
        subject_kind="package",
        package=subject,
    )
    logger.info(
        "package intake complete registry=%s name=%s version=%s sha256=%s size=%d "
        "integrity_verified=%s install_scripts=%d path=%s",
        normalized_registry,
        resolved_name,
        resolved_version,
        named.sha256,
        named.size_bytes,
        verified,
        len(install_scripts),
        named.path,
    )
    return named


__all__ = [
    "SUPPORTED_REGISTRIES",
    "fetch_package",
    "normalize_registry",
    "validate_package_name",
    "validate_package_version",
]
