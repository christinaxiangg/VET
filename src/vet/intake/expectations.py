"""Provenance expectations: explicit CLI flags or a YAML manifest.

Expectations are human inputs, never proof. A release page is evidence to show
the user, and a checksum only proves the bytes match what the human expected.
Validation is strict and fails closed before any scan or download starts.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from vet.core.errors import ExpectationError
from vet.core.models import ProvenanceExpectation

MANIFEST_KEYS = (
    "sha256",
    "publisher",
    "release_page",
    "signature",
    "signature_type",
    "signing_identity",
    "signing_issuer",
    "confidential",
)
SIGNATURE_TYPES = ("authenticode", "gpg", "minisign", "cosign")
DETACHED_SIGNATURE_TYPES = ("gpg", "minisign", "cosign")

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_MANIFEST_TO_FIELD = {
    "sha256": "expected_sha256",
    "publisher": "expected_publisher",
    "release_page": "release_page",
    "signature": "signature_path",
    "signature_type": "signature_type",
    "signing_identity": "signing_identity",
    "signing_issuer": "signing_issuer",
}


def _require_text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExpectationError(f"{where} must be a non-empty string.")
    return value.strip()


def _normalize_sha256(value: Any, where: str) -> str:
    text = _require_text(value, where)
    if not _SHA256_RE.match(text):
        raise ExpectationError(f"{where} must be a 64-character hexadecimal SHA-256 digest.")
    return text.lower()


def _normalize_release_page(value: Any, where: str) -> str:
    text = _require_text(value, where)
    try:
        parts = urlsplit(text)
        hostname = parts.hostname
    except ValueError as exc:
        raise ExpectationError(f"{where} is not a valid URL: {exc}") from exc
    if parts.scheme.lower() != "https" or not parts.netloc or not hostname:
        raise ExpectationError(f"{where} must be an absolute https:// URL with a hostname.")
    return text


def _normalize_signature_type(value: Any, where: str) -> str:
    text = _require_text(value, where).lower()
    if text not in SIGNATURE_TYPES:
        raise ExpectationError(
            f"{where} must be one of: {', '.join(SIGNATURE_TYPES)} (got {text!r})."
        )
    return text


def _resolve_path(value: Any, where: str, base_dir: Path) -> str:
    text = _require_text(value, where)
    candidate = Path(text).expanduser()
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise ExpectationError(f"{where} cannot be resolved: {exc}") from exc
    if not resolved.is_file():
        raise ExpectationError(f"{where} must point to an existing signature file: {resolved}")
    return str(resolved)


def _load_manifest(manifest_path: str | Path) -> tuple[Path, dict[str, object]]:
    path = Path(manifest_path).expanduser()
    if not path.is_file():
        raise ExpectationError(f"Expectation manifest not found: {path}")
    try:
        resolved = path.resolve()
        text = resolved.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise ExpectationError(f"Manifest {path} is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise ExpectationError(f"Cannot read manifest {path}: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ExpectationError(f"Invalid YAML in manifest {path}: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ExpectationError(f"Manifest {path} must contain a mapping at the top level.")
    unknown = set(raw) - set(MANIFEST_KEYS)
    if unknown:
        raise ExpectationError(
            f"Manifest {path} has unknown key(s): {', '.join(sorted(unknown))}. "
            f"Allowed keys: {', '.join(MANIFEST_KEYS)}."
        )

    values: dict[str, object] = {}
    for key in MANIFEST_KEYS:
        if key not in raw:
            continue
        where = f"manifest {path}: {key}"
        value = raw[key]
        if key == "confidential":
            if not isinstance(value, bool):
                raise ExpectationError(f"{where} must be true or false.")
            values["confidential"] = value
        elif key == "sha256":
            values["expected_sha256"] = _normalize_sha256(value, where)
        elif key == "release_page":
            values["release_page"] = _normalize_release_page(value, where)
        elif key == "signature_type":
            values["signature_type"] = _normalize_signature_type(value, where)
        elif key == "signature":
            values["signature_path"] = _resolve_path(value, where, resolved.parent)
        else:
            values[_MANIFEST_TO_FIELD[key]] = _require_text(value, where)
    return resolved, values


def _validate_combination(expectation: ProvenanceExpectation) -> None:
    sig_type = expectation.signature_type
    if sig_type == "authenticode":
        if expectation.signature_path:
            raise ExpectationError(
                "signature is only accepted for detached signature_type values "
                f"({', '.join(DETACHED_SIGNATURE_TYPES)}), not 'authenticode'."
            )
        if expectation.signing_identity or expectation.signing_issuer:
            raise ExpectationError(
                "signing_identity/signing_issuer require a detached signature_type "
                f"({', '.join(DETACHED_SIGNATURE_TYPES)})."
            )
        return

    if sig_type in DETACHED_SIGNATURE_TYPES:
        if not expectation.signature_path:
            raise ExpectationError(
                f"signature_type '{sig_type}' requires a signature file (signature)."
            )
        if not expectation.signing_identity:
            raise ExpectationError(
                f"signature_type '{sig_type}' requires a non-empty signing_identity."
            )
        if sig_type == "cosign" and not expectation.signing_issuer:
            raise ExpectationError(
                "signature_type 'cosign' requires a non-empty signing_issuer."
            )
        return

    # No signature type supplied.
    if expectation.signature_path:
        raise ExpectationError(
            "signature requires a detached signature_type "
            f"({', '.join(DETACHED_SIGNATURE_TYPES)})."
        )
    if expectation.signing_identity or expectation.signing_issuer:
        raise ExpectationError(
            "signing_identity/signing_issuer require a detached signature_type "
            f"({', '.join(DETACHED_SIGNATURE_TYPES)})."
        )


def build_expectation(
    *,
    expected_sha256: str | None = None,
    expected_publisher: str | None = None,
    release_page: str | None = None,
    signature: str | None = None,
    signature_type: str | None = None,
    signing_identity: str | None = None,
    signing_issuer: str | None = None,
    confidential: bool | None = None,
    manifest: str | Path | None = None,
    cwd: Path | None = None,
) -> ProvenanceExpectation:
    """Validate CLI expectations and an optional manifest; CLI fields win per field."""
    base_dir = Path(cwd) if cwd is not None else Path.cwd()
    cli_provided = any(
        value is not None
        for value in (
            expected_sha256,
            expected_publisher,
            release_page,
            signature,
            signature_type,
            signing_identity,
            signing_issuer,
        )
    )

    fields: dict[str, object] = {}
    manifest_source = ""
    if manifest is not None:
        resolved_manifest, manifest_values = _load_manifest(manifest)
        manifest_source = str(resolved_manifest)
        fields.update(manifest_values)

    if expected_sha256 is not None:
        fields["expected_sha256"] = _normalize_sha256(expected_sha256, "--expected-sha256")
    if expected_publisher is not None:
        fields["expected_publisher"] = _require_text(expected_publisher, "--expected-publisher")
    if release_page is not None:
        fields["release_page"] = _normalize_release_page(release_page, "--release-page")
    if signature is not None:
        fields["signature_path"] = _resolve_path(signature, "--signature", base_dir)
    if signature_type is not None:
        fields["signature_type"] = _normalize_signature_type(signature_type, "--signature-type")
    if signing_identity is not None:
        fields["signing_identity"] = _require_text(signing_identity, "--signing-identity")
    if signing_issuer is not None:
        fields["signing_issuer"] = _require_text(signing_issuer, "--signing-issuer")
    if confidential is not None:
        fields["confidential"] = bool(confidential)

    expectation = ProvenanceExpectation(
        expected_sha256=str(fields.get("expected_sha256", "")),
        expected_publisher=str(fields.get("expected_publisher", "")),
        release_page=str(fields.get("release_page", "")),
        signature_path=str(fields.get("signature_path", "")),
        signature_type=str(fields.get("signature_type", "")),
        signing_identity=str(fields.get("signing_identity", "")),
        signing_issuer=str(fields.get("signing_issuer", "")),
        expectation_source="",
        manifest_source=manifest_source,
        confidential=bool(fields.get("confidential", False)),
    )
    _validate_combination(expectation)

    if cli_provided and manifest is not None:
        source = "cli+manifest"
    elif cli_provided:
        source = "cli"
    elif manifest is not None:
        source = "manifest"
    else:
        source = ""
    return ProvenanceExpectation(
        expected_sha256=expectation.expected_sha256,
        expected_publisher=expectation.expected_publisher,
        release_page=expectation.release_page,
        signature_path=expectation.signature_path,
        signature_type=expectation.signature_type,
        signing_identity=expectation.signing_identity,
        signing_issuer=expectation.signing_issuer,
        expectation_source=source,
        manifest_source=manifest_source,
        confidential=expectation.confidential,
    )
