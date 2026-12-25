"""Read and validate tools.lock.

tools.lock is TOML so it can be reviewed in diffs and parsed with the
standard library (tomllib). Each [[tool]] entry records the pinned version,
SHA-256, verification method, expected signer/publisher or signing identity,
approval date, the per-tool review checklist and free-form evidence notes.
Editing the file is a human decision; vet only reads it.

Version 1 remains readable. The generalized verification fields are optional:
an entry without ``verification_method`` keeps the original Authenticode pin
semantics. ``sha256-pin`` is a weaker hash-only pin and is labelled as such.
"""

from __future__ import annotations

import re
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Any

from vet.core.errors import LockfileError
from vet.trust.models import (
    CHECKLIST_FIELDS,
    VERIFICATION_AUTHENTICODE,
    VERIFICATION_COSIGN,
    VERIFICATION_GPG,
    VERIFICATION_METHODS,
    VERIFICATION_MINISIGN,
    VERIFICATION_SHA256_PIN,
    Lockfile,
    ToolChecklist,
    ToolPin,
)

LOCKFILE_VERSION = 1

_TOOL_KEYS = {
    "name",
    "kind",
    "pinned_version",
    "sha256",
    "path",
    "publisher",
    "signer_subject",
    "signer_thumbprint",
    "signature_type",
    "approved_at",
    "approved_by",
    "evidence",
    "checklist",
    "verification_method",
    "signing_identity",
    "signing_issuer",
    "detached_signature",
}
_REQUIRED_TOOL_KEYS = (
    "name",
    "kind",
    "pinned_version",
    "sha256",
    "path",
)
_AUTHENTICODE_REQUIRED_KEYS = ("publisher", "signer_subject", "signer_thumbprint")
_DEFAULT_SIGNATURE_TYPES = {
    VERIFICATION_AUTHENTICODE: "Authenticode",
    VERIFICATION_SHA256_PIN: "sha256-pin",
    VERIFICATION_GPG: "GPG",
    VERIFICATION_MINISIGN: "minisign",
    VERIFICATION_COSIGN: "cosign",
}
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _require_str(entry: dict[str, Any], key: str, index: int) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise LockfileError(f"tools.lock: tool entry #{index + 1} is missing a non-empty '{key}'.")
    return value.strip()


def _optional_str(entry: dict[str, Any], key: str, name: str) -> str:
    value = entry.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise LockfileError(f"tools.lock: tool '{name}' {key} must be a string.")
    return value.strip()


def _parse_tool(entry: Any, index: int) -> ToolPin:
    if not isinstance(entry, dict):
        raise LockfileError(f"tools.lock: tool entry #{index + 1} must be a table.")
    unknown = set(entry) - _TOOL_KEYS
    if unknown:
        raise LockfileError(
            f"tools.lock: tool entry #{index + 1} has unknown key(s): {', '.join(sorted(unknown))}"
        )
    for key in _REQUIRED_TOOL_KEYS:
        _require_str(entry, key, index)
    name = _require_str(entry, "name", index)
    sha256 = _require_str(entry, "sha256", index).lower()
    if not _SHA256_RE.match(sha256):
        raise LockfileError(f"tools.lock: tool '{name}' has an invalid SHA-256: {entry['sha256']!r}")

    raw_method = entry.get("verification_method", VERIFICATION_AUTHENTICODE)
    if not isinstance(raw_method, str) or not raw_method.strip():
        raise LockfileError(
            f"tools.lock: tool '{name}' verification_method must be a non-empty string."
        )
    verification_method = raw_method.strip().lower()
    if verification_method not in VERIFICATION_METHODS:
        raise LockfileError(
            f"tools.lock: tool '{name}' has unknown verification_method "
            f"{raw_method!r} (expected one of: {', '.join(VERIFICATION_METHODS)})."
        )

    approved_at = entry.get("approved_at")
    if approved_at is not None and not isinstance(approved_at, str):
        raise LockfileError(f"tools.lock: tool '{name}' approved_at must be a string.")
    if isinstance(approved_at, str) and approved_at.strip():
        try:
            datetime.fromisoformat(approved_at.strip().replace("Z", "+00:00"))
        except ValueError as exc:
            raise LockfileError(
                f"tools.lock: tool '{name}' approved_at must be an ISO-8601 timestamp: "
                f"{approved_at!r}"
            ) from exc
    approved_by = entry.get("approved_by")
    if approved_by is not None and not isinstance(approved_by, str):
        raise LockfileError(f"tools.lock: tool '{name}' approved_by must be a string.")

    if "signature_type" in entry:
        raw_signature_type = entry["signature_type"]
        if not isinstance(raw_signature_type, str) or not raw_signature_type.strip():
            raise LockfileError(
                f"tools.lock: tool '{name}' signature_type must be a non-empty string."
            )
        signature_type = raw_signature_type.strip()
    else:
        signature_type = _DEFAULT_SIGNATURE_TYPES[verification_method]

    publisher = _optional_str(entry, "publisher", name)
    signer_subject = _optional_str(entry, "signer_subject", name)
    signer_thumbprint = _optional_str(entry, "signer_thumbprint", name).replace(" ", "").upper()
    signing_identity = _optional_str(entry, "signing_identity", name)
    signing_issuer = _optional_str(entry, "signing_issuer", name)
    detached_signature = _optional_str(entry, "detached_signature", name)

    if verification_method == VERIFICATION_AUTHENTICODE:
        required_fields = {
            "publisher": publisher,
            "signer_subject": signer_subject,
            "signer_thumbprint": signer_thumbprint,
        }
        for key in _AUTHENTICODE_REQUIRED_KEYS:
            if not required_fields[key]:
                raise LockfileError(
                    f"tools.lock: tool '{name}' requires a non-empty '{key}' for "
                    "verification_method 'authenticode'."
                )
    elif verification_method == VERIFICATION_SHA256_PIN:
        # A hash-only pin is intentionally allowed without signer fields. The
        # checklist, evidence and approval requirements still apply, and the
        # verifier labels this method as weaker than a signature pin.
        pass
    else:
        if not signing_identity:
            raise LockfileError(
                f"tools.lock: tool '{name}' requires a non-empty 'signing_identity' for "
                f"verification_method '{verification_method}'."
            )
        if verification_method == VERIFICATION_COSIGN and not signing_issuer:
            raise LockfileError(
                f"tools.lock: tool '{name}' requires a non-empty 'signing_issuer' for "
                "verification_method 'cosign'."
            )
        if not detached_signature:
            raise LockfileError(
                f"tools.lock: tool '{name}' requires a non-empty 'detached_signature' for "
                f"verification_method '{verification_method}'."
            )

    raw_checklist = entry.get("checklist", {})
    if not isinstance(raw_checklist, dict):
        raise LockfileError(f"tools.lock: tool '{name}' checklist must be a table.")
    unknown_checklist = set(raw_checklist) - set(CHECKLIST_FIELDS)
    if unknown_checklist:
        raise LockfileError(
            f"tools.lock: tool '{name}' checklist has unknown key(s): "
            f"{', '.join(sorted(unknown_checklist))}"
        )
    checklist_values: dict[str, str] = {}
    for key in CHECKLIST_FIELDS:
        value = raw_checklist.get(key, "")
        if not isinstance(value, str):
            raise LockfileError(f"tools.lock: tool '{name}' checklist.{key} must be a string.")
        checklist_values[key] = value.strip()

    raw_evidence = entry.get("evidence")
    if (
        not isinstance(raw_evidence, list)
        or not raw_evidence
        or not all(isinstance(item, str) for item in raw_evidence)
    ):
        raise LockfileError(
            f"tools.lock: tool '{name}' evidence must be a non-empty list of strings."
        )
    evidence = tuple(item.strip() for item in raw_evidence if item.strip())
    if not evidence:
        raise LockfileError(
            f"tools.lock: tool '{name}' evidence must contain at least one non-blank note."
        )

    return ToolPin(
        name=name,
        kind=_require_str(entry, "kind", index),
        pinned_version=_require_str(entry, "pinned_version", index),
        sha256=sha256,
        path=_require_str(entry, "path", index),
        publisher=publisher,
        signer_subject=signer_subject,
        signer_thumbprint=signer_thumbprint,
        signature_type=signature_type,
        approved_at=approved_at.strip() if isinstance(approved_at, str) and approved_at.strip() else None,
        approved_by=approved_by.strip() if isinstance(approved_by, str) and approved_by.strip() else None,
        checklist=ToolChecklist(**checklist_values),
        evidence=evidence,
        verification_method=verification_method,
        signing_identity=signing_identity,
        signing_issuer=signing_issuer,
        detached_signature=detached_signature,
    )


def load_lockfile(path: str | Path) -> Lockfile:
    """Load tools.lock and validate every pin."""
    lock_path = Path(path)
    if not lock_path.is_file():
        raise LockfileError(f"tools.lock not found: {lock_path}")
    try:
        data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise LockfileError(f"Cannot read {lock_path}: {exc}") from exc
    except UnicodeError as exc:
        raise LockfileError(f"Lockfile {lock_path} is not valid UTF-8: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError(f"Invalid TOML in {lock_path}: {exc}") from exc

    version = data.get("version")
    if version != LOCKFILE_VERSION:
        raise LockfileError(
            f"Unsupported tools.lock version {version!r} in {lock_path} (expected {LOCKFILE_VERSION})."
        )
    unknown_top = set(data) - {"version", "tool"}
    if unknown_top:
        raise LockfileError(
            f"tools.lock has unknown top-level key(s): {', '.join(sorted(unknown_top))}"
        )
    raw_tools = data.get("tool", [])
    if not isinstance(raw_tools, list):
        raise LockfileError("tools.lock: 'tool' must be an array of tables ([[tool]]).")

    tools: dict[str, ToolPin] = {}
    for index, entry in enumerate(raw_tools):
        pin = _parse_tool(entry, index)
        if pin.name in tools:
            raise LockfileError(f"tools.lock: duplicate tool name '{pin.name}'.")
        tools[pin.name] = pin
    return Lockfile(version=LOCKFILE_VERSION, tools=tools, path=lock_path)
