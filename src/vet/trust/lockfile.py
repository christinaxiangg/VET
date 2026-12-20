"""Read and validate tools.lock.

tools.lock is TOML so it can be reviewed in diffs and parsed with the
standard library (tomllib). Each [[tool]] entry records the pinned version,
SHA-256, expected signer, approval date, the per-tool review checklist and
free-form evidence notes. Editing the file is a human decision; vet only
reads it.
"""

from __future__ import annotations

import re
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Any

from vet.core.errors import LockfileError
from vet.trust.models import CHECKLIST_FIELDS, Lockfile, ToolChecklist, ToolPin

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
}
_REQUIRED_TOOL_KEYS = (
    "name",
    "kind",
    "pinned_version",
    "sha256",
    "path",
    "publisher",
    "signer_subject",
    "signer_thumbprint",
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _require_str(entry: dict[str, Any], key: str, index: int) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise LockfileError(f"tools.lock: tool entry #{index + 1} is missing a non-empty '{key}'.")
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

    raw_signature_type = entry.get("signature_type", "Authenticode")
    if not isinstance(raw_signature_type, str) or not raw_signature_type.strip():
        raise LockfileError(
            f"tools.lock: tool '{name}' signature_type must be a non-empty string."
        )
    signature_type = raw_signature_type.strip()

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
        publisher=_require_str(entry, "publisher", index),
        signer_subject=_require_str(entry, "signer_subject", index),
        signer_thumbprint=_require_str(entry, "signer_thumbprint", index).replace(" ", "").upper(),
        signature_type=signature_type,
        approved_at=approved_at.strip() if isinstance(approved_at, str) and approved_at.strip() else None,
        approved_by=approved_by.strip() if isinstance(approved_by, str) and approved_by.strip() else None,
        checklist=ToolChecklist(**checklist_values),
        evidence=evidence,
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
