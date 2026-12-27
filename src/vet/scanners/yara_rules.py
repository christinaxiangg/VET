"""Pinned YARA rule manifest loader.

A YARA ruleset is data, not code, but a changed or missing rule file changes a
verdict.  The manifest therefore records the upstream repository, the exact
commit, the license and the SHA-256 of every vendored rule file.  The core
loads and checks the manifest before starting the external YARA worker, and
the worker verifies every rule digest again before invoking ``yara64.exe``.

Every failure (missing manifest, malformed YAML, missing file, path traversal,
hash mismatch, stale snapshot) raises :class:`YaraRuleManifestError`; callers
turn that into an INCOMPLETE finding, never a clean result.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SOURCE_RE = re.compile(r"^https://")
_TOP_KEYS = {"source", "commit", "license", "retrieved_at", "files"}
_FILE_KEYS = {"path", "sha256", "source", "license"}
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,64}$")


class YaraRuleManifestError(Exception):
    """The pinned YARA ruleset is missing, malformed, changed or stale."""


@dataclass(frozen=True)
class YaraRuleEntry:
    path: Path
    relative_path: str
    sha256: str
    source: str
    license: str


@dataclass(frozen=True)
class YaraRuleSet:
    manifest_path: Path
    source: str
    commit: str
    license: str
    retrieved_at: date
    files: tuple[YaraRuleEntry, ...]


def _require_text(mapping: dict[str, Any], key: str, where: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise YaraRuleManifestError(f"{where}: '{key}' must be a non-empty string.")
    return value.strip()


def _require_https(value: str, where: str) -> str:
    if not _SOURCE_RE.match(value):
        raise YaraRuleManifestError(f"{where}: source must be an https:// URL.")
    return value


def load_rule_manifest(
    manifest_path: str | Path,
    *,
    max_age_days: int,
    now: datetime | None = None,
) -> YaraRuleSet:
    """Load and verify a pinned YARA rule manifest."""
    path = Path(manifest_path).expanduser()
    if not path.is_file():
        raise YaraRuleManifestError(f"YARA rule manifest not found: {path}")
    try:
        resolved = path.resolve()
        text = resolved.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise YaraRuleManifestError(f"YARA rule manifest is not valid UTF-8: {exc}") from exc
    except OSError as exc:
        raise YaraRuleManifestError(f"Cannot read YARA rule manifest {path}: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise YaraRuleManifestError(f"Invalid YAML in YARA rule manifest {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise YaraRuleManifestError(f"YARA rule manifest {path} must be a mapping.")
    unknown = set(raw) - _TOP_KEYS
    if unknown:
        raise YaraRuleManifestError(
            f"YARA rule manifest {path} has unknown key(s): {', '.join(sorted(unknown))}."
        )
    source = _require_https(_require_text(raw, "source", "manifest"), "manifest")
    commit = _require_text(raw, "commit", "manifest")
    if not _COMMIT_RE.match(commit.lower()):
        raise YaraRuleManifestError(
            "manifest: 'commit' must be a 7-64 character hexadecimal commit SHA."
        )
    license_name = _require_text(raw, "license", "manifest")
    raw_date = raw.get("retrieved_at")
    if isinstance(raw_date, datetime):
        retrieved = raw_date.date()
    elif isinstance(raw_date, date):
        retrieved = raw_date
    elif isinstance(raw_date, str) and raw_date.strip():
        try:
            retrieved = date.fromisoformat(raw_date.strip())
        except ValueError as exc:
            raise YaraRuleManifestError(
                "manifest: 'retrieved_at' must be an ISO date (YYYY-MM-DD)."
            ) from exc
    else:
        raise YaraRuleManifestError("manifest: 'retrieved_at' must be an ISO date (YYYY-MM-DD).")

    today = (now.astimezone().date() if now and now.tzinfo else now.date()) if now else date.today()
    age_days = (today - retrieved).days
    if age_days > max_age_days:
        raise YaraRuleManifestError(
            f"YARA ruleset snapshot is stale: retrieved {retrieved.isoformat()} "
            f"({age_days} days ago) exceeds yara.max_rule_age_days={max_age_days}."
        )
    if age_days < -1:
        raise YaraRuleManifestError(
            f"YARA ruleset retrieval date {retrieved.isoformat()} is in the future."
        )

    raw_files = raw.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise YaraRuleManifestError("manifest: 'files' must be a non-empty list.")

    base_dir = resolved.parent
    entries: list[YaraRuleEntry] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_files):
        where = f"manifest files[{index}]"
        if not isinstance(item, dict):
            raise YaraRuleManifestError(f"{where} must be a mapping.")
        unknown_file = set(item) - _FILE_KEYS
        if unknown_file:
            raise YaraRuleManifestError(
                f"{where} has unknown key(s): {', '.join(sorted(unknown_file))}."
            )
        relative = _require_text(item, "path", where).replace("\\", "/")
        rel_path = Path(relative)
        if rel_path.is_absolute() or ".." in rel_path.parts or ":" in relative:
            raise YaraRuleManifestError(
                f"{where}: rule path must stay inside the manifest directory: {relative!r}."
            )
        candidate = (base_dir / rel_path).resolve()
        try:
            candidate.relative_to(base_dir.resolve())
        except ValueError as exc:
            raise YaraRuleManifestError(
                f"{where}: rule path escapes the manifest directory: {relative!r}."
            ) from exc
        if relative in seen:
            raise YaraRuleManifestError(f"{where}: duplicate rule path {relative!r}.")
        seen.add(relative)
        expected = _require_text(item, "sha256", where).lower()
        if not _SHA256_RE.match(expected):
            raise YaraRuleManifestError(f"{where}: 'sha256' must be 64 hexadecimal characters.")
        item_source = _require_https(_require_text(item, "source", where), where)
        item_license = _require_text(item, "license", where)
        if not candidate.is_file():
            raise YaraRuleManifestError(f"Pinned YARA rule file is missing: {candidate}")
        try:
            observed = hashlib.sha256(candidate.read_bytes()).hexdigest()
        except OSError as exc:
            raise YaraRuleManifestError(
                f"Pinned YARA rule file could not be read: {candidate}: {exc}"
            ) from exc
        if observed != expected:
            raise YaraRuleManifestError(
                f"Pinned YARA rule file hash mismatch for {relative}: expected {expected}, "
                f"observed {observed}."
            )
        entries.append(
            YaraRuleEntry(
                path=candidate,
                relative_path=relative,
                sha256=expected,
                source=item_source,
                license=item_license,
            )
        )

    return YaraRuleSet(
        manifest_path=resolved,
        source=source,
        commit=commit.lower(),
        license=license_name,
        retrieved_at=retrieved,
        files=tuple(entries),
    )


def ruleset_for_worker(ruleset: YaraRuleSet) -> list[dict[str, str]]:
    """Serialize verified rules for the worker request (which re-verifies hashes)."""
    return [{"path": str(entry.path), "sha256": entry.sha256} for entry in ruleset.files]
