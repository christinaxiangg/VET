"""Shared helpers for the vet test suite."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from vet.core.models import (
    Artifact,
    CheckStatus,
    FileTypeInfo,
    Finding,
    PluginRun,
    Report,
    Severity,
    SourceInfo,
    utc_now,
)
from vet.core.risk import evaluate
from vet.intake.hashing import hash_bytes

REPO_ROOT = Path(__file__).resolve().parents[1]


def make_artifact(
    data: bytes = b"hello vet\n",
    *,
    name: str = "sample.txt",
    path: str = "C:/tmp/sample.txt",
    source: SourceInfo | None = None,
    kind: str = "text",
    extension: str | None = ".txt",
    extension_mismatch: bool = False,
) -> Artifact:
    hashes = hash_bytes(data)
    return Artifact(
        path=path,
        name=name,
        size_bytes=len(data),
        sha256=hashes.sha256,
        sha1=hashes.sha1,
        md5=hashes.md5,
        file_type=FileTypeInfo(
            kind=kind,
            description=kind,
            extension=extension,
            extension_mismatch=extension_mismatch,
            expected_kind=kind if extension_mismatch else None,
        ),
        source=source or SourceInfo(local_path=path),
    )


def make_finding(
    *,
    check: str = "test",
    severity: Severity = Severity.INFO,
    status: CheckStatus = CheckStatus.COMPLETE,
    title: str = "test finding",
    evidence: str = "",
    details: dict[str, Any] | None = None,
    rule_id: str = "",
    fingerprint: str = "",
) -> Finding:
    return Finding(
        check=check,
        severity=severity,
        status=status,
        title=title,
        evidence=evidence,
        details=details or {},
        rule_id=rule_id,
        fingerprint=fingerprint,
    )


def make_report(
    findings: list[Finding] | None = None,
    *,
    artifact: Artifact | None = None,
    plugins: tuple[PluginRun, ...] = (),
    scan_id: str | None = None,
    created_at: datetime | None = None,
) -> Report:
    items = tuple(findings or [])
    decision = evaluate(items)
    return Report(
        scan_id=scan_id or f"20261219-120000-{uuid.uuid4().hex[:6]}",
        created_at=created_at or utc_now(),
        vet_version="0.1.0",
        artifact=artifact or make_artifact(),
        findings=items,
        verdict=decision.verdict,
        complete=decision.complete,
        reasons=decision.reasons,
        plugins=plugins,
    )


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def write_config(tmp_path: Path, overrides: dict[str, Any] | None = None) -> Path:
    """Write a complete test config with state confined to tmp_path."""
    data: dict[str, Any] = {
        "storage": {"db_path": (tmp_path / "state" / "vet.db").as_posix()},
        "quarantine": {"path": (tmp_path / "quarantine").as_posix()},
        "logging": {
            "level": "DEBUG",
            "file": (tmp_path / "state" / "vet.log").as_posix(),
        },
        "download": {
            "max_size_mb": 16,
            "max_redirects": 5,
            "timeout_seconds": 5,
            "user_agent": "vet-tests",
        },
        "virustotal": {
            # Enabled with no API key: lookups report INCOMPLETE without any
            # network traffic, which is the real out-of-the-box behaviour.
            "enabled": True,
            "api_key": "",
            "base_url": "https://www.virustotal.com/api/v3",
            "timeout_seconds": 5,
            "cache_ttl_seconds": 3600,
            "not_found_cache_ttl_seconds": 600,
            "min_interval_seconds": 0,
        },
        "tools": {
            "lockfile": (REPO_ROOT / "tools.lock").as_posix(),
            "powershell": "powershell.exe",
            "inspect_timeout_seconds": 30,
        },
        # The shared test harness runs isolated plugins (dummy, fake scripted
        # plugins, single-provenance checks) to test other pipeline mechanics.
        # Tests exercising the coverage guard itself override this with an
        # explicit required list or null to use the policy profile.
        "risk": {"required_plugins": []},
    }
    if overrides:
        _deep_merge(data, overrides)
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path
