"""Shared scan workflows used by both the CLI and the desktop GUI.

Every entry point (``vet scan``, ``vet download``, ``vet package``, ``vet repo``
and the GUI) resolves plugin selections and drives intake and scanning through
these helpers so the CLI and GUI cannot drift into separate verdict paths.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from vet.core.config import Config
from vet.core.models import Artifact, ProvenanceExpectation, Report
from vet.core.pipeline import ScanEngine
from vet.intake.package import fetch_package
from vet.intake.quarantine import Quarantine
from vet.intake.repo import fetch_repo
from vet.scanners.registry import (
    PACKAGE_PLUGIN_NAMES,
    REPO_PLUGIN_NAMES,
    default_plugin_names,
    resolve_plugin_names,
)
from vet.storage.db import Database

logger = logging.getLogger(__name__)


def resolve_scan_plugins(
    plugin_names: Sequence[str] | None = None,
    *,
    recommended: Sequence[str] | None = None,
    scan_archives: bool = False,
) -> list[str]:
    """Resolve the plugin list shared by CLI and GUI entry points.

    * Explicit ``plugin_names`` always win.
    * Otherwise ``recommended`` (package/repo profiles) is used when given.
    * Otherwise the registry's default-enabled plugins are used.
    * ``scan_archives=True`` appends the archive plugin if it is not selected.
    """
    if plugin_names:
        names = resolve_plugin_names(plugin_names)
    elif recommended:
        names = resolve_plugin_names(recommended)
    else:
        names = list(default_plugin_names())
    if scan_archives and "archive" not in names:
        names.append("archive")
    return names


def _apply_markers(
    artifact: Artifact,
    *,
    expectation: ProvenanceExpectation | None,
    confidential: bool | None,
    config: Config,
) -> Artifact:
    if expectation is not None:
        artifact = replace(artifact, expectation=expectation)
    marker = config.privacy.default_confidential if confidential is None else confidential
    if marker or artifact.expectation.confidential:
        artifact = replace(artifact, confidential=True)
    return artifact


def _scan_artifact(
    config: Config,
    db: Database,
    artifact: Artifact,
    plugin_names: Sequence[str] | None,
    *,
    recommended: Sequence[str] | None,
    scan_archives: bool,
    expectation: ProvenanceExpectation | None,
    confidential: bool | None,
    refresh_lookups: bool,
    upload_to_virustotal: bool,
    cancel_event: threading.Event | None,
    profile: str = "default",
) -> Report:
    selected = resolve_scan_plugins(
        plugin_names, recommended=recommended, scan_archives=scan_archives
    )
    prepared = _apply_markers(
        artifact, expectation=expectation, confidential=confidential, config=config
    )
    return ScanEngine(config, db).scan_artifact(
        prepared,
        selected,
        refresh_lookups=refresh_lookups,
        upload_to_virustotal=upload_to_virustotal,
        cancel_event=cancel_event,
        profile=profile,
    )


def scan_local(
    config: Config,
    db: Database,
    path: str | Path,
    *,
    plugin_names: Sequence[str] | None = None,
    expectation: ProvenanceExpectation | None = None,
    snapshot: bool = False,
    confidential: bool | None = None,
    scan_archives: bool = False,
    refresh_lookups: bool = False,
    upload_to_virustotal: bool = False,
    cancel_event: threading.Event | None = None,
) -> Report:
    """Scan one local file in place (or snapshot it) through the core pipeline."""
    selected = resolve_scan_plugins(plugin_names, scan_archives=scan_archives)
    return ScanEngine(config, db).scan_path(
        path,
        selected,
        snapshot=snapshot,
        expectation=expectation,
        confidential=confidential,
        refresh_lookups=refresh_lookups,
        upload_to_virustotal=upload_to_virustotal,
        cancel_event=cancel_event,
    )


def scan_package(
    config: Config,
    db: Database,
    registry: str,
    name: str,
    version: str | None = None,
    *,
    plugin_names: Sequence[str] | None = None,
    scan_archives: bool = False,
    confidential: bool | None = None,
    refresh_lookups: bool = False,
    upload_to_virustotal: bool = False,
    cancel_event: threading.Event | None = None,
    expectation: ProvenanceExpectation | None = None,
) -> Report:
    """Fetch one registry package into quarantine and scan it without executing code."""
    logger.info(
        "workflow package start registry=%s name=%s version=%s refresh_lookups=%s "
        "upload_to_virustotal=%s",
        registry,
        name,
        version or "latest",
        refresh_lookups,
        upload_to_virustotal,
    )
    artifact = fetch_package(
        registry,
        name,
        version,
        config=config,
        quarantine=Quarantine(config.quarantine.path),
    )
    report = _scan_artifact(
        config,
        db,
        artifact,
        plugin_names,
        recommended=PACKAGE_PLUGIN_NAMES,
        profile="package",
        scan_archives=scan_archives,
        expectation=expectation,
        confidential=confidential,
        refresh_lookups=refresh_lookups,
        upload_to_virustotal=upload_to_virustotal,
        cancel_event=cancel_event,
    )
    logger.info(
        "workflow package finish registry=%s name=%s version=%s sha256=%s verdict=%s",
        artifact.package.registry if artifact.package else registry,
        artifact.package.name if artifact.package else name,
        artifact.package.version if artifact.package else (version or ""),
        artifact.sha256,
        report.verdict.value,
    )
    return report


def scan_repo(
    config: Config,
    db: Database,
    url: str,
    *,
    ref: str | None = None,
    plugin_names: Sequence[str] | None = None,
    scan_archives: bool = False,
    confidential: bool | None = None,
    refresh_lookups: bool = False,
    upload_to_virustotal: bool = False,
    cancel_event: threading.Event | None = None,
    expectation: ProvenanceExpectation | None = None,
) -> Report:
    """Fetch one GitHub repository tarball into quarantine and scan it statically."""
    logger.info(
        "workflow repo start url=%s ref=%s refresh_lookups=%s upload_to_virustotal=%s",
        url,
        ref or "default",
        refresh_lookups,
        upload_to_virustotal,
    )
    artifact = fetch_repo(
        url,
        config=config,
        quarantine=Quarantine(config.quarantine.path),
        ref=ref,
    )
    report = _scan_artifact(
        config,
        db,
        artifact,
        plugin_names,
        recommended=REPO_PLUGIN_NAMES,
        profile="repo",
        scan_archives=scan_archives,
        expectation=expectation,
        confidential=confidential,
        refresh_lookups=refresh_lookups,
        upload_to_virustotal=upload_to_virustotal,
        cancel_event=cancel_event,
    )
    repository = artifact.repository
    logger.info(
        "workflow repo finish repo=%s commit=%s sha256=%s verdict=%s",
        repository.full_name if repository else url,
        repository.commit_sha if repository else "",
        artifact.sha256,
        report.verdict.value,
    )
    return report


__all__ = [
    "resolve_scan_plugins",
    "scan_local",
    "scan_package",
    "scan_repo",
]
