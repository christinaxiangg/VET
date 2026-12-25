"""Marker plugin: safe archive expansion is coordinated by the pipeline.

The plugin itself never extracts anything and its ``run`` always raises. The
pipeline intercepts instances of :class:`ArchivePlugin`, unpacks the archive
into fresh quarantine storage with limits, scans each extracted member as a
child artifact and aggregates the child verdicts.  It is disabled by default
and selected with ``--scan-archives`` (or ``--plugin archive``).
"""

from __future__ import annotations

from vet.core.models import Artifact, Finding
from vet.scanners.base import PluginMetadata, ScannerPlugin


class ArchivePlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="archive",
        version="1.0.0",
        description=(
            "Safely unpacks ZIP and tar archives and scans each extracted member as a "
            "child artifact."
        ),
        kind="archive",
        default_enabled=False,
        execution="builtin",
    )

    def run(self, artifact: Artifact) -> list[Finding]:
        raise RuntimeError(
            "ArchivePlugin is intercepted by the scan pipeline and must not be run directly."
        )
