"""Dummy check used to prove the pipeline end to end.

It inspects nothing and always reports an informational, complete finding
containing vet's version and a UTC timestamp. It is not enabled by default;
select it with ``vet scan <file> --plugin dummy``.
"""

from __future__ import annotations

from vet import VET_VERSION
from vet.core.models import Artifact, CheckStatus, Finding, Severity, to_iso, utc_now
from vet.scanners.base import PluginMetadata, ScannerPlugin


class DummyCheck(ScannerPlugin):
    metadata = PluginMetadata(
        name="dummy",
        version="1.0.0",
        description="Built-in self-check that reports vet's version and a UTC timestamp.",
        kind="check",
        default_enabled=False,
    )

    def run(self, artifact: Artifact) -> list[Finding]:
        now = utc_now()
        timestamp = to_iso(now)
        return [
            Finding(
                check=self.metadata.name,
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="Dummy check completed",
                evidence=(
                    f"vet {VET_VERSION} ran the dummy check at {timestamp} "
                    f"on {artifact.name} (sha256 {artifact.sha256})."
                ),
                details={
                    "vet_version": VET_VERSION,
                    "timestamp": timestamp,
                    "artifact_sha256": artifact.sha256,
                },
            )
        ]
