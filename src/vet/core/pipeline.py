"""Scan pipeline: artifact -> plugins -> findings -> risk engine -> stored report.

The pipeline is the only component that decides verdicts and writes reports.
Plugins are isolated from storage: each one gets a namespaced cache only, and
any plugin that declares ``requires_tool`` is skipped as INCOMPLETE unless the
Trust Manager verifies that tool against tools.lock.

Boundaries enforced here:
  * External plugins (``metadata.execution == "external"``) never run in this
    process. Their worker request is executed by ``vet.scanners.worker`` in a
    child process with a fresh temporary working directory, an allowlisted
    environment, a timeout and bounded output; failures are INCOMPLETE.
  * Artifact provenance checks run automatically when an artifact carries
    explicit expectations and the ``artifact`` plugin was not selected.
  * ZIP/tar archives selected for expansion are unpacked safely into fresh
    quarantine storage and each member is scanned as a child artifact; the
    parent verdict aggregates the worst child and any incomplete child.
  * Local files scanned in place are re-hashed before scanning, after every
    external plugin and after the plugin loop; if the bytes change, all
    findings, plugin runs and children are discarded and the result is a
    single INCOMPLETE ``integrity`` finding (REVIEW, never PASS).
"""

from __future__ import annotations

import copy
import hmac
import logging
import secrets
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path

from vet import VET_VERSION
from vet.core.config import Config
from vet.core.errors import LockfileError
from vet.core.models import (
    REPORT_SCHEMA_VERSION,
    Artifact,
    CheckStatus,
    Finding,
    PluginRun,
    ProvenanceExpectation,
    Report,
    Severity,
    SignatureInfo,
    SourceInfo,
    Verdict,
    utc_now,
)
from vet.core.risk import evaluate
from vet.intake.archive import (
    ArchiveLimitError,
    ArchiveUnsafeError,
    ArchiveUnsupportedError,
    extract_archive,
    looks_like_archive,
)
from vet.intake.filetype import detect_file_type
from vet.intake.hashing import hash_file
from vet.intake.local import build_local_artifact, snapshot_to_quarantine
from vet.intake.quarantine import Quarantine, remove_tree
from vet.scanners.archive import ArchivePlugin
from vet.scanners.base import (
    PLUGIN_EXECUTION_CLASSES,
    ExternalScannerPlugin,
    ScannerPlugin,
)
from vet.scanners.registry import build_builtin_plugin, build_plugins
from vet.scanners.worker import execute_worker
from vet.storage.db import Database
from vet.trust.authenticode import inspect_pe_windows
from vet.trust.lockfile import load_lockfile
from vet.trust.verifier import TrustManager

logger = logging.getLogger(__name__)


def new_scan_id(now: datetime) -> str:
    """Time-prefixed, hard-to-collide, easy-to-type scan identifier."""
    return f"{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


class ScanEngine:
    def __init__(
        self,
        config: Config,
        db: Database,
        *,
        trust: TrustManager | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.config = config
        self.db = db
        self._trust = trust
        self._clock = clock

    # ------------------------------------------------------------------ public
    def scan_path(
        self,
        path: str | Path,
        plugin_names: Sequence[str] | None = None,
        *,
        snapshot: bool = False,
        expectation: ProvenanceExpectation | None = None,
    ) -> Report:
        """Scan a local file read-only (never copied, moved or executed unless snapshot).

        With ``snapshot=True`` the file is copied into immutable quarantine
        storage first and the scan runs on that copy. ``expectation`` attaches
        explicit provenance expectations to the artifact before scanning.
        """
        artifact = build_local_artifact(path)
        if expectation is not None:
            artifact = replace(artifact, expectation=expectation)
        if snapshot:
            artifact = snapshot_to_quarantine(
                artifact, Quarantine(self.config.quarantine.path)
            )
        return self.scan_artifact(artifact, plugin_names)

    def scan_artifact(
        self, artifact: Artifact, plugin_names: Sequence[str] | None = None
    ) -> Report:
        """Run the selected plugins on an artifact, evaluate it and persist the report."""
        plugins = list(build_plugins(self.config, self.db, plugin_names))
        report = self._scan_with_plugins(artifact, plugins)
        self.db.save_report(report)
        logger.info(
            "scan stored id=%s verdict=%s complete=%s findings=%d children=%d",
            report.scan_id,
            report.verdict.value,
            report.complete,
            len(report.findings),
            len(report.children),
        )
        return report

    # --------------------------------------------------------------- scanning
    def _scan_with_plugins(
        self, artifact: Artifact, base_plugins: list[ScannerPlugin]
    ) -> Report:
        """Scan one artifact with the given explicit plugin list (no persistence)."""
        effective: list[ScannerPlugin] = list(base_plugins)
        # Explicit provenance expectations automatically enable the built-in
        # artifact provenance check unless the caller already selected it.
        if not artifact.expectation.is_empty and not any(
            plugin.metadata.name == "artifact" for plugin in effective
        ):
            effective.append(build_builtin_plugin("artifact", self.config, self.db))

        logger.info(
            "scan start artifact=%s sha256=%s plugins=%s",
            artifact.name,
            artifact.sha256,
            [plugin.metadata.name for plugin in effective],
        )

        # In-place local scans are the only case where the bytes can be
        # modified by another process between hashing and scanning. Quarantine
        # downloads, snapshots and extracted archive members are immutable.
        in_place = (
            not artifact.quarantined
            and artifact.parent_sha256 is None
            and artifact.source.local_path is not None
            and artifact.depth == 0
        )

        integrity_failure: str | None = None
        if in_place:
            integrity_failure = self._check_integrity(artifact)

        findings: list[Finding] = []
        runs: list[PluginRun] = []
        children: list[Report] = []

        if integrity_failure is not None:
            findings = [self._integrity_finding(artifact, integrity_failure)]
        else:
            for plugin in effective:
                if isinstance(plugin, ArchivePlugin):
                    run, plugin_findings, plugin_children = self._run_archive_plugin(
                        plugin, artifact, base_plugins
                    )
                    runs.append(run)
                    findings.extend(plugin_findings)
                    children.extend(plugin_children)
                else:
                    run, plugin_findings = self._run_plugin(plugin, artifact)
                    runs.append(run)
                    findings.extend(plugin_findings)
                if in_place and plugin.metadata.execution == "external":
                    integrity_failure = self._check_integrity(artifact)
                    if integrity_failure is not None:
                        break
            if integrity_failure is None and in_place:
                integrity_failure = self._check_integrity(artifact)
            if integrity_failure is not None:
                # Discard every result derived from bytes that changed.
                findings = [self._integrity_finding(artifact, integrity_failure)]
                runs = []
                children = []

        enriched = artifact
        if integrity_failure is None:
            enriched = self._enrich_artifact_signature(artifact, findings)

        decision = evaluate(findings)
        now = self._clock()
        return Report(
            scan_id=new_scan_id(now),
            created_at=now,
            vet_version=VET_VERSION,
            artifact=enriched,
            findings=tuple(findings),
            verdict=decision.verdict,
            complete=decision.complete,
            reasons=decision.reasons,
            plugins=tuple(runs),
            children=tuple(children),
            report_schema_version=REPORT_SCHEMA_VERSION,
        )

    # -------------------------------------------------------------- TOCTOU
    @staticmethod
    def _check_integrity(artifact: Artifact) -> str | None:
        """Re-hash an in-place local artifact; return a failure detail or None."""
        try:
            observed = hash_file(artifact.path).sha256
        except OSError as exc:
            return f"Artifact could not be re-hashed: {type(exc).__name__}: {exc}"
        if not hmac.compare_digest(observed, artifact.sha256):
            return (
                "Artifact SHA-256 changed during scanning: "
                f"expected {artifact.sha256}, observed {observed}"
            )
        return None

    @staticmethod
    def _integrity_finding(artifact: Artifact, detail: str) -> Finding:
        return Finding(
            check="integrity",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="Artifact bytes changed or became unreadable during the scan",
            evidence=(
                f"{detail} All findings were discarded because the scanned bytes are not "
                "the bytes that were hashed."
            ),
            details={
                "check": "integrity",
                "expected_sha256": artifact.sha256,
                "path": artifact.path,
            },
        )

    @staticmethod
    def _enrich_artifact_signature(artifact: Artifact, findings: list[Finding]) -> Artifact:
        for finding in findings:
            raw = finding.details.get("signature")
            if isinstance(raw, dict):
                try:
                    info = SignatureInfo.from_dict(raw)
                except Exception:
                    continue
                return replace(artifact, signature=info)
        return artifact

    # --------------------------------------------------------------- plugins
    def _run_plugin(
        self, plugin: ScannerPlugin, artifact: Artifact
    ) -> tuple[PluginRun, list[Finding]]:
        meta = plugin.metadata
        started = time.perf_counter()
        tool_version: str | None = None
        signature_db_version: str | None = None
        tool_verified: bool | None = None
        exit_code: int | None = None
        timed_out = False
        worker_version: str | None = None
        sandbox_mode: str | None = None
        findings: list[Finding]

        execution = getattr(meta, "execution", "")
        if execution not in PLUGIN_EXECUTION_CLASSES:
            logger.warning(
                "plugin %s not run: invalid execution class %r", meta.name, execution
            )
            findings = [
                Finding(
                    check=meta.name,
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Plugin has an invalid execution class",
                    evidence=(
                        f"metadata.execution {execution!r} is not one of "
                        f"{', '.join(PLUGIN_EXECUTION_CLASSES)}; the plugin was not run."
                    ),
                )
            ]
        elif execution == "external":
            if not isinstance(plugin, ExternalScannerPlugin) or not meta.requires_tool:
                logger.warning(
                    "external plugin %s not run: not configured for worker execution",
                    meta.name,
                )
                findings = [
                    Finding(
                        check=meta.name,
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title="External plugin is not configured for worker execution",
                        evidence=(
                            "An external plugin must subclass ExternalScannerPlugin and "
                            f"declare requires_tool; '{meta.name}' was not run."
                        ),
                    )
                ]
            else:
                tool_verified, tool_version, reasons = self._verify_tool(meta.requires_tool)
                if not tool_verified:
                    blocked_reason = "; ".join(reasons) or "the required tool is not trusted"
                    logger.warning("plugin %s skipped: %s", meta.name, blocked_reason)
                    findings = [
                        Finding(
                            check=meta.name,
                            severity=Severity.LOW,
                            status=CheckStatus.INCOMPLETE,
                            title=(
                                f"Skipped: required tool '{meta.requires_tool}' is not trusted"
                            ),
                            evidence=blocked_reason,
                        )
                    ]
                else:
                    request: dict[str, object] | None = None
                    command: list[str] | None = None
                    try:
                        built = plugin.build_worker_request(artifact)
                        if not isinstance(built, dict):
                            raise TypeError("build_worker_request must return a dict")
                        built_command = plugin.worker_command()
                    except Exception as exc:
                        logger.exception(
                            "external plugin %s could not build a worker request", meta.name
                        )
                        findings = [
                            Finding(
                                check=meta.name,
                                severity=Severity.LOW,
                                status=CheckStatus.INCOMPLETE,
                                title="External plugin failed to build a worker request",
                                evidence=f"{type(exc).__name__}: {exc}",
                            )
                        ]
                    else:
                        request = built
                        command = built_command
                    if request is not None:
                        sandbox_mode = "process"
                        outcome = execute_worker(
                            request,
                            command=command,
                            timeout_seconds=meta.timeout_seconds,
                        )
                        exit_code = outcome.exit_code
                        timed_out = outcome.timed_out
                        worker_version = outcome.worker_version
                        signature_db_version = outcome.signature_db_version
                        if tool_version is None and outcome.tool_version:
                            tool_version = outcome.tool_version
                        if not outcome.ok or not outcome.findings:
                            evidence = (
                                outcome.error or "Worker returned no usable findings."
                            )
                            logger.warning(
                                "external plugin %s worker failed: %s", meta.name, evidence
                            )
                            findings = [
                                Finding(
                                    check=meta.name,
                                    severity=Severity.LOW,
                                    status=CheckStatus.INCOMPLETE,
                                    title="External scanner worker failed",
                                    evidence=evidence,
                                    details={
                                        "timed_out": outcome.timed_out,
                                        "exit_code": outcome.exit_code,
                                    },
                                )
                            ]
                        else:
                            findings = [
                                copy.deepcopy(finding) for finding in outcome.findings
                            ]
                            if not findings:
                                findings = [
                                    Finding(
                                        check=meta.name,
                                        severity=Severity.LOW,
                                        status=CheckStatus.INCOMPLETE,
                                        title="External scanner worker returned no findings",
                                        evidence=(
                                            "A worker must return at least one finding; an "
                                            "empty result is treated as incomplete."
                                        ),
                                    )
                                ]
        else:
            # Built-in plugin: part of vet's trusted computing base, run in-process.
            blocked_reason: str | None = None
            if meta.requires_tool:
                tool_verified, tool_version, reasons = self._verify_tool(meta.requires_tool)
                if not tool_verified:
                    blocked_reason = "; ".join(reasons) or "the required tool is not trusted"

            if blocked_reason is not None:
                logger.warning("plugin %s skipped: %s", meta.name, blocked_reason)
                findings = [
                    Finding(
                        check=meta.name,
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title=f"Skipped: required tool '{meta.requires_tool}' is not trusted",
                        evidence=blocked_reason,
                    )
                ]
            else:
                try:
                    # Deep-copy at the boundary: the pipeline owns the findings it
                    # evaluates and stores, so a plugin cannot mutate them later.
                    findings = [copy.deepcopy(finding) for finding in plugin.run(artifact)]
                except Exception as exc:  # a broken plugin must fail closed, never PASS
                    logger.exception("plugin %s raised an exception", meta.name)
                    findings = [
                        Finding(
                            check=meta.name,
                            severity=Severity.LOW,
                            status=CheckStatus.INCOMPLETE,
                            title="Plugin failed to complete",
                            evidence=f"{type(exc).__name__}: {exc}",
                        )
                    ]
                if not findings:
                    findings = [
                        Finding(
                            check=meta.name,
                            severity=Severity.LOW,
                            status=CheckStatus.INCOMPLETE,
                            title="Plugin returned no findings",
                            evidence=(
                                "A plugin must return at least one finding; an empty result is "
                                "treated as incomplete."
                            ),
                        )
                    ]

        duration_ms = int((time.perf_counter() - started) * 1000)
        run = PluginRun(
            name=meta.name,
            version=meta.version,
            duration_ms=duration_ms,
            kind=meta.kind,
            tool=meta.requires_tool,
            tool_version=tool_version,
            signature_db_version=signature_db_version,
            tool_verified=tool_verified,
            exit_code=exit_code,
            timed_out=timed_out,
            worker_version=worker_version,
            sandbox_mode=sandbox_mode,
        )
        return run, findings

    def _verify_tool(self, tool_name: str) -> tuple[bool, str | None, tuple[str, ...]]:
        try:
            manager = self._trust_manager()
        except LockfileError as exc:
            return False, None, (f"Trust store unavailable: {exc}",)
        result = manager.verify(tool_name, now=self._clock())
        self.db.record_tool_verification(result)
        return result.trusted, result.observed_version, result.reasons

    def _trust_manager(self) -> TrustManager:
        if self._trust is None:
            tools = self.config.tools
            lockfile = load_lockfile(tools.lockfile)
            inspector = partial(inspect_pe_windows, powershell=tools.powershell)
            self._trust = TrustManager(
                lockfile, inspector=inspector, timeout=tools.inspect_timeout_seconds
            )
        return self._trust

    # --------------------------------------------------------------- archives
    def _run_archive_plugin(
        self,
        plugin: ArchivePlugin,
        artifact: Artifact,
        base_plugins: list[ScannerPlugin],
    ) -> tuple[PluginRun, list[Finding], list[Report]]:
        meta = plugin.metadata
        started = time.perf_counter()
        try:
            findings, children = self._handle_archive(artifact, base_plugins)
        except Exception as exc:  # fail closed if archive coordination breaks
            logger.exception("archive handling raised an exception")
            findings = [
                Finding(
                    check=meta.name,
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Archive check failed to complete",
                    evidence=f"{type(exc).__name__}: {exc}",
                    details={"check": "archive"},
                )
            ]
            children = []
        duration_ms = int((time.perf_counter() - started) * 1000)
        run = PluginRun(
            name=meta.name,
            version=meta.version,
            duration_ms=duration_ms,
            kind=meta.kind,
        )
        return run, findings, children

    def _handle_archive(
        self, artifact: Artifact, base_plugins: list[ScannerPlugin]
    ) -> tuple[list[Finding], list[Report]]:
        limits = self.config.archive
        if not looks_like_archive(artifact.path, artifact.file_type):
            return [
                Finding(
                    check="archive",
                    severity=Severity.INFO,
                    status=CheckStatus.COMPLETE,
                    title="Not an archive",
                    evidence=(
                        "Archive expansion was requested, but the artifact is not a recognized "
                        "ZIP or tar archive; no members were extracted."
                    ),
                    details={"archive": False, "check": "archive"},
                )
            ], []

        if artifact.depth >= limits.max_depth:
            return [
                Finding(
                    check="archive",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Archive nesting depth limit reached",
                    evidence=(
                        f"Archive at depth {artifact.depth} was not expanded because "
                        f"archive.max_depth is {limits.max_depth}."
                    ),
                    details={
                        "check": "archive",
                        "depth": artifact.depth,
                        "max_depth": limits.max_depth,
                    },
                )
            ], []

        quarantine = Quarantine(self.config.quarantine.path)
        try:
            extraction_dir = quarantine.new_extraction_dir(artifact.sha256)
        except Exception as exc:
            return [
                Finding(
                    check="archive",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Archive extraction directory could not be created",
                    evidence=f"{type(exc).__name__}: {exc}",
                    details={"check": "archive"},
                )
            ], []

        try:
            entries = extract_archive(artifact.path, extraction_dir, limits)
        except (ArchiveUnsafeError, ArchiveLimitError) as exc:
            remove_tree(extraction_dir)
            return [
                Finding(
                    check="archive",
                    severity=Severity.HIGH,
                    status=CheckStatus.COMPLETE,
                    title="Unsafe archive rejected",
                    evidence=str(exc),
                    details={"check": "archive", "unsafe": True},
                )
            ], []
        except ArchiveUnsupportedError as exc:
            remove_tree(extraction_dir)
            return [
                Finding(
                    check="archive",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Archive could not be safely unpacked",
                    evidence=str(exc),
                    details={"check": "archive", "supported": False},
                )
            ], []
        except Exception as exc:
            remove_tree(extraction_dir)
            return [
                Finding(
                    check="archive",
                    severity=Severity.LOW,
                    status=CheckStatus.INCOMPLETE,
                    title="Archive could not be safely unpacked",
                    evidence=f"{type(exc).__name__}: {exc}",
                    details={"check": "archive"},
                )
            ], []

        summary = Finding(
            check="archive",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title=f"Archive safely unpacked ({len(entries)} file(s))",
            evidence=(
                f"Extracted {len(entries)} regular file(s) into isolated quarantine storage "
                f"at depth {artifact.depth + 1} for scanning; nothing was executed."
            ),
            details={
                "check": "archive",
                "entries": len(entries),
                "depth": artifact.depth + 1,
                "extracted_dir": str(extraction_dir),
            },
        )
        aggregate: list[Finding] = []
        children: list[Report] = []

        for entry in entries:
            try:
                hashes = hash_file(entry.path)
                file_type = detect_file_type(entry.path, entry.name)
                size_bytes = entry.path.stat().st_size
            except OSError as exc:
                aggregate.append(
                    Finding(
                        check="archive",
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title=f"Archive member could not be read: {entry.container_path}",
                        evidence=f"{type(exc).__name__}: {exc}",
                        details={
                            "container_path": entry.container_path,
                            "name": entry.name,
                            "complete": False,
                            "depth": artifact.depth + 1,
                        },
                    )
                )
                continue

            child_artifact = Artifact(
                path=str(entry.path),
                name=entry.name,
                size_bytes=size_bytes,
                sha256=hashes.sha256,
                sha1=hashes.sha1,
                md5=hashes.md5,
                file_type=file_type,
                source=SourceInfo(),
                quarantined=True,
                expectation=ProvenanceExpectation(),
                signature=None,
                subject_kind="archive_member",
                parent_sha256=artifact.sha256,
                container_path=entry.container_path,
                depth=artifact.depth + 1,
            )
            try:
                child_report = self._scan_with_plugins(child_artifact, base_plugins)
            except Exception as exc:
                logger.exception("archive member scan raised an exception")
                aggregate.append(
                    Finding(
                        check="archive",
                        severity=Severity.LOW,
                        status=CheckStatus.INCOMPLETE,
                        title=f"Archive member scan failed: {entry.container_path}",
                        evidence=f"{type(exc).__name__}: {exc}",
                        details={
                            "container_path": entry.container_path,
                            "name": entry.name,
                            "sha256": hashes.sha256,
                            "complete": False,
                            "depth": artifact.depth + 1,
                        },
                    )
                )
                continue
            children.append(child_report)
            aggregate.append(self._aggregate_child_finding(child_report))

        return [summary, *aggregate], children

    @staticmethod
    def _aggregate_child_finding(child: Report) -> Finding:
        details = {
            "container_path": child.artifact.container_path,
            "name": child.artifact.name,
            "sha256": child.artifact.sha256,
            "verdict": child.verdict.value,
            "complete": child.complete,
            "depth": child.artifact.depth,
        }
        if child.verdict is Verdict.REJECT:
            severity = Severity.HIGH
            status = CheckStatus.COMPLETE if child.complete else CheckStatus.INCOMPLETE
            title = f"Archive member rejected: {child.artifact.name}"
        elif not child.complete:
            severity = Severity.LOW
            status = CheckStatus.INCOMPLETE
            title = f"Archive member scan incomplete: {child.artifact.name}"
        elif child.verdict is Verdict.REVIEW:
            severity = Severity.MEDIUM
            status = CheckStatus.COMPLETE
            title = f"Archive member requires review: {child.artifact.name}"
        else:
            severity = Severity.INFO
            status = CheckStatus.COMPLETE
            title = f"Archive member passed: {child.artifact.name}"
        return Finding(
            check="archive",
            severity=severity,
            status=status,
            title=title,
            evidence=(
                f"Member {child.artifact.container_path or child.artifact.name} "
                f"(sha256 {child.artifact.sha256}) scanned at depth {child.artifact.depth}: "
                f"verdict {child.verdict.value}, complete={child.complete}."
            ),
            details=details,
        )
