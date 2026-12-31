from __future__ import annotations

import io
import tarfile
import zipfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from helpers import make_finding, write_config
from vet.core.config import load_config
from vet.core.errors import IntakeError
from vet.core.models import (
    CheckStatus,
    Finding,
    PluginRun,
    ProvenanceExpectation,
    Severity,
    SignatureInfo,
    SourceInfo,
    Verdict,
)
from vet.core.pipeline import ScanEngine
from vet.intake.hashing import hash_file
from vet.intake.local import build_local_artifact, snapshot_to_quarantine
from vet.intake.quarantine import Quarantine
from vet.scanners.archive import ArchivePlugin
from vet.scanners.base import (
    ExternalScannerPlugin,
    PluginMetadata,
    ScannerPlugin,
)
from vet.scanners.worker import WorkerOutcome
from vet.storage.db import Database
from vet.trust.models import CheckResult, ToolVerification

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)


# ------------------------------------------------------------------- helpers
def make_engine(
    tmp_path: Path, *, trust=None, archive_overrides: dict | None = None
) -> ScanEngine:
    overrides = {"archive": archive_overrides} if archive_overrides else None
    config = load_config(write_config(tmp_path, overrides))
    return ScanEngine(
        config, Database(config.storage.db_path), trust=trust, clock=lambda: NOW
    )


def zip_bytes(
    entries: list[tuple[str, bytes]], *, compression: int = zipfile.ZIP_DEFLATED
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as bundle:
        for name, data in entries:
            bundle.writestr(name, data)
    return buffer.getvalue()


def write_zip(tmp_path: Path, name: str, entries: list[tuple[str, bytes]]) -> Path:
    path = tmp_path / name
    path.write_bytes(zip_bytes(entries))
    return path


def tar_gz_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 1_700_000_000
            bundle.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def files_under(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return [path for path in root.rglob("*") if path.is_file()]


def use_plugins(monkeypatch, *plugins: ScannerPlugin) -> None:
    monkeypatch.setattr(
        "vet.core.pipeline.build_plugins",
        lambda config, db, names, **kwargs: list(plugins),
    )


class ScriptedPlugin(ScannerPlugin):
    def __init__(
        self,
        name: str = "fake",
        *,
        findings: list[Finding] | None = None,
        script=None,
    ) -> None:
        self.metadata = PluginMetadata(
            name=name,
            version="1.0.0",
            description="scripted test plugin",
            kind="check",
            default_enabled=False,
            execution="builtin",
        )
        super().__init__(None)
        self.findings = findings or [make_finding(check=name, title="clean")]
        self.script = script
        self.calls: list = []

    def run(self, artifact):
        self.calls.append(artifact)
        if self.script is not None:
            return self.script(artifact)
        return [make_finding(**finding.to_dict()) for finding in self.findings]


class VerdictPlugin(ScannerPlugin):
    def __init__(self, verdicts: dict[str, str] | None = None) -> None:
        self.metadata = PluginMetadata(
            name="verdict",
            version="1.0.0",
            description="name-driven test verdicts",
            default_enabled=False,
            execution="builtin",
        )
        super().__init__(None)
        self.verdicts = verdicts or {}
        self.calls: list[str] = []

    def run(self, artifact):
        self.calls.append(artifact.name)
        verdict = self.verdicts.get(artifact.name, "clean")
        if verdict == "clean":
            finding = make_finding(check="verdict", title=f"clean: {artifact.name}")
        elif verdict == "reject":
            finding = make_finding(
                check="verdict",
                severity=Severity.CRITICAL,
                status=CheckStatus.COMPLETE,
                title=f"malware: {artifact.name}",
            )
        elif verdict == "review":
            finding = make_finding(
                check="verdict",
                severity=Severity.MEDIUM,
                status=CheckStatus.COMPLETE,
                title=f"suspicious: {artifact.name}",
            )
        elif verdict == "incomplete":
            finding = make_finding(
                check="verdict",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title=f"could not scan: {artifact.name}",
            )
        elif verdict == "reject_incomplete":
            finding = make_finding(
                check="verdict",
                severity=Severity.CRITICAL,
                status=CheckStatus.INCOMPLETE,
                title=f"detected but partial: {artifact.name}",
            )
        else:  # pragma: no cover - test helper misuse
            raise AssertionError(verdict)
        return [finding]


class ExternalAdapter(ExternalScannerPlugin):
    def __init__(self, name: str = "external") -> None:
        self.metadata = PluginMetadata(
            name=name,
            version="1.0.0",
            description="test external adapter",
            kind="scanner",
            requires_tool="demo-scanner",
            execution="external",
            timeout_seconds=4.0,
        )
        super().__init__(None)
        self.built: list = []
        self.run_calls = 0

    def build_worker_request(self, artifact):
        self.built.append(artifact)
        return {"adapter": "selftest"}

    def worker_command(self):
        return ["fake-worker"]

    def run(self, artifact):
        self.run_calls += 1
        return super().run(artifact)


def trusted_result() -> ToolVerification:
    return ToolVerification(
        tool="demo-scanner",
        status="trusted",
        trusted=True,
        pinned_version="1.2.3",
        observed_version="1.2.3",
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path="C:/tool/scan.exe",
        checks=(CheckResult("signature", True, "verified"),),
        reasons=("All trust checks passed.",),
        verified_at=NOW,
    )


class FakeTrust:
    def __init__(self, result: ToolVerification) -> None:
        self.result = result
        self.calls: list[str] = []

    def verify(self, tool_name: str, *, now=None) -> ToolVerification:
        self.calls.append(tool_name)
        return self.result


def install_worker(monkeypatch, handler):
    calls: list[dict] = []

    def fake_execute_worker(request, *, command=None, timeout_seconds=None):
        calls.append(
            {
                "request": request,
                "command": command,
                "timeout_seconds": timeout_seconds,
            }
        )
        return handler(request)

    monkeypatch.setattr("vet.core.pipeline.execute_worker", fake_execute_worker)
    return calls


def sample_signature(**overrides) -> SignatureInfo:
    defaults = {
        "method": "authenticode",
        "status": "Valid",
        "signer_subject": "CN=Acme, O=Acme Corporation",
        "signer_thumbprint": "ABCDEF0123456789",
        "issuer": "CN=Acme Root CA",
        "chain_trusted": True,
        "timestamp_present": True,
        "publisher_company": "Acme Corporation",
        "signature_type": "Authenticode",
        "identity": "CN=Acme, O=Acme Corporation",
        "detail": "The signature is valid.",
        "verified": True,
    }
    defaults.update(overrides)
    return SignatureInfo(**defaults)


# ------------------------------------------------------------- TOCTOU: local
def test_in_place_scan_rehashes_before_plugins_and_rejects_changed_file(
    tmp_path, sample_file, monkeypatch
):
    artifact = build_local_artifact(sample_file)
    original_sha = artifact.sha256
    plugin = ScriptedPlugin()
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    # The file changes between hashing and scanning.
    sample_file.write_bytes(b"changed before plugins\n")
    report = engine.scan_artifact(artifact, ["fake"])

    assert plugin.calls == [], "no plugin may run on bytes that no longer match"
    assert report.plugins == ()
    assert report.children == ()
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "integrity"
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Artifact bytes changed or became unreadable during the scan"
    assert original_sha in finding.evidence
    assert "All findings were discarded" in finding.evidence
    assert finding.details == {
        "check": "integrity",
        "expected_sha256": original_sha,
        "path": artifact.path,
    }
    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.findings == report.findings
    assert stored.plugins == ()


def test_in_place_scan_with_unreadable_file_before_plugins_skips_plugins(
    tmp_path, sample_file, monkeypatch
):
    artifact = build_local_artifact(sample_file)
    plugin = ScriptedPlugin()
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)
    sample_file.unlink()

    report = engine.scan_artifact(artifact, ["fake"])
    assert plugin.calls == []
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert len(report.findings) == 1
    assert report.findings[0].check == "integrity"
    assert "could not be re-hashed" in report.findings[0].evidence


def test_plugin_modifying_in_place_file_is_detected_after_loop_and_all_results_discarded(
    tmp_path, sample_file, monkeypatch
):
    signature = sample_signature()
    original_sha = hash_file(sample_file).sha256

    def mutating(artifact):
        Path(artifact.path).write_bytes(b"mutated by plugin during scan")
        return [
            make_finding(
                check="fake",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="would have passed",
                details={"signature": signature.to_dict()},
            )
        ]

    plugin = ScriptedPlugin(script=mutating)
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_path(sample_file, ["fake"])

    assert len(plugin.calls) == 1
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.plugins == ()
    assert report.children == ()
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "integrity"
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert original_sha in finding.evidence
    assert "mutated by plugin" not in finding.evidence
    # All plugin findings are discarded, including the signature evidence.
    assert report.artifact.signature is None
    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.artifact.signature is None
    assert stored.findings == report.findings


def test_external_plugin_mutating_in_place_file_is_detected_and_later_plugins_never_run(
    tmp_path, sample_file, monkeypatch
):
    external = ExternalAdapter()
    later = ScriptedPlugin(name="later")
    use_plugins(monkeypatch, external, later)
    original_sha = hash_file(sample_file).sha256

    def worker(request):
        sample_file.write_bytes(b"mutated while worker ran")
        return WorkerOutcome(
            ok=True,
            findings=(make_finding(check="external", title="worker clean"),),
            exit_code=0,
            worker_version="1.0.0",
        )

    calls = install_worker(monkeypatch, worker)
    engine = make_engine(tmp_path, trust=FakeTrust(trusted_result()))

    report = engine.scan_path(sample_file, ["external", "later"])

    assert len(calls) == 1
    assert external.run_calls == 0
    assert len(external.built) == 1
    assert later.calls == [], "plugins after a changed external scan must not run"
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.plugins == ()
    assert len(report.findings) == 1
    assert report.findings[0].check == "integrity"
    assert original_sha in report.findings[0].evidence


def test_unchanged_in_place_file_after_external_worker_continues_to_later_plugins(
    tmp_path, sample_file, monkeypatch
):
    external = ExternalAdapter()
    later = ScriptedPlugin(name="later")
    use_plugins(monkeypatch, external, later)
    install_worker(
        monkeypatch,
        lambda request: WorkerOutcome(
            ok=True,
            findings=(make_finding(check="external", title="worker clean"),),
            exit_code=0,
        ),
    )
    engine = make_engine(tmp_path, trust=FakeTrust(trusted_result()))

    report = engine.scan_path(sample_file, ["external", "later"])
    assert len(later.calls) == 1
    assert [run.name for run in report.plugins] == ["external", "later"]
    assert [finding.check for finding in report.findings] == ["external", "later"]
    assert report.verdict is Verdict.PASS
    assert report.complete is True


@pytest.mark.parametrize(
    "variant", ["quarantined", "parent_sha256", "depth", "no_local_source"]
)
def test_quarantined_and_child_artifacts_are_not_rehashed(
    tmp_path, sample_file, monkeypatch, variant
):
    artifact = build_local_artifact(sample_file)
    if variant == "quarantined":
        artifact = replace(artifact, quarantined=True)
    elif variant == "parent_sha256":
        artifact = replace(artifact, parent_sha256="b" * 64)
    elif variant == "depth":
        artifact = replace(artifact, depth=1)
    else:
        artifact = replace(artifact, source=SourceInfo())

    def mutating(inner_artifact):
        Path(inner_artifact.path).write_bytes(b"mutated; must not trigger re-hash")
        return [make_finding(check="fake", title="clean from plugin")]

    plugin = ScriptedPlugin(script=mutating)
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_artifact(artifact, ["fake"])

    assert len(plugin.calls) == 1
    assert [finding.check for finding in report.findings] == ["fake"]
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [run.name for run in report.plugins] == ["fake"]


# --------------------------------------------------------------- snapshots
def test_snapshot_copies_verified_bytes_into_quarantine(tmp_path, sample_file):
    original_bytes = sample_file.read_bytes()
    artifact = replace(
        build_local_artifact(sample_file),
        expectation=ProvenanceExpectation(release_page="https://acme.example/r"),
    )
    quarantine = Quarantine(tmp_path / "quarantine")
    snapshot = snapshot_to_quarantine(artifact, quarantine)

    assert snapshot.quarantined is True
    assert snapshot.path != artifact.path
    assert Path(snapshot.path).parent == (tmp_path / "quarantine" / "files").resolve()
    assert Path(snapshot.path).name == artifact.sha256
    assert snapshot.sha256 == artifact.sha256
    assert snapshot.size_bytes == artifact.size_bytes
    assert Path(snapshot.path).read_bytes() == original_bytes
    assert snapshot.name == artifact.name
    assert snapshot.source.local_path == artifact.source.local_path
    assert snapshot.source.original_url is None
    assert snapshot.expectation == artifact.expectation
    # The original file is untouched.
    assert sample_file.read_bytes() == original_bytes
    assert files_under(tmp_path / "quarantine" / ".incoming") == []


@pytest.mark.parametrize(
    "tamper",
    [
        lambda path: path.write_bytes(b"HELLO VET\n"),  # same size, different bytes
        lambda path: path.write_bytes(b"hello vet\nmore"),  # different size
    ],
)
def test_snapshot_aborts_if_source_changes_and_cleans_up(
    tmp_path, sample_file, tamper
):
    artifact = build_local_artifact(sample_file)
    tamper(sample_file)
    quarantine = Quarantine(tmp_path / "quarantine")

    with pytest.raises(IntakeError, match="File changed while preparing"):
        snapshot_to_quarantine(artifact, quarantine)

    files_dir = tmp_path / "quarantine" / "files"
    assert not files_dir.exists() or list(files_dir.iterdir()) == []
    assert files_under(tmp_path / "quarantine" / ".incoming") == []


def test_snapshot_scan_runs_on_quarantine_copy_not_original(
    tmp_path, sample_file, monkeypatch
):
    original_bytes = sample_file.read_bytes()
    original_sha = hash_file(sample_file).sha256
    seen: list = []

    def script(artifact):
        seen.append(artifact)
        # Changing the original after snapshotting does not affect the scan.
        sample_file.write_bytes(b"original changed during scan")
        return [make_finding(check="fake", title="snapshot clean")]

    plugin = ScriptedPlugin(script=script)
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_path(sample_file, ["fake"], snapshot=True)

    assert len(seen) == 1
    scanned = seen[0]
    assert scanned.quarantined is True
    assert scanned.path != str(sample_file.resolve())
    assert scanned.path.startswith(str((tmp_path / "quarantine" / "files").resolve()))
    assert scanned.sha256 == original_sha
    assert scanned.source.local_path == str(sample_file.resolve())
    assert Path(scanned.path).read_bytes() == original_bytes
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert report.artifact.quarantined is True
    assert Path(report.artifact.path).read_bytes() == original_bytes


def test_snapshot_scan_still_applies_explicit_expectations(
    tmp_path, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    use_plugins(monkeypatch, ScriptedPlugin())
    engine = make_engine(tmp_path)
    expectation = ProvenanceExpectation(
        expected_sha256=sha,
        expected_publisher="Acme Corporation",
        release_page="https://acme.example/releases/1",
    )
    # Authenticode inspection is not available for this text file; patch the
    # legacy PE inspector used by the auto-added artifact plugin.
    from vet.trust.authenticode import FileSignatureInfo

    monkeypatch.setattr(
        "vet.scanners.artifact.inspect_pe_windows",
        lambda path, timeout=30.0: FileSignatureInfo(
            status="Valid", company="Acme Corporation", signer_subject="CN=Acme"
        ),
    )

    report = engine.scan_path(sample_file, ["fake"], snapshot=True, expectation=expectation)

    assert report.artifact.quarantined is True
    assert report.artifact.expectation == expectation
    checks = {
        finding.details.get("check"): finding
        for finding in report.findings
        if finding.check == "artifact"
    }
    assert set(checks) == {"checksum", "release_page", "signature"}
    assert all(finding.status is CheckStatus.COMPLETE for finding in checks.values())
    assert report.verdict is Verdict.PASS
    assert report.complete is True


# -------------------------------------------------- automatic artifact plugin
def test_expectation_auto_adds_artifact_plugin_after_selected_plugins(
    tmp_path, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    fake = ScriptedPlugin(name="fake")
    use_plugins(monkeypatch, fake)
    engine = make_engine(tmp_path)
    artifact = replace(
        build_local_artifact(sample_file),
        expectation=ProvenanceExpectation(expected_sha256=sha),
    )

    report = engine.scan_artifact(artifact, ["fake"])

    assert [run.name for run in report.plugins] == ["fake", "artifact"]
    assert report.plugins[0].kind == "check"
    assert report.plugins[1].kind == "provenance"
    assert len(fake.calls) == 1
    artifact_findings = [finding for finding in report.findings if finding.check == "artifact"]
    checks = {finding.details["check"]: finding for finding in artifact_findings}
    assert checks["checksum"].severity is Severity.INFO
    assert checks["checksum"].status is CheckStatus.COMPLETE
    assert checks["checksum"].details["matched"] is True
    # No signature expectation was supplied, so that check is incomplete.
    assert checks["signature_expectation"].severity is Severity.LOW
    assert checks["signature_expectation"].status is CheckStatus.INCOMPLETE
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False


def test_empty_expectation_does_not_auto_add_artifact_plugin(
    tmp_path, sample_file, monkeypatch
):
    fake = ScriptedPlugin(name="fake")
    use_plugins(monkeypatch, fake)
    engine = make_engine(tmp_path)

    report = engine.scan_path(sample_file, ["fake"])
    assert [run.name for run in report.plugins] == ["fake"]
    assert all(finding.check != "artifact" for finding in report.findings)
    assert report.verdict is Verdict.PASS


def test_explicit_plugin_named_artifact_is_not_duplicated(
    tmp_path, sample_file, monkeypatch
):
    fake = ScriptedPlugin(name="fake")
    explicit = ScriptedPlugin(name="artifact")
    use_plugins(monkeypatch, fake, explicit)
    engine = make_engine(tmp_path)
    artifact = replace(
        build_local_artifact(sample_file),
        expectation=ProvenanceExpectation(expected_sha256=hash_file(sample_file).sha256),
    )

    report = engine.scan_artifact(artifact, ["fake", "artifact"])

    assert [run.name for run in report.plugins] == ["fake", "artifact"]
    assert len(explicit.calls) == 1
    assert [finding.check for finding in report.findings] == ["fake", "artifact"]
    assert report.verdict is Verdict.PASS
    assert report.complete is True


def test_artifact_signature_enrichment_uses_first_signature_dict(
    tmp_path, sample_file, monkeypatch
):
    first = sample_signature()
    second = sample_signature(status="HashMismatch", verified=False, detail="other")
    plugin = ScriptedPlugin(
        script=lambda artifact: [
            make_finding(check="fake", title="no signature yet", details={"other": 1}),
            make_finding(
                check="fake",
                title="signature evidence",
                details={"signature": "not-a-dict"},
            ),
            make_finding(
                check="fake",
                title="signed",
                details={"signature": first.to_dict()},
            ),
            make_finding(
                check="fake",
                title="also signed",
                details={"signature": second.to_dict()},
            ),
        ]
    )
    use_plugins(monkeypatch, plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_path(sample_file, ["fake"])
    assert report.artifact.signature == first
    assert report.verdict is Verdict.PASS
    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.artifact.signature == first


def test_artifact_signature_stays_none_without_signature_details(
    tmp_path, sample_file, monkeypatch
):
    plugin = ScriptedPlugin(
        findings=[
            make_finding(
                check="fake",
                title="not a signature",
                details={"signature": "still-not-a-dict"},
            )
        ]
    )
    use_plugins(monkeypatch, plugin)
    report = make_engine(tmp_path).scan_path(sample_file, ["fake"])
    assert report.artifact.signature is None


# ------------------------------------------------------------ archive pipeline
def test_safe_zip_expands_into_quarantined_children_and_aggregates_pass(
    tmp_path, monkeypatch
):
    archive = write_zip(
        tmp_path,
        "bundle.zip",
        [("docs/readme.txt", b"hello docs"), ("bin/tool.txt", b"tool text")],
    )
    archive_plugin = ArchivePlugin(None)
    verdict_plugin = VerdictPlugin()
    use_plugins(monkeypatch, archive_plugin, verdict_plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive", "verdict"])

    assert [run.name for run in report.plugins] == ["archive", "verdict"]
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert len(report.children) == 2
    parent_artifact = report.artifact
    qroot = tmp_path / "quarantine"

    summary = next(
        finding
        for finding in report.findings
        if finding.title.startswith("Archive safely unpacked")
    )
    assert summary.check == "archive"
    assert summary.severity is Severity.INFO
    assert summary.status is CheckStatus.COMPLETE
    assert summary.title == "Archive safely unpacked (2 file(s))"
    assert summary.details["entries"] == 2
    assert summary.details["depth"] == 1
    assert summary.details["check"] == "archive"
    extracted_dir = Path(summary.details["extracted_dir"])
    assert extracted_dir.is_dir()
    assert extracted_dir.parent == (qroot / ".extracted" / parent_artifact.sha256)

    children_by_path = {
        child.artifact.container_path: child for child in report.children
    }
    assert set(children_by_path) == {"docs/readme.txt", "bin/tool.txt"}
    for container_path, child in children_by_path.items():
        child_artifact = child.artifact
        assert child_artifact.name == container_path.rsplit("/", 1)[-1]
        assert child_artifact.subject_kind == "archive_member"
        assert child_artifact.parent_sha256 == parent_artifact.sha256
        assert child_artifact.container_path == container_path
        assert child_artifact.depth == 1
        assert child_artifact.quarantined is True
        assert child_artifact.expectation.is_empty
        assert child_artifact.source == SourceInfo()
        assert Path(child_artifact.path).is_file()
        assert Path(child_artifact.path).is_relative_to(extracted_dir)
        assert child_artifact.sha256 == hash_file(Path(child_artifact.path)).sha256
        assert child.verdict is Verdict.PASS
        assert child.complete is True
        # Children are scanned with the same explicit base plugin list.
        assert [run.name for run in child.plugins] == ["archive", "verdict"]
        child_checks = {
            (finding.check, finding.title) for finding in child.findings
        }
        assert ("archive", "Not an archive") in child_checks
        assert ("verdict", f"clean: {child_artifact.name}") in child_checks

        aggregate = next(
            finding
            for finding in report.findings
            if finding.check == "archive"
            and finding.details.get("container_path") == container_path
        )
        assert aggregate.severity is Severity.INFO
        assert aggregate.status is CheckStatus.COMPLETE
        assert aggregate.title == f"Archive member passed: {child_artifact.name}"
        assert aggregate.details == {
            "container_path": container_path,
            "name": child_artifact.name,
            "sha256": child_artifact.sha256,
            "verdict": "PASS",
            "complete": True,
            "depth": 1,
        }

    # Top-level findings: archive summary, two aggregates, then verdict plugin.
    assert [finding.check for finding in report.findings] == [
        "archive",
        "archive",
        "archive",
        "verdict",
    ]
    # Only direct children are embedded; extracted copies stay in quarantine.
    assert all(child.artifact.subject_kind == "archive_member" for child in report.children)
    assert files_under(extracted_dir)

    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert stored.children == report.children
    assert stored.findings == report.findings


def test_safe_tar_gz_expands_like_zip(tmp_path, monkeypatch):
    archive = tmp_path / "bundle.tar.gz"
    archive.write_bytes(tar_gz_bytes([("pkg/a.txt", b"alpha"), ("pkg/b.txt", b"bravo")]))
    use_plugins(monkeypatch, ArchivePlugin(None), VerdictPlugin())
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive", "verdict"])
    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [child.artifact.container_path for child in report.children] == [
        "pkg/a.txt",
        "pkg/b.txt",
    ]
    assert any(
        finding.title == "Archive safely unpacked (2 file(s))"
        for finding in report.findings
    )


@pytest.mark.parametrize(
    (
        "verdict_kind",
        "child_verdict",
        "child_complete",
        "aggregate_severity",
        "aggregate_status",
        "aggregate_title",
        "parent_verdict",
        "parent_complete",
    ),
    [
        (
            "reject",
            Verdict.REJECT,
            True,
            Severity.HIGH,
            CheckStatus.COMPLETE,
            "Archive member rejected: evil.txt",
            Verdict.REJECT,
            True,
        ),
        (
            "review",
            Verdict.REVIEW,
            True,
            Severity.MEDIUM,
            CheckStatus.COMPLETE,
            "Archive member requires review: maybe.txt",
            Verdict.REVIEW,
            True,
        ),
        (
            "incomplete",
            Verdict.REVIEW,
            False,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "Archive member scan incomplete: unsure.txt",
            Verdict.REVIEW,
            False,
        ),
        (
            "reject_incomplete",
            Verdict.REJECT,
            False,
            Severity.HIGH,
            CheckStatus.INCOMPLETE,
            "Archive member rejected: bad-partial.txt",
            Verdict.REJECT,
            False,
        ),
    ],
)
def test_archive_aggregate_verdict_uses_worst_child_and_incomplete(
    tmp_path,
    monkeypatch,
    verdict_kind,
    child_verdict,
    child_complete,
    aggregate_severity,
    aggregate_status,
    aggregate_title,
    parent_verdict,
    parent_complete,
):
    names = {
        "reject": "evil.txt",
        "review": "maybe.txt",
        "incomplete": "unsure.txt",
        "reject_incomplete": "bad-partial.txt",
    }
    member_name = names[verdict_kind]
    archive = write_zip(
        tmp_path, "bundle.zip", [("good.txt", b"good"), (member_name, b"payload")]
    )
    verdict_plugin = VerdictPlugin({member_name: verdict_kind})
    use_plugins(monkeypatch, ArchivePlugin(None), verdict_plugin)
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive", "verdict"])

    assert report.verdict is parent_verdict
    assert report.complete is parent_complete
    assert len(report.children) == 2
    child = next(c for c in report.children if c.artifact.name == member_name)
    assert child.verdict is child_verdict
    assert child.complete is child_complete
    aggregate = next(
        finding
        for finding in report.findings
        if finding.check == "archive"
        and finding.details.get("container_path") == member_name
    )
    assert aggregate.severity is aggregate_severity
    assert aggregate.status is aggregate_status
    assert aggregate.title == aggregate_title
    assert aggregate.details == {
        "container_path": member_name,
        "name": member_name,
        "sha256": child.artifact.sha256,
        "verdict": child_verdict.value,
        "complete": child_complete,
        "depth": 1,
    }
    good_aggregate = next(
        finding
        for finding in report.findings
        if finding.check == "archive"
        and finding.details.get("container_path") == "good.txt"
    )
    assert good_aggregate.severity is Severity.INFO
    assert good_aggregate.details["verdict"] == "PASS"
    # Summary stays informational even when a child is bad.
    summary = next(
        finding
        for finding in report.findings
        if finding.check == "archive"
        and finding.title.startswith("Archive safely unpacked")
    )
    assert summary.severity is Severity.INFO
    assert summary.status is CheckStatus.COMPLETE


def test_nested_zip_members_are_embedded_children_at_increasing_depth(
    tmp_path, monkeypatch
):
    inner = zip_bytes([("leaf.txt", b"leaf bytes")])
    archive = write_zip(tmp_path, "outer.zip", [("inner.zip", inner), ("outer.txt", b"o")])
    use_plugins(monkeypatch, ArchivePlugin(None), VerdictPlugin())
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive", "verdict"])

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert [child.artifact.container_path for child in report.children] == [
        "inner.zip",
        "outer.txt",
    ]
    inner_report = report.children[0]
    assert inner_report.artifact.name == "inner.zip"
    assert inner_report.artifact.depth == 1
    assert inner_report.artifact.subject_kind == "archive_member"
    assert inner_report.verdict is Verdict.PASS
    assert inner_report.complete is True
    assert len(inner_report.children) == 1
    leaf = inner_report.children[0]
    assert leaf.artifact.name == "leaf.txt"
    assert leaf.artifact.container_path == "leaf.txt"
    assert leaf.artifact.depth == 2
    assert leaf.artifact.parent_sha256 == inner_report.artifact.sha256
    assert leaf.artifact.subject_kind == "archive_member"
    assert leaf.children == ()
    assert leaf.verdict is Verdict.PASS
    # Leaf reports are embedded under the inner archive, never top-level.
    assert all(child.artifact.name != "leaf.txt" for child in report.children)
    assert any(
        finding.title == "Archive safely unpacked (1 file(s))"
        for finding in inner_report.findings
    )
    assert any(
        finding.details.get("container_path") == "inner.zip"
        and finding.severity is Severity.INFO
        for finding in report.findings
        if finding.check == "archive"
    )

    stored = engine.db.get_report(report.scan_id)
    assert stored is not None
    assert len(stored.children) == 2
    assert len(stored.children[0].children) == 1
    assert stored.children[0].children[0].artifact.name == "leaf.txt"
    assert stored.children[0].children[0].artifact.depth == 2


def test_archive_nesting_depth_limit_produces_incomplete_child_and_parent(
    tmp_path, monkeypatch
):
    inner = zip_bytes([("leaf.txt", b"leaf bytes")])
    archive = write_zip(tmp_path, "outer.zip", [("inner.zip", inner), ("outer.txt", b"o")])
    use_plugins(monkeypatch, ArchivePlugin(None), VerdictPlugin())
    engine = make_engine(tmp_path, archive_overrides={"max_depth": 1})

    report = engine.scan_path(archive, ["archive", "verdict"])

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    inner_report = next(c for c in report.children if c.artifact.name == "inner.zip")
    assert inner_report.artifact.depth == 1
    assert inner_report.children == ()
    assert inner_report.complete is False
    depth_finding = next(
        finding
        for finding in inner_report.findings
        if finding.title == "Archive nesting depth limit reached"
    )
    assert depth_finding.check == "archive"
    assert depth_finding.severity is Severity.LOW
    assert depth_finding.status is CheckStatus.INCOMPLETE
    assert depth_finding.details == {
        "check": "archive",
        "depth": 1,
        "max_depth": 1,
    }
    assert "depth 1" in depth_finding.evidence
    assert "max_depth is 1" in depth_finding.evidence
    aggregate = next(
        finding
        for finding in report.findings
        if finding.check == "archive"
        and finding.details.get("container_path") == "inner.zip"
    )
    assert aggregate.severity is Severity.LOW
    assert aggregate.status is CheckStatus.INCOMPLETE
    assert aggregate.title == "Archive member scan incomplete: inner.zip"
    assert aggregate.details["verdict"] == "REVIEW"
    assert aggregate.details["complete"] is False


def test_archive_traversal_is_rejected_high_complete_and_cleaned(tmp_path, monkeypatch):
    archive = write_zip(
        tmp_path, "evil.zip", [("good.txt", b"good"), ("../escaped.txt", b"evil")]
    )
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive"])

    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    assert report.children == ()
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "archive"
    assert finding.severity is Severity.HIGH
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Unsafe archive rejected"
    assert finding.details["unsafe"] is True
    assert "traverses upward" in finding.evidence
    assert not (tmp_path / "escaped.txt").exists()
    assert files_under(tmp_path / "quarantine") == []


def test_archive_limit_violation_is_rejected_high_complete_and_cleaned(
    tmp_path, monkeypatch
):
    archive = write_zip(tmp_path, "many.zip", [("one.txt", b"1"), ("two.txt", b"2")])
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path, archive_overrides={"max_entries": 1})

    report = engine.scan_path(archive, ["archive"])

    assert report.verdict is Verdict.REJECT
    assert report.complete is True
    assert report.children == ()
    finding = report.findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Unsafe archive rejected"
    assert finding.details["unsafe"] is True
    assert "1 entry limit" in finding.evidence
    assert files_under(tmp_path / "quarantine") == []


def test_unsupported_or_corrupt_archive_is_low_incomplete(tmp_path, monkeypatch):
    archive = tmp_path / "fake.7z"
    archive.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive"])

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.children == ()
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "archive"
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Archive could not be safely unpacked"
    assert finding.details["supported"] is False
    assert files_under(tmp_path / "quarantine") == []


def test_encrypted_zip_in_pipeline_is_low_incomplete(tmp_path, monkeypatch):
    data = bytearray(zip_bytes([("secret.txt", b"secret")]))
    local = data.find(b"PK\x03\x04")
    central = data.find(b"PK\x01\x02")
    assert local >= 0 and central >= 0
    data[local + 6] |= 0x01
    data[central + 8] |= 0x01
    archive = tmp_path / "encrypted.zip"
    archive.write_bytes(bytes(data))
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)

    report = engine.scan_path(archive, ["archive"])
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.children == ()
    finding = report.findings[0]
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Archive could not be safely unpacked"
    assert "Encrypted ZIP member" in finding.evidence
    assert files_under(tmp_path / "quarantine") == []


def test_archive_plugin_on_non_archive_is_info_complete_and_creates_no_quarantine(
    tmp_path, sample_file, monkeypatch
):
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)

    report = engine.scan_path(sample_file, ["archive"])

    assert report.verdict is Verdict.PASS
    assert report.complete is True
    assert report.children == ()
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "archive"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Not an archive"
    assert finding.details == {"archive": False, "check": "archive"}
    assert not (tmp_path / "quarantine").exists()


def test_extraction_directory_failure_is_low_incomplete(tmp_path, monkeypatch):
    archive = write_zip(tmp_path, "bundle.zip", [("a.txt", b"a")])
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)

    def broken(self, parent_sha256):
        raise RuntimeError("disk full")

    monkeypatch.setattr(Quarantine, "new_extraction_dir", broken)
    report = engine.scan_path(archive, ["archive"])

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert report.children == ()
    finding = report.findings[0]
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Archive extraction directory could not be created"
    assert "RuntimeError: disk full" in finding.evidence
    assert finding.details == {"check": "archive"}


def test_unreadable_member_is_reported_incomplete_and_other_members_still_scanned(
    tmp_path, monkeypatch
):
    archive = write_zip(
        tmp_path, "bundle.zip", [("bad.txt", b"bad"), ("good.txt", b"good")]
    )
    use_plugins(monkeypatch, ArchivePlugin(None), VerdictPlugin())
    engine = make_engine(tmp_path)
    from vet.core import pipeline as pipeline_module

    real_hash_file = pipeline_module.hash_file

    def flaky_hash(path):
        if Path(path).name == "bad.txt":
            raise OSError("cannot read extracted member")
        return real_hash_file(path)

    monkeypatch.setattr("vet.core.pipeline.hash_file", flaky_hash)

    report = engine.scan_path(archive, ["archive", "verdict"])

    assert report.verdict is Verdict.REVIEW
    assert report.complete is False
    assert [child.artifact.name for child in report.children] == ["good.txt"]
    bad = next(
        finding
        for finding in report.findings
        if finding.title == "Archive member could not be read: bad.txt"
    )
    assert bad.check == "archive"
    assert bad.severity is Severity.LOW
    assert bad.status is CheckStatus.INCOMPLETE
    assert "cannot read extracted member" in bad.evidence
    assert bad.details == {
        "container_path": "bad.txt",
        "name": "bad.txt",
        "complete": False,
        "depth": 1,
    }
    # The summary still reports both extracted regular files.
    summary = next(
        finding
        for finding in report.findings
        if finding.title == "Archive safely unpacked (2 file(s))"
    )
    assert summary.details["entries"] == 2


def test_archive_run_records_plugin_run_with_default_execution_fields(
    tmp_path, monkeypatch
):
    archive = write_zip(tmp_path, "bundle.zip", [("a.txt", b"a")])
    use_plugins(monkeypatch, ArchivePlugin(None))
    engine = make_engine(tmp_path)
    report = engine.scan_path(archive, ["archive"])
    run = report.plugins[0]
    assert run == PluginRun(
        name="archive",
        version=ArchivePlugin.metadata.version,
        duration_ms=run.duration_ms,
        kind="archive",
    )
    assert run.tool is None
    assert run.sandbox_mode is None
    assert run.exit_code is None


# --------------------------------------------------- Phase 4 extra-tool gating
class ExtraToolAdapter(ExternalScannerPlugin):
    needs_tool_path = True
    extra_tools = {"syft": "syft"}

    def __init__(self, name: str = "grype") -> None:
        self.metadata = PluginMetadata(
            name=name,
            version="1.0.0",
            description="test external adapter with an extra tool",
            kind="scanner",
            requires_tool=name,
            execution="external",
            timeout_seconds=4.0,
        )
        super().__init__(None)
        self.built: list = []
        self.run_calls = 0

    def build_worker_request(self, artifact):
        self.built.append(artifact)
        return {"adapter": self.metadata.name}

    def worker_command(self):
        return ["fake-worker"]

    def run(self, artifact):
        self.run_calls += 1
        return super().run(artifact)


class MappingTrust:
    def __init__(self, results: dict[str, ToolVerification]) -> None:
        self.results = results
        self.calls: list[str] = []

    def verify(self, tool_name: str, *, now=None) -> ToolVerification:
        self.calls.append(tool_name)
        return self.results[tool_name]


def verified_tool(tool: str, path: str) -> ToolVerification:
    return ToolVerification(
        tool=tool,
        status="trusted",
        trusted=True,
        pinned_version="1.0.0",
        observed_version="1.0.0",
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path=path,
        checks=(CheckResult("signature", True, "verified"),),
        reasons=("All trust checks passed.",),
        verified_at=NOW,
    )


def untrusted_tool(tool: str, reason: str) -> ToolVerification:
    return ToolVerification(
        tool=tool,
        status="pending",
        trusted=False,
        pinned_version=None,
        observed_version=None,
        expected_sha256=None,
        observed_sha256=None,
        path=None,
        checks=(),
        reasons=(reason,),
        verified_at=NOW,
    )


def test_extra_tool_paths_are_verified_and_injected_into_worker_request(
    tmp_path, sample_file, monkeypatch
):
    plugin = ExtraToolAdapter()
    use_plugins(monkeypatch, plugin)
    calls = install_worker(
        monkeypatch,
        lambda request: WorkerOutcome(
            ok=True,
            findings=(make_finding(check="grype", title="worker clean"),),
            exit_code=0,
        ),
    )
    trust = MappingTrust(
        {
            "grype": verified_tool("grype", "C:/tools/grype.exe"),
            "syft": verified_tool("syft", "C:/tools/syft.exe"),
        }
    )
    engine = make_engine(tmp_path, trust=trust)

    report = engine.scan_path(sample_file, ["grype"])

    assert trust.calls == ["grype", "syft"]
    assert len(calls) == 1
    request = calls[0]["request"]
    assert request["adapter"] == "grype"
    assert request["tool"] == "C:/tools/grype.exe"
    assert request["tools"] == {"syft": "C:/tools/syft.exe"}
    assert len(plugin.built) == 1
    assert plugin.run_calls == 0
    assert [run.name for run in report.plugins] == ["grype"]
    assert [finding.check for finding in report.findings] == ["grype"]
    assert report.findings[0].title == "worker clean"
    assert report.verdict is Verdict.PASS
    assert report.complete is True


def test_untrusted_extra_tool_blocks_worker_and_fails_closed(
    tmp_path, sample_file, monkeypatch
):
    plugin = ExtraToolAdapter()
    use_plugins(monkeypatch, plugin)
    calls = install_worker(
        monkeypatch,
        lambda request: pytest.fail("worker must not start when syft is untrusted"),
    )
    trust = MappingTrust(
        {
            "grype": verified_tool("grype", "C:/tools/grype.exe"),
            "syft": untrusted_tool("syft", "syft pin is pending human approval"),
        }
    )
    engine = make_engine(tmp_path, trust=trust)

    report = engine.scan_path(sample_file, ["grype"])

    assert calls == []
    assert plugin.built == []
    assert trust.calls == ["grype", "syft"]
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.check == "grype"
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.title == "Skipped: required extra tool 'syft' is not trusted"
    assert "syft pin is pending human approval" in finding.evidence
    assert finding.details == {"extra_tool": "syft"}
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False


def test_untrusted_primary_tool_short_circuits_before_extra_tool_checks(
    tmp_path, sample_file, monkeypatch
):
    plugin = ExtraToolAdapter()
    use_plugins(monkeypatch, plugin)
    calls = install_worker(
        monkeypatch,
        lambda request: pytest.fail("worker must not start when grype is untrusted"),
    )
    trust = MappingTrust(
        {
            "grype": untrusted_tool("grype", "grype is not pinned"),
            "syft": verified_tool("syft", "C:/tools/syft.exe"),
        }
    )
    engine = make_engine(tmp_path, trust=trust)

    report = engine.scan_path(sample_file, ["grype"])

    assert calls == []
    assert trust.calls == ["grype"]
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Skipped: required tool 'grype' is not trusted"
    assert "grype is not pinned" in finding.evidence
    assert report.verdict is Verdict.REVIEW
    assert report.complete is False


def test_verified_extra_tool_without_path_blocks_worker(tmp_path, sample_file, monkeypatch):
    plugin = ExtraToolAdapter()
    use_plugins(monkeypatch, plugin)
    calls = install_worker(
        monkeypatch,
        lambda request: pytest.fail("worker must not start without a verified syft path"),
    )
    trust = MappingTrust(
        {
            "grype": verified_tool("grype", "C:/tools/grype.exe"),
            "syft": replace(
                verified_tool("syft", "C:/tools/syft.exe"), path=None
            ),
        }
    )
    engine = make_engine(tmp_path, trust=trust)

    report = engine.scan_path(sample_file, ["grype"])

    assert calls == []
    assert trust.calls == ["grype", "syft"]
    finding = report.findings[0]
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Skipped: required extra tool 'syft' is not trusted"
    assert "verified extra tool path is unavailable" in finding.evidence
    assert finding.details == {"extra_tool": "syft"}
