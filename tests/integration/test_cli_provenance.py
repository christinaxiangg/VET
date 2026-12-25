from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
import yaml

from helpers import write_config
from vet.cli.main import app
from vet.core.config import load_config
from vet.core.models import Verdict
from vet.intake.hashing import hash_bytes, hash_file
from vet.intake.quarantine import Quarantine
from vet.storage.db import Database
from vet.trust.authenticode import FileSignatureInfo
from vet.trust.signatures import DetachedSignatureResult

START = "https://downloads.example.test/releases/tool.txt"
ARCHIVE_URL = "https://downloads.example.test/releases/bundle.zip"
PAYLOAD = b"hello from the internet\n"
SUBJECT = "CN=Acme Corporation, O=Acme Corporation, C=US"
THUMBPRINT = "ABCDEF0123456789"
IDENTITY = "FINGERPRINT0123456789"
ISSUER = "https://issuer.example.test"

CHECKLIST_YAML = """
[tool.checklist]
official_source = "https://acme.test/tool"
maintainers = "Acme Corporation"
active_maintenance = "yes"
security_policy = "https://acme.test/security"
known_vulnerabilities = "none known"
permissions_required = "standard user"
network_behaviour = "no unexpected connections"
"""


def compact(text: str) -> str:
    """Remove all whitespace so console line-wrapping cannot hide a phrase."""
    return "".join(text.split())


def invoke(runner, config: Path, *args: str):
    return runner.invoke(app, ["--config", str(config), *args])


def db_for(config: Path) -> Database:
    return Database(load_config(config).storage.db_path)


def quarantine_for(config: Path) -> Quarantine:
    return Quarantine(load_config(config).quarantine.path)


def make_sig(directory: Path, name: str = "release.sig") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(b"detached signature bytes")
    return path


def write_manifest(directory: Path, data: object) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "manifest.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, data in entries:
            bundle.writestr(name, data)
    return buffer.getvalue()


def write_zip(path: Path, entries: list[tuple[str, bytes]]) -> Path:
    path.write_bytes(zip_bytes(entries))
    return path


def install_transport(monkeypatch, handler):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    transport = httpx.MockTransport(recording)

    def fake_build_client(config):
        return httpx.Client(transport=transport, follow_redirects=False)

    monkeypatch.setattr("vet.intake.download._build_client", fake_build_client)
    return calls


def payload_handler(payload: bytes = PAYLOAD, content_type: str = "text/plain") -> callable:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=payload, headers={"content-type": content_type}
        )

    return handler


def install_verifier(monkeypatch, result_factory):
    calls: list[dict] = []

    def verifier(method, artifact_path, signature_path, *, identity, issuer, timeout):
        calls.append(
            {
                "method": method,
                "artifact_path": artifact_path,
                "signature_path": signature_path,
                "identity": identity,
                "issuer": issuer,
                "timeout": timeout,
            }
        )
        return result_factory(method, identity, issuer)

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", verifier)
    return calls


def valid_signature(method: str = "gpg", identity: str = IDENTITY, issuer: str = ""):
    return DetachedSignatureResult(
        method=method,
        status="valid",
        valid=True,
        identity=identity,
        issuer=issuer,
        detail=f"{method} detached signature verified by test",
    )


def valid_info(**overrides) -> FileSignatureInfo:
    defaults = {
        "status": "Valid",
        "status_message": "The signature is valid.",
        "signature_type": "Authenticode",
        "signer_subject": SUBJECT,
        "signer_thumbprint": THUMBPRINT,
        "signer_issuer": "CN=Acme Root CA",
        "timestamper_subject": "CN=Acme Timestamp CA",
        "company": "Acme Corporation",
        "product_version": "1.2.3",
        "file_version": "1.2.3.0",
    }
    defaults.update(overrides)
    return FileSignatureInfo(**defaults)


def install_inspector(monkeypatch, result_or_factory):
    calls: list[dict] = []

    def inspector(path, *, timeout=30.0):
        calls.append({"path": path, "timeout": timeout})
        if callable(result_or_factory):
            return result_or_factory(path, timeout)
        if isinstance(result_or_factory, Exception):
            raise result_or_factory
        return result_or_factory

    monkeypatch.setattr("vet.scanners.artifact.inspect_pe_windows", inspector)
    return calls


def artifact_finding(data: dict, check_name: str) -> dict:
    matches = [
        finding
        for finding in data["findings"]
        if finding["check"] == "artifact" and finding["details"].get("check") == check_name
    ]
    assert len(matches) == 1, f"expected exactly one artifact/{check_name} finding"
    return matches[0]


# ---------------------------------------------------------- manifest + flags
def test_scan_manifest_expectations_run_attached_artifact_checks(
    runner, app_config, sample_file, tmp_path, monkeypatch
):
    sha = hash_file(sample_file).sha256
    manifest = write_manifest(
        tmp_path / "manifests",
        {
            "sha256": sha,
            "publisher": "Acme Corporation",
            "release_page": "https://acme.example/releases/1.2.3",
            "signature": "release.sig",
            "signature_type": "gpg",
            "signing_identity": IDENTITY,
        },
    )
    sig = make_sig(tmp_path / "manifests")
    calls = install_verifier(monkeypatch, lambda method, identity, issuer: valid_signature())

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(manifest), "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    expectation = data["artifact"]["expectation"]
    assert expectation["expected_sha256"] == sha
    assert expectation["expected_publisher"] == "Acme Corporation"
    assert expectation["release_page"] == "https://acme.example/releases/1.2.3"
    assert expectation["signature_path"] == str(sig.resolve())
    assert expectation["signature_type"] == "gpg"
    assert expectation["signing_identity"] == IDENTITY
    assert expectation["expectation_source"] == "manifest"
    assert expectation["manifest_source"] == str(manifest.resolve())

    signature = data["artifact"]["signature"]
    assert signature["method"] == "gpg"
    assert signature["status"] == "valid"
    assert signature["verified"] is True
    assert signature["identity"] == IDENTITY

    assert [plugin["name"] for plugin in data["plugins"]] == ["dummy", "artifact"]
    assert data["plugins"][1]["kind"] == "provenance"
    checksum = artifact_finding(data, "checksum")
    assert checksum["severity"] == "info"
    assert checksum["status"] == "complete"
    assert checksum["details"]["matched"] is True
    release = artifact_finding(data, "release_page")
    assert release["severity"] == "info"
    assert release["status"] == "complete"
    assert release["details"]["evidence_only"] is True
    assert release["details"]["proof"] is False
    signed = artifact_finding(data, "signature")
    assert signed["severity"] == "info"
    assert signed["status"] == "complete"
    assert calls == [
        {
            "method": "gpg",
            "artifact_path": data["artifact"]["path"],
            "signature_path": str(sig.resolve()),
            "identity": IDENTITY,
            "issuer": "",
            "timeout": 30.0,
        }
    ]

    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.verdict is Verdict.PASS
    assert stored.artifact.expectation.expected_sha256 == sha
    assert stored.artifact.expectation.expected_publisher == "Acme Corporation"
    assert stored.artifact.signature.method == "gpg"
    assert stored.artifact.expectation.expectation_source == "manifest"


def test_scan_cli_flags_override_manifest_per_field(
    runner, app_config, sample_file, tmp_path, monkeypatch
):
    sha = hash_file(sample_file).sha256
    manifest = write_manifest(
        tmp_path / "manifests",
        {
            "sha256": "0" * 64,
            "publisher": "Wrong Publisher",
            "release_page": "https://acme.example/releases/from-manifest",
            "signature": "release.sig",
            "signature_type": "gpg",
            "signing_identity": IDENTITY,
        },
    )
    sig = make_sig(tmp_path / "manifests")
    install_verifier(monkeypatch, lambda method, identity, issuer: valid_signature())

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(manifest),
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    expectation = data["artifact"]["expectation"]
    assert expectation["expected_sha256"] == sha
    assert expectation["expected_publisher"] == "Acme Corporation"
    assert expectation["release_page"] == "https://acme.example/releases/from-manifest"
    assert expectation["signature_path"] == str(sig.resolve())
    assert expectation["expectation_source"] == "cli+manifest"
    assert expectation["manifest_source"] == str(manifest.resolve())
    assert artifact_finding(data, "checksum")["details"]["matched"] is True


def test_scan_expected_sha256_mismatch_is_reject_exit_two(
    runner, app_config, sample_file
):
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", "0" * 64, "--format", "json",
    )

    assert result.exit_code == 2, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REJECT"
    assert data["complete"] is False
    mismatch = artifact_finding(data, "checksum")
    assert mismatch["severity"] == "critical"
    assert mismatch["status"] == "complete"
    assert mismatch["details"]["matched"] is False
    # Without signature/publisher expectations the signature check is incomplete.
    review = artifact_finding(data, "signature_expectation")
    assert review["severity"] == "low"
    assert review["status"] == "incomplete"


# ---------------------------------------------------------- validation gates
@pytest.mark.parametrize(
    ("args", "message"),
    [
        (("--expected-sha256", "not-a-sha256"), "--expected-sha256"),
        (("--release-page", "http://acme.example/release"), "--release-page"),
        (("--signature-type", "bogus"), "--signature-type"),
        (("--expected-publisher", "   "), "--expected-publisher"),
        (("--signing-identity", IDENTITY), "signing_identity/signing_issuer"),
    ],
)
def test_scan_expectation_validation_errors_exit_three_before_scan(
    runner, app_config, sample_file, args, message
):
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--format", "json", *args,
    )

    assert result.exit_code == 3, result.output
    assert result.stdout == ""
    assert "Error:" in result.stderr
    assert message in result.stderr
    assert db_for(app_config).list_scans() == []


def test_scan_expectation_errors_for_detached_fields_without_type(
    runner, app_config, sample_file, tmp_path
):
    sig = make_sig(tmp_path)
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--signature", str(sig), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert "detached signature_type" in result.stderr
    assert db_for(app_config).list_scans() == []


def test_scan_missing_manifest_signature_identity_and_issuer_errors(
    runner, app_config, sample_file, tmp_path
):
    sig = make_sig(tmp_path)

    missing_file = write_manifest(
        tmp_path / "m1",
        {"signature_type": "gpg", "signing_identity": IDENTITY, "signature": "nope.sig"},
    )
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(missing_file), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert compact("existing signature file") in compact(result.stderr)

    missing_identity = write_manifest(
        tmp_path / "m2", {"signature_type": "gpg", "signature": str(sig)}
    )
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(missing_identity), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert compact("requires a non-empty signing_identity") in compact(result.stderr)

    missing_issuer = write_manifest(
        tmp_path / "m3",
        {"signature_type": "cosign", "signature": str(sig), "signing_identity": "me@x"},
    )
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(missing_issuer), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert compact("requires a non-empty signing_issuer") in compact(result.stderr)

    authenticode_with_detached = write_manifest(
        tmp_path / "m4",
        {"signature_type": "authenticode", "publisher": "Acme", "signature": str(sig)},
    )
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(authenticode_with_detached), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert "detached signature_type" in result.stderr
    assert db_for(app_config).list_scans() == []


def test_scan_invalid_manifest_yaml_unknown_key_and_missing_file(
    runner, app_config, sample_file, tmp_path
):
    missing = tmp_path / "nope.yaml"
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(missing),
    )
    assert result.exit_code == 3, result.output
    assert "Expectation manifest not found" in result.stderr

    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("sha256: [unterminated\n", encoding="utf-8")
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(bad_yaml),
    )
    assert result.exit_code == 3, result.output
    assert "Invalid YAML" in result.stderr

    unknown = write_manifest(
        tmp_path / "unknown", {"sha256": "a" * 64, "publisher_typo": "Acme"}
    )
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--manifest", str(unknown), "--format", "json",
    )
    assert result.exit_code == 3, result.output
    assert "unknown key" in result.stderr
    assert "publisher_typo" in result.stderr
    assert db_for(app_config).list_scans() == []


def test_download_validates_expectations_before_network(
    runner, app_config, tmp_path, monkeypatch
):
    def forbidden(request):
        raise AssertionError("network must not be reached on invalid expectations")

    cases = [
        (["--expected-sha256", "not-a-sha256"], "--expected-sha256"),
        (["--release-page", "http://acme.example/release"], "--release-page"),
        (["--signature-type", "gpg"], "requires a signature file"),
        (["--manifest", str(tmp_path / "missing.yaml")], "Expectation manifest not found"),
    ]
    for args, message in cases:
        calls = install_transport(monkeypatch, forbidden)
        for extra in ([], ["--no-scan"]):
            format_args = [] if "--no-scan" in extra else ["--format", "json"]
            result = invoke(
                runner, app_config, "download", START, *format_args, *args, *extra
            )
            assert result.exit_code == 3, (args, extra, result.output)
            assert result.stdout == ""
            assert "Error:" in result.stderr
            assert compact(message) in compact(result.stderr)
            assert calls == []
            assert not quarantine_for(app_config).root.exists()
            assert db_for(app_config).list_scans() == []


def test_download_validates_invalid_manifest_before_network(
    runner, app_config, tmp_path, monkeypatch
):
    sig = make_sig(tmp_path / "manifests")
    bad_manifest = write_manifest(
        tmp_path / "manifests",
        {"sha256": "a" * 64, "signature": "release.sig", "signature_type": "gpg"},
    )
    calls = install_transport(monkeypatch, payload_handler())
    result = invoke(
        runner, app_config, "download", START, "--manifest", str(bad_manifest),
        "--no-scan",
    )
    assert result.exit_code == 3, result.output
    assert compact("requires a non-empty signing_identity") in compact(result.stderr)
    assert calls == []
    assert not quarantine_for(app_config).root.exists()
    assert sig.exists()


# ------------------------------------------------------------ detached scans
@pytest.mark.parametrize(
    (
        "status",
        "valid_flag",
        "expected_exit",
        "expected_verdict",
        "expected_complete",
        "expected_severity",
        "expected_status",
    ),
    [
        ("valid", True, 0, "PASS", True, "info", "complete"),
        ("invalid", False, 2, "REJECT", True, "critical", "complete"),
        ("identity_mismatch", False, 2, "REJECT", True, "critical", "complete"),
        ("unavailable", False, 1, "REVIEW", False, "low", "incomplete"),
        # A contradictory "valid but not valid" result must never pass.
        ("valid", False, 1, "REVIEW", False, "low", "incomplete"),
    ],
)
def test_scan_detached_signature_outcomes_and_exit_codes(
    runner,
    app_config,
    sample_file,
    tmp_path,
    monkeypatch,
    status,
    valid_flag,
    expected_exit,
    expected_verdict,
    expected_complete,
    expected_severity,
    expected_status,
):
    sha = hash_file(sample_file).sha256
    sig = make_sig(tmp_path)
    install_verifier(
        monkeypatch,
        lambda method, identity, issuer: DetachedSignatureResult(
            method=method,
            status=status,
            valid=valid_flag,
            identity=identity,
            detail=f"test outcome: {status}",
        ),
    )

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--signature", str(sig),
        "--signature-type", "gpg",
        "--signing-identity", IDENTITY,
        "--format", "json",
    )

    assert result.exit_code == expected_exit, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == expected_verdict
    assert data["complete"] is expected_complete
    finding = artifact_finding(data, "signature")
    assert finding["severity"] == expected_severity
    assert finding["status"] == expected_status
    signature = data["artifact"]["signature"]
    assert signature["method"] == "gpg"
    assert signature["verified"] is (status == "valid" and valid_flag)
    assert signature["status"] == status
    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.verdict.value == expected_verdict
    assert stored.artifact.signature is not None
    assert stored.artifact.signature.verified is (status == "valid" and valid_flag)


def test_scan_cosign_passes_identity_and_issuer_to_verifier(
    runner, app_config, sample_file, tmp_path, monkeypatch
):
    sha = hash_file(sample_file).sha256
    sig = make_sig(tmp_path, "release.sig")
    calls = install_verifier(
        monkeypatch,
        lambda method, identity, issuer: valid_signature(method, identity, issuer),
    )

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--signature", str(sig),
        "--signature-type", "cosign",
        "--signing-identity", "release@acme.example",
        "--signing-issuer", ISSUER,
        "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert calls == [
        {
            "method": "cosign",
            "artifact_path": data["artifact"]["path"],
            "signature_path": str(sig.resolve()),
            "identity": "release@acme.example",
            "issuer": ISSUER,
            "timeout": 30.0,
        }
    ]
    expectation = data["artifact"]["expectation"]
    assert expectation["signature_type"] == "cosign"
    assert expectation["signing_issuer"] == ISSUER
    assert expectation["expectation_source"] == "cli"
    assert data["artifact"]["signature"]["issuer"] == ISSUER


# --------------------------------------------------------- Authenticode scans
def test_scan_authenticode_expected_publisher_pass_enriches_signature(
    runner, app_config, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    calls = install_inspector(monkeypatch, valid_info())

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert calls == [{"path": data["artifact"]["path"], "timeout": 30.0}]
    signature = data["artifact"]["signature"]
    assert signature["method"] == "authenticode"
    assert signature["status"] == "Valid"
    assert signature["verified"] is True
    assert signature["publisher_company"] == "Acme Corporation"
    assert signature["signer_subject"] == SUBJECT
    assert signature["signer_thumbprint"] == THUMBPRINT
    assert signature["timestamp_present"] is True
    signed = artifact_finding(data, "signature")
    assert signed["severity"] == "info"
    assert signed["status"] == "complete"
    assert signed["details"]["publisher_matched"] is True


def test_scan_authenticode_publisher_mismatch_is_reject_exit_two(
    runner, app_config, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    install_inspector(monkeypatch, valid_info())

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Evil Corp",
        "--format", "json",
    )

    assert result.exit_code == 2, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REJECT"
    assert data["complete"] is True
    finding = artifact_finding(data, "signature")
    assert finding["severity"] == "critical"
    assert finding["status"] == "complete"
    assert finding["details"]["publisher_matched"] is False
    assert data["artifact"]["signature"]["verified"] is True
    assert data["artifact"]["signature"]["publisher_company"] == "Acme Corporation"


def test_scan_authenticode_not_signed_is_review_exit_one_complete(
    runner, app_config, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    install_inspector(
        monkeypatch,
        FileSignatureInfo(status="NotSigned", status_message="no signature"),
    )

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--format", "json",
    )

    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is True
    finding = artifact_finding(data, "signature")
    assert finding["severity"] == "medium"
    assert finding["status"] == "complete"
    signature = data["artifact"]["signature"]
    assert signature["status"] == "NotSigned"
    assert signature["verified"] is False


def test_scan_authenticode_inspector_failure_fails_closed_review_incomplete(
    runner, app_config, sample_file, monkeypatch
):
    sha = hash_file(sample_file).sha256
    install_inspector(monkeypatch, RuntimeError("powershell exploded"))

    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--format", "json",
    )

    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    finding = artifact_finding(data, "signature")
    assert finding["severity"] == "low"
    assert finding["status"] == "incomplete"
    assert "Inspector raised RuntimeError: powershell exploded" in finding["evidence"]
    signature = data["artifact"]["signature"]
    assert signature["status"] == "Error"
    assert signature["verified"] is False


# ------------------------------------------------------------------- snapshot
def test_scan_snapshot_quarantines_verified_copy_and_still_passes(
    runner, app_config, sample_file
):
    original = sample_file.read_bytes()
    result = invoke(
        runner, app_config, "scan", str(sample_file), "--plugin", "dummy",
        "--snapshot", "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    artifact = data["artifact"]
    quarantine = quarantine_for(app_config)
    assert artifact["quarantined"] is True
    assert Path(artifact["path"]) == quarantine.files_dir.resolve() / hash_bytes(original).sha256
    assert Path(artifact["path"]).read_bytes() == original
    assert artifact["source"]["local_path"] == str(sample_file.resolve())
    assert sample_file.read_bytes() == original
    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.artifact.quarantined is True
    assert stored.artifact.path == artifact["path"]


# -------------------------------------------------------------- archive scans
def test_scan_archives_expands_children_and_deduplicates_archive_plugin(
    runner, app_config, tmp_path
):
    archive = write_zip(
        tmp_path / "bundle.zip",
        [("docs/readme.txt", b"readme bytes"), ("bin/tool.txt", b"tool bytes")],
    )

    result = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy",
        "--scan-archives", "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert [plugin["name"] for plugin in data["plugins"]] == ["dummy", "archive"]
    assert len(data["children"]) == 2
    by_path = {child["artifact"]["container_path"]: child for child in data["children"]}
    assert set(by_path) == {"docs/readme.txt", "bin/tool.txt"}
    parent_sha = data["artifact"]["sha256"]
    for container_path, child in by_path.items():
        child_artifact = child["artifact"]
        assert child_artifact["name"] == container_path.rsplit("/", 1)[-1]
        assert child_artifact["subject_kind"] == "archive_member"
        assert child_artifact["parent_sha256"] == parent_sha
        assert child_artifact["depth"] == 1
        assert child_artifact["quarantined"] is True
        assert child_artifact["expectation"]["expected_sha256"] == ""
        assert child["verdict"] == "PASS"
        assert child["complete"] is True
        assert [plugin["name"] for plugin in child["plugins"]] == ["dummy", "archive"]
        assert Path(child_artifact["path"]).is_file()

    titles = {finding["title"] for finding in data["findings"]}
    assert "Archive safely unpacked (2 file(s))" in titles
    summaries = [
        finding
        for finding in data["findings"]
        if finding["title"] == "Archive safely unpacked (2 file(s))"
    ]
    assert summaries[0]["check"] == "archive"
    assert summaries[0]["severity"] == "info"
    assert summaries[0]["status"] == "complete"
    assert summaries[0]["details"]["entries"] == 2
    assert "Archive member passed: readme.txt" in titles
    assert "Archive member passed: tool.txt" in titles

    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.children == tuple(
        sorted(stored.children, key=lambda child: child.artifact.container_path != "docs/readme.txt")
    )
    assert len(stored.children) == 2
    extracted = Path(summaries[0]["details"]["extracted_dir"])
    assert extracted.is_dir()
    assert (extracted / "docs" / "readme.txt").read_bytes() == b"readme bytes"

    # Selecting archive explicitly with --scan-archives must not add it twice.
    explicit = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy,archive",
        "--scan-archives", "--format", "json",
    )
    assert explicit.exit_code == 0, explicit.output
    explicit_data = json.loads(explicit.stdout)
    assert [plugin["name"] for plugin in explicit_data["plugins"]] == ["dummy", "archive"]


def test_scan_without_scan_archives_does_not_expand_or_quarantine(
    runner, app_config, tmp_path
):
    archive = write_zip(tmp_path / "bundle.zip", [("docs/readme.txt", b"readme bytes")])

    result = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy", "--format", "json"
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert [plugin["name"] for plugin in data["plugins"]] == ["dummy"]
    assert data["children"] == []
    assert not (tmp_path / "quarantine").exists()


def test_scan_unsafe_archive_is_reject_exit_two_with_nothing_extracted(
    runner, app_config, tmp_path
):
    archive = write_zip(
        tmp_path / "evil.zip", [("good.txt", b"good"), ("../escaped.txt", b"evil")]
    )

    result = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy",
        "--scan-archives", "--format", "json",
    )

    assert result.exit_code == 2, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REJECT"
    assert data["complete"] is True
    assert data["children"] == []
    finding = next(
        item for item in data["findings"] if item["check"] == "archive"
    )
    assert finding["title"] == "Unsafe archive rejected"
    assert finding["severity"] == "high"
    assert finding["status"] == "complete"
    assert finding["details"]["unsafe"] is True
    assert "traverses upward" in finding["evidence"]
    assert not list(tmp_path.rglob("escaped.txt"))
    assert not list(quarantine_for(app_config).root.rglob("good.txt"))


def test_scan_unsupported_archive_is_review_exit_one_incomplete(
    runner, app_config, tmp_path
):
    archive = tmp_path / "fake.7z"
    archive.write_bytes(b"7z\xbc\xaf\x27\x1c" + b"\x00" * 32)

    result = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy",
        "--scan-archives", "--format", "json",
    )

    assert result.exit_code == 1, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "REVIEW"
    assert data["complete"] is False
    assert data["children"] == []
    finding = next(item for item in data["findings"] if item["check"] == "archive")
    assert finding["title"] == "Archive could not be safely unpacked"
    assert finding["severity"] == "low"
    assert finding["status"] == "incomplete"


# ------------------------------------------------------------------- download
def test_download_scan_with_cli_expectations_and_publisher_passes(
    runner, app_config, monkeypatch
):
    install_transport(monkeypatch, payload_handler())
    install_inspector(monkeypatch, valid_info())
    sha = hash_bytes(PAYLOAD).sha256

    result = invoke(
        runner, app_config, "download", START, "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    artifact = data["artifact"]
    assert artifact["quarantined"] is True
    assert artifact["sha256"] == sha
    assert artifact["expectation"]["expected_sha256"] == sha
    assert artifact["expectation"]["expected_publisher"] == "Acme Corporation"
    assert artifact["expectation"]["expectation_source"] == "cli"
    assert artifact["signature"]["method"] == "authenticode"
    assert artifact["signature"]["verified"] is True
    assert [plugin["name"] for plugin in data["plugins"]] == ["dummy", "artifact"]
    assert artifact_finding(data, "checksum")["details"]["matched"] is True
    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert stored.verdict is Verdict.PASS
    assert stored.artifact.expectation.expected_publisher == "Acme Corporation"


def test_download_scan_with_manifest_override_and_sha_mismatch(
    runner, app_config, tmp_path, monkeypatch
):
    install_transport(monkeypatch, payload_handler())
    install_inspector(monkeypatch, valid_info())
    sha = hash_bytes(PAYLOAD).sha256
    manifest = write_manifest(
        tmp_path / "manifests",
        {"sha256": "0" * 64, "publisher": "Acme Corporation"},
    )

    mismatched = invoke(
        runner, app_config, "download", START, "--plugin", "dummy",
        "--manifest", str(manifest), "--format", "json",
    )
    assert mismatched.exit_code == 2, mismatched.output
    mismatch_data = json.loads(mismatched.stdout)
    assert mismatch_data["verdict"] == "REJECT"
    assert mismatch_data["artifact"]["expectation"]["expectation_source"] == "manifest"
    assert artifact_finding(mismatch_data, "checksum")["severity"] == "critical"

    overridden = invoke(
        runner, app_config, "download", START, "--plugin", "dummy",
        "--manifest", str(manifest), "--expected-sha256", sha, "--format", "json",
    )
    assert overridden.exit_code == 0, overridden.output
    data = json.loads(overridden.stdout)
    assert data["verdict"] == "PASS"
    assert data["artifact"]["expectation"]["expected_sha256"] == sha
    assert data["artifact"]["expectation"]["expected_publisher"] == "Acme Corporation"
    assert data["artifact"]["expectation"]["expectation_source"] == "cli+manifest"
    assert data["artifact"]["expectation"]["manifest_source"] == str(manifest.resolve())
    assert artifact_finding(data, "checksum")["details"]["matched"] is True


def test_download_scan_archives_expands_quarantined_zip_children(
    runner, app_config, tmp_path, monkeypatch
):
    payload = zip_bytes([("docs/readme.txt", b"readme"), ("bin/tool.txt", b"tool")])
    install_transport(
        monkeypatch, payload_handler(payload, content_type="application/zip")
    )

    result = invoke(
        runner, app_config, "download", ARCHIVE_URL, "--plugin", "dummy",
        "--scan-archives", "--format", "json",
    )

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["verdict"] == "PASS"
    assert data["complete"] is True
    assert data["artifact"]["name"] == "bundle.zip"
    assert data["artifact"]["quarantined"] is True
    assert [plugin["name"] for plugin in data["plugins"]] == ["dummy", "archive"]
    assert len(data["children"]) == 2
    assert {child["artifact"]["container_path"] for child in data["children"]} == {
        "docs/readme.txt",
        "bin/tool.txt",
    }
    for child in data["children"]:
        assert child["artifact"]["parent_sha256"] == hash_bytes(payload).sha256
        assert child["verdict"] == "PASS"
        assert Path(child["artifact"]["path"]).is_file()
    stored = db_for(app_config).get_report(data["scan_id"])
    assert stored is not None
    assert len(stored.children) == 2


# ------------------------------------------------------------- terminal / HTML
def test_scan_terminal_and_html_show_expectations_and_signature(
    runner, app_config, sample_file, tmp_path, monkeypatch
):
    sha = hash_file(sample_file).sha256
    install_inspector(monkeypatch, valid_info())
    args = (
        "scan", str(sample_file), "--plugin", "dummy",
        "--expected-sha256", sha,
        "--expected-publisher", "Acme Corporation",
        "--release-page", "https://acme.example/releases/1.2.3",
    )

    terminal = invoke(runner, app_config, *args)
    assert terminal.exit_code == 0, terminal.output
    output_text = compact(terminal.output)
    assert "Supplied expectations (human input, not proof)" in " ".join(terminal.output.split())
    assert compact("Release page https://acme.example/releases/1.2.3") in output_text
    assert compact("(supplied as evidence only, not proof)") in output_text
    assert compact("Expected SHA-256 ") + sha in output_text
    assert compact("Signature authenticode: Valid") in output_text
    assert compact("verified: yes") in output_text
    assert compact("chain trusted: yes") in output_text

    output = tmp_path / "report.html"
    html_result = invoke(
        runner, app_config, *args, "--format", "html", "--output", str(output)
    )
    assert html_result.exit_code == 0, html_result.output
    html = output.read_text(encoding="utf-8")
    assert "<h2>Supplied expectations (human input, not proof)</h2>" in html
    assert "(supplied as evidence only, not proof)" in html
    assert "<h2>Signature</h2>" in html
    assert "authenticode: Valid" in html
    assert "verified: yes" in html
    assert "<h2>Archive members</h2>" not in html


def test_scan_archive_terminal_and_html_show_flattened_members(
    runner, app_config, tmp_path
):
    archive = write_zip(
        tmp_path / "bundle.zip",
        [("docs/readme.txt", b"readme bytes"), ("bin/tool.txt", b"tool bytes")],
    )

    terminal = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy", "--scan-archives"
    )
    assert terminal.exit_code == 0, terminal.output
    normalized = " ".join(terminal.output.split())
    assert "Archive safely unpacked (2 file(s))" in normalized
    assert "Archive members" in normalized
    assert "docs/readme.txt" in normalized
    assert "bin/tool.txt" in normalized
    assert "Archive member passed: readme.txt" in normalized
    assert "Archive member passed: tool.txt" in normalized

    output = tmp_path / "archive.html"
    html_result = invoke(
        runner, app_config, "scan", str(archive), "--plugin", "dummy",
        "--scan-archives", "--format", "html", "--output", str(output),
    )
    assert html_result.exit_code == 0, html_result.output
    html = output.read_text(encoding="utf-8")
    assert "<h2>Archive members</h2>" in html
    assert "docs/readme.txt" in html
    assert "bin/tool.txt" in html
    assert "Archive safely unpacked (2 file(s))" in html


# ------------------------------------------------------- generalized tools.lock
def write_detached_lock(path: Path, tool_path: Path, *, method: str = "gpg") -> Path:
    sha = hash_file(tool_path).sha256
    lines = [
        "version = 1",
        "",
        "[[tool]]",
        'name = "detached-tool"',
        'kind = "scanner"',
        'pinned_version = "1.2.3"',
        f"sha256 = {json.dumps(sha)}",
        f"path = {json.dumps(str(tool_path))}",
        'approved_at = "2026-12-19T00:00:00Z"',
        'approved_by = "tester"',
        'evidence = ["reviewed by hand"]',
        f'verification_method = "{method}"',
        f"signing_identity = {json.dumps('user@acme.example' if method == 'cosign' else IDENTITY)}",
    ]
    if method == "cosign":
        lines.append(f"signing_issuer = {json.dumps(ISSUER)}")
    lines.append('detached_signature = "sigs/release.sig"')
    lock = path / "tools.lock"
    lock.write_text("\n".join(lines) + "\n" + CHECKLIST_YAML, encoding="utf-8")
    return lock


def test_tools_verify_uses_generalized_detached_method_and_records_audit(
    runner, tmp_path, monkeypatch
):
    tool_path = tmp_path / "gpg-tool.bin"
    tool_path.write_bytes(b"pinned external tool bytes")
    sig = make_sig(tmp_path / "sigs")
    lock_path = write_detached_lock(tmp_path, tool_path)
    config = write_config(tmp_path, {"tools": {"lockfile": str(lock_path)}})
    calls = install_verifier(
        monkeypatch, lambda method, identity, issuer: valid_signature(method, identity, issuer)
    )

    result = invoke(runner, config, "tools", "verify", "detached-tool", "--json")

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert len(data) == 1
    entry = data[0]
    assert entry["tool"] == "detached-tool"
    assert entry["trusted"] is True
    assert entry["status"] == "trusted"
    assert entry["verification_method"] == "gpg"
    assert [check["name"] for check in entry["checks"]] == [
        "file",
        "sha256",
        "signature",
        "checklist",
        "approval",
    ]
    assert all(check["passed"] for check in entry["checks"])
    assert calls == [
        {
            "method": "gpg",
            "artifact_path": tool_path.resolve(),
            "signature_path": sig.resolve(),
            "identity": IDENTITY,
            "issuer": "",
            "timeout": 30.0,
        }
    ]
    recorded = db_for(config).latest_tool_verification("detached-tool")
    assert recorded is not None
    assert recorded.trusted is True
    assert recorded.verification_method == "gpg"


@pytest.mark.parametrize(
    ("outcome", "expected_status", "expected_detail"),
    [
        ("invalid", "signature_invalid", "not valid"),
        ("identity_mismatch", "signer_mismatch", "does not match"),
        ("unavailable", "inspection_failed", "verifier unavailable"),
    ],
)
def test_tools_verify_detached_failures_map_statuses_and_exit_one(
    runner, tmp_path, monkeypatch, outcome, expected_status, expected_detail
):
    tool_path = tmp_path / "gpg-tool.bin"
    tool_path.write_bytes(b"pinned external tool bytes")
    make_sig(tmp_path / "sigs")
    lock_path = write_detached_lock(tmp_path, tool_path)
    config = write_config(tmp_path, {"tools": {"lockfile": str(lock_path)}})
    install_verifier(
        monkeypatch,
        lambda method, identity, issuer: DetachedSignatureResult(
            method=method,
            status=outcome,
            valid=False,
            identity=identity,
            detail=expected_detail,
        ),
    )

    result = invoke(runner, config, "tools", "verify", "detached-tool", "--json")

    assert result.exit_code == 1, result.output
    entry = json.loads(result.stdout)[0]
    assert entry["trusted"] is False
    assert entry["status"] == expected_status
    assert entry["verification_method"] == "gpg"
    signature_check = next(
        check for check in entry["checks"] if check["name"] == "signature"
    )
    assert signature_check["passed"] is False
    assert expected_detail in signature_check["detail"]
    recorded = db_for(config).latest_tool_verification("detached-tool")
    assert recorded is not None
    assert recorded.trusted is False
    assert recorded.verification_method == "gpg"
    assert recorded.status == expected_status
