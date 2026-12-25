from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from helpers import make_artifact
from vet.core.models import (
    CheckStatus,
    ProvenanceExpectation,
    Severity,
    Verdict,
)
from vet.core.risk import evaluate
from vet.intake.hashing import hash_bytes
from vet.scanners.artifact import ArtifactProvenancePlugin
from vet.trust.authenticode import FileSignatureInfo
from vet.trust.signatures import DetachedSignatureResult

SUBJECT = "CN=Acme Corporation, O=Acme Corporation, C=US"
THUMBPRINT = "ABCDEF0123456789"
SHA = hash_bytes(b"hello vet\n").sha256


def artifact_with(
    expectation: ProvenanceExpectation,
    *,
    data: bytes = b"hello vet\n",
    path: str = "C:/tmp/sample.txt",
    name: str = "sample.txt",
):
    return replace(
        make_artifact(data, path=path, name=name), expectation=expectation
    )


def valid_info(**overrides) -> FileSignatureInfo:
    defaults: dict[str, object] = {
        "status": "Valid",
        "status_message": "The signature is valid.",
        "signature_type": "Authenticode",
        "signer_subject": SUBJECT,
        "signer_thumbprint": THUMBPRINT,
        "signer_issuer": "CN=Acme Root CA",
        "timestamper_subject": "CN=Acme Timestamp CA",
        "company": "Acme Corporation",
        "description": "Acme Tool",
        "product_version": "1.2.3",
        "file_version": "1.2.3.0",
    }
    defaults.update(overrides)
    return FileSignatureInfo(**defaults)


def inspector_returning(info: object):
    calls: list[dict] = []

    def inspector(path, *, timeout=30.0):
        calls.append({"path": path, "timeout": timeout})
        return info

    return inspector, calls


def by_check(findings, name: str):
    matches = [finding for finding in findings if finding.details.get("check") == name]
    assert len(matches) == 1, f"expected one {name!r} finding, got {findings}"
    return matches[0]


def detached_expectation(
    sig_type: str = "gpg",
    *,
    signature_path: str = "C:/sigs/release.sig",
    signing_identity: str = "FINGERPRINT0123456789",
    signing_issuer: str = "https://issuer.example.test",
) -> ProvenanceExpectation:
    return ProvenanceExpectation(
        signature_type=sig_type,
        signature_path=signature_path,
        signing_identity=signing_identity,
        signing_issuer=signing_issuer,
    )


def existing_sig(tmp_path: Path, name: str = "release.sig") -> Path:
    path = tmp_path / name
    path.write_bytes(b"signature bytes")
    return path


def verifier_returning(result: object):
    calls: list[dict] = []

    def verifier(method, artifact_path, signature_path, **kwargs):
        calls.append(
            {
                "method": method,
                "artifact_path": artifact_path,
                "signature_path": signature_path,
                **kwargs,
            }
        )
        return result

    return verifier, calls


# ------------------------------------------------------------------ metadata
def test_plugin_metadata_is_builtin_provenance_disabled_by_default():
    metadata = ArtifactProvenancePlugin.metadata
    assert metadata.name == "artifact"
    assert metadata.kind == "provenance"
    assert metadata.execution == "builtin"
    assert metadata.default_enabled is False
    assert metadata.requires_tool is None


# ------------------------------------------------------------------ checksum
def test_checksum_match_is_info_complete():
    artifact = artifact_with(ProvenanceExpectation(expected_sha256=SHA.upper()))
    findings = ArtifactProvenancePlugin().run(artifact)
    finding = by_check(findings, "checksum")
    assert finding.check == "artifact"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "SHA-256 matches the supplied checksum"
    assert finding.details == {
        "check": "checksum",
        "expected_sha256": SHA,
        "observed_sha256": SHA,
        "matched": True,
    }
    assert f"Expected {SHA}, observed {SHA}" in finding.evidence


def test_checksum_mismatch_is_critical_complete_reject():
    artifact = artifact_with(ProvenanceExpectation(expected_sha256="b" * 64))
    findings = ArtifactProvenancePlugin().run(artifact)
    finding = by_check(findings, "checksum")
    assert finding.severity is Severity.CRITICAL
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "SHA-256 does not match the supplied checksum"
    assert finding.details["matched"] is False
    assert finding.details["expected_sha256"] == "b" * 64
    assert finding.details["observed_sha256"] == SHA
    decision = evaluate(findings)
    assert decision.verdict is Verdict.REJECT


def test_missing_checksum_is_low_incomplete_not_a_pass():
    artifact = artifact_with(ProvenanceExpectation())
    findings = ArtifactProvenancePlugin().run(artifact)
    finding = by_check(findings, "checksum")
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "No expected SHA-256 checksum supplied"
    assert finding.details == {
        "check": "checksum",
        "expected_sha256": None,
        "observed_sha256": SHA,
    }
    assert "not a pass" in finding.evidence


# -------------------------------------------------------------- release page
def test_release_page_is_recorded_as_evidence_only_never_proof():
    expectation = ProvenanceExpectation(
        release_page="https://acme.example/releases/1.2.3",
        expectation_source="cli",
    )
    findings = ArtifactProvenancePlugin().run(artifact_with(expectation))
    finding = by_check(findings, "release_page")
    assert finding.check == "artifact"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Release page recorded as evidence (not proof)"
    assert finding.details == {
        "check": "release_page",
        "release_page": "https://acme.example/releases/1.2.3",
        "evidence_only": True,
        "proof": False,
    }
    assert "https://acme.example/releases/1.2.3" in finding.evidence
    assert "cli" in finding.evidence
    assert "not infer" in finding.evidence


def test_release_page_without_source_uses_neutral_wording():
    expectation = ProvenanceExpectation(release_page="https://acme.example/r")
    finding = by_check(
        ArtifactProvenancePlugin().run(artifact_with(expectation)), "release_page"
    )
    assert "caller input" in finding.evidence


# ------------------------------------------------------- signature selection
def test_no_signature_type_and_no_publisher_is_incomplete():
    findings = ArtifactProvenancePlugin().run(
        artifact_with(ProvenanceExpectation(expected_sha256=SHA))
    )
    finding = by_check(findings, "signature_expectation")
    assert finding.check == "artifact"
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "No signature or publisher expectation supplied"
    assert finding.details == {"check": "signature_expectation", "signature_type": ""}


def test_unknown_signature_type_is_incomplete_without_running_anything():
    def boom(*args, **kwargs):
        raise AssertionError("no verifier should be called for an unknown type")

    plugin = ArtifactProvenancePlugin(inspector=boom, signature_verifier=boom)
    findings = plugin.run(
        artifact_with(ProvenanceExpectation(signature_type="pgp"))
    )
    finding = by_check(findings, "signature_expectation")
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Unknown signature type expectation"
    assert finding.details == {
        "check": "signature_expectation",
        "signature_type": "pgp",
    }
    assert "pgp" in finding.evidence


# ------------------------------------------------------------- authenticode
def test_expected_publisher_alone_selects_authenticode(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(expected_publisher="Acme Corporation"),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, calls = inspector_returning(valid_info())
    findings = ArtifactProvenancePlugin(inspector=inspector).run(artifact)
    assert calls == [{"path": artifact.path, "timeout": 30.0}]
    finding = by_check(findings, "signature")
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["signature_type"] == "authenticode"
    assert finding.details["publisher_matched"] is True


def test_authenticode_valid_matching_publisher_is_info_complete(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="acme corporation"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, calls = inspector_returning(valid_info())
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector, timeout=4.5).run(artifact),
        "signature",
    )
    assert calls == [{"path": artifact.path, "timeout": 4.5}]
    assert finding.check == "artifact"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == (
        "Authenticode signature is valid and publisher matches expectation"
    )
    assert finding.details["publisher_matched"] is True
    assert finding.details["expected_publisher"] == "acme corporation"
    signature = finding.details["signature"]
    assert signature == {
        "method": "authenticode",
        "status": "Valid",
        "signer_subject": SUBJECT,
        "signer_thumbprint": THUMBPRINT,
        "issuer": "CN=Acme Root CA",
        "chain_trusted": True,
        "timestamp_present": True,
        "publisher_company": "Acme Corporation",
        "signature_type": "Authenticode",
        "identity": SUBJECT,
        "detail": "The signature is valid.",
        "verified": True,
    }
    assert "Acme Corporation" in finding.evidence
    assert "matches expected 'acme corporation'" in finding.evidence


def test_authenticode_valid_mismatched_publisher_is_critical_complete_reject(
    tmp_path,
):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="Evil Corp"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(valid_info())
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.CRITICAL
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Authenticode signer publisher does not match expectation"
    assert finding.details["publisher_matched"] is False
    assert finding.details["signature"]["publisher_company"] == "Acme Corporation"
    assert "Evil Corp" in finding.evidence
    assert "Acme Corporation" in finding.evidence


def test_authenticode_valid_without_expected_publisher_is_incomplete(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode"),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(valid_info())
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == (
        "No expected publisher supplied for the valid Authenticode signature"
    )
    assert "Acme Corporation" in finding.evidence
    assert finding.details["signature"]["verified"] is True


def test_authenticode_valid_with_empty_company_cannot_match_publisher(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="Acme Corporation"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(valid_info(company=""))
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.CRITICAL
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["publisher_matched"] is False
    assert "none" in finding.evidence


def test_authenticode_not_signed_is_medium_complete_review(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="Acme Corporation"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(
        FileSignatureInfo(status="NotSigned", status_message="no signature")
    )
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.MEDIUM
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == "Artifact is not Authenticode-signed"
    assert "no signature" in finding.evidence
    assert finding.details["signature"]["chain_trusted"] is False
    assert finding.details["signature"]["verified"] is False


@pytest.mark.parametrize("status", ["HashMismatch", "NotTrusted", "SomethingElse"])
def test_authenticode_other_statuses_are_critical_complete_reject(tmp_path, status):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="Acme Corporation"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(
        valid_info(status=status, status_message="hash mismatch detail", company="Acme Corporation")
    )
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.CRITICAL
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == f"Authenticode signature is not valid (status {status})"
    assert "hash mismatch detail" in finding.evidence
    assert finding.details["signature"]["status"] == status
    assert finding.details["signature"]["chain_trusted"] is False
    assert finding.details["signature"]["verified"] is False


@pytest.mark.parametrize("status", ["", "   ", "Unsupported", "Error", "UnknownError"])
def test_authenticode_unusable_statuses_are_low_incomplete(tmp_path, status):
    artifact = artifact_with(
        ProvenanceExpectation(
            signature_type="authenticode", expected_publisher="Acme Corporation"
        ),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(
        FileSignatureInfo(status=status, error="inspection error detail")
    )
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Authenticode inspection could not complete"
    assert "inspection error detail" in finding.evidence
    assert finding.details["signature"]["verified"] is False


def test_authenticode_unusable_status_uses_status_message_or_default(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme"),
        path=str(tmp_path / "tool.exe"),
    )
    inspector, _ = inspector_returning(
        FileSignatureInfo(status="Unsupported", status_message="not a PE file")
    )
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert "not a PE file" in finding.evidence

    inspector, _ = inspector_returning(FileSignatureInfo(status=""))
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert "no signature status" in finding.evidence


def test_authenticode_signature_detail_prefers_error_then_message_then_status(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme"),
        path=str(tmp_path / "tool.exe"),
    )
    cases = [
        ({"status": "Valid", "error": "error wins", "status_message": "message"}, "error wins"),
        ({"status": "Valid", "error": "", "status_message": "message wins"}, "message wins"),
        ({"status": "Valid", "error": "", "status_message": ""}, "Valid"),
    ]
    for overrides, expected_detail in cases:
        inspector, _ = inspector_returning(valid_info(**overrides))
        finding = by_check(
            ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
        )
        assert finding.details["signature"]["detail"] == expected_detail


def test_authenticode_timestamp_present_follows_timestamper_subject(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme Corporation"),
        path=str(tmp_path / "tool.exe"),
    )
    signed_no_timestamp = valid_info(timestamper_subject="")
    inspector, _ = inspector_returning(signed_no_timestamp)
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.details["signature"]["timestamp_present"] is False

    signed_timestamp = valid_info(timestamper_subject="CN=TimeStamper")
    inspector, _ = inspector_returning(signed_timestamp)
    finding = by_check(
        ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
    )
    assert finding.details["signature"]["timestamp_present"] is True


def test_authenticode_inspector_exception_fails_closed(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme"),
        path=str(tmp_path / "tool.exe"),
    )

    def broken(path, *, timeout=30.0):
        raise RuntimeError("powershell exploded")

    finding = by_check(
        ArtifactProvenancePlugin(inspector=broken).run(artifact), "signature"
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "Authenticode inspection could not complete"
    assert "Inspector raised RuntimeError: powershell exploded" in finding.evidence
    assert finding.details["signature"]["status"] == "Error"


def test_authenticode_inspector_wrong_result_type_fails_closed(tmp_path):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme"),
        path=str(tmp_path / "tool.exe"),
    )
    for result in (None, {"status": "Valid"}, "Valid"):
        inspector, _ = inspector_returning(result)
        finding = by_check(
            ArtifactProvenancePlugin(inspector=inspector).run(artifact), "signature"
        )
        assert finding.status is CheckStatus.INCOMPLETE
        assert "unexpected result type" in finding.evidence


def test_default_authenticode_inspector_is_resolved_at_call_time(tmp_path, monkeypatch):
    artifact = artifact_with(
        ProvenanceExpectation(signature_type="authenticode", expected_publisher="Acme Corporation"),
        path=str(tmp_path / "tool.exe"),
    )
    calls: list[dict] = []

    def patched(path, *, timeout=30.0):
        calls.append({"path": path, "timeout": timeout})
        return valid_info()

    monkeypatch.setattr("vet.scanners.artifact.inspect_pe_windows", patched)
    finding = by_check(ArtifactProvenancePlugin(timeout=8.0).run(artifact), "signature")
    assert finding.severity is Severity.INFO
    assert calls == [{"path": artifact.path, "timeout": 8.0}]


# ------------------------------------------------------------------ detached
def test_detached_missing_signature_file_is_incomplete_and_skips_verifier(tmp_path):
    def should_not_run(*args, **kwargs):
        raise AssertionError("verifier must not run without a signature file")

    expectation = detached_expectation(
        "gpg", signature_path=str(tmp_path / "missing.sig")
    )
    finding = by_check(
        ArtifactProvenancePlugin(signature_verifier=should_not_run).run(
            artifact_with(expectation)
        ),
        "signature",
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "gpg detached signature file is missing"
    assert str(tmp_path / "missing.sig") in finding.evidence
    assert finding.details == {
        "check": "signature",
        "signature_type": "gpg",
        "signature_path": str(tmp_path / "missing.sig"),
        "signing_identity": "FINGERPRINT0123456789",
        "signing_issuer": "https://issuer.example.test",
    }


def test_detached_signature_directory_is_treated_as_missing(tmp_path):
    directory = tmp_path / "sigs"
    directory.mkdir()
    expectation = detached_expectation("gpg", signature_path=str(directory))
    finding = by_check(
        ArtifactProvenancePlugin(
            signature_verifier=lambda *a, **k: pytest.fail("verifier must not run")
        ).run(artifact_with(expectation)),
        "signature",
    )
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "gpg detached signature file is missing"


def test_detached_missing_signing_identity_is_incomplete(tmp_path):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation(
        "minisign", signature_path=str(sig), signing_identity="   "
    )
    finding = by_check(
        ArtifactProvenancePlugin(
            signature_verifier=lambda *a, **k: pytest.fail("verifier must not run")
        ).run(artifact_with(expectation)),
        "signature",
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "minisign signing identity is missing"
    assert "No expected signing identity" in finding.evidence
    assert finding.details["signing_identity"] == "   "


@pytest.mark.parametrize("sig_type", ["gpg", "minisign", "cosign"])
def test_detached_valid_signature_is_info_complete(tmp_path, sig_type):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation(sig_type, signature_path=str(sig))
    artifact = artifact_with(expectation, path=str(tmp_path / "tool.bin"))
    result = DetachedSignatureResult(
        method=sig_type,
        status="valid",
        valid=True,
        identity="OBSERVED-IDENTITY",
        issuer="https://issuer.example.test",
        detail=f"{sig_type} verified successfully",
    )
    verifier, calls = verifier_returning(result)
    finding = by_check(
        ArtifactProvenancePlugin(
            signature_verifier=verifier, timeout=11.0
        ).run(artifact),
        "signature",
    )
    assert calls == [
        {
            "method": sig_type,
            "artifact_path": artifact.path,
            "signature_path": str(sig),
            "identity": "FINGERPRINT0123456789",
            "issuer": "https://issuer.example.test",
            "timeout": 11.0,
        }
    ]
    assert finding.check == "artifact"
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.title == (
        f"{sig_type} detached signature is valid for the expected identity"
    )
    assert finding.evidence == f"{sig_type} verified successfully"
    assert finding.details["check"] == "signature"
    assert finding.details["signature_type"] == sig_type
    assert finding.details["signature_path"] == str(sig)
    assert finding.details["signature"] == {
        "method": sig_type,
        "status": "valid",
        "signer_subject": "",
        "signer_thumbprint": "",
        "issuer": "https://issuer.example.test",
        "chain_trusted": False,
        "timestamp_present": False,
        "publisher_company": "",
        "signature_type": sig_type,
        "identity": "OBSERVED-IDENTITY",
        "detail": f"{sig_type} verified successfully",
        "verified": True,
    }


def test_detached_signature_info_falls_back_to_expected_identity_and_issuer(tmp_path):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("cosign", signature_path=str(sig))
    result = DetachedSignatureResult(
        method="cosign", status="valid", valid=True, identity="", issuer="", detail=""
    )
    finding = by_check(
        ArtifactProvenancePlugin(
            signature_verifier=lambda *a, **k: result
        ).run(artifact_with(expectation)),
        "signature",
    )
    assert finding.status is CheckStatus.COMPLETE
    info = finding.details["signature"]
    assert info["identity"] == "FINGERPRINT0123456789"
    assert info["issuer"] == "https://issuer.example.test"
    assert info["verified"] is True
    assert finding.evidence == "cosign signature status: valid"


@pytest.mark.parametrize(
    ("status", "valid", "severity", "check_status", "title_fragment", "expected_status"),
    [
        (
            "identity_mismatch",
            False,
            Severity.CRITICAL,
            CheckStatus.COMPLETE,
            "was made by a different identity than expected",
            "identity_mismatch",
        ),
        (
            "invalid",
            False,
            Severity.CRITICAL,
            CheckStatus.COMPLETE,
            "detached signature is invalid",
            "invalid",
        ),
        (
            "unavailable",
            False,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "signature verification unavailable",
            "unavailable",
        ),
        (
            "something-else",
            False,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "signature verification unavailable",
            "something-else",
        ),
        (
            "",
            False,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "signature verification unavailable",
            "",
        ),
        # A contradictory "valid but not valid" result cannot pass.
        (
            "valid",
            False,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "signature verification unavailable",
            "valid",
        ),
        (
            "unavailable",
            True,
            Severity.LOW,
            CheckStatus.INCOMPLETE,
            "signature verification unavailable",
            "unavailable",
        ),
    ],
)
def test_detached_non_valid_outcomes_map_fail_closed(
    tmp_path, status, valid, severity, check_status, title_fragment, expected_status
):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("gpg", signature_path=str(sig))
    result = DetachedSignatureResult(
        method="gpg", status=status, valid=valid, identity="OBS", detail="verifier detail"
    )
    finding = by_check(
        ArtifactProvenancePlugin(
            signature_verifier=lambda *a, **k: result
        ).run(artifact_with(expectation)),
        "signature",
    )
    assert finding.severity is severity
    assert finding.status is check_status
    assert title_fragment in finding.title
    assert finding.evidence == "verifier detail"
    assert finding.details["signature"]["status"] == expected_status
    assert finding.details["signature"]["verified"] is False


def test_detached_uppercase_valid_status_with_valid_flag_passes(tmp_path):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("minisign", signature_path=str(sig))
    result = DetachedSignatureResult(
        method="minisign", status=" VALID ", valid=True, detail="ok"
    )
    finding = by_check(
        ArtifactProvenancePlugin(signature_verifier=lambda *a, **k: result).run(
            artifact_with(expectation)
        ),
        "signature",
    )
    assert finding.severity is Severity.INFO
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["signature"]["verified"] is True


def test_detached_blank_detail_gets_a_default_evidence_line(tmp_path):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("minisign", signature_path=str(sig))
    unavailable = DetachedSignatureResult(
        method="minisign", status="unavailable", valid=False, detail="   "
    )
    finding = by_check(
        ArtifactProvenancePlugin(signature_verifier=lambda *a, **k: unavailable).run(
            artifact_with(expectation)
        ),
        "signature",
    )
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.evidence == "minisign signature status: unavailable"


@pytest.mark.parametrize(
    "verifier",
    [
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("verifier exploded")),
        lambda *a, **k: None,
        lambda *a, **k: {"status": "valid"},
    ],
)
def test_detached_verifier_exception_or_wrong_type_fails_closed_as_unavailable(
    tmp_path, verifier
):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("gpg", signature_path=str(sig))
    finding = by_check(
        ArtifactProvenancePlugin(signature_verifier=verifier).run(
            artifact_with(expectation)
        ),
        "signature",
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.title == "gpg signature verification unavailable"
    assert "verifier exploded" in finding.evidence or "unexpected result type" in finding.evidence
    assert finding.details["signature"]["status"] == "unavailable"
    assert finding.details["signature"]["verified"] is False


def test_detached_verifier_is_resolved_from_signatures_module_at_call_time(
    tmp_path, monkeypatch
):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("cosign", signature_path=str(sig))
    calls: list[dict] = []

    def patched(method, artifact_path, signature_path, **kwargs):
        calls.append(
            {
                "method": method,
                "artifact_path": artifact_path,
                "signature_path": signature_path,
                **kwargs,
            }
        )
        return DetachedSignatureResult(
            method=method, status="valid", valid=True, detail="patched valid"
        )

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", patched)
    plugin = ArtifactProvenancePlugin(timeout=6.0)
    finding = by_check(plugin.run(artifact_with(expectation)), "signature")
    assert finding.status is CheckStatus.COMPLETE
    assert finding.details["signature"]["verified"] is True
    assert calls == [
        {
            "method": "cosign",
            "artifact_path": expectation_artifact_path(expectation),
            "signature_path": str(sig),
            "identity": "FINGERPRINT0123456789",
            "issuer": "https://issuer.example.test",
            "timeout": 6.0,
        }
    ]


def expectation_artifact_path(expectation: ProvenanceExpectation) -> str:
    # artifact_with uses make_artifact's default path.
    del expectation
    return "C:/tmp/sample.txt"


def test_call_time_verifier_exception_maps_to_unavailable(tmp_path, monkeypatch):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("gpg", signature_path=str(sig))

    def broken(*args, **kwargs):
        raise RuntimeError("patched verifier exploded")

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", broken)
    finding = by_check(ArtifactProvenancePlugin().run(artifact_with(expectation)), "signature")
    assert finding.status is CheckStatus.INCOMPLETE
    assert "patched verifier exploded" in finding.evidence
    assert finding.details["signature"]["status"] == "unavailable"


def test_injected_verifier_takes_precedence_over_module_verifier(tmp_path, monkeypatch):
    sig = existing_sig(tmp_path)
    expectation = detached_expectation("gpg", signature_path=str(sig))

    def should_not_be_used(*args, **kwargs):
        raise AssertionError("module verifier must not be called when one is injected")

    monkeypatch.setattr("vet.trust.signatures.verify_detached_signature", should_not_be_used)
    result = DetachedSignatureResult(method="gpg", status="valid", valid=True, detail="ok")
    finding = by_check(
        ArtifactProvenancePlugin(signature_verifier=lambda *a, **k: result).run(
            artifact_with(expectation)
        ),
        "signature",
    )
    assert finding.status is CheckStatus.COMPLETE


# --------------------------------------------------------- full run ordering
def test_run_returns_checksum_release_page_and_signature_findings_in_order():
    sig_artifact = artifact_with(
        ProvenanceExpectation(
            expected_sha256=SHA,
            release_page="https://acme.example/release",
            signature_type="gpg",
            signature_path="C:/missing.sig",
            signing_identity="FP",
        )
    )
    findings = ArtifactProvenancePlugin(
        signature_verifier=lambda *a, **k: pytest.fail("missing signature must not verify")
    ).run(sig_artifact)
    assert [finding.details["check"] for finding in findings] == [
        "checksum",
        "release_page",
        "signature",
    ]
    assert all(finding.check == "artifact" for finding in findings)
    assert findings[0].severity is Severity.INFO
    assert findings[1].severity is Severity.INFO
    assert findings[2].severity is Severity.LOW
    assert findings[2].status is CheckStatus.INCOMPLETE


def test_checksum_release_page_and_authenticode_combine():
    artifact = artifact_with(
        ProvenanceExpectation(
            expected_sha256=SHA,
            release_page="https://acme.example/release",
            signature_type="authenticode",
            expected_publisher="Acme Corporation",
        ),
        path="C:/tmp/tool.exe",
    )
    inspector, _ = inspector_returning(valid_info())
    findings = ArtifactProvenancePlugin(inspector=inspector).run(artifact)
    assert [finding.details["check"] for finding in findings] == [
        "checksum",
        "release_page",
        "signature",
    ]
    assert all(finding.status is CheckStatus.COMPLETE for finding in findings)
    assert evaluate(findings).verdict is Verdict.PASS


def test_checksum_mismatch_outweighs_valid_signature(tmp_path):
    sig = existing_sig(tmp_path)
    artifact = artifact_with(
        ProvenanceExpectation(
            expected_sha256="b" * 64,
            signature_type="gpg",
            signature_path=str(sig),
            signing_identity="FP",
        )
    )
    result = DetachedSignatureResult(method="gpg", status="valid", valid=True, detail="ok")
    findings = ArtifactProvenancePlugin(signature_verifier=lambda *a, **k: result).run(artifact)
    checks = {finding.details["check"]: finding for finding in findings}
    assert checks["checksum"].severity is Severity.CRITICAL
    assert checks["signature"].severity is Severity.INFO
    assert evaluate(findings).verdict is Verdict.REJECT
