from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from vet.trust.signatures import (
    DETACHED_METHODS,
    SIGNATURE_METHODS,
    DetachedSignatureResult,
    verify_detached_signature,
)

IDENTITY = "0123456789ABCDEF0123456789ABCDEF01234567"


def make_inputs(tmp_path: Path) -> tuple[Path, Path]:
    artifact = tmp_path / "artifact.bin"
    artifact.write_bytes(b"artifact bytes")
    signature = tmp_path / "artifact.bin.sig"
    signature.write_bytes(b"signature bytes")
    return artifact, signature


def completed(
    returncode: int = 0, stdout: str | bytes = "", stderr: str | bytes = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["verifier"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def recorder(result: subprocess.CompletedProcess[str]):
    calls: list[dict] = []

    def runner(command, *, timeout):
        calls.append({"command": list(command), "timeout": timeout})
        return result

    return runner, calls


def test_method_constants():
    assert DETACHED_METHODS == ("gpg", "minisign", "cosign")
    assert SIGNATURE_METHODS == ("authenticode", "gpg", "minisign", "cosign")


def test_gpg_command_and_valid_fingerprint(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, calls = recorder(
        completed(
            stdout=f"[GNUPG:] NEWSIG\n[GNUPG:] VALIDSIG {IDENTITY.lower()} 2026-12-19\n"
        )
    )
    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY.lower(), timeout=12.5, runner=runner
    )
    assert result == DetachedSignatureResult(
        method="gpg",
        status="valid",
        valid=True,
        identity=IDENTITY.lower(),
        detail=f"GPG signature valid; signer fingerprint {IDENTITY.lower()}.",
    )
    assert calls == [
        {
            "command": [
                "gpg",
                "--batch",
                "--no-tty",
                "--status-fd",
                "1",
                "--verify",
                str(signature),
                str(artifact),
            ],
            "timeout": 12.5,
        }
    ]


def test_gpg_identity_comparison_ignores_case_and_whitespace(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    spaced_expected = " ".join(IDENTITY[i : i + 4] for i in range(0, 40, 4)).lower()
    runner, _ = recorder(completed(stdout=f"[GNUPG:] VALIDSIG {IDENTITY} created\n"))
    result = verify_detached_signature(
        "gpg", artifact, signature, identity=spaced_expected, runner=runner
    )
    assert result.status == "valid"
    assert result.valid is True
    assert result.identity == IDENTITY


def test_gpg_valid_but_different_fingerprint_is_identity_mismatch(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    observed = "F" * 40
    runner, _ = recorder(completed(stdout=f"[GNUPG:] VALIDSIG {observed} 2026-12-19\n"))
    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY, runner=runner
    )
    assert result.status == "identity_mismatch"
    assert result.valid is False
    assert result.identity == observed
    assert observed in result.detail
    assert IDENTITY in result.detail


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr"),
    [
        (1, "", "gpg: BAD signature from somebody"),
        (0, "[GNUPG:] NEWSIG only\n", ""),
        (2, "[GNUPG:] VALIDSIG " + IDENTITY + "\n", "unexpected failure"),
    ],
)
def test_gpg_failure_or_missing_validsig_is_invalid(
    tmp_path, returncode, stdout, stderr
):
    artifact, signature = make_inputs(tmp_path)
    runner, _ = recorder(completed(returncode, stdout, stderr))
    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY, runner=runner
    )
    assert result.status == "invalid"
    assert result.valid is False
    assert result.detail.startswith("GPG signature verification failed:")
    expected_detail = (stderr or stdout or f"exit code {returncode}").strip()
    assert expected_detail in result.detail


def test_minisign_command_and_success(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    key = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
    runner, calls = recorder(completed())
    result = verify_detached_signature(
        "minisign", artifact, signature, identity=f"  {key}  ", runner=runner
    )
    assert result.method == "minisign"
    assert result.status == "valid"
    assert result.valid is True
    assert result.identity == key
    assert result.issuer == ""
    assert "minisign signature verified" in result.detail
    assert calls[0]["command"] == [
        "minisign",
        "-V",
        "-m",
        str(artifact),
        "-x",
        str(signature),
        "-P",
        key,
    ]


def test_minisign_failure_reports_stderr(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, _ = recorder(completed(1, "", "Signature verification failed"))
    result = verify_detached_signature(
        "minisign", artifact, signature, identity="KEY", runner=runner
    )
    assert result.status == "invalid"
    assert result.valid is False
    assert result.detail == "minisign signature verification failed: Signature verification failed"


def test_cosign_command_includes_identity_and_issuer(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, calls = recorder(completed(stdout=b"Verified OK\n"))
    result = verify_detached_signature(
        "cosign",
        artifact,
        signature,
        identity="release@example.test",
        issuer="https://token.actions.githubusercontent.com",
        runner=runner,
    )
    assert result.method == "cosign"
    assert result.status == "valid"
    assert result.valid is True
    assert result.identity == "release@example.test"
    assert result.issuer == "https://token.actions.githubusercontent.com"
    assert calls[0]["command"] == [
        "cosign",
        "verify-blob",
        "--signature",
        str(signature),
        "--certificate-identity",
        "release@example.test",
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        str(artifact),
    ]


def test_cosign_failure_is_invalid(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, _ = recorder(completed(1, "", "error: no matching certificate"))
    result = verify_detached_signature(
        "cosign",
        artifact,
        signature,
        identity="release@example.test",
        issuer="https://issuer.example.test",
        runner=runner,
    )
    assert result.status == "invalid"
    assert "no matching certificate" in result.detail


def test_cosign_requires_issuer_before_running_any_command(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    calls: list = []
    result = verify_detached_signature(
        "cosign",
        artifact,
        signature,
        identity="release@example.test",
        issuer="   ",
        runner=lambda *a, **k: calls.append(1),
    )
    assert result.status == "unavailable"
    assert result.valid is False
    assert "requires an OIDC issuer" in result.detail
    assert calls == []


def test_bytes_stdout_and_stderr_are_decoded(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, _ = recorder(completed(0, stdout=b"ok \xc3\xa9\n", stderr=b""))
    ok = verify_detached_signature(
        "minisign", artifact, signature, identity="KEY", runner=runner
    )
    assert ok.status == "valid"

    runner, _ = recorder(completed(1, stdout=b"", stderr=b"bad \xff signature"))
    bad = verify_detached_signature(
        "minisign", artifact, signature, identity="KEY", runner=runner
    )
    assert bad.status == "invalid"
    assert "bad" in bad.detail
    assert "signature" in bad.detail


@pytest.mark.parametrize("method", ["authenticode", "unknown", "", "   "])
def test_unsupported_method_is_unavailable(tmp_path, method):
    artifact, signature = make_inputs(tmp_path)
    result = verify_detached_signature(method, artifact, signature, identity=IDENTITY)
    assert result.status == "unavailable"
    assert result.valid is False
    assert "Unsupported signature method" in result.detail


def test_blank_identity_is_unavailable(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    result = verify_detached_signature("gpg", artifact, signature, identity="  ")
    assert result.method == "gpg"
    assert result.status == "unavailable"
    assert "No expected signing identity" in result.detail


def test_missing_artifact_or_signature_is_unavailable(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    missing_artifact = tmp_path / "missing.bin"
    result = verify_detached_signature(
        "gpg", missing_artifact, signature, identity=IDENTITY
    )
    assert result.status == "unavailable"
    assert "Artifact not found" in result.detail

    missing_signature = tmp_path / "missing.sig"
    result = verify_detached_signature(
        "gpg", artifact, missing_signature, identity=IDENTITY
    )
    assert result.status == "unavailable"
    assert "Signature file not found" in result.detail

    directory_artifact = tmp_path / "dir"
    directory_artifact.mkdir()
    result = verify_detached_signature(
        "gpg", directory_artifact, signature, identity=IDENTITY
    )
    assert result.status == "unavailable"
    assert "Artifact not found" in result.detail


def test_runner_file_not_found_is_unavailable(tmp_path):
    artifact, signature = make_inputs(tmp_path)

    def missing(*args, **kwargs):
        raise FileNotFoundError("no such executable")

    result = verify_detached_signature(
        "cosign",
        artifact,
        signature,
        identity="release@example.test",
        issuer="https://issuer.example.test",
        executable="/opt/cosign-missing",
        runner=missing,
    )
    assert result.status == "unavailable"
    assert result.valid is False
    assert "/opt/cosign-missing" in result.detail


def test_runner_timeout_and_oserror_are_unavailable(tmp_path):
    artifact, signature = make_inputs(tmp_path)

    def slow(command, *, timeout):
        raise subprocess.TimeoutExpired(command, timeout)

    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY, timeout=3.5, runner=slow
    )
    assert result.status == "unavailable"
    assert result.valid is False
    assert "timed out after 3.5s" in result.detail

    def broken(*args, **kwargs):
        raise OSError("permission denied")

    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY, runner=broken
    )
    assert result.status == "unavailable"
    assert "Could not start signature verifier: permission denied" in result.detail


def test_executable_override_replaces_default_binary(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, calls = recorder(completed())
    verify_detached_signature(
        "minisign", artifact, signature, identity="KEY", executable="C:/tools/minisign.exe", runner=runner
    )
    assert calls[0]["command"][0] == "C:/tools/minisign.exe"


def test_method_argument_is_normalized_to_lowercase(tmp_path):
    artifact, signature = make_inputs(tmp_path)
    runner, calls = recorder(completed())
    result = verify_detached_signature(
        "  MiNiSiGn ", artifact, signature, identity="KEY", runner=runner
    )
    assert result.method == "minisign"
    assert result.status == "valid"
    assert calls[0]["command"][0] == "minisign"


def test_default_runner_uses_subprocess_run_with_capture_and_timeout(tmp_path, monkeypatch):
    artifact, signature = make_inputs(tmp_path)
    calls: list[dict] = []

    def fake_run(command, **kwargs):
        calls.append({"command": command, **kwargs})
        return completed(0, stdout=f"[GNUPG:] VALIDSIG {IDENTITY}\n")

    monkeypatch.setattr("vet.trust.signatures.subprocess.run", fake_run)
    result = verify_detached_signature(
        "gpg", artifact, signature, identity=IDENTITY, timeout=9.0
    )
    assert result.status == "valid"
    assert calls == [
        {
            "command": [
                "gpg",
                "--batch",
                "--no-tty",
                "--status-fd",
                "1",
                "--verify",
                str(signature),
                str(artifact),
            ],
            "capture_output": True,
            "text": True,
            "timeout": 9.0,
            "check": False,
        }
    ]
