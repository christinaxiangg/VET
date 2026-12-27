from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from vet.core.errors import ExpectationError
from vet.core.models import ProvenanceExpectation
from vet.intake.expectations import (
    DETACHED_SIGNATURE_TYPES,
    MANIFEST_KEYS,
    SIGNATURE_TYPES,
    build_expectation,
)

SHA_A = "A" * 64
SHA_B = "b" * 64


def sig_file(directory: Path, name: str = "release.sig") -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"signature bytes")
    return path


def write_manifest(directory: Path, data: object) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "manifest.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return path


def full_manifest(signature: str = "release.sig") -> dict[str, object]:
    return {
        "sha256": SHA_A,
        "publisher": "Acme Corporation",
        "release_page": "https://acme.example/releases/1.2.3",
        "signature": signature,
        "signature_type": "gpg",
        "signing_identity": "0123456789ABCDEF",
    }


def test_empty_expectation_is_empty_and_has_no_source():
    expectation = build_expectation()
    assert expectation == ProvenanceExpectation()
    assert expectation.is_empty
    assert expectation.expectation_source == ""
    assert expectation.manifest_source == ""


def test_manifest_and_signature_type_constants_are_documented():
    assert MANIFEST_KEYS == (
        "sha256",
        "publisher",
        "release_page",
        "signature",
        "signature_type",
        "signing_identity",
        "signing_issuer",
        "confidential",
    )
    assert SIGNATURE_TYPES == ("authenticode", "gpg", "minisign", "cosign")
    assert DETACHED_SIGNATURE_TYPES == ("gpg", "minisign", "cosign")


def test_cli_authenticode_fields_are_normalized_and_trimmed(tmp_path):
    expectation = build_expectation(
        expected_sha256=f"  {SHA_A}  ",
        expected_publisher="  Acme Corporation  ",
        release_page="  https://acme.example/releases/1.2.3  ",
        signature_type="  AuthentiCode  ",
    )
    assert expectation.expected_sha256 == SHA_A.lower()
    assert expectation.expected_publisher == "Acme Corporation"
    assert expectation.release_page == "https://acme.example/releases/1.2.3"
    assert expectation.signature_type == "authenticode"
    assert expectation.expectation_source == "cli"
    assert expectation.manifest_source == ""
    assert not expectation.is_empty


@pytest.mark.parametrize("method", DETACHED_SIGNATURE_TYPES)
def test_cli_detached_fields_valid_for_each_method(tmp_path, method):
    sig = sig_file(tmp_path)
    args: dict[str, object] = {
        "expected_sha256": SHA_B,
        "signature": str(sig),
        "signature_type": f"  {method.upper()}  ",
        "signing_identity": "  signer-identity  ",
        "signing_issuer": "  https://issuer.example.test  ",
    }
    expectation = build_expectation(**args)
    assert expectation.signature_type == method
    assert expectation.signature_path == str(sig.resolve())
    assert expectation.signing_identity == "signer-identity"
    assert expectation.signing_issuer == "https://issuer.example.test"
    assert expectation.expectation_source == "cli"


def test_cli_signature_relative_path_resolves_against_cwd(tmp_path):
    cwd = tmp_path / "work"
    sig = sig_file(cwd, "sigs/release.asc")
    expectation = build_expectation(
        signature="sigs/release.asc", signature_type="gpg", signing_identity="FP", cwd=cwd
    )
    assert expectation.signature_path == str(sig.resolve())


def test_cli_signature_relative_path_uses_current_directory_by_default(
    tmp_path, monkeypatch
):
    sig = sig_file(tmp_path, "release.sig")
    monkeypatch.chdir(tmp_path)
    expectation = build_expectation(
        signature="release.sig", signature_type="minisign", signing_identity="KEY"
    )
    assert expectation.signature_path == str(sig.resolve())


def test_cli_signature_absolute_path_is_accepted(tmp_path):
    sig = sig_file(tmp_path)
    expectation = build_expectation(
        signature=str(sig), signature_type="gpg", signing_identity="FP"
    )
    assert expectation.signature_path == str(sig.resolve())


@pytest.mark.parametrize(
    "value",
    ["abc", "g" * 64, "a" * 63, "a" * 65, "  ", "", 123, None, ["a" * 64]],
)
def test_invalid_expected_sha256_is_rejected(value):
    if value is None:
        assert build_expectation(expected_sha256=value).is_empty
        return
    with pytest.raises(ExpectationError, match="--expected-sha256"):
        build_expectation(expected_sha256=value)


@pytest.mark.parametrize(
    "value",
    [
        "http://acme.example/releases",
        "https://",
        "https:///only-a-path",
        "ftp://acme.example/file",
        "acme.example/releases",
        "   ",
        "",
        42,
    ],
)
def test_invalid_release_page_is_rejected(value):
    with pytest.raises(ExpectationError, match="--release-page"):
        build_expectation(release_page=value)


@pytest.mark.parametrize(
    "value",
    [
        "https://acme.example",
        "https://acme.example/releases/1.2.3?x=1#notes",
        "HTTPS://Acme.Example/Release",
    ],
)
def test_valid_https_release_page_is_accepted_verbatim(value):
    expectation = build_expectation(release_page=f"  {value}  ")
    assert expectation.release_page == value


@pytest.mark.parametrize("value", ["", "   ", 7, ["x"]])
def test_invalid_expected_publisher_is_rejected(value):
    with pytest.raises(ExpectationError, match="--expected-publisher"):
        build_expectation(expected_publisher=value)


@pytest.mark.parametrize(
    "value", ["pgp", "sha256-pin", "authenticode-x", "gpg,minisign", "", "  ", 5]
)
def test_invalid_signature_type_is_rejected(value):
    with pytest.raises(ExpectationError, match="--signature-type"):
        build_expectation(signature_type=value)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        # A detached signature without any type is ambiguous and rejected.
        (
            {"signature": "SIG"},
            "signature requires a detached signature_type",
        ),
        (
            {"signing_identity": "FP"},
            "signing_identity/signing_issuer require a detached signature_type",
        ),
        (
            {"signing_issuer": "https://issuer.example.test"},
            "signing_identity/signing_issuer require a detached signature_type",
        ),
    ],
)
def test_detached_fields_without_signature_type_are_rejected(tmp_path, kwargs, message):
    if kwargs.get("signature") == "SIG":
        kwargs = {**kwargs, "signature": str(sig_file(tmp_path))}
    with pytest.raises(ExpectationError, match=message):
        build_expectation(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"signature_type": "authenticode", "signature": "SIG"},
        {"signature_type": "authenticode", "signing_identity": "FP"},
        {"signature_type": "authenticode", "signing_issuer": "https://issuer.example.test"},
    ],
)
def test_authenticode_rejects_detached_only_fields(tmp_path, kwargs):
    if kwargs.get("signature") == "SIG":
        kwargs = {**kwargs, "signature": str(sig_file(tmp_path))}
    with pytest.raises(ExpectationError, match="detached signature_type"):
        build_expectation(**kwargs)


@pytest.mark.parametrize("method", DETACHED_SIGNATURE_TYPES)
def test_detached_type_requires_signature_file(tmp_path, method):
    with pytest.raises(ExpectationError, match="requires a signature file"):
        build_expectation(signature_type=method, signing_identity="FP", cwd=tmp_path)


@pytest.mark.parametrize("method", DETACHED_SIGNATURE_TYPES)
def test_detached_type_requires_signing_identity(tmp_path, method):
    sig = sig_file(tmp_path)
    with pytest.raises(ExpectationError, match="requires a non-empty signing_identity"):
        build_expectation(signature_type=method, signature=str(sig), cwd=tmp_path)


def test_cosign_requires_signing_issuer(tmp_path):
    sig = sig_file(tmp_path)
    with pytest.raises(ExpectationError, match="requires a non-empty signing_issuer"):
        build_expectation(
            signature_type="cosign", signature=str(sig), signing_identity="user@example.test"
        )
    expectation = build_expectation(
        signature_type="cosign",
        signature=str(sig),
        signing_identity="user@example.test",
        signing_issuer="https://issuer.example.test",
    )
    assert expectation.signature_type == "cosign"
    assert expectation.signing_issuer == "https://issuer.example.test"


@pytest.mark.parametrize("method", ["gpg", "minisign"])
def test_gpg_and_minisign_do_not_require_issuer(tmp_path, method):
    sig = sig_file(tmp_path)
    expectation = build_expectation(
        signature_type=method, signature=str(sig), signing_identity="FP"
    )
    assert expectation.signing_issuer == ""
    assert expectation.signature_type == method


def test_signature_path_must_exist_and_be_a_file(tmp_path):
    with pytest.raises(ExpectationError, match="existing signature file"):
        build_expectation(
            signature=str(tmp_path / "missing.sig"),
            signature_type="gpg",
            signing_identity="FP",
            cwd=tmp_path,
        )
    directory = tmp_path / "sigdir"
    directory.mkdir()
    with pytest.raises(ExpectationError, match="existing signature file"):
        build_expectation(
            signature=str(directory),
            signature_type="gpg",
            signing_identity="FP",
            cwd=tmp_path,
        )


def test_manifest_provides_all_fields_and_resolves_signature_relative_to_itself(
    tmp_path,
):
    manifests = tmp_path / "manifests"
    manifest = write_manifest(manifests, full_manifest())
    sig = sig_file(manifests, "release.sig")
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()

    expectation = build_expectation(manifest=manifest, cwd=cwd)
    assert expectation.expected_sha256 == SHA_A.lower()
    assert expectation.expected_publisher == "Acme Corporation"
    assert expectation.release_page == "https://acme.example/releases/1.2.3"
    assert expectation.signature_path == str(sig.resolve())
    assert expectation.signature_type == "gpg"
    assert expectation.signing_identity == "0123456789ABCDEF"
    assert expectation.signing_issuer == ""
    assert expectation.expectation_source == "manifest"
    assert expectation.manifest_source == str(manifest.resolve())


def test_manifest_cosign_and_normalization(tmp_path):
    manifest = write_manifest(
        tmp_path,
        {
            "sha256": f"  {SHA_B}  ",
            "publisher": "  Acme  ",
            "signature": "release.sig",
            "signature_type": "  COSIGN ",
            "signing_identity": "  release@example.test ",
            "signing_issuer": " https://issuer.example.test ",
        },
    )
    sig = sig_file(tmp_path)
    expectation = build_expectation(manifest=manifest)
    assert expectation.expected_sha256 == SHA_B
    assert expectation.expected_publisher == "Acme"
    assert expectation.signature_path == str(sig.resolve())
    assert expectation.signature_type == "cosign"
    assert expectation.signing_identity == "release@example.test"
    assert expectation.signing_issuer == "https://issuer.example.test"


def test_empty_manifest_is_valid_but_empty_and_still_reported_as_source(tmp_path):
    manifest = write_manifest(tmp_path, {})
    expectation = build_expectation(manifest=manifest)
    assert expectation.is_empty
    assert expectation.expectation_source == "manifest"
    assert expectation.manifest_source == str(manifest.resolve())

    # Empty YAML document (None) is normalized to an empty mapping.
    manifest.write_text("---\n", encoding="utf-8")
    assert build_expectation(manifest=manifest).is_empty


def test_cli_values_override_manifest_per_field(tmp_path):
    manifests = tmp_path / "manifests"
    manifest = write_manifest(manifests, full_manifest())
    manifest_sig = sig_file(manifests, "release.sig")
    cwd = tmp_path / "work"
    cli_sig = sig_file(cwd, "cli.sig")

    expectation = build_expectation(
        expected_sha256=SHA_B,
        expected_publisher="CLI Publisher",
        signature="cli.sig",
        manifest=manifest,
        cwd=cwd,
    )
    # CLI wins for fields it supplied.
    assert expectation.expected_sha256 == SHA_B
    assert expectation.expected_publisher == "CLI Publisher"
    assert expectation.signature_path == str(cli_sig.resolve())
    # Manifest fields not overridden remain in force.
    assert expectation.release_page == "https://acme.example/releases/1.2.3"
    assert expectation.signature_type == "gpg"
    assert expectation.signing_identity == "0123456789ABCDEF"
    assert expectation.signature_path != str(manifest_sig.resolve())
    assert expectation.expectation_source == "cli+manifest"
    assert expectation.manifest_source == str(manifest.resolve())


def test_manifest_supplies_identity_while_cli_selects_cosign_issuer(tmp_path):
    sig = sig_file(tmp_path)
    manifest = write_manifest(
        tmp_path,
        {
            "sha256": SHA_A,
            "signature": str(sig),
            "signature_type": "gpg",
            "signing_identity": "manifest-identity",
        },
    )
    expectation = build_expectation(
        signature_type="cosign",
        signing_issuer="https://issuer.example.test",
        manifest=manifest,
    )
    assert expectation.expectation_source == "cli+manifest"
    assert expectation.signature_type == "cosign"
    assert expectation.signing_identity == "manifest-identity"
    assert expectation.signing_issuer == "https://issuer.example.test"


def test_manifest_missing_file_is_rejected(tmp_path):
    with pytest.raises(ExpectationError, match="Expectation manifest not found"):
        build_expectation(manifest=tmp_path / "missing.yaml")
    directory = tmp_path / "dir"
    directory.mkdir()
    with pytest.raises(ExpectationError, match="Expectation manifest not found"):
        build_expectation(manifest=directory)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"\xff\xfe\x00\x80", "not valid UTF-8"),
        (b"sha256: [unterminated\n", "Invalid YAML"),
        (b"- sha256: value\n- publisher: value\n", "must contain a mapping"),
        (b"just a string\n", "must contain a mapping"),
        (b"42\n", "must contain a mapping"),
    ],
)
def test_malformed_manifest_is_rejected(tmp_path, content, message):
    manifest = tmp_path / "manifest.yaml"
    manifest.write_bytes(content)
    with pytest.raises(ExpectationError, match=message):
        build_expectation(manifest=manifest)


def test_manifest_unknown_keys_are_rejected(tmp_path):
    data = full_manifest()
    data["signature_identity"] = "typo-key"
    data["z_extra"] = "another"
    manifest = write_manifest(tmp_path, data)
    sig_file(tmp_path)
    with pytest.raises(ExpectationError, match="unknown key") as excinfo:
        build_expectation(manifest=manifest)
    message = str(excinfo.value)
    assert "signature_identity" in message
    assert "z_extra" in message
    assert "Allowed keys" in message


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("sha256", "not-a-digest", "64-character hexadecimal"),
        ("sha256", 1234, "must be a non-empty string"),
        ("sha256", "", "must be a non-empty string"),
        ("publisher", ["Acme"], "must be a non-empty string"),
        ("publisher", "   ", "must be a non-empty string"),
        ("release_page", "http://acme.example/release", "absolute https:// URL"),
        ("release_page", "https://", "absolute https:// URL"),
        ("signature_type", "pgp", "must be one of"),
        ("signature_type", "", "must be a non-empty string"),
        ("signature_type", 3, "must be a non-empty string"),
        ("signature", "", "must be a non-empty string"),
        ("signature", ["release.sig"], "must be a non-empty string"),
        ("signing_identity", "   ", "must be a non-empty string"),
        ("signing_issuer", 9, "must be a non-empty string"),
    ],
)
def test_invalid_manifest_field_values_are_rejected(tmp_path, key, value, message):
    data = full_manifest()
    data[key] = value
    manifest = write_manifest(tmp_path, data)
    sig_file(tmp_path)
    with pytest.raises(ExpectationError, match=message) as excinfo:
        build_expectation(manifest=manifest)
    assert f"manifest {manifest.resolve()}: {key}" in str(excinfo.value)


def test_manifest_signature_must_exist_relative_to_manifest(tmp_path):
    manifest = write_manifest(tmp_path / "m", full_manifest(signature="missing.sig"))
    # A file exists in cwd but not next to the manifest: must still fail.
    sig_file(tmp_path, "missing.sig")
    with pytest.raises(ExpectationError, match="existing signature file") as excinfo:
        build_expectation(manifest=manifest)
    assert "missing.sig" in str(excinfo.value)


def test_manifest_combination_rules_are_enforced(tmp_path):
    data = full_manifest()
    data["signature_type"] = "authenticode"
    manifest = write_manifest(tmp_path, data)
    sig_file(tmp_path)
    with pytest.raises(ExpectationError, match="detached signature_type"):
        build_expectation(manifest=manifest)

    data = full_manifest()
    data["signature_type"] = "cosign"
    manifest = write_manifest(tmp_path, data)
    with pytest.raises(ExpectationError, match="requires a non-empty signing_issuer"):
        build_expectation(manifest=manifest)

    data = full_manifest()
    data["signature_type"] = "gpg"
    del data["signing_identity"]
    manifest = write_manifest(tmp_path, data)
    with pytest.raises(ExpectationError, match="requires a non-empty signing_identity"):
        build_expectation(manifest=manifest)


def test_cli_override_can_repair_invalid_manifest_combination(tmp_path):
    sig = sig_file(tmp_path)
    manifest = write_manifest(
        tmp_path,
        {
            "sha256": SHA_A,
            "signature": str(sig),
            "signature_type": "gpg",
            "signing_identity": "manifest-identity",
        },
    )
    # Cosign without issuer alone would fail, but CLI supplies the issuer.
    expectation = build_expectation(
        signature_type="cosign",
        signing_issuer="https://issuer.example.test",
        manifest=manifest,
    )
    assert expectation.signature_type == "cosign"
    assert expectation.signing_issuer == "https://issuer.example.test"


def test_manifest_relative_signature_with_cli_override_uses_cli_relative_cwd(tmp_path):
    manifests = tmp_path / "manifests"
    manifest = write_manifest(manifests, full_manifest())
    sig_file(manifests, "release.sig")
    cwd = tmp_path / "work"
    sig = sig_file(cwd, "cli.sig")
    expectation = build_expectation(
        signature="cli.sig",
        manifest=manifest,
        cwd=cwd,
    )
    assert expectation.signature_path == str(sig.resolve())
    assert expectation.expectation_source == "cli+manifest"
