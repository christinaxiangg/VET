"""Tests for the pinned Semgrep rule manifest and the Semgrep engine plugin."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from helpers import make_artifact
from vet.core.config import Config, SemgrepConfig
from vet.core.models import CheckStatus, Severity
from vet.scanners.engines import SemgrepPlugin
from vet.scanners.semgrep_rules import (
    SemgrepRuleManifestError,
    load_rule_manifest,
    ruleset_for_worker,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "rules" / "semgrep" / "manifest.yaml"
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
TOP_SOURCE = "https://github.com/christinaxiangg/VET/blob/main/rules/semgrep/rules"
ITEM_SOURCE = (
    "https://github.com/christinaxiangg/VET/blob/main/rules/semgrep/rules/test.yaml"
)


def write_rules(
    tmp_path: Path, *, content: bytes = b"rules:\n  - id: test\n"
):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    rule = rules_dir / "test.yaml"
    rule.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "\n".join(
            [
                f'source: "{TOP_SOURCE}"',
                'license: "Project-local (VET repository)"',
                'retrieved_at: "2026-12-20"',
                "files:",
                '  - path: "rules/test.yaml"',
                f'    sha256: "{digest}"',
                f'    source: "{ITEM_SOURCE}"',
                '    license: "Project-local (VET repository)"',
            ]
        ),
        encoding="utf-8",
    )
    return manifest, rule, digest


def test_vendored_semgrep_manifest_is_valid_and_complete():
    ruleset = load_rule_manifest(MANIFEST, max_age_days=3650, now=NOW)
    assert ruleset.source == TOP_SOURCE
    assert "Project-local" in ruleset.license
    assert ruleset.retrieved_at.isoformat() == "2026-12-29"
    assert len(ruleset.files) >= 4
    relative_paths = {entry.relative_path for entry in ruleset.files}
    assert relative_paths == {
        "rules/suspicious_powershell.yaml",
        "rules/install_scripts.yaml",
        "rules/persistence.yaml",
        "rules/installer.yaml",
    }
    for entry in ruleset.files:
        assert entry.path.is_file()
        observed = hashlib.sha256(entry.path.read_bytes()).hexdigest()
        assert observed == entry.sha256
        assert entry.source.startswith(
            "https://github.com/christinaxiangg/VET/blob/main/rules/semgrep/rules/"
        )
        assert "Project-local" in entry.license
    payload = ruleset_for_worker(ruleset)
    assert payload[0]["sha256"] == ruleset.files[0].sha256
    assert set(payload[0]) == {"path", "sha256"}


def test_valid_manifest_round_trip(tmp_path):
    manifest, rule, digest = write_rules(tmp_path)
    ruleset = load_rule_manifest(manifest, max_age_days=365, now=NOW)
    assert len(ruleset.files) == 1
    entry = ruleset.files[0]
    assert entry.path == rule.resolve()
    assert entry.relative_path == "rules/test.yaml"
    assert entry.sha256 == digest


def test_missing_manifest_is_an_error(tmp_path):
    with pytest.raises(SemgrepRuleManifestError, match="not found"):
        load_rule_manifest(tmp_path / "missing.yaml", max_age_days=30, now=NOW)


def test_invalid_yaml_and_non_mapping(tmp_path):
    path = tmp_path / "manifest.yaml"
    path.write_text("source: [unclosed", encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="Invalid YAML"):
        load_rule_manifest(path, max_age_days=30, now=NOW)

    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="must be a mapping"):
        load_rule_manifest(path, max_age_days=30, now=NOW)


def test_unknown_top_level_key_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text + "\nextra: value\n", encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="unknown key"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_non_https_source_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace(TOP_SOURCE, "http://example.test/rules"),
        encoding="utf-8",
    )
    with pytest.raises(SemgrepRuleManifestError, match="https://"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_missing_required_top_level_fields_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    lines = text.splitlines()
    without_license = "\n".join(
        line for line in lines if not line.startswith('license: ')
    )
    manifest.write_text(without_license, encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="'license'"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_stale_and_future_snapshot_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    with pytest.raises(SemgrepRuleManifestError, match="stale"):
        load_rule_manifest(manifest, max_age_days=5, now=NOW)
    future = datetime(2026, 12, 1, tzinfo=UTC)
    with pytest.raises(SemgrepRuleManifestError, match="future"):
        load_rule_manifest(manifest, max_age_days=365, now=future)


def test_unparseable_retrieved_at_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("2026-12-20", "yesterday"),
        encoding="utf-8",
    )
    with pytest.raises(SemgrepRuleManifestError, match="ISO date"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)

    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace(
            '"yesterday"', "[2026, 12, 20]"
        ),
        encoding="utf-8",
    )
    with pytest.raises(SemgrepRuleManifestError, match="ISO date"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_changed_rule_file_is_rejected(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.write_bytes(b"rules:\n  - id: changed\n")
    with pytest.raises(SemgrepRuleManifestError, match="hash mismatch"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_missing_rule_file_is_rejected(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.unlink()
    with pytest.raises(SemgrepRuleManifestError, match="missing"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


@pytest.mark.parametrize(
    "bad_path",
    ["../escape.yaml", "rules/../../escape.yaml", "C:/absolute.yaml", "/absolute.yaml"],
)
def test_path_traversal_and_absolute_paths_rejected(tmp_path, bad_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace('"rules/test.yaml"', f'"{bad_path}"'), encoding="utf-8"
    )
    with pytest.raises(SemgrepRuleManifestError):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_duplicate_path_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    lines = manifest.read_text(encoding="utf-8").splitlines()
    duplicate = lines[4:]
    manifest.write_text("\n".join(lines + duplicate) + "\n", encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="duplicate"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_bad_sha256_and_unknown_file_key_rejected(tmp_path):
    manifest, _, digest = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace(digest, "abc"), encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="64 hexadecimal"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)
    manifest.write_text(text.rstrip("\n") + '\n    extra: "no"\n', encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="unknown key"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_non_https_file_source_and_missing_file_license_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace(ITEM_SOURCE, "http://example.test/test.yaml"),
        encoding="utf-8",
    )
    with pytest.raises(SemgrepRuleManifestError, match="https://"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)

    without_file_license = text.rsplit('    license: "Project-local (VET repository)"', 1)[0]
    manifest.write_text(without_file_license, encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="'license'"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


@pytest.mark.parametrize("files_value", ["[]", "not-a-list", "[1]"])
def test_invalid_files_list_rejected(tmp_path, files_value):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    head = text.split("files:", 1)[0]
    if files_value == "not-a-list":
        replacement = 'files: "not-a-list"\n'
    elif files_value == "[1]":
        replacement = "files:\n  - 1\n"
    else:
        replacement = "files: []\n"
    manifest.write_text(head + replacement, encoding="utf-8")
    with pytest.raises(SemgrepRuleManifestError, match="mapping|list"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


# --------------------------------------------------------------- Semgrep plugin
def semgrep_plugin(tmp_path: Path, manifest: Path | None = None) -> SemgrepPlugin:
    config = Config(
        semgrep=SemgrepConfig(
            rules_manifest=manifest or MANIFEST,
            max_rule_age_days=3650,
            timeout_seconds=30.0,
        )
    )
    return SemgrepPlugin(config)


def test_semgrep_plugin_preflight_passes_for_valid_manifest():
    plugin = semgrep_plugin(REPO_ROOT)
    assert plugin.metadata.execution == "external"
    assert plugin.metadata.requires_tool == "semgrep"
    assert plugin.metadata.default_enabled is False
    assert plugin.needs_tool_path is True
    assert plugin.preflight(make_artifact()) is None
    request = plugin.build_worker_request(make_artifact())
    assert request["adapter"] == "semgrep"
    assert request["timeout_seconds"] == 30.0
    options = request["options"]
    assert options["ruleset_source"] == TOP_SOURCE
    assert options["ruleset_license"]
    assert options["ruleset_retrieved_at"] == "2026-12-29"
    assert options["rules"]
    assert all(set(rule) == {"path", "sha256"} for rule in options["rules"])
    assert "archive" in options


def test_semgrep_plugin_preflight_fails_closed_when_manifest_missing(tmp_path):
    plugin = semgrep_plugin(tmp_path, tmp_path / "nope.yaml")
    finding = plugin.preflight(make_artifact())
    assert finding is not None
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.check == "semgrep"
    assert finding.title == "Pinned Semgrep ruleset is missing, changed or stale"
    assert finding.details == {"ruleset_valid": False}
    assert "not found" in finding.evidence


def test_semgrep_plugin_preflight_fails_closed_when_rule_changed(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.write_bytes(b"rules:\n  - id: tampered\n")
    plugin = semgrep_plugin(tmp_path, manifest)
    finding = plugin.preflight(make_artifact())
    assert finding is not None
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.details == {"ruleset_valid": False}
    assert "hash mismatch" in finding.evidence
