"""Tests for the pinned YARA rule manifest and the YARA engine plugin."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from helpers import make_artifact
from vet.core.config import Config, YaraConfig
from vet.core.models import CheckStatus, Severity
from vet.scanners.engines import YaraPlugin
from vet.scanners.yara_rules import (
    YaraRuleManifestError,
    load_rule_manifest,
    ruleset_for_worker,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = REPO_ROOT / "rules" / "yara" / "manifest.yaml"
NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)


def write_rules(tmp_path: Path, *, content: bytes = b"rule TestRule { condition: true }\n"):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    rule = rules_dir / "test.yar"
    rule.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "\n".join(
            [
                'source: "https://github.com/Neo23x0/signature-base"',
                'commit: "1e703c529e2cad86c564aed3b973f7b5ffcdcc32"',
                'license: "Detection Rule License (DRL) 1.1"',
                'retrieved_at: "2026-12-20"',
                "files:",
                '  - path: "rules/test.yar"',
                f'    sha256: "{digest}"',
                '    source: "https://github.com/Neo23x0/signature-base/blob/main/yara/test.yar"',
                '    license: "DRL-1.1"',
            ]
        ),
        encoding="utf-8",
    )
    return manifest, rule, digest


def test_vendored_signature_base_manifest_is_valid_and_complete():
    ruleset = load_rule_manifest(MANIFEST, max_age_days=365, now=NOW)
    assert ruleset.source == "https://github.com/Neo23x0/signature-base"
    assert ruleset.commit == "1e703c529e2cad86c564aed3b973f7b5ffcdcc32"
    assert "DRL" in ruleset.license
    assert ruleset.retrieved_at.isoformat() == "2026-12-26"
    assert len(ruleset.files) >= 10
    relative_paths = {entry.relative_path for entry in ruleset.files}
    assert sum(path.startswith("signature-base/") for path in relative_paths) >= 6
    assert sum(path.startswith("vet/") for path in relative_paths) >= 4
    for entry in ruleset.files:
        assert entry.relative_path.startswith(("signature-base/", "vet/"))
        assert entry.path.is_file()
        observed = hashlib.sha256(entry.path.read_bytes()).hexdigest()
        assert observed == entry.sha256
        if entry.relative_path.startswith("signature-base/"):
            assert entry.source.startswith("https://github.com/Neo23x0/signature-base/")
        else:
            assert entry.source.startswith(
                "https://github.com/christinaxiangg/VET/blob/main/rules/yara/vet/"
            )
            assert "Project-local" in entry.license
        assert entry.license
    payload = ruleset_for_worker(ruleset)
    assert payload[0]["sha256"] == ruleset.files[0].sha256
    assert set(payload[0]) == {"path", "sha256"}


def test_valid_manifest_round_trip(tmp_path):
    manifest, rule, digest = write_rules(tmp_path)
    ruleset = load_rule_manifest(manifest, max_age_days=365, now=NOW)
    assert len(ruleset.files) == 1
    entry = ruleset.files[0]
    assert entry.path == rule.resolve()
    assert entry.relative_path == "rules/test.yar"
    assert entry.sha256 == digest


def test_missing_manifest_is_an_error(tmp_path):
    with pytest.raises(YaraRuleManifestError, match="not found"):
        load_rule_manifest(tmp_path / "missing.yaml", max_age_days=30, now=NOW)


def test_invalid_yaml_and_non_mapping(tmp_path):
    path = tmp_path / "manifest.yaml"
    path.write_text("source: [unclosed", encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="Invalid YAML"):
        load_rule_manifest(path, max_age_days=30, now=NOW)

    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="must be a mapping"):
        load_rule_manifest(path, max_age_days=30, now=NOW)


def test_unknown_top_level_key_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.rstrip("\n") + "\nextra: value\n", encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="unknown key"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_non_https_source_and_bad_commit_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        text.replace("https://github.com/Neo23x0/signature-base", "http://example.test"),
        encoding="utf-8",
    )
    with pytest.raises(YaraRuleManifestError, match="https://"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)

    manifest.write_text(text.replace("1e703c5", "not-a-sha"), encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="commit"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_stale_and_future_snapshot_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    with pytest.raises(YaraRuleManifestError, match="stale"):
        load_rule_manifest(manifest, max_age_days=5, now=NOW)
    future = datetime(2026, 12, 1, tzinfo=UTC)
    with pytest.raises(YaraRuleManifestError, match="future"):
        load_rule_manifest(manifest, max_age_days=365, now=future)


def test_unparseable_retrieved_at_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    manifest.write_text(
        manifest.read_text(encoding="utf-8").replace("2026-12-20", "yesterday"),
        encoding="utf-8",
    )
    with pytest.raises(YaraRuleManifestError, match="ISO date"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_changed_rule_file_is_rejected(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.write_bytes(b"rule Changed { condition: true }\n")
    with pytest.raises(YaraRuleManifestError, match="hash mismatch"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_missing_rule_file_is_rejected(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.unlink()
    with pytest.raises(YaraRuleManifestError, match="missing"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


@pytest.mark.parametrize(
    "bad_path",
    ["../escape.yar", "rules/../../escape.yar", "C:/absolute.yar", "/absolute.yar"],
)
def test_path_traversal_and_absolute_paths_rejected(tmp_path, bad_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text.replace('"rules/test.yar"', f'"{bad_path}"'), encoding="utf-8")
    with pytest.raises(YaraRuleManifestError):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_duplicate_path_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    lines = manifest.read_text(encoding="utf-8").splitlines()
    duplicate = lines[5:]
    manifest.write_text("\n".join(lines + duplicate) + "\n", encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="duplicate"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_bad_sha256_and_unknown_file_key_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    original_sha = hashlib.sha256(b"rule TestRule { condition: true }\n").hexdigest()
    manifest.write_text(text.replace(original_sha, "abc"), encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="64 hexadecimal"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)
    manifest.write_text(text + '\n    extra: "no"\n', encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="unknown key"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


def test_empty_files_list_rejected(tmp_path):
    manifest, _, _ = write_rules(tmp_path)
    text = manifest.read_text(encoding="utf-8")
    head = text.split("files:", 1)[0]
    manifest.write_text(head + "files: []\n", encoding="utf-8")
    with pytest.raises(YaraRuleManifestError, match="non-empty list"):
        load_rule_manifest(manifest, max_age_days=30, now=NOW)


# ------------------------------------------------------------------ YARA plugin
def yara_plugin(tmp_path: Path, manifest: Path | None = None) -> YaraPlugin:
    config = Config(
        yara=YaraConfig(
            rules_manifest=manifest or MANIFEST,
            max_rule_age_days=365,
            timeout_seconds=30.0,
        )
    )
    return YaraPlugin(config)


def test_yara_plugin_preflight_passes_for_valid_manifest():
    plugin = yara_plugin(REPO_ROOT)
    assert plugin.metadata.execution == "external"
    assert plugin.metadata.requires_tool == "yara-yara64"
    assert plugin.needs_tool_path is True
    assert plugin.preflight(make_artifact()) is None
    request = plugin.build_worker_request(make_artifact())
    assert request["adapter"] == "yara"
    assert request["timeout_seconds"] == 30.0
    assert request["options"]["ruleset_commit"] == "1e703c529e2cad86c564aed3b973f7b5ffcdcc32"
    assert request["options"]["ruleset_license"]
    assert request["options"]["rules"]
    assert all(set(rule) == {"path", "sha256"} for rule in request["options"]["rules"])


def test_yara_plugin_preflight_fails_closed_when_manifest_missing(tmp_path):
    plugin = yara_plugin(tmp_path, tmp_path / "nope.yaml")
    finding = plugin.preflight(make_artifact())
    assert finding is not None
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.severity is Severity.LOW
    assert finding.check == "yara"
    assert finding.details == {"ruleset_valid": False}
    assert "not found" in finding.evidence


def test_yara_plugin_preflight_fails_closed_when_rule_changed(tmp_path):
    manifest, rule, _ = write_rules(tmp_path)
    rule.write_bytes(b"tampered\n")
    plugin = yara_plugin(tmp_path, manifest)
    finding = plugin.preflight(make_artifact())
    assert finding is not None
    assert finding.status is CheckStatus.INCOMPLETE
    assert "hash mismatch" in finding.evidence
