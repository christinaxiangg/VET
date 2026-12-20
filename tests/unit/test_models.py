from __future__ import annotations

from datetime import UTC, datetime

import pytest

from helpers import make_artifact, make_finding, make_report
from vet.core.models import (
    Approval,
    Artifact,
    CheckStatus,
    Finding,
    PluginRun,
    RedirectHop,
    Report,
    Severity,
    SourceInfo,
    Verdict,
    from_iso,
    to_iso,
)


def test_iso_roundtrip_is_utc():
    moment = datetime(2026, 12, 19, 21, 30, 5, tzinfo=UTC)
    text = to_iso(moment)
    assert text == "2026-12-19T21:30:05Z"
    assert from_iso(text) == moment


def test_severity_rank_is_ordered():
    ranks = [severity.rank for severity in Severity]
    assert ranks == sorted(ranks)
    assert Severity.CRITICAL.rank > Severity.INFO.rank


def test_finding_roundtrip():
    finding = Finding(
        check="virustotal",
        severity=Severity.MEDIUM,
        status=CheckStatus.COMPLETE,
        title="1 engine flagged the file",
        evidence="EngineX: Trojan.Test",
        details={"stats": {"malicious": 1}, "detections": [{"engine": "EngineX"}]},
    )
    restored = Finding.from_dict(finding.to_dict())
    assert restored == finding


def test_finding_to_dict_returns_a_copy_of_details():
    finding = make_finding(details={"nested": {"value": 1}})
    exported = finding.to_dict()
    exported["details"]["nested"]["value"] = 99
    assert finding.details["nested"]["value"] == 1


def test_artifact_roundtrip_with_provenance():
    source = SourceInfo(
        original_url="https://example.test/start",
        redirect_chain=(
            RedirectHop("https://example.test/start", 302, "https://cdn.example.test/tool.zip"),
        ),
        final_url="https://cdn.example.test/tool.zip",
        final_domain="cdn.example.test",
        content_type="application/zip",
        downloaded_at=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
    )
    artifact = make_artifact(
        b"PK\x03\x04payload",
        name="tool.zip",
        path="C:/quarantine/files/abc",
        source=source,
        kind="zip",
        extension=".zip",
    )
    restored = Artifact.from_dict(artifact.to_dict())
    assert restored == artifact
    assert restored.source.redirect_chain[0].status_code == 302
    assert restored.source.display_origin == "cdn.example.test"


def test_source_display_origin_for_local_file():
    assert SourceInfo(local_path="C:/tmp/a.txt").display_origin == "local file"


def test_finding_coerces_string_severity_and_status():
    finding = Finding(
        check="scanner",
        severity="low",
        status="incomplete",
        title="tool unavailable",
    )
    assert finding.severity is Severity.LOW
    assert finding.status is CheckStatus.INCOMPLETE
    assert finding.to_dict()["status"] == "incomplete"
    assert finding.to_dict()["severity"] == "low"


def test_finding_copies_details_at_creation():
    details = {"nested": {"items": [1]}}
    finding = make_finding(details=details)
    details["nested"]["items"].append(2)
    assert finding.details == {"nested": {"items": [1]}}
    assert SourceInfo().display_origin == "unknown"


def test_report_roundtrip():
    plugins = (
        PluginRun(
            name="dummy",
            version="1.0.0",
            duration_ms=3,
            kind="check",
        ),
    )
    report = make_report(
        [
            make_finding(title="Dummy check completed", evidence="vet 0.1.0 at ..."),
            make_finding(severity=Severity.LOW, status=CheckStatus.INCOMPLETE, title="no record"),
        ],
        plugins=plugins,
    )
    restored = Report.from_dict(report.to_dict())
    assert restored == report
    assert restored.verdict is Verdict.REVIEW
    assert restored.complete is False
    assert restored.findings[1].status is CheckStatus.INCOMPLETE


def test_report_dict_contains_expected_keys():
    data = make_report([make_finding()]).to_dict()
    assert set(data) >= {
        "scan_id",
        "created_at",
        "vet_version",
        "verdict",
        "complete",
        "reasons",
        "artifact",
        "findings",
        "plugins",
    }
    assert data["verdict"] == "PASS"


def test_approval_to_dict():
    approval = Approval(
        sha256="a" * 64,
        note="Verified official release",
        approved_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
        scan_id="20261219-210000-abc123",
    )
    assert approval.to_dict() == {
        "sha256": "a" * 64,
        "note": "Verified official release",
        "approved_at": "2026-12-19T21:00:00Z",
        "scan_id": "20261219-210000-abc123",
    }


def test_finding_rejects_unknown_severity():
    with pytest.raises(ValueError):
        Finding.from_dict(
            {"check": "x", "severity": "catastrophic", "status": "complete", "title": "t"}
        )
