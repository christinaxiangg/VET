from __future__ import annotations

import json
import re
from dataclasses import replace
from datetime import UTC, datetime
from io import StringIO

from rich.console import Console

from helpers import make_artifact, make_finding, make_report
from vet.core.models import (
    CheckStatus,
    PluginRun,
    ProvenanceExpectation,
    Report,
    Severity,
    SignatureInfo,
    Verdict,
)
from vet.reporting import render_html, render_terminal, report_to_dict, report_to_json

NOW = datetime(2026, 12, 19, 21, 0, tzinfo=UTC)
XSS = '<script>alert("xss")</script>'


def auth_signature(**overrides) -> SignatureInfo:
    defaults = {
        "method": "authenticode",
        "status": "Valid",
        "signer_subject": "CN=Acme Corporation",
        "signer_thumbprint": "ABCDEF0123456789",
        "issuer": "CN=Acme Root CA",
        "chain_trusted": True,
        "timestamp_present": True,
        "publisher_company": "Acme Corporation",
        "signature_type": "Authenticode",
        "identity": "CN=Acme Corporation",
        "detail": "The signature is valid.",
        "verified": True,
    }
    defaults.update(overrides)
    return SignatureInfo(**defaults)


def expectation(**overrides) -> ProvenanceExpectation:
    defaults = {
        "expected_sha256": "a" * 64,
        "expected_publisher": "Acme Corporation",
        "release_page": "https://acme.example/releases/1.2.3",
        "signature_path": "C:/sigs/release.sig",
        "signature_type": "gpg",
        "signing_identity": "0123456789ABCDEF",
        "signing_issuer": "https://issuer.example.test",
        "expectation_source": "cli+manifest",
        "manifest_source": "C:/manifests/manifest.yaml",
    }
    defaults.update(overrides)
    return ProvenanceExpectation(**defaults)


def phase2_report(*, with_archive_children: bool = True, **artifact_overrides) -> Report:
    artifact = replace(
        make_artifact(b"outer archive bytes\n", name="bundle.zip", extension=".zip"),
        expectation=expectation(),
        signature=auth_signature(),
        **artifact_overrides,
    )
    plugins = (
        PluginRun(name="archive", version="1.0.0", duration_ms=6, kind="archive"),
        PluginRun(
            name="external",
            version="2.0.0",
            duration_ms=42,
            kind="scanner",
            tool="demo-scanner",
            tool_version="2.1",
            signature_db_version="2026-12-19",
            tool_verified=True,
            exit_code=0,
            timed_out=False,
            worker_version="1.0.0",
            sandbox_mode="process-isolated",
        ),
        PluginRun(
            name="slow",
            version="1.0.0",
            duration_ms=30_000,
            kind="scanner",
            tool="slow-scanner",
            tool_version="1.0",
            tool_verified=False,
            timed_out=True,
            worker_version="1.0.0",
            sandbox_mode="process-isolated",
        ),
    )
    inner_artifact = replace(
        make_artifact(b"inner bytes\n", name="readme.txt"),
        quarantined=True,
        subject_kind="archive_member",
        parent_sha256=artifact.sha256,
        container_path="docs/readme.txt",
        depth=1,
    )
    leaf_artifact = replace(
        make_artifact(b"leaf bytes\n", name="leaf.txt"),
        quarantined=True,
        subject_kind="archive_member",
        parent_sha256="e" * 64,
        container_path="nested/leaf.txt",
        depth=2,
    )
    leaf = Report(
        scan_id="leaf-scan",
        created_at=NOW,
        vet_version="0.1.0",
        artifact=leaf_artifact,
        findings=(
            make_finding(check="external", title="worker rejected leaf"),
            make_finding(
                check="virustotal",
                severity=Severity.LOW,
                status=CheckStatus.INCOMPLETE,
                title="lookup unavailable",
            ),
        ),
        verdict=Verdict.REJECT,
        complete=False,
        reasons=("external: reject", "virustotal: incomplete"),
    )
    inner = replace(
        make_report(
            [make_finding(check="archive", title="inner archive clean")],
            artifact=inner_artifact,
            plugins=(PluginRun(name="archive", version="1.0.0", duration_ms=2, kind="archive"),),
        ),
        scan_id="inner-scan",
        children=(leaf,),
    )
    base = make_report(
        [
            make_finding(check="archive", title="Archive safely unpacked (1 file(s))"),
            make_finding(check="external", title="outer clean"),
        ],
        artifact=artifact,
        plugins=plugins,
    )
    if not with_archive_children:
        return base
    return replace(base, children=(inner,))


def render_terminal_text(report: Report, width: int = 200) -> str:
    stream = StringIO()
    console = Console(file=stream, width=width, color_system=None, highlight=False)
    render_terminal(report, None, console)
    return stream.getvalue()


# ------------------------------------------------------------------ terminal
def test_terminal_shows_supplied_expectations_as_human_input_not_proof():
    text = render_terminal_text(phase2_report())

    assert "Supplied expectations (human input, not proof)" in text
    for expected in (
        "Source",
        "cli+manifest",
        "Manifest",
        "C:/manifests/manifest.yaml",
        "Expected SHA-256",
        "a" * 64,
        "Expected publisher",
        "Acme Corporation",
        "Release page",
        "https://acme.example/releases/1.2.3  (supplied as evidence only, not proof)",
        "Signature type",
        "gpg",
        "Signing identity",
        "0123456789ABCDEF",
        "Signing issuer",
        "https://issuer.example.test",
        "Signature file",
        "C:/sigs/release.sig",
    ):
        assert expected in text, expected


def test_terminal_omits_supplied_expectations_when_none_given():
    report = make_report([make_finding(title="clean")])
    assert "Supplied expectations" not in render_terminal_text(report)
    assert "Archive members" not in render_terminal_text(report)
    assert "Signature" not in render_terminal_text(report)


def test_terminal_shows_signature_summary_fields():
    text = render_terminal_text(phase2_report())
    normalized = " ".join(text.split())

    assert "Signature" in text
    assert "authenticode: Valid" in normalized
    assert "signer CN=Acme Corporation" in normalized
    assert "thumbprint ABCDEF0123456789" in normalized
    assert "issuer CN=Acme Root CA" in normalized
    assert "publisher Acme Corporation" in normalized
    assert "chain trusted: yes" in normalized
    assert "timestamp: yes" in normalized
    assert "verified: yes" in normalized
    assert "The signature is valid." in normalized
    # The identity is only repeated when it differs from the signer subject.
    signature_line = next(
        line for line in text.splitlines() if "authenticode: Valid" in line
    )
    assert "identity " not in signature_line


def test_terminal_shows_detached_identity_when_different_and_untrusted_flags():
    report = make_report(
        [make_finding(title="clean")],
        artifact=replace(
            make_artifact(b"x"),
            signature=SignatureInfo(
                method="cosign",
                status="valid",
                signer_subject="",
                signer_thumbprint="",
                issuer="https://issuer.example.test",
                chain_trusted=False,
                timestamp_present=False,
                publisher_company="",
                signature_type="cosign",
                identity="release@acme.example",
                detail="verified detached signature",
                verified=True,
            ),
        ),
    )
    text = render_terminal_text(report)
    normalized = " ".join(text.split())
    assert "cosign: valid" in normalized
    assert "identity release@acme.example" in normalized
    assert "issuer https://issuer.example.test" in normalized
    assert "chain trusted: no" in normalized
    assert "timestamp: no" in normalized
    assert "verified: yes" in normalized
    assert "verified detached signature" in normalized


def test_terminal_flattens_nested_archive_members_with_depth():
    text = render_terminal_text(phase2_report())
    lines = text.splitlines()

    assert "Archive members" in text
    readme_lines = [line for line in lines if "readme.txt" in line]
    leaf_lines = [line for line in lines if "leaf.txt" in line]
    assert len(readme_lines) == 1
    assert len(leaf_lines) == 1

    readme_line = readme_lines[0]
    assert re.match(r"^1\s+PASS\s+", readme_line.strip())
    assert "docs/readme.txt" in readme_line
    assert "(readme.txt)" in readme_line
    assert readme_line.strip().endswith("1")  # one finding for the outer member

    leaf_line = leaf_lines[0]
    assert re.match(r"^2\s+REJECT \(incomplete\)\s+", leaf_line.strip())
    assert "nested/leaf.txt" in leaf_line
    assert "(leaf.txt)" in leaf_line
    assert leaf_line.strip().endswith("2")  # two findings for the nested leaf

    # Parents are listed before children.
    assert text.index("readme.txt") < text.index("leaf.txt")


def test_terminal_shows_extended_external_tool_run_fields():
    text = render_terminal_text(phase2_report())
    normalized = " ".join(text.split())

    assert "demo-scanner 2.1 (verified)" in normalized
    assert "signature db 2026-12-19" in normalized
    assert "sandbox process-isolated" in normalized
    assert "exit 0" in normalized
    assert "worker 1.0.0" in normalized
    assert "slow-scanner 1.0 (NOT VERIFIED)" in normalized
    assert "TIMED OUT" in normalized
    # Built-in runs keep the plain "not required" tool column.
    checks_part = text.split("Checks run", 1)[1]
    archive_line = next(
        line for line in checks_part.splitlines() if line.strip().startswith("archive")
    )
    assert "not required" in archive_line
    assert "sandbox" not in archive_line


def test_terminal_does_not_interpret_markup_in_new_sections():
    xss_markup = "[bold red]not markup[/bold red]"
    report = make_report(
        [make_finding(title="clean")],
        artifact=replace(
            make_artifact(b"x"),
            expectation=expectation(
                expected_publisher=xss_markup,
                signing_identity="[link=https://evil.test]click[/link]",
            ),
            signature=auth_signature(detail="[red]detail[/red]"),
        ),
    )
    text = render_terminal_text(report)
    assert xss_markup in text
    assert "[link=https://evil.test]click[/link]" in text
    assert "[red]detail[/red]" in text
    assert "\x1b[" not in text


# ---------------------------------------------------------------------- HTML
def test_html_shows_expectation_signature_and_archive_sections():
    html = render_html(phase2_report())

    assert "<h2>Supplied expectations (human input, not proof)</h2>" in html
    assert "Expected SHA-256" in html
    assert "a" * 64 in html
    assert "Release page" in html
    assert "https://acme.example/releases/1.2.3" in html
    assert "(supplied as evidence only, not proof)" in html
    assert "C:/manifests/manifest.yaml" in html
    assert "C:/sigs/release.sig" in html

    assert "<h2>Signature</h2>" in html
    assert "authenticode: Valid" in html
    assert "signer CN=Acme Corporation" in html
    assert "thumbprint ABCDEF0123456789" in html
    assert "chain trusted: yes" in html
    assert "verified: yes" in html

    assert "<h2>Archive members</h2>" in html
    assert "<td>1</td>" in html
    assert "<td>2</td>" in html
    assert "docs/readme.txt" in html
    assert "nested/leaf.txt" in html
    assert 'verdict-REJECT' in html
    assert (
        '<span class="badge verdict-REJECT">REJECT</span> '
        '<span class="incomplete">INCOMPLETE</span>'
    ) in html
    assert html.index("readme.txt") < html.index("nested/leaf.txt")


def test_html_shows_extended_tool_run_fields():
    html = render_html(phase2_report())
    assert "demo-scanner 2.1 (verified)" in html
    assert "signature db 2026-12-19" in html
    assert "sandbox process-isolated" in html
    assert "exit 0" in html
    assert "worker 1.0.0" in html
    assert "slow-scanner 1.0 (NOT VERIFIED)" in html
    assert "TIMED OUT" in html


def test_html_omits_new_sections_when_empty():
    html = render_html(make_report([make_finding(title="clean")]))
    assert "<h2>Supplied expectations" not in html
    assert "<h2>Signature</h2>" not in html
    assert "<h2>Archive members</h2>" not in html


def test_html_escapes_every_new_dynamic_value():
    artifact = replace(
        make_artifact(b"outer bytes"),
        expectation=ProvenanceExpectation(
            expected_sha256="b" * 64,
            expected_publisher="Acme " + XSS,
            release_page=f"https://acme.example/{XSS}",
            signature_path=f"C:/sigs/{XSS}.sig",
            signature_type="cosign",
            signing_identity=XSS,
            signing_issuer=f"https://issuer.example/{XSS}",
            expectation_source=f"cli {XSS}",
            manifest_source=f"C:/m/{XSS}.yaml",
        ),
        signature=auth_signature(
            method=XSS,
            status=XSS,
            signer_subject=XSS,
            signer_thumbprint=XSS,
            issuer=XSS,
            publisher_company=XSS,
            identity=XSS,
            detail=XSS,
        ),
    )
    child = make_report(
        [make_finding(title="child")],
        artifact=replace(
            make_artifact(b"child bytes", name=f"{XSS}.txt"),
            container_path=f"docs/{XSS}.txt",
            subject_kind="archive_member",
        ),
    )
    report = replace(
        make_report(
            [make_finding(title="outer")],
            artifact=artifact,
            plugins=(
                PluginRun(
                    name=XSS,
                    version=XSS,
                    duration_ms=1,
                    kind=XSS,
                    tool=XSS,
                    tool_version=XSS,
                    signature_db_version=XSS,
                    tool_verified=True,
                    exit_code=7,
                    timed_out=True,
                    worker_version=XSS,
                    sandbox_mode=XSS,
                ),
            ),
        ),
        children=(child,),
    )

    html = render_html(report)

    assert XSS not in html
    assert "<script>" not in html
    assert "<img" not in html
    escaped = "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"
    assert escaped in html
    for needle in (
        f"Acme {escaped}",
        f"https://acme.example/{escaped}",
        f"C:/sigs/{escaped}.sig",
        f"https://issuer.example/{escaped}",
        f"C:/m/{escaped}.yaml",
        f"cli {escaped}",
        f"docs/{escaped}.txt",
        f", sandbox {escaped}",
        f", worker {escaped}",
        ", exit 7",
        "TIMED OUT",
    ):
        assert needle in html, needle


# ---------------------------------------------------------------------- JSON
def test_json_report_schema_v2_includes_children_and_extended_fields():
    report = phase2_report()
    data = json.loads(report_to_json(report))

    assert data["report_schema_version"] == 2
    assert data["artifact"]["expectation"]["expected_publisher"] == "Acme Corporation"
    assert data["artifact"]["signature"]["method"] == "authenticode"
    assert data["plugins"][1]["exit_code"] == 0
    assert data["plugins"][1]["sandbox_mode"] == "process-isolated"
    assert data["plugins"][1]["worker_version"] == "1.0.0"
    assert data["plugins"][2]["timed_out"] is True
    assert len(data["children"]) == 1
    first_child = data["children"][0]
    assert first_child["artifact"]["container_path"] == "docs/readme.txt"
    assert first_child["artifact"]["depth"] == 1
    assert first_child["children"][0]["artifact"]["depth"] == 2
    assert first_child["children"][0]["artifact"]["container_path"] == "nested/leaf.txt"
    assert report_to_dict(report)["approval"] is None

    assert Report.from_dict(data) == report


def legacy_report_dict() -> dict:
    return {
        "scan_id": "20261219-120000-legacy",
        "created_at": "2026-12-19T12:00:00Z",
        "vet_version": "0.1.0",
        "artifact": {
            "path": "C:/tmp/sample.txt",
            "name": "sample.txt",
            "size_bytes": 11,
            "sha256": "a" * 64,
            "sha1": "b" * 40,
            "md5": "c" * 32,
            "file_type": {
                "kind": "text",
                "description": "text",
                "extension": ".txt",
                "extension_mismatch": False,
                "expected_kind": None,
            },
            "source": {"local_path": "C:/tmp/sample.txt"},
            "quarantined": False,
        },
        "findings": [
            {
                "check": "dummy",
                "severity": "info",
                "status": "complete",
                "title": "Dummy check completed",
                "evidence": "ok",
                "details": {},
            }
        ],
        "verdict": "PASS",
        "complete": True,
        "reasons": [],
        "plugins": [{"name": "dummy", "version": "1.0.0", "duration_ms": 2}],
    }


def test_legacy_report_dict_without_new_fields_loads_with_v2_defaults():
    report = Report.from_dict(legacy_report_dict())

    assert report.report_schema_version == 2
    assert report.children == ()
    assert report.artifact.expectation == ProvenanceExpectation()
    assert report.artifact.signature is None
    assert report.artifact.subject_kind == "file"
    assert report.artifact.parent_sha256 is None
    assert report.artifact.container_path is None
    assert report.artifact.depth == 0
    run = report.plugins[0]
    assert run.kind == "check"
    assert run.tool is None
    assert run.exit_code is None
    assert run.timed_out is False
    assert run.worker_version is None
    assert run.sandbox_mode is None


def test_report_to_json_serializes_v2_defaults_for_legacy_report():
    report = Report.from_dict(legacy_report_dict())
    data = json.loads(report_to_json(report))
    assert data["report_schema_version"] == 2
    assert data["children"] == []
    assert data["artifact"]["expectation"]["expected_sha256"] == ""
    assert data["artifact"]["signature"] is None
    assert data["artifact"]["depth"] == 0
    assert data["plugins"][0]["timed_out"] is False
    assert data["plugins"][0]["exit_code"] is None
    assert Report.from_dict(data) == report
