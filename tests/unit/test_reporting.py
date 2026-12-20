from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from io import StringIO

from rich.console import Console

from helpers import make_artifact, make_finding, make_report
from vet.core.models import (
    Approval,
    CheckStatus,
    RedirectHop,
    ScanSummary,
    Severity,
    SourceInfo,
    Verdict,
)
from vet.reporting import render_html, render_terminal, report_to_dict, report_to_json
from vet.reporting.terminal import render_history, render_tool_verification, render_tools_table

XSS = '<script>alert("xss")</script>'


def malicious_report():
    source = SourceInfo(
        original_url="https://example.test/start?q=" + XSS,
        redirect_chain=(
            RedirectHop("https://example.test/start", 302, "https://cdn.example.test/final"),
        ),
        final_url="https://cdn.example.test/final?x=" + XSS,
        final_domain="cdn.example.test",
        content_type="application/octet-stream",
        downloaded_at=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
    )
    artifact = make_artifact(
        b"payload",
        name=XSS + ".exe",
        path="C:/quarantine/files/" + "a" * 64,
        source=source,
        kind="unknown",
        extension=".exe",
        extension_mismatch=True,
    )
    findings = [
        make_finding(
            check="virustotal",
            severity=Severity.CRITICAL,
            title="VirusTotal: <b>3 of 70</b> engines flag this file",
            evidence="EngineA: " + XSS,
        ),
        make_finding(
            check="other",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="<img src=x onerror=alert(1)>",
            evidence="& < > \" '",
        ),
    ]
    approval = Approval(
        sha256=artifact.sha256,
        note="ok " + XSS,
        approved_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
        scan_id="scan-1",
    )
    return make_report(findings, artifact=artifact), approval


def test_html_report_escapes_every_dynamic_value():
    report, approval = malicious_report()
    html = render_html(report, approval)
    assert "<script>" not in html
    assert "<img src=x" not in html
    assert "<b>3 of 70</b>" not in html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;b&gt;3 of 70&lt;/b&gt;" in html
    assert "&amp; &lt; &gt;" in html


def test_html_report_is_self_contained_and_explains_verdict():
    report, approval = malicious_report()
    html = render_html(report, approval)
    assert html.startswith("<!DOCTYPE html>")
    assert "<style>" in html
    assert "<script src" not in html
    assert "<link" not in html
    assert "http://" not in html
    assert "REJECT" in html
    assert "INCOMPLETE" in html
    assert "Redirect chain" in html
    assert "VirusTotal" in html
    assert "A PASS means vet found no known problems. It does not prove the software is safe." in html
    assert "Not approved" not in html


def test_html_report_without_approval_says_not_approved():
    report = make_report([make_finding(title="clean")])
    html = render_html(report, None)
    assert "Not approved" in html
    assert "PASS" in html
    assert "INCOMPLETE" not in html


def test_html_report_without_redirects_omits_section():
    report = make_report([make_finding(title="clean")])
    assert "Redirect chain" not in render_html(report)


def test_json_report_roundtrip_and_approval_annotation():
    report, approval = malicious_report()
    data = json.loads(report_to_json(report, approval))
    assert data["scan_id"] == report.scan_id
    assert data["verdict"] == "REJECT"
    assert data["complete"] is False
    assert data["approval"] == approval.to_dict()
    assert data["artifact"]["source"]["redirect_chain"][0]["status_code"] == 302
    assert data["findings"][0]["severity"] == "critical"
    assert data["findings"][1]["status"] == "incomplete"
    assert report_to_dict(report)["approval"] is None


def test_json_report_is_serializable_without_ascii_escaping():
    report = make_report(
        [make_finding(title="caf\u00e9 \u2013 clean")],
        artifact=make_artifact(b"x", name="caf\u00e9.txt"),
    )
    rendered = report_to_json(report)
    assert "caf\u00e9" in rendered
    assert json.loads(rendered)["artifact"]["name"] == "caf\u00e9.txt"


def render_to_text(render, *args) -> str:
    stream = StringIO()
    console = Console(file=stream, width=140, color_system=None, highlight=False)
    render(*args, console)
    return stream.getvalue()


def test_terminal_report_shows_verdict_reasons_and_disclaimer():
    report = make_report(
        [make_finding(check="dummy", title="Dummy check completed", evidence="vet 0.1.0")],
    )
    text = render_to_text(render_terminal, report, None)
    assert "PASS" in text
    assert "Dummy check completed" in text
    assert "No findings above informational severity" in text
    assert "A PASS means vet found no known problems." in text
    assert "Not approved" in text


def test_terminal_report_does_not_interpret_rich_markup():
    report = make_report(
        [
            make_finding(
                title="[bold red]not markup[/bold red]",
                evidence="[link=https://evil.test]click[/link]",
            )
        ],
        artifact=make_artifact(b"x", name="[red]evil[/red].txt"),
    )
    text = render_to_text(render_terminal, report, None)
    assert "[bold red]not markup[/bold red]" in text
    assert "[red]evil[/red].txt" in text
    assert "\x1b[" not in text


def test_terminal_report_shows_redirect_chain_and_tool_state():
    report = make_report(
        [make_finding(title="clean")],
        artifact=make_artifact(
            b"x",
            source=SourceInfo(
                original_url="https://example.test/start",
                redirect_chain=(
                    RedirectHop("https://example.test/start", 302, "https://cdn.example.test/a"),
                ),
                final_url="https://cdn.example.test/a",
                final_domain="cdn.example.test",
            ),
        ),
        plugins=(),
    )
    text = render_to_text(render_terminal, report, None)
    assert "Redirect chain (1 hops)" in text
    assert "https://cdn.example.test/a" in text


def test_terminal_incomplete_label():
    report = make_report(
        [make_finding(severity=Severity.LOW, status=CheckStatus.INCOMPLETE, title="no api key")]
    )
    text = render_to_text(render_terminal, report, None)
    assert "REVIEW (incomplete)" in text
    assert "no api key" in text


def test_history_empty_and_populated():
    assert "No scans recorded yet" in render_to_text(render_history, [])

    summaries = [
        ScanSummary(
            scan_id="20261219-210000-abc123",
            created_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
            verdict=Verdict.PASS,
            complete=True,
            name="tool.exe",
            sha256="a" * 64,
            size_bytes=1024,
            origin="cdn.example.test",
        ),
        ScanSummary(
            scan_id="20261219-200000-def456",
            created_at=datetime(2026, 12, 19, 20, 0, tzinfo=UTC),
            verdict=Verdict.REVIEW,
            complete=False,
            name="unknown.bin",
            sha256="b" * 64,
            size_bytes=2048,
            origin="local file",
        ),
    ]
    text = render_to_text(render_history, summaries)
    assert "20261219-210000-abc123" in text
    assert "tool.exe" in text
    assert "REVIEW (incomplete)" in text
    assert "2026-12-19 21:00:00" in text
    assert re.search(r"a{12}\.\.\.", text)


def test_tool_verification_renderer_shows_failures():
    from vet.trust.models import CheckResult, ToolVerification

    result = ToolVerification(
        tool="demo-tool",
        status="hash_mismatch",
        trusted=False,
        pinned_version="1.2.3",
        observed_version="1.2.4",
        expected_sha256="a" * 64,
        observed_sha256="b" * 64,
        path="C:/demo.exe",
        checks=(
            CheckResult("sha256", False, "SHA-256 mismatch: expected aaa, observed bbb"),
            CheckResult("signature", True, "Authenticode signature is Valid"),
        ),
        reasons=("sha256: SHA-256 mismatch: expected aaa, observed bbb",),
        verified_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
    )
    text = render_to_text(render_tool_verification, result, None)
    assert "hash_mismatch (NOT trusted)" in text
    assert "FAIL" in text
    assert "Why it is not trusted" in text
    assert "sha256" in text
    assert "2026-12-19T21:00:00Z" in text


def test_tool_verification_renderer_shows_trusted():
    from vet.trust.models import CheckResult, ToolVerification

    result = ToolVerification(
        tool="demo-tool",
        status="trusted",
        trusted=True,
        pinned_version="1.2.3",
        observed_version="1.2.3",
        expected_sha256="a" * 64,
        observed_sha256="a" * 64,
        path="C:/demo.exe",
        checks=(CheckResult("sha256", True, "SHA-256 matches pin"),),
        reasons=("All checks passed.",),
        verified_at=datetime(2026, 12, 19, 21, 0, tzinfo=UTC),
    )
    text = render_to_text(render_tool_verification, result, None)
    assert "demo-tool: trusted" in text
    assert "NOT trusted" not in text
    assert "Why it is not trusted" not in text


def test_tools_table_renderer_lists_pins():
    from vet.trust.models import ToolPin

    pin = ToolPin(
        name="demo-tool",
        kind="scanner",
        pinned_version="1.2.3",
        sha256="a" * 64,
        path="C:/demo.exe",
        publisher="Demo Corp",
        signer_subject="CN=Demo",
        signer_thumbprint="ABC",
        approved_at="2026-12-19T00:00:00Z",
    )
    text = render_to_text(render_tools_table, {"demo-tool": pin}, {})
    assert "demo-tool" in text
    assert "1.2.3" in text
    assert "not checked" in text
    assert "2026-12-19" in text
