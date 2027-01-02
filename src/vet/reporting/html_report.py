"""Self-contained HTML report.

No external stylesheets, scripts or fonts: the report can be saved as a
single file and opened offline. Every dynamic value is HTML-escaped.
"""

from __future__ import annotations

from collections.abc import Iterator
from html import escape

from vet.core.models import Approval, Report, SignatureInfo, to_iso

_CSS = """
:root { color-scheme: light; }
body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; margin: 0;
       background: #f4f6f8; color: #1d2733; line-height: 1.45; }
main { max-width: 1040px; margin: 0 auto; padding: 32px 24px 56px; }
header h1 { margin: 0 0 4px; font-size: 26px; }
header p { margin: 0; color: #5b6b7c; font-size: 14px; }
section { background: #fff; border: 1px solid #dde3ea; border-radius: 8px;
          padding: 18px 22px; margin-top: 18px; }
h2 { font-size: 16px; margin: 0 0 12px; text-transform: uppercase; letter-spacing: .04em;
     color: #48586a; }
h3 { font-size: 14px; margin: 16px 0 8px; color: #48586a; }
.verdict { display: inline-block; font-size: 24px; font-weight: 700; padding: 4px 14px;
           border-radius: 6px; }
.verdict-PASS { background: #e2f5e9; color: #146c3a; }
.verdict-REVIEW { background: #fff3d1; color: #7a5300; }
.verdict-REJECT { background: #fde2e1; color: #9d1c17; }
.incomplete { font-size: 14px; font-weight: 600; color: #7a5300; margin-left: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e7ecf1;
         vertical-align: top; }
th { color: #5b6b7c; font-weight: 600; font-size: 12px; text-transform: uppercase;
     letter-spacing: .03em; }
tr:last-child td { border-bottom: none; }
th.key { width: 170px; }
code, .mono { font-family: Consolas, "Cascadia Mono", Menlo, monospace; font-size: 13px;
              word-break: break-all; }
ul.reasons { margin: 8px 0 0; padding-left: 20px; }
ul.reasons li { margin: 4px 0; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px;
         font-weight: 600; background: #e8edf2; color: #33475b; }
.sev-high, .sev-critical { background: #fde2e1; color: #9d1c17; }
.sev-medium { background: #fff3d1; color: #7a5300; }
.sev-low { background: #e3f0fb; color: #14507d; }
.sev-info { background: #e8edf2; color: #33475b; }
.status-complete { color: #146c3a; }
.status-incomplete { color: #9a5b00; font-weight: 700; }
.muted { color: #5b6b7c; font-size: 13px; }
.warning { color: #9d1c17; font-weight: 700; }
footer { margin-top: 20px; color: #5b6b7c; font-size: 13px; }
"""


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _kv_table(rows: list[tuple[str, str]]) -> str:
    body = "".join(
        f'<tr><th class="key">{_e(key)}</th><td>{value}</td></tr>' for key, value in rows
    )
    return f'<table class="kv">{body}</table>'


def _signature_summary(info: SignatureInfo) -> str:
    parts = [f"{info.method or 'signature'}: {info.status or 'unknown'}"]
    if info.signer_subject:
        parts.append(f"signer {info.signer_subject}")
    if info.signer_thumbprint:
        parts.append(f"thumbprint {info.signer_thumbprint}")
    if info.issuer:
        parts.append(f"issuer {info.issuer}")
    if info.identity and info.identity != info.signer_subject:
        parts.append(f"identity {info.identity}")
    if info.publisher_company:
        parts.append(f"publisher {info.publisher_company}")
    parts.append(f"chain trusted: {'yes' if info.chain_trusted else 'no'}")
    parts.append(f"timestamp: {'yes' if info.timestamp_present else 'no'}")
    parts.append(f"verified: {'yes' if info.verified else 'no'}")
    if info.detail:
        parts.append(info.detail)
    return " | ".join(parts)


def _flatten_children(report: Report, depth: int = 1) -> Iterator[tuple[int, Report]]:
    for child in report.children:
        yield depth, child
        yield from _flatten_children(child, depth + 1)


def render_html(report: Report, approval: Approval | None = None) -> str:
    artifact = report.artifact
    source = artifact.source
    verdict_class = report.verdict.value
    completeness = "" if report.complete else '<span class="incomplete">INCOMPLETE</span>'

    artifact_rows: list[tuple[str, str]] = [
        ("Name", _e(artifact.name)),
        ("SHA-256", f'<span class="mono">{_e(artifact.sha256)}</span>'),
        ("SHA-1", f'<span class="mono">{_e(artifact.sha1)}</span>'),
        ("MD5", f'<span class="mono">{_e(artifact.md5)}</span>'),
        ("Size", f"{artifact.size_bytes} bytes"),
    ]
    file_type = f"{_e(artifact.file_type.description)} ({_e(artifact.file_type.kind)})"
    if artifact.file_type.extension_mismatch:
        file_type += (
            f' <span class="warning">EXTENSION MISMATCH: {_e(artifact.file_type.extension)} '
            f"suggests {_e(artifact.file_type.expected_kind)}</span>"
        )
    artifact_rows.append(("File type", file_type))
    if source.original_url:
        artifact_rows.append(("Original URL", f'<span class="mono">{_e(source.original_url)}</span>'))
        artifact_rows.append(("Final URL", f'<span class="mono">{_e(source.final_url)}</span>'))
        artifact_rows.append(("Final domain", _e(source.final_domain)))
        artifact_rows.append(("Content-Type", _e(source.content_type or "not provided")))
        if source.downloaded_at:
            artifact_rows.append(("Downloaded at", _e(to_iso(source.downloaded_at))))
    if source.local_path:
        artifact_rows.append(("Local path", f'<span class="mono">{_e(source.local_path)}</span>'))
    artifact_rows.append(
        (
            "Stored in",
            f'<span class="mono">{_e(artifact.path)}</span> '
            + ("(quarantined, read-only)" if artifact.quarantined else "(in place)"),
        )
    )

    reasons_html = "".join(f"<li>{_e(reason)}</li>" for reason in report.reasons)

    subject_html = ""
    package = artifact.package
    if package is not None:
        package_rows: list[tuple[str, str]] = [
            ("Registry", _e(package.registry or "unknown")),
            ("Package", _e(package.name or "unknown")),
            ("Version", _e(package.version or "unknown")),
        ]
        if package.requested_name and package.requested_name != package.name:
            package_rows.append(("Requested name", _e(package.requested_name)))
        package_rows.append(
            ("Artifact SHA-256", f'<span class="mono">{_e(artifact.sha256)}</span>')
        )
        integrity_state = "verified" if package.integrity_verified else "NOT VERIFIED"
        package_rows.append(("Registry integrity", _e(integrity_state)))
        if package.integrity_detail:
            package_rows.append(("Integrity detail", _e(package.integrity_detail)))
        if package.integrity:
            package_rows.append(
                ("Registry digest", f'<span class="mono">{_e(package.integrity)}</span>')
            )
        if package.expected_sha256:
            package_rows.append(
                ("Expected SHA-256", f'<span class="mono">{_e(package.expected_sha256)}</span>')
            )
        if package.install_scripts:
            scripts = "\n".join(
                f"{name}: {value}" for name, value in sorted(package.install_scripts.items())
            )
            package_rows.append(
                (
                    "Install/build scripts (static, never run)",
                    f'<span class="mono">{_e(scripts)}</span>',
                )
            )
        if package.maintainers:
            package_rows.append(("Maintainers", _e(", ".join(package.maintainers))))
        if package.published_at:
            package_rows.append(("Published at", _e(package.published_at)))
        if package.repository_url:
            package_rows.append(
                ("Repository", f'<span class="mono">{_e(package.repository_url)}</span>')
            )
        if package.license:
            package_rows.append(("License", _e(package.license)))
        if package.source_url:
            package_rows.append(
                ("Metadata URL", f'<span class="mono">{_e(package.source_url)}</span>')
            )
        if package.download_url:
            package_rows.append(
                ("Download URL", f'<span class="mono">{_e(package.download_url)}</span>')
            )
        subject_html += (
            "<section><h2>Package provenance</h2>"
            f"{_kv_table(package_rows)}</section>"
        )
    repository = artifact.repository
    if repository is not None:
        repo_rows: list[tuple[str, str]] = [
            ("Host", _e(repository.host or "unknown")),
            ("Repository", _e(repository.full_name)),
            ("URL", f'<span class="mono">{_e(repository.url)}</span>'),
            (
                "Commit SHA",
                f'<span class="mono">{_e(repository.commit_sha or "NOT RESOLVED")}</span>',
            ),
            ("Artifact SHA-256", f'<span class="mono">{_e(artifact.sha256)}</span>'),
        ]
        if repository.requested_ref:
            repo_rows.append(("Requested ref", _e(repository.requested_ref)))
        if repository.default_branch:
            repo_rows.append(("Default branch", _e(repository.default_branch)))
        if repository.created_at:
            repo_rows.append(("Created at", _e(repository.created_at)))
        if repository.pushed_at:
            repo_rows.append(("Last push", _e(repository.pushed_at)))
        archived_text = (
            "unknown" if repository.archived is None else ("yes" if repository.archived else "no")
        )
        repo_rows.append(("Archived", _e(archived_text)))
        if repository.license:
            repo_rows.append(("License", _e(repository.license)))
        repo_rows.append(
            (
                "Maintainers",
                _e(", ".join(repository.maintainers) if repository.maintainers else "none reported"),
            )
        )
        repo_rows.append(
            ("Metadata complete", "yes" if repository.metadata_complete else "no")
        )
        if repository.missing_metadata:
            repo_rows.append(("Missing metadata", _e(", ".join(repository.missing_metadata))))
        subject_html += (
            "<section><h2>Repository provenance</h2>"
            f"{_kv_table(repo_rows)}</section>"
        )

    expectation_html = ""
    expectation = artifact.expectation
    if not expectation.is_empty:
        expectation_rows: list[tuple[str, str]] = []
        if expectation.expectation_source:
            expectation_rows.append(("Source", _e(expectation.expectation_source)))
        if expectation.manifest_source:
            expectation_rows.append(
                ("Manifest", f'<span class="mono">{_e(expectation.manifest_source)}</span>')
            )
        if expectation.expected_sha256:
            expectation_rows.append(
                ("Expected SHA-256", f'<span class="mono">{_e(expectation.expected_sha256)}</span>')
            )
        if expectation.expected_publisher:
            expectation_rows.append(("Expected publisher", _e(expectation.expected_publisher)))
        if expectation.release_page:
            expectation_rows.append(
                (
                    "Release page",
                    f'<span class="mono">{_e(expectation.release_page)}</span> '
                    '<span class="muted">(supplied as evidence only, not proof)</span>',
                )
            )
        if expectation.signature_type:
            expectation_rows.append(("Signature type", _e(expectation.signature_type)))
        if expectation.signing_identity:
            expectation_rows.append(("Signing identity", _e(expectation.signing_identity)))
        if expectation.signing_issuer:
            expectation_rows.append(("Signing issuer", _e(expectation.signing_issuer)))
        if expectation.signature_path:
            expectation_rows.append(
                ("Signature file", f'<span class="mono">{_e(expectation.signature_path)}</span>')
            )
        expectation_html = (
            "<section><h2>Supplied expectations (human input, not proof)</h2>"
            f"{_kv_table(expectation_rows)}</section>"
        )

    signature_html = ""
    if artifact.signature is not None:
        signature_html = (
            "<section><h2>Signature</h2><p>"
            f"{_e(_signature_summary(artifact.signature))}</p></section>"
        )

    children_html = ""
    flattened_children = list(_flatten_children(report))
    if flattened_children:
        child_rows = "".join(
            "<tr>"
            f"<td>{depth}</td>"
            f'<td><span class="badge verdict-{_e(child.verdict.value)}">'
            f"{_e(child.verdict.value)}</span>"
            + ("" if child.complete else ' <span class="incomplete">INCOMPLETE</span>')
            + "</td>"
            f'<td class="mono">{_e(child.artifact.container_path or child.artifact.name)}</td>'
            f"<td>{_e(child.artifact.name)}</td>"
            f'<td class="mono">{_e(child.artifact.sha256[:16])}</td>'
            f"<td>{len(child.findings)}</td>"
            "</tr>"
            for depth, child in flattened_children
        )
        children_html = (
            "<section><h2>Archive members</h2><table><thead><tr><th>Depth</th>"
            "<th>Verdict</th><th>Member</th><th>Name</th><th>SHA-256</th>"
            f"<th>Findings</th></tr></thead><tbody>{child_rows}</tbody></table></section>"
        )

    policy_html = ""
    coverage = report.coverage
    if coverage is not None:
        policy_rows: list[tuple[str, str]] = [
            ("Policy version", _e(report.policy_version)),
            ("Score", f"{report.score} / 100"),
            ("Coverage", _e(coverage.status.value)),
            ("Profile", _e(coverage.profile)),
            ("Required checks", _e(", ".join(coverage.required_plugins) or "none")),
        ]
        if coverage.missing_plugins:
            policy_rows.append(
                (
                    "Missing required checks",
                    f'<span class="warning">{_e(", ".join(coverage.missing_plugins))}</span>',
                )
            )
        policy_rows.append(("Explanation", _e(coverage.reason)))
        breakdown_rows = "".join(
            "<tr>"
            f"<td>{_e(item.check)}</td>"
            f"<td>{_e(item.severity.value)}</td>"
            f"<td>{item.weight}</td>"
            f"<td>{_e(item.rule_id or '-')}</td>"
            f'<td class="mono">{_e(item.fingerprint)}</td>'
            f"<td>{_e(item.reason)}</td>"
            "</tr>"
            for item in (report.score_breakdown.contributions if report.score_breakdown else ())
        )
        breakdown_html = (
            "<h3>Score breakdown</h3><table><thead><tr><th>Check</th><th>Severity</th>"
            "<th>Weight</th><th>Rule</th><th>Fingerprint</th><th>Reason</th></tr></thead>"
            f"<tbody>{breakdown_rows}</tbody></table>"
        )
        allow_block = report.allow_block
        decisions_html = ""
        if allow_block is not None and (
            allow_block.blocklist_hit is not None or allow_block.suppressions
        ):
            lines: list[str] = []
            if allow_block.blocklist_hit is not None:
                hit = allow_block.blocklist_hit
                lines.append(
                    f'<li><span class="warning">BLOCKLIST hit</span> '
                    f'<span class="mono">{_e(hit.sha256)}</span>: {_e(hit.note)}</li>'
                )
            for suppression in allow_block.suppressions:
                lines.append(
                    f'<li>SUPPRESSED {_e(suppression.check)} '
                    f'<span class="mono">{_e(suppression.fingerprint)}</span>: '
                    f"{_e(suppression.finding_title)} "
                    f"(allowlist note: {_e(suppression.note)})</li>"
                )
            decisions_html = (
                "<h3>Allow/block decisions</h3>"
                f'<ul class="reasons">{"".join(lines)}</ul>'
            )
        policy_html = (
            "<section><h2>Risk policy and coverage</h2>"
            f"{_kv_table(policy_rows)}{breakdown_html}{decisions_html}</section>"
        )

    finding_rows = []
    for finding in report.findings:
        severity_class = "sev-" + finding.severity.value
        status_class = "status-" + finding.status.value
        evidence_html = (
            f'<div class="muted">{_e(finding.evidence)}</div>' if finding.evidence else ""
        )
        rule_html = (
            f"{_e(finding.rule_id)} / {_e(finding.fingerprint)}"
            if finding.rule_id
            else _e(finding.fingerprint)
        )
        finding_rows.append(
            "<tr>"
            f"<td>{_e(finding.check)}</td>"
            f'<td><span class="badge {severity_class}">{_e(finding.severity.value)}</span></td>'
            f'<td class="{status_class}">{_e(finding.status.value)}</td>'
            f'<td class="mono">{rule_html}</td>'
            f"<td><strong>{_e(finding.title)}</strong>{evidence_html}</td>"
            "</tr>"
        )
    findings_html = (
        "<table><thead><tr><th>Check</th><th>Severity</th><th>Status</th>"
        "<th>Rule / fingerprint</th><th>Result</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
    )

    provenance_html = ""
    if source.redirect_chain:
        hops = "".join(
            "<tr>"
            f"<td>{index}</td>"
            f"<td>{hop.status_code}</td>"
            f'<td class="mono">{_e(hop.url)}</td>'
            f'<td class="mono">{_e(hop.location)}</td>'
            "</tr>"
            for index, hop in enumerate(source.redirect_chain, start=1)
        )
        provenance_html = (
            "<section><h2>Redirect chain</h2><table><thead><tr><th>#</th><th>HTTP</th>"
            f"<th>From</th><th>To</th></tr></thead><tbody>{hops}</tbody></table></section>"
        )

    plugin_rows = []
    for run in report.plugins:
        if run.tool:
            tool_text = (
                f"{_e(run.tool)} {_e(run.tool_version or 'version unknown')} "
                + ("(verified)" if run.tool_verified else "(NOT VERIFIED)")
            )
            if run.signature_db_version:
                tool_text += f", signature db {_e(run.signature_db_version)}"
        else:
            tool_text = "not required"
        if run.sandbox_mode:
            tool_text += f", sandbox {_e(run.sandbox_mode)}"
        if run.exit_code is not None:
            tool_text += f", exit {run.exit_code}"
        if run.worker_version:
            tool_text += f", worker {_e(run.worker_version)}"
        if run.timed_out:
            tool_text += ", TIMED OUT"
        plugin_rows.append(
            "<tr>"
            f"<td>{_e(run.name)}</td><td>{_e(run.version)}</td><td>{_e(run.kind)}</td>"
            f"<td>{run.duration_ms} ms</td><td>{tool_text}</td>"
            "</tr>"
        )
    plugins_html = (
        "<section><h2>Checks run</h2><table><thead><tr><th>Plugin</th><th>Version</th>"
        "<th>Kind</th><th>Duration</th><th>Tool</th></tr></thead>"
        f"<tbody>{''.join(plugin_rows)}</tbody></table></section>"
    )

    if approval is None:
        approval_html = '<p class="muted">Not approved. Approval is a separate human decision tied to the SHA-256.</p>'
    else:
        approval_html = (
            f"<p><strong>Approved at</strong> {_e(to_iso(approval.approved_at))}</p>"
            f"<p><strong>Note:</strong> {_e(approval.note)}</p>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vet report {_e(report.scan_id)}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<header>
  <h1>vet report</h1>
  <p>Scan {_e(report.scan_id)} &middot; {_e(to_iso(report.created_at))} &middot; vet {_e(report.vet_version)}</p>
</header>

<section>
  <h2>Verdict</h2>
  <span class="verdict verdict-{_e(verdict_class)}">{_e(report.verdict.value)}</span>{completeness}
  <ul class="reasons">{reasons_html}</ul>
</section>

<section>
  <h2>Artifact</h2>
  {_kv_table(artifact_rows)}
</section>
{subject_html}
{expectation_html}
{signature_html}

{policy_html}
<section>
  <h2>Findings</h2>
  {findings_html}
</section>
{provenance_html}
{plugins_html}
{children_html}

<section>
  <h2>Approval</h2>
  {approval_html}
</section>

<footer>A PASS means vet found no known problems. It does not prove the software is safe.</footer>
</main>
</body>
</html>
"""
