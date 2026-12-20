"""Self-contained HTML report.

No external stylesheets, scripts or fonts: the report can be saved as a
single file and opened offline. Every dynamic value is HTML-escaped.
"""

from __future__ import annotations

from html import escape

from vet.core.models import Approval, Report, to_iso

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

    finding_rows = []
    for finding in report.findings:
        severity_class = "sev-" + finding.severity.value
        status_class = "status-" + finding.status.value
        evidence_html = (
            f'<div class="muted">{_e(finding.evidence)}</div>' if finding.evidence else ""
        )
        finding_rows.append(
            "<tr>"
            f"<td>{_e(finding.check)}</td>"
            f'<td><span class="badge {severity_class}">{_e(finding.severity.value)}</span></td>'
            f'<td class="{status_class}">{_e(finding.status.value)}</td>'
            f"<td><strong>{_e(finding.title)}</strong>{evidence_html}</td>"
            "</tr>"
        )
    findings_html = (
        "<table><thead><tr><th>Check</th><th>Severity</th><th>Status</th><th>Result</th></tr></thead>"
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
        else:
            tool_text = "not required"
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

<section>
  <h2>Findings</h2>
  {findings_html}
</section>
{provenance_html}
{plugins_html}

<section>
  <h2>Approval</h2>
  {approval_html}
</section>

<footer>A PASS means vet found no known problems. It does not prove the software is safe.</footer>
</main>
</body>
</html>
"""
