"""Rich terminal rendering of vet reports and objects.

All dynamic values are wrapped in rich.text.Text so that untrusted strings
(file names, scanner output, URLs) are never interpreted as Rich markup.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from vet.core.models import (
    Approval,
    CheckStatus,
    PluginRun,
    Report,
    Severity,
    Verdict,
    to_iso,
)
from vet.trust.models import ToolPin, ToolVerification

VERDICT_STYLES = {
    Verdict.PASS: "bold green",
    Verdict.REVIEW: "bold yellow",
    Verdict.REJECT: "bold red",
}

SEVERITY_STYLES = {
    Severity.INFO: "dim",
    Severity.LOW: "cyan",
    Severity.MEDIUM: "yellow",
    Severity.HIGH: "bright_red",
    Severity.CRITICAL: "bold red",
}

DISCLAIMER = (
    "A PASS means vet found no known problems. It does not prove the software is safe."
)


def human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{num_bytes} B"  # pragma: no cover


def verdict_label(verdict: Verdict, complete: bool) -> Text:
    label = verdict.value if complete else f"{verdict.value} (incomplete)"
    return Text(label, style=VERDICT_STYLES.get(verdict, "bold"))


def render_terminal(
    report: Report, approval: Approval | None = None, console: Console | None = None
) -> None:
    console = console or Console(highlight=False)
    artifact = report.artifact

    console.print()
    console.print(
        Text.assemble(
            ("vet report  ", "bold"),
            (f"scan {report.scan_id}", ""),
            (f"  |  {to_iso(report.created_at)}", "dim"),
            (f"  |  vet {report.vet_version}", "dim"),
        )
    )

    # --- artifact ---------------------------------------------------------
    details = Table.grid(padding=(0, 2))
    details.add_column(style="dim", no_wrap=True)
    details.add_column(overflow="fold")
    details.add_row("Name", Text(artifact.name))
    details.add_row("SHA-256", Text(artifact.sha256))
    details.add_row("SHA-1", Text(artifact.sha1))
    details.add_row("MD5", Text(artifact.md5))
    details.add_row("Size", Text(f"{artifact.size_bytes} bytes ({human_size(artifact.size_bytes)})"))
    type_text = f"{artifact.file_type.description} [{artifact.file_type.kind}]"
    if artifact.file_type.extension_mismatch:
        type_text += (
            f"  -- EXTENSION MISMATCH: extension {artifact.file_type.extension} suggests "
            f"{artifact.file_type.expected_kind}"
        )
    details.add_row("File type", Text(type_text))
    if artifact.source.original_url:
        details.add_row("Original URL", Text(artifact.source.original_url))
        details.add_row("Final URL", Text(artifact.source.final_url or ""))
        details.add_row("Final domain", Text(artifact.source.final_domain or ""))
        details.add_row("Content-Type", Text(artifact.source.content_type or "not provided"))
    elif artifact.source.local_path:
        details.add_row("Local path", Text(artifact.source.local_path))
    details.add_row(
        "Stored in",
        Text(f"{artifact.path} ({'quarantined, read-only' if artifact.quarantined else 'in place'})"),
    )
    console.print()
    console.print(Text("Artifact", style="bold"))
    console.print(details)

    # --- verdict ----------------------------------------------------------
    console.print()
    console.print(Text("Verdict", style="bold"))
    console.print(Text.assemble(("  ", ""), verdict_label(report.verdict, report.complete)))
    for reason in report.reasons:
        console.print(Text(f"  - {reason}"))

    # --- findings ---------------------------------------------------------
    console.print()
    console.print(Text("Findings", style="bold"))
    findings_table = Table(show_lines=True, expand=True, box=None, pad_edge=False)
    findings_table.add_column("Check", no_wrap=True, style="bold")
    findings_table.add_column("Severity", no_wrap=True)
    findings_table.add_column("Status", no_wrap=True)
    findings_table.add_column("Result", ratio=1, overflow="fold")
    for finding in report.findings:
        result = Text(finding.title)
        if finding.evidence:
            result.append("\n" + finding.evidence, style="dim")
        severity_style = SEVERITY_STYLES.get(finding.severity, "")
        status_text = (
            Text(finding.status.value, style="green")
            if finding.status is CheckStatus.COMPLETE
            else Text(finding.status.value, style="bold yellow")
        )
        findings_table.add_row(
            Text(finding.check),
            Text(finding.severity.value, style=severity_style),
            status_text,
            result,
        )
    console.print(findings_table)

    # --- provenance -------------------------------------------------------
    if artifact.source.redirect_chain:
        console.print()
        console.print(Text(f"Redirect chain ({len(artifact.source.redirect_chain)} hops)", style="bold"))
        chain_table = Table(show_lines=False, expand=True, box=None, pad_edge=False)
        chain_table.add_column("#", justify="right", no_wrap=True, style="dim")
        chain_table.add_column("HTTP", no_wrap=True)
        chain_table.add_column("From", ratio=1, overflow="fold")
        chain_table.add_column("To", ratio=1, overflow="fold")
        for index, hop in enumerate(artifact.source.redirect_chain, start=1):
            chain_table.add_row(Text(str(index)), Text(str(hop.status_code)), Text(hop.url), Text(hop.location))
        console.print(chain_table)

    # --- checks run -------------------------------------------------------
    if report.plugins:
        console.print()
        console.print(Text("Checks run", style="bold"))
        plugin_table = Table(box=None, pad_edge=False, expand=True)
        plugin_table.add_column("Plugin", no_wrap=True, style="bold")
        plugin_table.add_column("Version", no_wrap=True)
        plugin_table.add_column("Kind", no_wrap=True)
        plugin_table.add_column("Duration", no_wrap=True, justify="right")
        plugin_table.add_column("Tool", ratio=1, overflow="fold")
        for run in report.plugins:
            plugin_table.add_row(
                Text(run.name),
                Text(run.version),
                Text(run.kind),
                Text(f"{run.duration_ms} ms"),
                Text(_tool_summary(run)),
            )
        console.print(plugin_table)

    # --- approval ---------------------------------------------------------
    console.print()
    console.print(Text("Approval", style="bold"))
    if approval is None:
        console.print(
            Text(
                "  Not approved. Approval is a separate human decision tied to the SHA-256 "
                f"(vet approve {artifact.sha256[:16]}... --note \"...\").",
                style="dim",
            )
        )
    else:
        console.print(Text(f"  Approved at {to_iso(approval.approved_at)}"))
        console.print(Text(f"  Note: {approval.note}"))

    console.print()
    console.print(Text(DISCLAIMER, style="dim italic"))


def _tool_summary(run: PluginRun) -> str:
    if not run.tool:
        return "not required" if run.tool_verified is None else f"verified={run.tool_verified}"
    state = "verified" if run.tool_verified else "NOT VERIFIED"
    version = run.tool_version or "version unknown"
    summary = f"{run.tool} {version} ({state})"
    if run.signature_db_version:
        summary += f", signature db {run.signature_db_version}"
    return summary


def render_tool_verification(
    result: ToolVerification,
    pin: ToolPin | None = None,
    console: Console | None = None,
) -> None:
    """Detailed view of one tool verification (used by `vet tools verify`)."""
    console = console or Console(highlight=False)
    style = "bold green" if result.trusted else "bold red"
    label = "trusted" if result.trusted else f"{result.status} (NOT trusted)"
    console.print()
    console.print(
        Text.assemble(
            (f"{result.tool}: ", "bold"),
            (label, style),
            (f"  |  verified {to_iso(result.verified_at)}", "dim"),
        )
    )
    if result.pinned_version:
        console.print(
            Text(
                f"  Pinned version: {result.pinned_version}   Observed version: "
                f"{result.observed_version or 'unknown'}",
                style="dim",
            )
        )
    if result.path:
        console.print(Text(f"  Path: {result.path}", style="dim"))
    if result.checks:
        table = Table(box=None, pad_edge=False, show_header=True)
        table.add_column("Check", no_wrap=True, style="bold")
        table.add_column("Result", no_wrap=True)
        table.add_column("Detail", ratio=1, overflow="fold")
        for check in result.checks:
            marker = Text("PASS", style="green") if check.passed else Text("FAIL", style="bold red")
            table.add_row(Text(check.name), marker, Text(check.detail))
        console.print(table)
    else:
        for reason in result.reasons:
            console.print(Text(f"  - {reason}"))
    if not result.trusted and result.checks:
        console.print(Text("  Why it is not trusted:", style="bold"))
        for reason in result.reasons:
            console.print(Text(f"  - {reason}", style="red"))


def render_tools_table(
    pins: dict[str, ToolPin],
    results: dict[str, ToolVerification],
    console: Console | None = None,
) -> None:
    """Compact table used by `vet tools list`."""
    console = console or Console(highlight=False)
    table = Table(title="Pinned tools (tools.lock)")
    table.add_column("Tool", ratio=2, overflow="fold", style="bold")
    table.add_column("Version", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Approved at", no_wrap=True)
    for name in sorted(pins):
        pin = pins[name]
        result = results.get(name)
        status = result.status if result is not None else "not checked"
        status_text = (
            Text(status, style="green")
            if status == "trusted"
            else Text(status, style="bold yellow")
        )
        approved = (pin.approved_at or "not approved")[:10]
        table.add_row(
            Text(f"{name}\nsha256 {pin.sha256[:16]}...", overflow="fold"),
            Text(pin.pinned_version),
            status_text,
            Text(approved),
        )
    console.print(table)
    console.print(
        Text("Run 'vet tools verify <tool>' for signer, publisher and per-check details.", style="dim")
    )


def render_download_summary(artifact, console: Console | None = None) -> None:
    """Summary printed by `vet download --no-scan`."""
    console = console or Console(highlight=False)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row("Name", Text(artifact.name))
    grid.add_row("SHA-256", Text(artifact.sha256))
    grid.add_row("SHA-1", Text(artifact.sha1))
    grid.add_row("MD5", Text(artifact.md5))
    grid.add_row("Size", Text(f"{artifact.size_bytes} bytes ({human_size(artifact.size_bytes)})"))
    grid.add_row("File type", Text(f"{artifact.file_type.description} [{artifact.file_type.kind}]"))
    grid.add_row("Original URL", Text(artifact.source.original_url or ""))
    grid.add_row("Final URL", Text(artifact.source.final_url or ""))
    grid.add_row("Final domain", Text(artifact.source.final_domain or ""))
    grid.add_row("Redirects", Text(str(len(artifact.source.redirect_chain))))
    grid.add_row("Quarantined at", Text(artifact.path))
    console.print()
    console.print(Text("Downloaded and quarantined (not scanned; use 'vet scan <path>' to analyse it).", style="bold"))
    console.print(grid)
    if artifact.file_type.extension_mismatch:
        console.print(
            Text(
                f"WARNING: extension {artifact.file_type.extension} does not match content "
                f"({artifact.file_type.kind}; extension suggests {artifact.file_type.expected_kind}).",
                style="bold red",
            )
        )


def render_history(scans, console: Console | None = None) -> None:
    console = console or Console(highlight=False)
    if not scans:
        console.print("No scans recorded yet. Run 'vet scan <file>' or 'vet download <url>' first.")
        return
    # Kept narrow enough to stay readable in an 80-column terminal: the artifact
    # cell folds onto a second line with the source and short hash.
    table = Table(title=f"Scan history ({len(scans)} most recent)", box=None, pad_edge=False)
    table.add_column("Scan ID", no_wrap=True, style="bold")
    table.add_column("When (UTC)", no_wrap=True)
    table.add_column("Verdict", no_wrap=True)
    table.add_column("Artifact / source / SHA-256", ratio=1, overflow="fold")
    for scan in scans:
        artifact_cell = Text.assemble(
            (scan.name, ""),
            ("\n", ""),
            (f"{scan.origin}  sha256 {scan.sha256[:12]}...", "dim"),
        )
        table.add_row(
            Text(scan.scan_id),
            Text(to_iso(scan.created_at).replace("T", " ").replace("Z", "")),
            verdict_label(scan.verdict, scan.complete),
            artifact_cell,
        )
    console.print(table)
    console.print(Text("* verdict reported for an incomplete scan", style="dim"))
