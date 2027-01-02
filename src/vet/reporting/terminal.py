"""Rich terminal rendering of vet reports and objects.

All dynamic values are wrapped in rich.text.Text so that untrusted strings
(file names, scanner output, URLs) are never interpreted as Rich markup.
"""

from __future__ import annotations

from collections.abc import Iterator

from rich.console import Console
from rich.table import Table
from rich.text import Text

from vet.core.models import (
    Approval,
    CheckStatus,
    PluginRun,
    Report,
    Severity,
    SignatureInfo,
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

    # --- package / repository subject -------------------------------------
    package = artifact.package
    if package is not None:
        package_grid = Table.grid(padding=(0, 2))
        package_grid.add_column(style="dim", no_wrap=True)
        package_grid.add_column(overflow="fold")
        package_grid.add_row("Registry", Text(package.registry or "unknown"))
        package_grid.add_row("Package", Text(package.name or "unknown"))
        package_grid.add_row("Version", Text(package.version or "unknown"))
        if package.requested_name and package.requested_name != package.name:
            package_grid.add_row("Requested name", Text(package.requested_name))
        package_grid.add_row("Artifact SHA-256", Text(artifact.sha256))
        integrity_state = "verified" if package.integrity_verified else "NOT VERIFIED"
        package_grid.add_row("Registry integrity", Text(integrity_state))
        if package.integrity_detail:
            package_grid.add_row("Integrity detail", Text(package.integrity_detail))
        if package.integrity:
            package_grid.add_row("Registry digest", Text(package.integrity))
        if package.expected_sha256:
            package_grid.add_row("Expected SHA-256", Text(package.expected_sha256))
        if package.install_scripts:
            scripts = "\n".join(
                f"{name}: {value}" for name, value in sorted(package.install_scripts.items())
            )
            package_grid.add_row(
                "Install/build scripts (static, never run)", Text(scripts)
            )
        if package.maintainers:
            package_grid.add_row("Maintainers", Text(", ".join(package.maintainers)))
        if package.published_at:
            package_grid.add_row("Published at", Text(package.published_at))
        if package.repository_url:
            package_grid.add_row("Repository", Text(package.repository_url))
        if package.license:
            package_grid.add_row("License", Text(package.license))
        if package.source_url:
            package_grid.add_row("Metadata URL", Text(package.source_url))
        if package.download_url:
            package_grid.add_row("Download URL", Text(package.download_url))
        console.print()
        console.print(Text("Package provenance", style="bold"))
        console.print(package_grid)

    repository = artifact.repository
    if repository is not None:
        repo_grid = Table.grid(padding=(0, 2))
        repo_grid.add_column(style="dim", no_wrap=True)
        repo_grid.add_column(overflow="fold")
        repo_grid.add_row("Host", Text(repository.host or "unknown"))
        repo_grid.add_row("Repository", Text(repository.full_name))
        repo_grid.add_row("URL", Text(repository.url))
        repo_grid.add_row(
            "Commit SHA", Text(repository.commit_sha or "NOT RESOLVED")
        )
        repo_grid.add_row("Artifact SHA-256", Text(artifact.sha256))
        if repository.requested_ref:
            repo_grid.add_row("Requested ref", Text(repository.requested_ref))
        if repository.default_branch:
            repo_grid.add_row("Default branch", Text(repository.default_branch))
        if repository.created_at:
            repo_grid.add_row("Created at", Text(repository.created_at))
        if repository.pushed_at:
            repo_grid.add_row("Last push", Text(repository.pushed_at))
        archived_text = (
            "unknown" if repository.archived is None else ("yes" if repository.archived else "no")
        )
        repo_grid.add_row("Archived", Text(archived_text))
        if repository.license:
            repo_grid.add_row("License", Text(repository.license))
        repo_grid.add_row(
            "Maintainers",
            Text(", ".join(repository.maintainers) if repository.maintainers else "none reported"),
        )
        repo_grid.add_row(
            "Metadata complete", Text("yes" if repository.metadata_complete else "no")
        )
        if repository.missing_metadata:
            repo_grid.add_row(
                "Missing metadata", Text(", ".join(repository.missing_metadata))
            )
        console.print()
        console.print(Text("Repository provenance", style="bold"))
        console.print(repo_grid)

    # --- supplied expectations --------------------------------------------
    expectation = artifact.expectation
    if not expectation.is_empty:
        expectation_grid = Table.grid(padding=(0, 2))
        expectation_grid.add_column(style="dim", no_wrap=True)
        expectation_grid.add_column(overflow="fold")
        if expectation.expectation_source:
            expectation_grid.add_row("Source", Text(expectation.expectation_source))
        if expectation.manifest_source:
            expectation_grid.add_row("Manifest", Text(expectation.manifest_source))
        if expectation.expected_sha256:
            expectation_grid.add_row("Expected SHA-256", Text(expectation.expected_sha256))
        if expectation.expected_publisher:
            expectation_grid.add_row("Expected publisher", Text(expectation.expected_publisher))
        if expectation.release_page:
            expectation_grid.add_row(
                "Release page",
                Text(
                    f"{expectation.release_page}  (supplied as evidence only, not proof)"
                ),
            )
        if expectation.signature_type:
            expectation_grid.add_row("Signature type", Text(expectation.signature_type))
        if expectation.signing_identity:
            expectation_grid.add_row("Signing identity", Text(expectation.signing_identity))
        if expectation.signing_issuer:
            expectation_grid.add_row("Signing issuer", Text(expectation.signing_issuer))
        if expectation.signature_path:
            expectation_grid.add_row("Signature file", Text(expectation.signature_path))
        console.print()
        console.print(Text("Supplied expectations (human input, not proof)", style="bold"))
        console.print(expectation_grid)

    # --- signature summary ------------------------------------------------
    if artifact.signature is not None:
        console.print()
        console.print(Text("Signature", style="bold"))
        console.print(Text(_signature_summary(artifact.signature)))

    # --- verdict ----------------------------------------------------------
    console.print()
    console.print(Text("Verdict", style="bold"))
    console.print(Text.assemble(("  ", ""), verdict_label(report.verdict, report.complete)))
    for reason in report.reasons:
        console.print(Text(f"  - {reason}"))

    # --- risk policy, coverage and hash decisions --------------------------
    coverage = report.coverage
    if coverage is not None:
        console.print()
        console.print(Text("Risk policy and coverage", style="bold"))
        console.print(Text(f"  Policy version: {report.policy_version}"))
        console.print(Text(f"  Score: {report.score} (see breakdown below)"))
        console.print(Text(f"  Coverage: {coverage.status.value} (profile {coverage.profile})"))
        console.print(Text(f"  Required checks: {', '.join(coverage.required_plugins) or 'none'}"))
        if coverage.missing_plugins:
            console.print(
                Text(
                    f"  Missing required checks: {', '.join(coverage.missing_plugins)} "
                    "(verdict capped at REVIEW; approval not allowed)",
                    style="bold yellow",
                )
            )
        console.print(Text(f"  {coverage.reason}", style="dim"))
    if report.score_breakdown is not None and report.score_breakdown.contributions:
        breakdown_table = Table(box=None, pad_edge=False, expand=True)
        breakdown_table.add_column("Check", no_wrap=True, style="bold")
        breakdown_table.add_column("Severity", no_wrap=True)
        breakdown_table.add_column("Weight", justify="right", no_wrap=True)
        breakdown_table.add_column("Rule", no_wrap=True)
        breakdown_table.add_column("Fingerprint", no_wrap=True)
        breakdown_table.add_column("Note", ratio=1, overflow="fold")
        for item in report.score_breakdown.contributions:
            breakdown_table.add_row(
                Text(item.check),
                Text(item.severity.value, style=SEVERITY_STYLES.get(item.severity, "")),
                Text(str(item.weight)),
                Text(item.rule_id or "-"),
                Text(item.fingerprint),
                Text(item.reason),
            )
        console.print(breakdown_table)
    allow_block = report.allow_block
    if allow_block is not None and (
        allow_block.blocklist_hit is not None or allow_block.suppressions
    ):
        console.print(Text("Hash list decisions", style="bold"))
        if allow_block.blocklist_hit is not None:
            hit = allow_block.blocklist_hit
            console.print(
                Text(
                    f"  BLOCKLIST hit {hit.sha256}: {hit.note}",
                    style="bold red",
                )
            )
        for suppression in allow_block.suppressions:
            console.print(
                Text(
                    f"  SUPPRESSED {suppression.check} [{suppression.fingerprint}]: "
                    f"{suppression.finding_title} (allowlist note: {suppression.note})"
                )
            )

    # --- findings ---------------------------------------------------------
    console.print()
    console.print(Text("Findings", style="bold"))
    findings_table = Table(show_lines=True, expand=True, box=None, pad_edge=False)
    findings_table.add_column("Check", no_wrap=True, style="bold")
    findings_table.add_column("Severity", no_wrap=True)
    findings_table.add_column("Status", no_wrap=True)
    findings_table.add_column("Rule / fingerprint", no_wrap=True)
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
        rule_text = (
            f"{finding.rule_id} / {finding.fingerprint}"
            if finding.rule_id
            else finding.fingerprint
        )
        findings_table.add_row(
            Text(finding.check),
            Text(finding.severity.value, style=severity_style),
            status_text,
            Text(rule_text, style="dim"),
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

    # --- archive children -------------------------------------------------
    flattened_children = list(_flatten_children(report))
    if flattened_children:
        console.print()
        console.print(Text("Archive members", style="bold"))
        child_table = Table(box=None, pad_edge=False, expand=True)
        child_table.add_column("Depth", no_wrap=True, justify="right", style="dim")
        child_table.add_column("Verdict", no_wrap=True)
        child_table.add_column("Member", ratio=1, overflow="fold")
        child_table.add_column("SHA-256", no_wrap=True)
        child_table.add_column("Findings", no_wrap=True, justify="right")
        for depth, child in flattened_children:
            child_artifact = child.artifact
            member = Text(
                f"{child_artifact.container_path or child_artifact.name}"
                f"  ({child_artifact.name})"
            )
            child_table.add_row(
                Text(str(depth)),
                verdict_label(child.verdict, child.complete),
                member,
                Text(child_artifact.sha256[:16]),
                Text(str(len(child.findings))),
            )
        console.print(child_table)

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
    return "  |  ".join(parts)


def _flatten_children(report: Report, depth: int = 1) -> Iterator[tuple[int, Report]]:
    """Yield ``(depth, child)`` for every nested archive member report."""
    for child in report.children:
        yield depth, child
        yield from _flatten_children(child, depth + 1)


def _tool_summary(run: PluginRun) -> str:
    if not run.tool:
        summary = "not required" if run.tool_verified is None else f"verified={run.tool_verified}"
    else:
        state = "verified" if run.tool_verified else "NOT VERIFIED"
        version = run.tool_version or "version unknown"
        summary = f"{run.tool} {version} ({state})"
        if run.signature_db_version:
            summary += f", signature db {run.signature_db_version}"
    if run.sandbox_mode:
        summary += f", sandbox {run.sandbox_mode}"
    if run.exit_code is not None:
        summary += f", exit {run.exit_code}"
    if run.worker_version:
        summary += f", worker {run.worker_version}"
    if run.timed_out:
        summary += ", TIMED OUT"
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
