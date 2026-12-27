"""Package provenance checks: registry integrity and static install-script review.

This plugin is part of vet's built-in trusted computing base.  It never runs
package code, package managers or build hooks.  It only inspects the typed
``PackageSubject`` recorded by ``vet package``:

  * registry integrity (PyPI SHA-256 or npm SRI) must match the downloaded
    archive; a mismatch is a HIGH finding (REJECT);
  * a missing registry digest is INCOMPLETE, never clean;
  * install/build scripts are reported as static evidence and suspicious
    network/shell/obfuscation commands map to a MEDIUM finding (REVIEW).

Artifacts without a package subject get a complete neutral "not applicable"
finding so the check is explicit in the report.
"""

from __future__ import annotations

import re

from vet.core.models import Artifact, CheckStatus, Finding, PackageSubject, Severity
from vet.scanners.base import PluginCache, PluginMetadata, ScannerPlugin

_SUSPICIOUS_SCRIPT = re.compile(
    r"(?i)(?:"
    r"\bcurl\b|\bwget\b|\bpowershell\b|\bpwsh\b|invoke-webrequest|invoke-expression|"
    r"\birm\b|\biex\b|\bbase64\b|\bcertutil\b|\bmshta\b|\bregsvr32\b|"
    r"\beval\s*\(|\bexec\s*\(|\bchild_process\b|\bhttps?://|"
    r"os\.system|subprocess\.(?:run|call|popen|check_output)|"
    r"\bsocket\b|\bnc\s+-|\bnetcat\b|\bchmod\s+\+x\b"
    r")"
)


def _not_applicable() -> list[Finding]:
    return [
        Finding(
            check="package_provenance",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title="Package provenance not applicable",
            evidence=(
                "The artifact is not a package fetched by 'vet package', so there is no "
                "registry integrity or package install-script evidence to inspect."
            ),
            details={"applicable": False},
        )
    ]


def _integrity_finding(subject: PackageSubject) -> Finding:
    details = {
        "registry": subject.registry,
        "name": subject.name,
        "version": subject.version,
        "integrity": subject.integrity,
        "expected_sha256": subject.expected_sha256,
        "integrity_verified": subject.integrity_verified,
        "integrity_detail": subject.integrity_detail,
    }
    if not subject.integrity and not subject.expected_sha256:
        return Finding(
            check="package_provenance",
            severity=Severity.LOW,
            status=CheckStatus.INCOMPLETE,
            title="Registry did not provide an integrity digest for this package",
            evidence=(
                "No PyPI SHA-256 or npm SRI integrity value was available for the selected "
                "package archive. Its bytes could not be tied to the registry metadata."
            ),
            details=details,
        )
    if subject.integrity_verified:
        return Finding(
            check="package_provenance",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title="Registry integrity verified for the downloaded package archive",
            evidence=subject.integrity_detail
            or "The downloaded archive matches the registry-provided digest.",
            details=details,
        )
    return Finding(
        check="package_provenance",
        severity=Severity.HIGH,
        status=CheckStatus.COMPLETE,
        title="Registry integrity mismatch for the downloaded package archive",
        evidence=subject.integrity_detail
        or "The downloaded archive does not match the registry-provided digest.",
        details=details,
    )


def _install_script_findings(subject: PackageSubject) -> list[Finding]:
    scripts = dict(subject.install_scripts)
    if not scripts:
        return [
            Finding(
                check="package_provenance",
                severity=Severity.INFO,
                status=CheckStatus.COMPLETE,
                title="No install or build scripts declared in package metadata",
                evidence=(
                    "The registry metadata and inspected archive metadata declared no "
                    "npm lifecycle scripts or Python build hooks. Nothing was executed."
                ),
                details={"install_scripts": {}, "suspicious": False},
            )
        ]

    suspicious: list[str] = []
    for name, command in sorted(scripts.items()):
        if _SUSPICIOUS_SCRIPT.search(command):
            suspicious.append(name)
    if suspicious:
        lines = [f"{name}: {scripts[name]}" for name in suspicious]
        return [
            Finding(
                check="package_provenance",
                severity=Severity.MEDIUM,
                status=CheckStatus.COMPLETE,
                title="Package install scripts contain network, shell or obfuscated commands",
                evidence=(
                    "Static inspection flagged install/build script(s) "
                    f"{', '.join(suspicious)}. These scripts are recorded as evidence only "
                    "and were NOT executed: " + " | ".join(lines)
                ),
                details={
                    "install_scripts": scripts,
                    "suspicious": True,
                    "suspicious_scripts": suspicious,
                },
            )
        ]
    lines = [f"{name}: {command}" for name, command in sorted(scripts.items())]
    return [
        Finding(
            check="package_provenance",
            severity=Severity.INFO,
            status=CheckStatus.COMPLETE,
            title="Package declares install or build scripts (static evidence only)",
            evidence="Recorded without execution: " + " | ".join(lines),
            details={"install_scripts": scripts, "suspicious": False},
        )
    ]


class PackageProvenancePlugin(ScannerPlugin):
    metadata = PluginMetadata(
        name="package_provenance",
        version="1.0.0",
        description=(
            "Registry integrity (PyPI SHA-256 / npm SRI) and static install-script "
            "inspection for packages fetched by 'vet package'"
        ),
        kind="provenance",
        default_enabled=False,
        execution="builtin",
        applicability="package",
    )

    def __init__(self, cache: PluginCache | None = None) -> None:
        super().__init__(cache)

    def run(self, artifact: Artifact) -> list[Finding]:
        subject = artifact.package
        if subject is None:
            return _not_applicable()
        findings = [_integrity_finding(subject)]
        findings.extend(_install_script_findings(subject))
        return findings
