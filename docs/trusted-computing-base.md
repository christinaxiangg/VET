# Trusted computing base

`vet` only gives a verdict as trustworthy as the components that produce it.
This document lists what `vet` trusts, why, how that trust is checked, and
what is deliberately *not* trusted. A PASS from `vet` means "no known
problems were found by these checks"; it never means the software is safe.

## Summary

| Component | Why it is trusted | How it is verified | If it fails |
| --- | --- | --- | --- |
| Windows user account and access control | `vet` runs as the current non-admin user; Windows enforces file and process permissions | OS; quarantine root ACL hardened with `icacls` (inheritance removed, current user only); `vet` never elevates | Quarantine setup fails with an error; no silent fallback |
| Windows Authenticode and certificate stores | Verifies signed tools and certificate chains | Windows PowerShell `Get-AuthenticodeSignature`; local Windows certificate stores, Microsoft Root Program (for Defender: Windows Production PCA 2023) | Tool verification fails closed (`inspection_failed` / `signature_invalid`) |
| Windows Update / Defender servicing | Delivers the Defender platform and security intelligence | Platform version checked against the pin; signature version recorded per scan when the Defender plugin lands | Updated binary no longer matches the pin and becomes untrusted until re-verified |
| HTTPS and TLS | Protects download integrity and confidentiality in transit | `httpx` with certificate verification on, using Python `ssl` and the CA bundle shipped with `certifi` (override with standard `SSL_CERT_FILE` / `SSL_CERT_DIR`) | Download fails; no plaintext fallback |
| Hashing | Identifies artifacts and pins tools by content | Python `hashlib` (OpenSSL-backed SHA-256, SHA-1, MD5); `hmac.compare_digest` for pin comparison | n/a |
| SQLite state | Stores scans, findings, approvals, caches, tool verification history | Python stdlib `sqlite3`; local files under `.vet/` | Storage errors are reported as operational errors |
| `vet` core logic | Decides verdicts, enforces trust gating and writes reports | Code review and automated tests (`pytest`, `ruff`) | A plugin error or empty result is INCOMPLETE, never PASS |
| Pinned external tools | Microsoft Defender `MpCmdRun.exe` is the first pinned scanner | `tools.lock`: path, version, SHA-256, Authenticode signer subject and thumbprint, publisher, 7-item checklist, human approval; see [the Defender record](tool-verification/microsoft-defender.md) | Unpinned, mismatched, unapproved or unverifiable tools cannot contribute to a PASS |
| Python runtime and libraries | Runs all of the above | Project `.venv`: CPython 3.12.10, Typer 0.29.5, Rich 15.0.0, PyYAML, httpx 0.29.0 (development only: pytest 9.2.0, Ruff 0.17.8) | n/a |

## Trust boundaries

- **Artifact bytes are untrusted input.** `vet` reads, hashes and inspects
  magic bytes only. It never executes an artifact and never unpacks archives
  yet. Downloads are stored under `quarantine/` with the read-only attribute
  set and a user-only ACL.
- **Names, URLs, headers and scanner text are untrusted data.** The HTML
  report escapes every dynamic value; the terminal renderer wraps dynamic
  values in `rich.text.Text` so they are never parsed as markup. Redirect
  locations are re-validated as HTTPS on every hop.
- **VirusTotal is a source of evidence, not a trust anchor.** Its response is
  parsed defensively and mapped to severities. Missing keys, rate limits,
  network errors, server errors and "no record" are INCOMPLETE and force
  REVIEW. Only the SHA-256 hash is sent; file bytes are never uploaded.
- **Plugins do not decide verdicts and do not write to the database.** A
  plugin implements `run(artifact) -> list[Finding]`, receives an immutable
  `Artifact` and a namespaced, expiring `PluginCache`, and returns findings.
  The pipeline evaluates findings with the risk engine and writes the report.
  A plugin that raises or returns no findings is treated as INCOMPLETE.
- **`tools.lock` is trusted configuration.** It is part of the repository and
  changes are reviewed like code. Every pin must carry a complete checklist,
  evidence and an approval; the verifier re-checks the live binary against the
  pin on every use.
- **Popularity is never evidence.** Widely used, open-source or "recommended"
  tools get no trust credit. Only verifiable evidence counts, and trust is
  explicit, auditable and revocable by editing or removing a pin.

## What is not in the trusted computing base

- **VirusTotal verdicts by themselves.** A clean VirusTotal result is an
  informational finding; it cannot make an incomplete scan pass.
- **File names, extensions, icons or version strings inside the scanned
  file.** Extensions are compared against magic bytes; a mismatch is flagged.
- **Digital signatures of the scanned artifact.** Authenticode inspection is
  currently implemented for pinned tools only. Artifact signature checks are
  Phase 2 work, and a valid signature is never treated as proof of safety.
- **Plugin code as a security sandbox.** Plugins are in-process Python and
  only first-party plugins are registered. The plugin API withholds database
  access and verdict control, but Python in-process isolation is not an OS
  security boundary. Loading third-party plugins is not supported, and
  OS-level sandboxing of plugins is future work.
- **Server-side request forgery protection for downloads.** `vet download`
  validates that a URL is HTTPS, has a host and carries no embedded
  credentials, and re-validates every redirect target. It does not block
  loopback, private, link-local or cloud-metadata addresses: the URL is chosen
  by the same local user who runs the command, so there is no cross-privilege
  boundary to protect. This is a deliberate limitation, not an oversight; do
  not expose `vet download` as a service that fetches untrusted URLs on behalf
  of other users.

## Assumptions and threat model

`vet` assumes:

- The Windows installation, the current user account, the Defender service
  and the OS certificate stores are not compromised.
- The machine clock is approximately correct; timestamps and cache expiry rely
  on it.
- The Python environment in `.venv` and the installed dependencies are
  trustworthy. Dependencies are currently version-ranged in `pyproject.toml`,
  not hash-pinned; this is a known supply-chain gap.
- An attacker with the same user's rights can modify `.venv`, `.vet/vet.db`,
  `tools.lock` or `config/default.yaml`. Protecting against a local same-user
  attacker is outside the current threat model; use a separate account, disk
  encryption and OS hardening for that.
- `vet` is a user-mode tool: it never requests administrator rights and does
  not disable Defender's real-time protection or change Defender settings.

## Known gaps and future hardening

- Hash-pin Python dependencies and record the interpreter build; consider
  running `vet` from a signed, reproducible package.
- Sandbox or subprocess-isolate external scanners so a compromised scanner
  cannot read or write files beyond what it needs. Today `MpCmdRun.exe` runs
  as the current user with the current user's access.
- Apply Authenticode inspection to scanned artifacts (Phase 2), alongside
  checksum and GPG/minisign/cosign verification.
- Approvals and `tools.lock` entries are human-readable records, not
  cryptographically signed attestations; protect the repository and review
  changes.
- Tool verification uses Windows PowerShell and Authenticode, so on non-Windows
  platforms pinned tools fail closed as `inspection_failed`.
- The SQLite audit trail can be edited by the local user; it is a convenience
  record, not tamper-evident storage.

## Reviewing changes to the trusted computing base

Changes to the trust verifier, `tools.lock` handling, risk engine, scan
pipeline, download policy, quarantine or reporting should be reviewed with
extra care:

1. Run `pytest` and `ruff check .`.
2. Run `vet tools verify` and confirm every pinned tool is still trusted.
3. Update the relevant verification record and `tools.lock` evidence when a
   tool version changes.
4. Keep this document in sync with what the code actually trusts.
