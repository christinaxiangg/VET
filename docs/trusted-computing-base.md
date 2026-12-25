# Trusted computing base

`vet` only gives a verdict as trustworthy as the components that produce it.
This document lists what `vet` trusts, why, how that trust is checked, and
what is deliberately *not* trusted. A PASS from `vet` means "no known
problems were found by these checks"; it never means the software is safe.

## Summary

| Component | Why it is trusted | How it is verified | If it fails |
| --- | --- | --- | --- |
| Windows user account and access control | `vet` runs as the current non-admin user; Windows enforces file and process permissions | OS; quarantine root ACL hardened with `icacls` (inheritance removed, current user only); `vet` never elevates | Quarantine setup fails with an error; no silent fallback |
| Windows Authenticode and certificate stores | Verifies signed tools and scanned artifacts | Windows PowerShell `Get-AuthenticodeSignature`; local Windows certificate stores, Microsoft Root Program (for Defender: Windows Production PCA 2023) | Tool verification fails closed (`inspection_failed` / `signature_invalid`); artifact signature check is INCOMPLETE or REJECT |
| Windows Update / Defender servicing | Delivers the Defender platform and security intelligence | Platform version checked against the pin; signature version recorded per scan when the Defender plugin lands | Updated binary no longer matches the pin and becomes untrusted until re-verified |
| HTTPS and TLS | Protects download integrity and confidentiality in transit | `httpx` with certificate verification on, using Python `ssl` and the CA bundle shipped with `certifi` (override with standard `SSL_CERT_FILE` / `SSL_CERT_DIR`) | Download fails; no plaintext fallback |
| Hashing | Identifies artifacts and pins tools by content | Python `hashlib` (OpenSSL-backed SHA-256, SHA-1, MD5); `hmac.compare_digest` for pin and checksum comparison | n/a; an unreadable file is INCOMPLETE |
| ZIP/tar archive parsing | Unpacks archives so each member can be scanned as its own artifact | Python stdlib `zipfile`/`tarfile` plus `vet`'s streaming safe extractor: path validation, traversal/absolute/drive/backslash/NUL rejection, symlink/hardlink/special-member rejection, encrypted-archive rejection, duplicate-name rejection, declared and streamed size/compression-ratio limits, depth limit, exclusive file creation | Unsafe or oversized archive: HIGH complete REJECT; unsupported/encrypted/corrupt: LOW INCOMPLETE (REVIEW); partial extraction is removed |
| SQLite state | Stores scans, findings, approvals, caches, tool verification history | Python stdlib `sqlite3`; local files under `.vet/`; schema v2 with idempotent v1 migration | Storage errors are reported as operational errors |
| `vet` core logic | Decides verdicts, enforces trust gating and writes reports | Code review and automated tests (`pytest`, `ruff`) | A plugin error or empty result is INCOMPLETE, never PASS |
| Pinned external tools | Microsoft Defender `MpCmdRun.exe` is the first pinned scanner; future scanners use the same lockfile | `tools.lock`: path, version, SHA-256, verification method (`authenticode`, `gpg`, `minisign`, `cosign` or explicit weak `sha256-pin`), expected signer/publisher or signing identity, 7-item checklist, evidence and human approval; see [the Defender record](tool-verification/microsoft-defender.md) and [the re-pin runbook](tool-repin-runbook.md) | Unpinned, mismatched, unapproved or unverifiable tools cannot contribute to a PASS |
| External scanner worker | Isolates external scanner execution from the pipeline process | Child process with JSON protocol, allowlisted environment (no `VET_*`, API keys or database path), temporary working directory, timeout, bounded output, Windows Job Object / POSIX process-group tree termination | Timeout, crash, malformed/empty output or untrusted tool becomes an INCOMPLETE finding |
| Python runtime and libraries | Runs all of the above | Project `.venv`: CPython 3.12.10, Typer 0.29.5, Rich 15.0.0, PyYAML, httpx 0.29.0 (development only: pytest 9.2.0, Ruff 0.17.8) | n/a |

## Trust boundaries

- **Artifact bytes are untrusted input.** `vet` reads, hashes and inspects
  magic bytes and signature metadata only. It never executes an artifact and
  never installs software. Archives are expanded only by the safe extractor
  into a fresh read-only subtree of `quarantine/.extracted/`; each extracted
  member is scanned recursively as an `archive_member` child artifact with a
  depth limit. Downloads are stored under `quarantine/` with the read-only
  attribute set and a user-only ACL.
- **Provenance expectations are human input, not proof.** Expected checksum,
  publisher, release page, detached signature file and signing identity come
  from CLI flags or a YAML manifest and are recorded with their source in the
  report. A release page is displayed as evidence only and is never fetched or
  treated as proof. A matching checksum or a valid signature shows consistency
  or who signed the bytes; it does not show the software is harmless. Missing
  checksum or signature expectations leave the artifact check INCOMPLETE
  (REVIEW). A mismatched checksum, wrong signer identity or invalid/tampered
  signature is REJECT.
- **Artifact Authenticode uses the same Windows platform mechanism as tool
  verification.** `Get-AuthenticodeSignature` supplies status, signer subject
  and thumbprint, issuer, chain-trust result, timestamp presence, publisher
  and signature type. Mapping uses the status enum rather than localized text.
  An inspector failure or unsupported file is INCOMPLETE. A validator only
  checks what Windows reports; it does not revoke certificates or inspect the
  signed software's behaviour.
- **Detached signature verification trusts the local verifier executable.**
  `vet` invokes `gpg`, `minisign` or `cosign` as a subprocess with explicit
  arguments, a timeout and no keyserver lookup, against an expected identity
  supplied by the user or lockfile (cosign also requires an OIDC issuer). It
  does not upload the artifact. The verifier executable is resolved from
  `PATH` (or an injected verifier in tests) and is not yet pinned in
  `tools.lock` or routed through the external scanner worker; this is a
  residual risk recorded below.
- **Local scans close the in-place TOCTOU gap.** For a local file scanned in
  place, the pipeline re-hashes the file immediately before running plugins,
  re-hashes after every external plugin and again after the plugin loop. If
  the digest changes, all findings are discarded and the report contains only
  an INCOMPLETE integrity finding (REVIEW). `--snapshot` instead copies the
  verified bytes into quarantine (checking size and SHA-256 while streaming)
  and scans that immutable copy. Quarantined downloads and archive members
  are never re-hashed. A caller-supplied artifact with no local source path
  cannot be re-hashed and is trusted as already snapshotted.
- **Names, URLs, headers and scanner text are untrusted data.** The HTML
  report escapes every dynamic value; the terminal renderer wraps dynamic
  values in `rich.text.Text` so they are never parsed as markup. Redirect
  locations are re-validated as HTTPS on every hop.
- **VirusTotal is a source of evidence, not a trust anchor.** Its response is
  parsed defensively and mapped to severities. Missing keys, rate limits,
  network errors, server errors and "no record" are INCOMPLETE and force
  REVIEW. Only the SHA-256 hash is sent; file bytes are never uploaded.
- **Plugins are split into trust classes.** Built-in plugins (`dummy`,
  `virustotal`, `artifact`, `archive`) are first-party code and part of vet's
  trusted computing base; they run in-process with `execution="builtin"` and
  return `list[Finding]` without a database handle or verdict control.
  External scanner adapters subclass `ExternalScannerPlugin` with
  `execution="external"`; their `run` method is never called in-process and
  the pipeline runs them through the worker only after checking any declared
  tool against `tools.lock`. Third-party in-process plugin loading is disabled
  in code (`load_third_party_plugin` always raises). An adapter exception,
  empty result or failed worker response becomes INCOMPLETE.
- **`tools.lock` is trusted configuration.** It is part of the repository and
  changes are reviewed like code. Every pin must carry a complete checklist,
  evidence and an approval; the verifier re-checks the live binary against the
  pin on every use, dispatching on an explicit `verification_method` and
  failing closed on unknown methods. `sha256-pin` is deliberately weak and its
  verification output says so.
- **Popularity is never evidence.** Widely used, open-source or "recommended"
  tools get no trust credit. Only verifiable evidence counts, and trust is
  explicit, auditable and revocable by editing or removing a pin.

## What is not in the trusted computing base

- **VirusTotal verdicts by themselves.** A clean VirusTotal result is an
  informational finding; it cannot make an incomplete scan pass.
- **File names, extensions, icons or version strings inside the scanned
  file.** Extensions are compared against magic bytes; a mismatch is flagged.
- **Artifact signatures and supplied expectations as proof of safety.**
  Authenticode, GPG/minisign/cosign and checksum checks are evidence that the
  bytes match what was signed or expected. They do not prove that the software
  is harmless, and a human-supplied expectation (including a release page URL)
  can simply be wrong. A valid signature is never treated as proof of safety.
- **Plugin code as a security sandbox.** Built-in plugins are in-process
  Python and trusted because they are first-party, reviewed code. The plugin
  API withholds database access and verdict control, and third-party
  in-process plugin loading is disabled entirely. External scanner execution
  is process-isolated, same user, not OS-sandboxed; OS-level sandboxing
  (AppContainer, restricted token or dedicated low-privilege account) is not
  implemented yet.
- **Detached-signature verifier binaries on `PATH`.** `gpg`, `minisign` and
  `cosign` are invoked as local subprocesses but are not yet pinned in
  `tools.lock` or routed through the worker, and the local keyring/trust store
  they use is part of the current user's environment. A compromised local
  verifier or keyring can produce a false `valid` result. This is planned
  hardening, not a claim of an isolated trust boundary.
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
  `tools.lock` or `config/default.yaml`, or replace `gpg`/`minisign`/`cosign`
  on `PATH`. Protecting against a local same-user attacker is outside the
  current threat model; use a separate account, disk encryption and OS
  hardening for that.
- `vet` is a user-mode tool: it never requests administrator rights and does
  not disable Defender's real-time protection or change Defender settings.

## Known gaps and future hardening

- **External scanners are process-isolated, same user, not OS-sandboxed.**
  The worker runs as the current non-admin user with a temporary working
  directory, allowlisted environment, timeout, bounded output and process-tree
  termination (Windows Job Object with `taskkill /F /T /PID` fallback; POSIX
  process group kill). It receives no database path and no API keys, and a
  compromised scanner could still read/write files accessible to that user.
  AppContainer, a restricted token or a dedicated low-privilege account is
  future work and remains an explicit residual risk.
- **Detached signature verifiers are not pinned.** Pin `gpg`, `minisign` and
  `cosign` (and route their invocation through the worker boundary) before
  treating detached signature results as a hardened boundary.
- **Hash-pin Python dependencies** and record the interpreter build; consider
  running `vet` from a signed, reproducible package.
- **Archive limits are per archive and per member.** Entry count, per-entry
  and total uncompressed size, compression ratio and nesting depth are
  enforced, and unsafe archives are removed on failure; there is not yet a
  global wall-clock budget for scanning a highly nested archive in a single
  command.
- **Approvals and `tools.lock` entries are human-readable records**, not
  cryptographically signed attestations; protect the repository and review
  changes. Re-pinning follows [the re-pin runbook](tool-repin-runbook.md).
- **Tool and artifact Authenticode verification uses Windows PowerShell**, so
  on non-Windows platforms pinned Authenticode tools fail closed as
  `inspection_failed` and artifact Authenticode checks are INCOMPLETE.
- **Only ZIP and tar archives** (tar, tar.gz, tar.bz2, tar.xz) are unpacked.
  7z, RAR, encrypted ZIP, corrupt archives and other formats are INCOMPLETE
  (REVIEW), never PASS.
- **The SQLite audit trail can be edited by the local user**; it is a
  convenience record, not tamper-evident storage.

## Reviewing changes to the trusted computing base

Changes to the trust verifier, `tools.lock` handling, risk engine, scan
pipeline, archive extraction, provenance expectations, download policy,
quarantine or reporting should be reviewed with extra care:

1. Run `pytest` and `ruff check .`.
2. Run `vet tools verify` and confirm every pinned tool is still trusted.
3. Update the relevant verification record and `tools.lock` evidence when a
   tool version changes, following [the re-pin runbook](tool-repin-runbook.md).
4. Keep this document in sync with what the code actually trusts.
