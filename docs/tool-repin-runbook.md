# Re-pinning a tool in `tools.lock`

`tools.lock` is trusted configuration: it records which external scanners `vet`
may rely on, what their bytes and signer must look like, and who reviewed and
approved them. A pin is valid only while every check in `vet tools verify`
passes against the live file. When a scanner updates itself, a pin stops
matching and the tool becomes untrusted (pending) until a human re-verifies it
and edits the lockfile. That is intentional.

This runbook is the procedure for that human step. It applies to any pinned
tool (Defender, ClamAV, YARA, a future package/repository helper, ...) and to
the generalized verification methods. It does **not** authorize weakening a
pin to make a warning disappear.

## Safety rules

- Never edit `sha256`, `pinned_version`, signer fields or `approved_at` to
  match an unknown binary. First confirm the update came from the official
  channel and review the new release.
- Never disable a check. If signature verification cannot be completed, remove
  the pin or leave the tool untrusted; do not switch to `sha256-pin` just to
  skip a failing signature check.
- `sha256-pin` is an explicit, weaker fallback for tools that have no
  publisher signature. It proves only that the bytes match; it is labelled
  `WEAK content-hash-only pin` in the verification output and still requires
  the seven-item checklist, written evidence and a human approval date.
- Never auto-fetch signing keys from a keyserver or trust a key embedded in a
  download. For detached signatures the expected identity (fingerprint, public
  key or certificate identity plus OIDC issuer) is supplied by the reviewer.
- One approval is tied to one exact binary. A new version, new file path or
  changed signature is a new pin that needs a new approval.
- Keep secrets out of `tools.lock`; it is committed to the repository.

## What `tools.lock` accepts

The lockfile version stays `1`. Entries written before the generalized methods
existed remain readable: an entry without `verification_method` behaves as
`authenticode` with its `signer_subject`, `signer_thumbprint` and `publisher`
fields required.

Every `[[tool]]` needs: `name`, `kind`, `pinned_version`, `sha256` (64 hex
characters), `path`, non-empty `evidence`, an approval (`approved_at` as an
ISO-8601 timestamp, and normally `approved_by`) and a complete
`[tool.checklist]` with all seven answers: `official_source`, `maintainers`,
`active_maintenance`, `security_policy`, `known_vulnerabilities`,
`permissions_required`, `network_behaviour`.

`signature_type` defaults per verification method and may not be blank when
written explicitly:

| `verification_method` | Default `signature_type` | Required signer/signature fields | Checks run |
| --- | --- | --- | --- |
| `authenticode` (or omitted) | `Authenticode` | `publisher`, `signer_subject`, `signer_thumbprint` | `file`, `sha256`, `inspection`, `signature`, `version`, `signer`, `publisher`, `checklist`, `approval` |
| `gpg` | `GPG` | `signing_identity` (full fingerprint) and `detached_signature` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `minisign` | `minisign` | `signing_identity` (base64 public key) and `detached_signature` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `cosign` | `cosign` | `signing_identity`, `signing_issuer` and `detached_signature` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `sha256-pin` (weak) | `sha256-pin` | none (signer fields are not required) | `file`, `sha256`, `method`, `checklist`, `approval` |

Field notes:

- `path` and `detached_signature` may be absolute or relative. A relative
  `detached_signature` is resolved against the directory containing
  `tools.lock`. Environment variables (`%ProgramData%`, `$HOME`) and `~` are
  expanded.
- `signing_identity` is compared for `gpg` against the `VALIDSIG` fingerprint
  from `gpg --status-fd 1 --verify` (case and whitespace are ignored), and
  passed as `-P` to `minisign -V` or `--certificate-identity` to
  `cosign verify-blob`. `cosign` also passes `--certificate-oidc-issuer`.
- `verification_method` is case-insensitive and trimmed; an unknown value is
  rejected by the loader. Requiring the signature fields for the chosen method
  happens at load time, so a structurally invalid pin is an error, not a
  silent PASS.
- A `sha256-pin` cannot also declare a signature expectation in the lockfile;
  use the stronger method when one is available.

Statuses reported by `vet tools verify`:

| Status | Meaning |
| --- | --- |
| `trusted` | Every check passed; this tool may contribute to a PASS. |
| `pending` | Not pinned, missing approval, or a failed check without a more specific status. |
| `approval_missing` | Checklist complete but no approval date is recorded. |
| `checklist_incomplete` | At least one of the seven checklist answers is blank. |
| `file_missing` | The pinned path does not exist. |
| `hash_mismatch` | The live SHA-256 differs from the pin (often an update). |
| `version_mismatch` | Authenticode version resource differs from `pinned_version`. |
| `signature_invalid` | Authenticode status is not `Valid`, or detached verification returned `invalid`. |
| `signer_mismatch` | Authenticode subject/thumbprint differ, or detached verification returned `identity_mismatch`. |
| `inspection_failed` | Inspection or the verifier was unavailable, threw, returned something unusable, or an unknown method was reached. |

## Current pending pins (verified 2026-12-29)

- `clamav-clamscan` 1.5.5 and `yara-yara64` 4.6.0 are pinned with
  `verification_method = "sha256-pin"` because their Windows binaries are
  unsigned (`NotSigned`). Both entries carry the full checklist, evidence and
  file/SHA-256 fields but **no** `approved_at`/`approved_by`; they are
  intentionally `pending` human approval and are never auto-approved. Review
  [`tool-verification/clamav.md`](tool-verification/clamav.md) and
  [`tool-verification/yara.md`](tool-verification/yara.md); if the evidence is
  acceptable to a human reviewer, add the real approval timestamp and reviewer
  to each entry in `tools.lock` (section 5 below) and re-run `vet tools verify
  clamav-clamscan` / `vet tools verify yara-yara64`. Until then any scan that
  requests those plugins returns `REVIEW (incomplete)` with the pending reason
  and the real-engine tests skip. This is the only blocker for the Phase 3
  two-engine EICAR gate (Defender + ClamAV).
- `guarddog` is not pinned in `tools.lock` at all; the adapter exists and is
  fake-worker tested, but real use fails closed as pending until a human adds a
  verified pin and approval following this runbook.
- The nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`,
  `gitleaks`, `osv-scanner`, `syft`, `grype`) have implemented plugins/adapters
  and offline tests but no `tools.lock` entries or verification records yet;
  every Phase 4 plugin fails closed as pending. `grype` requires a separately
  pinned and approved `syft` extra tool even when scanning a direct SBOM. Do
  not fabricate pins or approvals; add reviewed evidence for each binary via
  this runbook before enabling real Phase 4 validation.

This "pending" state is the expected fail-closed behavior, not a bug to work
around by weakening checks or fabricating approval fields.

## Procedure

### 1. Observe the failure without changing anything

```powershell
vet tools list
vet tools verify <tool-name> --json
```

`vet tools verify <tool-name> --json` shows the pinned values, the observed
version/SHA-256, every check with its detail, and the recorded status. The
same record is appended to SQLite as an audit trail. Confirm the failure is
real and identify what changed: typically `hash_mismatch` (the binary was
updated) and possibly `version_mismatch`, `signature_invalid`,
`signer_mismatch`, `file_missing` or `inspection_failed`.

Until the new pin is complete, the tool cannot contribute to a PASS, and any
scan that requires it is INCOMPLETE/REVIEW. Do not work around this by
running the scanner outside `vet`.

### 2. Confirm the new release came from the official channel

Find the vendor's published release notes / update channel and confirm the
update occurred through the expected mechanism (for Defender: Windows Update
or security intelligence updates; for others: the official release page).
Read the changelog and security advisories for the version you are about to
trust. Record the source URL in `evidence`.

If the update was not expected, or you cannot confirm its origin, **stop**.
Do not create a pin. Remove the entry (which makes the tool unpinned/pending)
or leave the old pin failing closed, and investigate the machine.

### 3. Inspect the observed file and capture evidence

Gather the values a new pin needs. For an Authenticode tool on Windows:

```powershell
$exe = '<absolute path to the new tool binary>'
Get-FileHash -Algorithm SHA256 -LiteralPath $exe
(Get-Item -LiteralPath $exe).Length
(Get-Item -LiteralPath $exe).VersionInfo | Format-List ProductVersion, FileVersion, CompanyName
Get-AuthenticodeSignature -LiteralPath $exe |
    Format-List Status, SignatureType, SignerCertificate, TimeStamperCertificate
```

For Defender also record the running platform from `Get-MpComputerStatus`
(`AMProductVersion`, `AMEngineVersion`, `AntivirusSignatureVersion`,
`RealTimeProtectionEnabled`, `IsTamperProtected`). The platform folder
`%ProgramData%\Microsoft\Windows Defender\Platform\<version>-0` changes when
the Defender platform updates, so both `path` and `pinned_version` usually
change.

For a detached-signature tool, verify the signature by hand with the pinned
verifier and the expected identity, or clearly record the published
fingerprint/key/certificate identity and the OIDC issuer (for cosign) from the
official release page. Remember that artifact/verifier binaries available on
`PATH` are not themselves pinned yet; document that as a residual risk in the
review if it applies.

For a hash-only pin, record why no publisher signature exists, where the
bytes and published hash came from, and why a human accepts the residual risk.

### 4. Re-run the seven-item review checklist

Re-answer every checklist question for the new version, not only the ones
that changed:

- `official_source` - official organization, repository and release page.
- `maintainers` - who maintains it and how it is delivered.
- `active_maintenance` - current release/update activity.
- `security_policy` - where to report vulnerabilities, advisories.
- `known_vulnerabilities` - check CVE/advisory history and confirm the new
  build includes the relevant fixes (or record the unresolved risk).
- `permissions_required` - what rights/privileges the tool needs; `vet` never
  elevates.
- `network_behaviour` - what the tool contacts during a scan, and what `vet`
  changes (preferably nothing).

Update the prose answers if they are stale. Incomplete answers make the pin
untrusted even if the hashes match.

### 5. Update the pin and approval

Edit the matching `[[tool]]` entry in `tools.lock` (or the lockfile path used
by `vet`). Change at least `pinned_version`, `sha256` and the signer/publisher
or identity fields that changed; update `approved_at` to the current UTC time
in ISO-8601 (`2026-12-25T12:00:00Z`), fill in `approved_by`, and add an
`evidence` note describing what you verified. Never shorten `sha256`; it must
be 64 hexadecimal characters.

Authenticode example (the default):

```toml
[[tool]]
name = "example-scanner"
kind = "scanner"
pinned_version = "2.4.1"
sha256 = "<64 lowercase hex characters>"
path = 'C:/Tools/example-scanner/example.exe'
publisher = "Example Corporation"
signer_subject = "CN=Example Corporation, O=Example Corporation, C=US"
signer_thumbprint = "<uppercase SHA-1 thumbprint>"
signature_type = "Authenticode"     # optional; this is the default
approved_at = "2026-12-25T12:00:00Z"
approved_by = "your-name"
evidence = [
  "Official release 2.4.1 from https://example.test/releases/2.4.1, downloaded <date>.",
  "SHA-256 ... Size ... bytes; Get-AuthenticodeSignature Status Valid, signer ..., timestamp present.",
  "Reviewed advisories: ...",
]

[tool.checklist]
official_source = "..."
maintainers = "..."
active_maintenance = "..."
security_policy = "..."
known_vulnerabilities = "..."
permissions_required = "..."
network_behaviour = "..."
```

Detached-signature examples:

```toml
[[tool]]
name = "example-gpg-tool"
kind = "scanner"
pinned_version = "1.2.3"
sha256 = "<64 hex characters>"
path = "C:/Tools/example-gpg-tool"
verification_method = "gpg"
signing_identity = "<full 40- or 64-character GPG fingerprint>"
detached_signature = "sigs/example-gpg-tool.asc"   # relative to tools.lock
approved_at = "2026-12-25T12:00:00Z"
approved_by = "your-name"
evidence = ["Verified the detached signature against the published fingerprint ..."]

[tool.checklist]
# all seven answers required
```

```toml
[[tool]]
name = "example-cosign-tool"
kind = "scanner"
pinned_version = "1.2.3"
sha256 = "<64 hex characters>"
path = "C:/Tools/example-cosign-tool"
verification_method = "cosign"
signing_identity = "release@example.test"
signing_issuer = "https://token.actions.githubusercontent.com"
detached_signature = "sigs/example-cosign-tool.sig"
approved_at = "2026-12-25T12:00:00Z"
approved_by = "your-name"
evidence = ["cosign verify-blob succeeded for the release workflow identity ..."]

[tool.checklist]
# all seven answers required
```

For `minisign`, use `verification_method = "minisign"` and put the base64
public key in `signing_identity`. For a deliberate hash-only pin, use
`verification_method = "sha256-pin"` and do not add signer or detached
fields; its verification output will state that it is weak.

### 6. Re-verify and record the outcome

```powershell
vet tools verify <tool-name> --json
vet tools verify
```

The tool is trusted only when every check passes. Confirm:

- `trusted` is `true` and `status` is `trusted`;
- `pinned_version`, `sha256`, observed version and observed hash are the new
  values;
- `verification_method` matches what you intended;
- all expected checks appear and all show `"passed": true` (the `method` check
  for `sha256-pin` explicitly carries the weak-pin warning);
- the verification record was stored in SQLite (the JSON output is the record
  that was appended).

If any check fails, the pin is **not** trusted. Fix the data (usually a typo
in thumbprint/identity/path or a stale checklist answer), or revert/remove
the pin and investigate. Do not bypass the check.

### 7. Commit the review

Commit `tools.lock`, the updated evidence/verification record under
`docs/tool-verification/`, and any runbook updates together. Repository review
is the approval gate for the trust database; keep the diff limited to the
tool being re-pinned and explain what changed in the commit message.

## Rolling back or revoking a pin

- To revoke trust, delete the `[[tool]]` entry (or the whole pin). The tool
  becomes `pending` when a plugin requires it; it cannot contribute to a PASS.
- To roll back to a previous version, restore that entry only if the previous
  binary is actually what is installed and still passes every check. Never
  point a pin at a file that is not the reviewed build.
- Removing a pin is safer than weakening one. If in doubt, leave the tool
  untrusted.

## Related documents

- [Trusted computing base](trusted-computing-base.md)
- [Microsoft Defender verification record](tool-verification/microsoft-defender.md)
- [ClamAV verification record (pending human approval)](tool-verification/clamav.md)
- [YARA verification record (pending human approval)](tool-verification/yara.md)
- [YARA ruleset manifest](../rules/yara/manifest.yaml)
