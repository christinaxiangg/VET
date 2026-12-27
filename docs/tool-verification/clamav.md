# Tool verification record: ClamAV (`clamscan.exe`)

| Field | Value |
| --- | --- |
| Tool ID in `tools.lock` | `clamav-clamscan` |
| Kind | `scanner` |
| Pinned version | `1.5.5` |
| Pinned path | `%LOCALAPPDATA%\vet\tools\clamav-1.5.5\clamav-1.5.5.win.x64\clamscan.exe` |
| SHA-256 | `0662897fc4a4bdc2e27edc0a2740b78b94a5e78588af5cc60f6d04fe02d96be0` |
| Size | 292,352 bytes |
| Signature | `NotSigned` (official ClamAV Windows zip is unsigned) |
| Verification method | `sha256-pin` (WEAK: proves bytes only, not publisher) |
| Observed by | Automated local inspection on 2026-12-27 |
| Approval recorded in `tools.lock` | **Pending — needs a human approval (`approved_at`, `approved_by`)** |

`vet` uses ClamAV as a second local scanner beside Microsoft Defender. The
ClamAV project publishes official Windows zip archives, but the binaries are
not Authenticode-signed, so this pin uses the weaker `sha256-pin` method. A
`sha256-pin` pin proves only that the local file bytes match the reviewed hash;
it does not prove who built or published them. Until a human reviews this
record and adds `approved_at`/`approved_by` to `tools.lock`, `vet tools verify`
reports the tool as **pending**, and the ClamAV plugin fails closed with an
INCOMPLETE finding instead of contributing to PASS or REJECT.

## Verification environment

Captured on 2026-12-27 on the vet development Windows machine:

| Item | Observed value |
| --- | --- |
| Operating system | Windows 11 (PowerShell 5.1) |
| User context | Non-admin |
| Executable | `clamscan.exe` in the extracted official `clamav-1.5.5.win.x64` directory |
| Version output | `ClamAV 1.5.5/28222/Sat Dec 26 01:27:06 2026` |
| Signature databases | Local `database` directory beside `clamscan.exe`: `daily.cvd`, `main.cvd`, `bytecode.cvd` |

## What was verified by hand (automated local checks)

1. **Official source and release channel.** ClamAV is maintained by Cisco Talos
   and published at <https://www.clamav.net/downloads> and
   <https://github.com/Cisco-Talos/clamav>. The Windows `win.x64` zip for 1.5.5
   was extracted into user-local tools storage; no installer, service or
   driver was installed.
2. **File identity.** `Get-FileHash -Algorithm SHA256` returned
   `0662897fc4a4bdc2e27edc0a2740b78b94a5e78588af5cc60f6d04fe02d96be0`; the
   file is 292,352 bytes. Both match `tools.lock`.
3. **Authenticode signature.** `Get-AuthenticodeSignature` returned
   `Status = NotSigned`, `SignatureType = None`. This is why the pin is a weak
   `sha256-pin` and why human approval is mandatory.
4. **Version.** `clamscan.exe --version` printed
   `ClamAV 1.5.5/28222/Sat Dec 26 01:27:06 2026`, matching pinned version
   `1.5.5`. The database directory contains:
   - `daily.cvd` — 23,445,787 bytes,
     SHA-256 `75718babef3ebdd2f7f31c4ac03a59a0e412147a4f6da26fd566d9fe1d72564a`
   - `main.cvd` — 89,072,577 bytes,
     SHA-256 `0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365`
   - `bytecode.cvd` — 281,702 bytes

   These database files are data, not executable code, and are not pinned by
   SHA-256 because freshclam updates them. The plugin records the database
   version reported by `clamscan --version` in `PluginRun.signature_db_version`.
5. **Vulnerability history.** The ClamAV security page
   (<https://www.clamav.net/security>) and GitHub security advisories were
   checked on 2026-12-27; no advisory affecting 1.5.5 was identified. Re-check
   this before each re-pin or database/tool update.
6. **Non-admin scan behaviour.** `vet` invokes `clamscan` with explicit
   `--database=<dir>`, `--no-summary`, `--max-filesize` and
   `--max-scansize` options as the current user; it does not run freshclam,
   does not start the `clamd` service, and does not elevate.

## Per-tool checklist (mirrored in `tools.lock`)

| Question | Answer |
| --- | --- |
| Official organization and repository | Cisco Talos / ClamAV project: <https://www.clamav.net> and <https://github.com/Cisco-Talos/clamav>. Official Windows binaries: <https://www.clamav.net/downloads> |
| Maintainers | Cisco Talos and the ClamAV open-source contributors; source repository <https://github.com/Cisco-Talos/clamav>. |
| Active maintenance | Yes. ClamAV 1.5.x is the current stable series; version 1.5.5 was observed on 2026-12-27 and the bundled signature database was dated 2026-12-26. |
| Security policy | <https://www.clamav.net/security> and <https://github.com/Cisco-Talos/clamav/security/policy>. Advisories are also published by Cisco Talos. |
| Known vulnerabilities | No specific CVE is claimed here. Before each re-pin check the ClamAV security page and GitHub security advisories for the pinned 1.5.5 release; none affecting 1.5.5 was identified during this verification. |
| Permissions required | `clamscan` runs as the current non-admin user and reads the artifact and signature database read-only. No service, driver, installation, or elevation is required. |
| Unexpected network behaviour | `clamscan` is run with `--database=<local dir>` and does not update signatures or contact the network. Signature updates are a separate, explicit freshclam action outside `vet`. |

## Approval status and how to approve

This pin is **pending human approval**. `tools.lock` intentionally has no
`approved_at` or `approved_by` for `clamav-clamscan`; `vet` never fabricates
approval. After reviewing this record, a human adds to the `clamav-clamscan`
entry in `tools.lock`:

```toml
approved_at = "2026-12-27T00:00:00Z"   # actual UTC time of your approval
approved_by = "<your name>"
```

then runs `vet tools verify clamav-clamscan` and expects `trusted` with all 5
checks PASS (file, sha256, method, checklist, approval). The method check is
explicitly labelled as a weak content-hash-only pin.

## Re-verification on update

When `clamscan.exe` changes, `vet tools verify` fails closed (hash mismatch)
and the plugin produces INCOMPLETE rather than a clean result. To re-pin:

1. Download the official release zip from <https://www.clamav.net/downloads>
   and verify the published checksums/signatures where available.
2. Record the new SHA-256, size, version output, and any new advisory review.
3. Update `pinned_version`, `sha256`, `path`, `evidence`, and `approved_at` /
   `approved_by` in `tools.lock` (remove the old approval; a human re-approves),
   then run `vet tools verify clamav-clamscan`.

## What this pin does and does not prove

- It proves the local `clamscan.exe` is byte-for-byte the file that was hashed
  and reviewed, and that a human completed the checklist and approval.
- It does **not** prove who built or published the unsigned binary, that the
  signature database is current or complete, or that ClamAV detects any
  particular sample. Database version and detection results are recorded per
  scan in `PluginRun.signature_db_version` and findings.
- It does not protect against a compromised local account or administrator.
