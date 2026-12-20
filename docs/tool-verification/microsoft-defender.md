# Tool verification record: Microsoft Defender (`MpCmdRun.exe`)

| Field | Value |
| --- | --- |
| Tool ID in `tools.lock` | `microsoft-defender-mpcmdrun` |
| Kind | `scanner` |
| Pinned version | `4.18.26110.10` |
| Pinned path | `%ProgramData%\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe` |
| SHA-256 | `0763c6dcf576282126fca1e305361abe094a418cfd3e58fed050279b6db1e0a6` |
| Size | 2,076,680 bytes |
| Publisher (version resource) | Microsoft Corporation |
| Signer subject | `CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US` |
| Signer thumbprint | `5B01FA2CA9C64F22D51B4A714D1C3C758DAAB07F` |
| Issuer | `CN=Windows Production PCA 2023, O=Microsoft Corporation, C=US` |
| Signature | Authenticode, status `Valid`, countersigned by Microsoft Time-Stamp Service |
| Initial verification | 2026-12-19, by `frank` |
| Approval recorded in `tools.lock` | `2026-12-19T21:00:00Z` |
| Last automated re-check | 2026-12-20T13:33:52Z - `vet tools verify` reported `trusted`, 9 of 9 checks PASS |

`vet` uses Microsoft Defender as its first pinned scanner. Microsoft Defender
ships with Windows 10/11, is maintained by Microsoft through Windows Update,
is signed by Microsoft, and offers an on-demand custom scan (`MpCmdRun.exe
-Scan -ScanType 3 -File <path>`) that runs as the current user without
administrator rights. That makes it the lowest-risk first scanner to verify by
hand and pin.

> Sprint 1 status: the pin and the trust verification are complete and
> `vet tools verify` passes against the installed binary. The Defender scan
> plugin itself is Phase 3 work; until it exists, Defender is a trusted pinned
> component but does not yet produce findings.

## Verification environment

Captured on 2026-12-19 and re-checked on 2026-12-20 with Windows PowerShell:

| Item | Observed value |
| --- | --- |
| Operating system | Microsoft Windows 11 Home, version 10.0.26300, build 26300 |
| PowerShell | Windows PowerShell 5.1.26100.10248 |
| User context | Non-admin (`IsInRole(Administrator)` = `False`), Medium integrity level, `Administrators` group is deny-only |
| Defender product version | `4.18.26110.10` (`Get-MpComputerStatus` -> `AMProductVersion`) |
| Defender engine version | `1.1.26110.10` (`AMEngineVersion`) |
| Security intelligence | `1.467.74.0` at initial verification (2026-12-19); `1.467.80.0` updated 2026-12-19T11:06:20-05:00, observed on re-check 2026-12-20 |
| Real-time protection | Enabled |
| Tamper protection | Enabled |

The platform folder (`...\Platform\4.18.26110.10-0`) matches the product
version reported by Defender itself.

## What was verified by hand

1. **Official source and release channel.** `MpCmdRun.exe` is a proprietary
   Windows component shipped by Microsoft and delivered through Windows Update
   / Defender platform and security intelligence updates. There is no public
   source repository. Microsoft documents the command-line options at
   <https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus>
   (page updated 2026-12-05), including `-Scan -ScanType 3 -File`.
2. **File identity.** The SHA-256 of the active platform binary was computed
   with `Get-FileHash -Algorithm SHA256` and recorded above and in
   `tools.lock`. The file is 2,076,680 bytes.
3. **Authenticode signature.** `Get-AuthenticodeSignature` returned
   `Status = Valid`, `SignatureType = Authenticode`, signer
   `CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`,
   thumbprint `5B01FA2CA9C64F22D51B4A714D1C3C758DAAB07F`, issuer
   `CN=Windows Production PCA 2023, O=Microsoft Corporation, C=US`, with a
   Microsoft Time-Stamp Service countersignature. Windows validated the chain
   against the local certificate stores; the certificate is valid until
   2027-03-11.
4. **Version resources.** The file's product version is `4.18.26110.10` and
   the company is `Microsoft Corporation`, matching the pin.
5. **Vulnerability history.** CVE-2026-41091 (Microsoft Defender elevation of
   privilege, exploited in the wild) affects Defender engine builds before
   `1.1.26040.8`; the installed engine `1.1.26110.10` is newer. As a historical
   check, CVE-2023-36422 affected platform builds before `4.18.23100.2009`.
   Advisories are published through the Microsoft Security Response Center
   (<https://www.microsoft.com/msrc>). OpenSSF Scorecard does not apply to this
   closed-source Windows component; the source/maintenance questions are
   answered from Microsoft's own documentation and release channel instead.
6. **Non-admin on-demand scan.** On 2026-12-20 the pinned binary was run
   directly as the non-admin user against a harmless text fixture:

   ```powershell
   & "$env:ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe" `
       -Scan -ScanType 3 -File 'C:\workspace\VET\tests\fixtures\hello.txt' -DisableRemediation
   ```

   Output: `Scan starting... / Scan finished. / Scanning ...\hello.txt found no
   threats.` Exit code 0. This confirms the pinned build scans on demand
   without elevation. It was a manual smoke check; it is not yet driven by a
   `vet` plugin.
7. **Automated trust verification.** `vet tools verify` re-checks the pin on
   every run: file presence, SHA-256, PowerShell inspection, Authenticode
   status and type, version, signer subject and thumbprint, publisher,
   checklist completeness, and human approval. All nine checks passed on
   2026-12-20.

### Commands used for the manual check

```powershell
$exe = "$env:ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe"
Get-FileHash -Algorithm SHA256 -LiteralPath $exe
(Get-Item -LiteralPath $exe).Length
(Get-Item -LiteralPath $exe).VersionInfo | Format-List ProductVersion, FileVersion, CompanyName
Get-AuthenticodeSignature -LiteralPath $exe | Format-List Status, SignatureType, SignerCertificate, TimeStamperCertificate
Get-MpComputerStatus | Format-List AMProductVersion, AMEngineVersion, AntivirusSignatureVersion, RealTimeProtectionEnabled, IsTamperProtected
```

## Per-tool checklist (mirrored in `tools.lock`)

| Question | Answer |
| --- | --- |
| Official organization and repository | Microsoft Corporation. `MpCmdRun.exe` ships with Windows in `%ProgramFiles%\Windows Defender` and `%ProgramData%\Microsoft\Windows Defender\Platform\<version>`. Official documentation: <https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows> |
| Maintainers | Microsoft Corporation. Delivered through Windows Update and Defender platform / security intelligence updates; no public source repository (proprietary Windows component). |
| Active maintenance | Yes. On 2026-12-19 platform `4.18.26110.10` and security intelligence `1.467.74.0` were current; real-time protection was enabled and updates are automatic. |
| Security policy | Microsoft Security Response Center: <https://www.microsoft.com/msrc>. Report vulnerabilities at <https://msrc.microsoft.com/report/vulnerability>. Microsoft Defender Bounty Program: <https://www.microsoft.com/en-us/msrc/bounty-defender> |
| Known vulnerabilities | CVE-2026-41091 affects engine builds before `1.1.26040.8`; installed engine `1.1.26110.10` is newer. Historical: CVE-2023-36422 affected platform builds before `4.18.23100.2009`. MSRC advisories are reviewed before each re-pin. |
| Permissions required | Custom on-demand scans with `MpCmdRun.exe -Scan -ScanType 3 -File` run as the current non-admin user; `vet` never elevates. The Defender service itself runs as SYSTEM and is installed and serviced by Windows. |
| Unexpected network behaviour | `MpCmdRun` may contact Microsoft cloud protection (MAPS) and update services when updating or when cloud-delivered protection is enabled. `vet` only requests a local custom scan, does not change Defender settings, and never disables real-time protection. |

## Verification log

| Date (UTC) | Event | Result |
| --- | --- | --- |
| 2026-12-19 | Initial hand verification and pin added to `tools.lock`; approved by `frank` | 9/9 checks PASS |
| 2026-12-20 | `vet tools verify` after automatic security intelligence update to `1.467.80.0` | `trusted`, 9/9 checks PASS; platform `4.18.26110.10` and engine `1.1.26110.10` unchanged |
| 2026-12-20 | Manual non-admin custom scan of `tests\fixtures\hello.txt` | Exit 0, "found no threats" |

## Re-verification on update

Defender updates itself. When the platform binary changes, `vet tools verify`
(and any future Defender plugin run) fails closed: the SHA-256 and/or version
no longer match the pin, the tool becomes untrusted/pending, and the pipeline
will not let it contribute to a PASS.

To re-pin after an update:

1. Confirm the new platform version with `Get-MpComputerStatus` and locate the
   new `MpCmdRun.exe` under `%ProgramData%\Microsoft\Windows Defender\Platform\`.
2. Repeat the checks above: SHA-256, size, version resources,
   `Get-AuthenticodeSignature` status/type/signer/thumbprint/issuer, and check
   MSRC for advisories affecting the new engine and platform versions.
3. Update `pinned_version`, `sha256`, `path`, `evidence`, `approved_at`, and
   `approved_by` in `tools.lock`, then run `vet tools verify` and commit the
   change with the evidence.

## What this pin does and does not prove

- It proves the local `MpCmdRun.exe` is byte-for-byte the build that was
  reviewed, carries a valid Microsoft Authenticode signature from the expected
  signer, and that a human completed the checklist.
- It does not prove the security intelligence definitions are current or that
  Defender will detect any particular sample. The engine and signature
  versions must be recorded per scan when the Defender plugin is implemented;
  `PluginRun.signature_db_version` exists for that purpose.
- It does not protect against a compromised Defender service or a local
  administrator. `vet` is a user-mode tool and does not elevate.
