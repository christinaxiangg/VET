# Tool verification record: YARA (`yara64.exe`) and pinned rules

| Field | Value |
| --- | --- |
| Tool ID in `tools.lock` | `yara-yara64` |
| Kind | `scanner` |
| Pinned version | `4.6.0` |
| Pinned path | `%LOCALAPPDATA%\vet\tools\yara-4.6.0\yara64.exe` |
| SHA-256 | `6b4897b945f408080645ec06e2d2540f067a57a68d5e5830781cdc1d88fc41e2` |
| Size | 2,426,368 bytes |
| Signature | `NotSigned` (official YARA Windows release zip is unsigned) |
| Verification method | `sha256-pin` (WEAK: proves bytes only, not publisher) |
| Rules source | `Neo23x0/signature-base`, commit `1e703c529e2cad86c564aed3b973f7b5ffcdcc32`, retrieved 2026-12-26 |
| Rules manifest | `rules/yara/manifest.yaml` (source, commit, per-file SHA-256, license, rule file list) |
| Observed by | Automated local inspection on 2026-12-27 |
| Approval recorded in `tools.lock` | **Pending — needs a human approval (`approved_at`, `approved_by`)** |

`vet` uses YARA as a local signature scanner. The YARA project publishes
official Windows release zips, but `yara64.exe` is not Authenticode-signed, so
this pin uses the weaker `sha256-pin` method. A `sha256-pin` proves only that
the local file bytes match the reviewed hash; it does not prove who built or
published them. Until a human reviews this record and adds
`approved_at`/`approved_by` to `tools.lock`, `vet tools verify` reports the
tool as **pending**, and the YARA plugin fails closed with an INCOMPLETE
finding instead of contributing to PASS or REJECT.

The ruleset is hash-pinned and verified independently of the binary: before
the worker starts, `YaraPlugin.preflight` checks `rules/yara/manifest.yaml`
against the vendored rule files (per-file SHA-256, commit, license and maximum
rule age). Missing, changed, truncated or stale rules make the scan INCOMPLETE.
The worker re-verifies every rule digest again before invoking `yara64.exe`.

## Verification environment

Captured on 2026-12-27 on the vet development Windows machine:

| Item | Observed value |
| --- | --- |
| Operating system | Windows 11 (PowerShell 5.1) |
| User context | Non-admin |
| Executable | `yara64.exe` in the extracted official `yara-4.6.0` win64 directory |
| Version output | `4.6.0` |

## What was verified by hand (automated local checks)

1. **Official source and release channel.** YARA is maintained by VirusTotal
   at <https://github.com/VirusTotal/yara>; release binaries are published at
   <https://github.com/VirusTotal/yara/releases/tag/v4.6.0>. The win64 zip was
   extracted into user-local tools storage; no installer or system change was
   made.
2. **File identity.** `Get-FileHash -Algorithm SHA256` returned
   `6b4897b945f408080645ec06e2d2540f067a57a68d5e5830781cdc1d88fc41e2`; the
   file is 2,426,368 bytes. Both match `tools.lock`.
3. **Authenticode signature.** `Get-AuthenticodeSignature` returned
   `Status = NotSigned`, `SignatureType = None`. This is why the pin is a weak
   `sha256-pin` and why human approval is mandatory.
4. **Version.** `yara64.exe --version` printed `4.6.0`, matching the pin.
5. **Rules provenance.** `Neo23x0/signature-base` is pinned to commit
   `1e703c529e2cad86c564aed3b973f7b5ffcdcc32` (retrieved 2026-12-26). The
   vendored rules are listed in `rules/yara/manifest.yaml` with the source URL,
   commit, upstream license, retrieval date and each rule file's SHA-256. Rules
   are never downloaded during a scan.
6. **Vulnerability history.** GitHub security advisories for VirusTotal/yara
   were checked on 2026-12-27; no advisory affecting 4.6.0 was identified.
   Re-check advisories before each re-pin. Signature-base rule quality is
   heuristic: a YARA match is a signal, not proof of malice, and vet never
   treats popularity or a single heuristic as sufficient trust.
7. **Non-admin scan behaviour.** `vet` invokes `yara64.exe` as the current
   user with the verified rules and the quarantined artifact read-only. It
   never runs YARA modules that execute code (e.g. `cuckoo`, `python`), and
   the worker applies the request timeout and kills the process tree on cancel.

## Per-tool checklist (mirrored in `tools.lock`)

| Question | Answer |
| --- | --- |
| Official organization and repository | VirusTotal YARA: <https://github.com/VirusTotal/yara>; official binaries: <https://github.com/VirusTotal/yara/releases>. Rules: <https://github.com/Neo23x0/signature-base> |
| Maintainers | VirusTotal (Google) maintains YARA. Neo23x0 (Florian Roth) and contributors maintain signature-base. |
| Active maintenance | Yes. YARA 4.6.0 is the pinned current release series with regular upstream releases; signature-base is actively maintained. The pinned rules snapshot commit is recorded in `rules/yara/manifest.yaml` with retrieval date 2026-12-26. |
| Security policy | <https://github.com/VirusTotal/yara/security/policy> and <https://github.com/VirusTotal/yara/security/advisories>. signature-base issues: <https://github.com/Neo23x0/signature-base/security>. |
| Known vulnerabilities | No specific CVE is claimed here. Before each re-pin check <https://github.com/VirusTotal/yara/security/advisories> for advisories affecting the pinned 4.6.0 release; none was identified during this verification. |
| Permissions required | `yara64` runs as the current non-admin user, reads the artifact and verified rule files read-only, and writes nothing except stdout/stderr captured by the worker. |
| Unexpected network behaviour | `yara64` performs no network access. Rules are a local hash-verified snapshot; `vet` never downloads rules during a scan. |

## Approval status and how to approve

This pin is **pending human approval**. `tools.lock` intentionally has no
`approved_at` or `approved_by` for `yara-yara64`; `vet` never fabricates
approval. After reviewing this record, a human adds to the `yara-yara64` entry
in `tools.lock`:

```toml
approved_at = "2026-12-27T00:00:00Z"   # actual UTC time of your approval
approved_by = "<your name>"
```

then runs `vet tools verify yara-yara64` and expects `trusted` with all 5
checks PASS (file, sha256, method, checklist, approval). The method check is
explicitly labelled as a weak content-hash-only pin.

## Re-verification on update

When `yara64.exe` changes, `vet tools verify` fails closed (hash mismatch) and
the plugin produces INCOMPLETE rather than a clean result. To re-pin the
binary:

1. Download the official release zip from
   <https://github.com/VirusTotal/yara/releases>, verify published checksums
   where available, and extract it outside any system directory.
2. Record the new SHA-256, size, version output and advisory review.
3. Update `pinned_version`, `sha256`, `path`, `evidence`, and `approved_at` /
   `approved_by` in `tools.lock` (remove the old approval; a human re-approves),
   then run `vet tools verify yara-yara64`.

To update the ruleset, update the vendored files and `rules/yara/manifest.yaml`
together (commit, SHA-256 per file, retrieval date), re-run
`tests/unit/test_yara_rules.py`, and commit the change with the evidence. Do
not reuse an old manifest for new rule bytes.

## What this pin does and does not prove

- It proves the local `yara64.exe` is byte-for-byte the file that was hashed
  and reviewed, that the rules match the pinned manifest, and that a human
  completed the checklist and approval.
- It does **not** prove who built or published the unsigned binary, that the
  ruleset is complete or free of false positives, or that a YARA match proves
  malice. YARA findings are heuristics reported with their matching rule names
  and severities.
- It does not protect against a compromised local account or administrator.
