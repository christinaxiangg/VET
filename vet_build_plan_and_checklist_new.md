# vet: revised build plan and checklist

Revised: 2026-12-23. Supersedes `vet build plan and checklist.md` (2026-12-19).

This revision is **dependency-ordered, not calendar-ordered**. A phase is a gate, not a time box. Work may be delivered early only when it does not weaken an earlier gate. The current early deliveries are the desktop GUI, HTML/JSON reporting, the setup script and the Chinese guide.

**Historical baseline at revision (2026-12-23; superseded by the Current state notes below):** 329 tests passing, Ruff clean, commit `d44893b`. Existing commands at that revision: `scan`, `download`, `report`, `history`, `approve`, `gui`, `tools list`, `tools verify`. Registered plugins then: `dummy` and `virustotal` only. There was no local antivirus engine yet.

**How to use this document:** tick a box only when the code, tests and documentation are all present. `[ ]` with a "Partial" note means the item is not done. Each phase ends with an exit test; do not treat the next phase as started until the previous gate is met, except for explicitly listed early work.

---

## 1. Purpose and non-negotiable invariants

`vet` verifies downloaded software in layers by orchestrating existing scanners. It must verify its own scanners first, because a compromised scanner can report compromised software as clean. A PASS means **no known problems were found**, never that the software is safe.

The system should detect:
1. Malware, backdoors and trojans.
2. Credential theft and data exfiltration.
3. Reverse shells and unauthorized remote access.
4. Obfuscated or dynamically generated code.
5. Suspicious startup mechanisms and persistence.
6. Malicious build scripts and installation hooks.
7. Vulnerable or suspicious third-party dependencies.
8. Unexpected network communication.
9. Unauthorized file, registry and system modifications.
10. Known malicious signatures and suspicious binary characteristics.

These rules apply to every phase and every interface:

- **Never trust popularity.** Open source, widely used, recommended or "official-looking" is not evidence. Trust only independently verifiable evidence, and keep that trust explicit, auditable and revocable.
- **Quarantine first; never execute artifacts.** Inspection is read-only. `vet` never runs an installer, package script, build step or repository code.
- **Fail closed.** A missing, disabled, skipped, timed-out or unverified check never silently becomes PASS.
- **Core owns the verdict and the database.** Plugins return findings; they never decide PASS/REVIEW/REJECT and never write scan, approval or verdict records.
- **Approval is tied to the exact SHA-256**, never to a filename, and records a human decision without changing the scan verdict.
- **No uploads by default (explicit opt-in exception).** VirusTotal and MalwareBazaar are hash-only lookups by default. The only upload path is an explicit per-scan VirusTotal opt-in (`--upload-to-virustotal` on `scan`/`download`/`package`/`repo` or the GUI **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox, both default off; no config key enables it), and only after a confirmed VirusTotal no-record 404 for a non-confidential local file. Uploaded files join VirusTotal's dataset. External lookups are configurable and can be skipped for confidential files (which never upload, even when opted in).
- **Least privilege.** `vet` runs without administrator rights wherever possible. It never disables Defender real-time protection and never installs software automatically.
- **Record evidence.** Every report records vet version, plugin versions, external tool versions, signature-database versions where available, timestamps, policy version and the reason for the verdict.
- **Test safely.** Use EICAR, harmless behaviour scripts and synthetic fixtures. Never put live malware on the host; MalwareBazaar samples are handled only inside the Phase 6 VM.

### Verdict rules

Hard rules are evaluated before any numeric score. A score can explain or rank findings; it can never override a hard rule.

| Condition | Verdict | Notes |
| --- | --- | --- |
| Confirmed malware detection from a trusted engine, or a blocklist hit | REJECT | Hard rule. A blocklist entry always rejects. |
| Invalid signature where a trusted signature is mandatory, or signer/publisher does not match the supplied expectation | REJECT | Hard rule when an expectation was supplied. |
| Unknown publisher, unsigned artifact, or no publisher expectation supplied | REVIEW | Unknown is not clean. |
| No reputation result (for example, no VirusTotal record) | REVIEW, incomplete | No record is not a clean result. |
| One weak heuristic detection | REVIEW | Low/medium findings do not reject by themselves. |
| A scanner is unavailable, unverified, pending, disabled or skipped | REVIEW, incomplete | Never PASS. |
| No findings and every required check completed | PASS, eligible for human approval | Only when scan coverage is full. |
| Allowlist hit | Never overrides REJECT or an incomplete check | May suppress only explicitly scoped REVIEW-level false positives; the report shows the suppression. |
| Check does not apply to this target (for example, Authenticode on a non-PE file) | Complete, neutral | Only the core or a plugin's applicability rule may mark this; "not performed" is incomplete. |

**Required checks and coverage.** The core, not the caller, computes the required plugin set for a scan profile. Running a subset with `--plugin` is a diagnostic mode: the report is marked `coverage=partial`, its verdict is capped at REVIEW and it is not eligible for approval. Disabling an external lookup or skipping it for a confidential file also produces an incomplete result, not an omitted check. This closes the current gap where `vet scan file --plugin dummy` can produce PASS.

---

## 2. What changed from the original plan, and why

These are implementation lessons from Sprint 1 and the GUI work. They are requirements for the revised plan, not optional suggestions.

1. **Phase order is dependency order.** Reporting, GUI and setup were delivered early and are useful, but they do not replace the Phase 2 provenance gate or the Phase 3 detection gate. The next work must close those gates before more surface polish.
2. **API-level plugin isolation is not a privilege boundary.** In-process Python plugins receive no database handle and cannot set verdicts, but they run with the user's privileges. The revised design separates built-in trusted code from external tool adapters and runs external adapters in a worker subprocess. Third-party in-process plugin loading is disabled until an OS sandbox exists.
3. **Local scans have a time-of-check/time-of-use gap.** `build_local_artifact` hashes a path, then plugins read the same path. A file can change between hashing and scanning. Local scans must re-hash around scanner execution or scan an immutable quarantine snapshot.
4. **Pinned tools update themselves.** Defender's platform path contains its version; a Defender update makes the pin `file_missing`/`version_mismatch` and the tool pending. That is correct fail-closed behavior, but it needs a documented re-pin runbook and a way to inspect the observed version, signer and hash without auto-trusting the update.
5. **Scanner output is not a stable API.** Defender output can be localized and its exit codes are coarse. Adapters must combine exit codes with structured parsing where available, validate against the pinned build, capture signature-database versions separately, and treat unknown output as incomplete.
6. **Scanning must not remediate the evidence.** On-demand Defender scans should use non-remediating options where the pinned build supports them, so the quarantined artifact is not deleted or altered during inspection. Real-time protection stays on.
7. **Provenance expectations must be explicit inputs.** An official release page, publisher, checksum or signing identity is supplied by the user or a registry manifest and recorded as an expectation. It is never inferred from the download URL and never treated as proof by itself.
8. **Archives need child artifacts.** Safe unpacking is not enough if extracted files are never scanned. The pipeline needs a parent/child artifact model, depth and size limits, and an aggregate verdict over children.
9. **Reports need policy and coverage metadata.** The same file must produce the same verdict for the same plugin/tool/signature-database/config versions. Store `policy_version`, score breakdown, coverage and report schema version so a verdict is reproducible and explainable.
10. **The GUI must stay thin.** It calls `GuiScanService`, which uses the same intake, pipeline, risk engine and storage as the CLI. It must never compute verdicts, write SQLite directly, approve automatically or execute files. It uploads contents only when the user ticks the explicit default-off opt-in checkbox, which forwards the same flag as the CLI.
11. **Privacy and SSRF decisions are documented, not accidental.** Private/loopback download targets are an accepted limitation for user-supplied URLs. URL credentials, query strings and fragments are redacted from logs and errors. Per-file confidential marking (`--confidential`, manifest `confidential: true`, config `privacy.default_confidential`, GUI checkbox) is implemented: it skips all external lookups, records explicit INCOMPLETE skips, is inherited by archive children and never uploads.
12. **Schema changes need migrations.** New tables and columns for provenance, signatures, archive children, hash decisions and rescan jobs require a versioned migration path from schema version 1.

---

## 3. Architecture and trust boundaries

> **Implementation companion:** [`docs/architecture_design.md`](docs/architecture_design.md) describes the current code map, runtime flows, failure catalogue, and which parts of this plan are implemented or still unbuilt. It complements the Chinese user guide and is kept in sync with this requirement document.

### 3.1 Components

| Layer | Responsibility | Trust level |
| --- | --- | --- |
| CLI (`vet.cli`) and GUI (`vet.gui`) | Parse input, call services, render reports. No verdict logic. | Core |
| Intake (`vet.intake`) | Download, quarantine, hash, file type, provenance, safe archive expansion. | Core |
| Pipeline (`vet.core.pipeline`) | Select plugins, verify tools, run checks, collect findings, call risk engine, persist report. | Core |
| Plugins (`vet.scanners`) | Inspect one artifact and return findings. Built-in plugins are part of vet's trusted computing base. | Built-in: trusted code; external adapters: untrusted boundary |
| External tools | Defender, ClamAV, YARA, GPG, cosign, minisign, capa, FLOSS, Semgrep, etc. | Pinned and verified before use; run out-of-process |
| External services | VirusTotal, MalwareBazaar, OSV.dev, package registries, GitHub API | Untrusted data; hash/metadata-only by default, with an explicit per-scan opt-in VirusTotal upload exception |
| Artifacts | Files, archives, packages, repositories under inspection | Untrusted; never executed |

### 3.2 Plugin contract

Keep `run(artifact) -> list[Finding]` as the only entry point, with these additions:

- A plugin always returns at least one finding. An empty result is converted to INCOMPLETE by the pipeline.
- A plugin never receives a `Database`, approval handle or verdict object. Its only storage access is a namespaced expiring `PluginCache`.
- `PluginMetadata` gains `execution` (`builtin` or `external`), `requires_tool`, `external_lookup`, `applicability` and `timeout_seconds`.
- External adapters declare their tool name. The pipeline verifies the tool against `tools.lock` before starting the worker; an untrusted tool produces an INCOMPLETE finding and the worker is not started.
- Findings are deep-copied at the boundary and coerced to valid severity/status values. A plugin exception, timeout, crash or malformed result becomes INCOMPLETE.
- Built-in plugins are reviewed and tested as part of vet. Third-party Python plugins are not loaded in-process. If plugin loading is added later, it must use the same worker boundary and an OS sandbox.

### 3.3 External scanner worker

External tools must not be called directly from the pipeline process. Implement a small worker protocol:

1. The pipeline creates a temporary working directory and writes a request containing the artifact path, SHA-256, file type, selected adapter name and non-secret config.
2. The worker runs as a child process with an allowlisted environment. It receives no database path, no API keys it does not need, no approval data and no user profile paths beyond the tool location.
3. The worker invokes the pinned executable with explicit arguments, a timeout and output-size limits. On Windows, use a Job Object so the whole process tree is terminated on timeout or cancellation.
4. The worker returns structured JSON findings and tool metadata (version, signature-database version, exit code, duration). The core validates and stores them; the worker never writes SQLite.
5. The worker's stdout/stderr are captured and bounded. Raw output is stored only as evidence, with URL secrets redacted.
6. OS-level privilege restriction (AppContainer, restricted token or a dedicated low-privilege account) is a separate hardening item. Until it exists, the TCB document must state that external tools run as the current non-admin user with a process boundary, not an OS sandbox.

### 3.4 Data flow

```text
CLI / GUI
  -> intake (download or local path; hash; file type; provenance; archive expansion)
  -> pipeline (required plugin set; tool verification; worker/plugin execution)
  -> findings (complete/incomplete, severity, evidence)
  -> risk engine (hard rules, coverage, policy score)
  -> report (immutable, versioned) -> SQLite + terminal/JSON/HTML
```

---

## 4. Data model and storage changes

Add these concepts before or alongside the phases that need them. Bump `SCHEMA_VERSION` and provide an idempotent migration from version 1; test migration against a real version-1 database.

### 4.1 Artifact and provenance

- `Artifact.subject_kind`: `file`, `archive_member`, `package`, `repo`.
- `Artifact.parent_sha256`, `container_path`, `depth`: for archive members and nested archives.
- `Artifact.provenance`: original URL, redirect chain, final URL/domain, content type, download time, local path (existing), plus `official_release_page`, `expected_publisher`, `expected_sha256`, `expected_signature_type`, `expected_signing_identity`, `expectation_source`.
- `Artifact.signature`: Authenticode status, signer subject, thumbprint, issuer, chain-trusted flag, timestamp present, publisher/company, signature type; or detached-signature verification result (GPG/minisign/cosign) with identity and fingerprint.
- `Artifact.package` / `Artifact.repo`: registry name, package name/version, repository URL, commit SHA, lockfile paths. Keep this in a separate typed object rather than overloading `SourceInfo`.

### 4.2 Report and findings

- `Report.report_schema_version`, `policy_version`, `coverage` (`full` or `partial`), `score`, `score_breakdown`, `allowlist_hits`, `blocklist_hits`.
- `Report.children`: child scan IDs or embedded child summaries for archive members. The parent verdict aggregates the worst child verdict and any incomplete child.
- `Finding.rule_id` and `Finding.fingerprint`: stable identifiers so allowlists can suppress a specific known false positive without suppressing a new detection.
- `PluginRun`: tool version, signature-database version, exit code, timed_out flag, worker version, sandbox mode.

### 4.3 New tables

- `hash_decisions`: `sha256`, `decision` (`allow` or `block`), `scope` (global or check/rule fingerprint), `note`, `created_at`, `expires_at`, `created_by`.
- `rescan_jobs` / `rescan_runs`: approved hash, last scan ID, trigger (`schedule`, `tool_version_change`, `signature_db_change`), status, timestamps.
- `archive_children`: parent scan ID, child scan ID, container path, depth.
- `schema_migrations`: applied migration version and timestamp.
- Keep `reputation_cache` as the generic provider cache; add provider/version/config keys and never cache malformed or incomplete responses.

### 4.4 Compatibility

- Report JSON gets an explicit schema version. Existing reports remain readable; new fields are optional when loading old rows.
- `tools.lock` version 1 remains readable. Add optional verification-method fields in a backward-compatible way, or bump to version 2 with a loader that accepts both.

---

## 5. Phases and checklists

### Phase 0: Foundations — complete

- [x] Create the Git repo, `pyproject.toml`, Ruff and pytest.
- [x] Lay out `src/vet/` with `cli/`, `core/`, `intake/`, `scanners/`, `reporting/`, `storage/`, `trust/`, `gui/`, plus `config/default.yaml`, `tests/` and `quarantine/`.
- [x] Build the Typer CLI skeleton; it now includes `scan`, `download`, `report`, `history`, `approve`, `gui` and `tools`.
- [x] Define the data model: `Artifact`, `Finding`, `Report`, `PluginRun`, `Approval`.
- [x] Define the plugin interface and the rule that plugins cannot write to the verdict database.
- [x] Set up SQLite storage for scans, findings, approvals, caches and tool verifications.
- [x] Add logging and YAML config with environment overrides and secret redaction.
- [x] Create the quarantine directory with restricted permissions and sidecar metadata.
- [x] Add a dummy check that produces a report with version and timestamp.
- [x] Establish the 329-test baseline and clean Ruff run.

**Exit test:** `vet --help` works and the dummy check produces a report stored in SQLite. **Met.**

---

### Phase 1: Trust management and execution boundary

**Current state:** All Phase 1 items are implemented. Built-in plugins (`dummy`, `virustotal`, `artifact`, `archive`, `malwarebazaar`, `osv`, `package_provenance`, `repo_provenance`, `typosquat`, `scorecard`) are trusted computing base code and run in-process; external scanner adapters subclass `ExternalScannerPlugin` (`execution="external"`) and run through `vet.scanners.worker` with an allowlisted environment, temporary working directory, timeout, output cap and process-tree termination. Third-party in-process plugin loading is disabled in code. `tools.lock` stays at version 1 and supports `authenticode`, `gpg`, `minisign`, `cosign` and explicit weak `sha256-pin`. OS-level sandboxing is not implemented: the worker is process-isolated, same user, and that residual risk plus the not-yet-pinned detached verifier binaries are recorded in `docs/trusted-computing-base.md`.

- [x] Create trusted and pending states: a tool is trusted only when every check passes; unpinned or failed tools are pending and cannot contribute to PASS.
- [x] Write `tools.lock` with tool, pinned version, SHA-256, verification evidence, approval date and reviewer.
- [x] Define the per-tool checklist: official source, maintainers, active maintenance, security policy, known vulnerabilities, permissions required, network behaviour.
- [x] Verify release authenticity for the pinned Defender build: official channel, SHA-256, Authenticode, expected publisher.
- [x] Check development security and vulnerability history; document the OpenSSF Scorecard exception for proprietary Defender and the MSRC review.
- [x] Run the pinned Defender binary as a non-admin user for a harmless smoke test; document that filesystem/network restriction is not sandboxed yet.
- [x] Document the trusted computing base: OS security mechanisms, cryptographic verification, root certificates, vet core logic and pinned tools.
- [x] Add `vet tools list` and `vet tools verify`, including JSON output.
- [x] Re-evaluate on update: a changed file/version/signature makes the tool pending until a human re-pins it.
- [x] **Block plugins from modifying the verdict database or running with unrestricted privileges.** Built-in plugins are reviewed in-process TCB code with no database handle; external adapters run out-of-process in the worker without a database handle, database path or API keys; third-party in-process plugin loading is disabled. OS-level privilege restriction remains a documented residual risk (the worker runs as the same non-admin user).
- [x] Define plugin trust classes: built-in plugins are TCB; external tools are adapters; third-party in-process plugin loading is disabled.
- [x] Implement the external scanner worker subprocess with JSON protocol, allowlisted environment, temporary working directory, timeout, output cap and process-tree termination.
- [x] Generalize `tools.lock` verification methods: `authenticode`, `gpg`, `cosign`, `minisign` and explicit `sha256-pin` (hash-only pins require documented evidence and human approval; they are weaker and must be labelled as such).
- [x] Add a re-pin runbook and tests: update the binary, observe pending, inspect observed version/signer/hash, update the pin, re-verify.
- [x] Add worker-boundary tests: timeout, crash, malformed output, untrusted tool never starts, worker cannot open the verdict database, worker receives no API keys or database path.
- [x] Add OS-level sandboxing for external scanners (AppContainer, restricted token or dedicated low-privilege account) or record it as an explicit residual risk in the TCB document. Recorded as an explicit residual risk in `docs/trusted-computing-base.md`; the worker is process-isolated, same user, until OS sandboxing is implemented.

**Technical notes:**

- Keep `TrustManager` as the single verification path. Do not let an adapter call its own tool without the pipeline verifying `requires_tool` first.
- `signature_type` must never be empty or act as a wildcard. For non-Authenticode tools, dispatch on an explicit verification method and expected identity; unknown methods fail closed.
- Defender's platform path changes on update. The runbook should show how to find the current platform directory and how to update the pin without weakening checks.
- The worker is not a substitute for OS sandboxing. Be precise in documentation: "process-isolated, same user" until the sandbox item is complete.

**Exit test:** an unpinned or hash-mismatched scanner is excluded from PASS decisions, with a test for each case; an external adapter runs out-of-process with no database path or credentials and cannot write the verdict database in a test; third-party in-process plugins cannot be loaded. OS sandboxing is either implemented or explicitly recorded as residual risk.

---

### Phase 2: Intake, provenance and artifact verification

**Current state:** All Phase 2 items are implemented. Local scans re-hash before plugins and after external plugins (or scan an immutable `--snapshot` copy); provenance expectations come from CLI flags or a YAML manifest and are carried into the report; checksum, detached GPG/minisign/cosign and Windows Authenticode artifact checks are verified; ZIP and tar archives are safely extracted into quarantine and expanded as recursively scanned child artifacts with an aggregate parent verdict. Encrypted/unsupported archives are INCOMPLETE. Detached-signature verifier binaries are resolved from `PATH` and are not yet pinned in `tools.lock` or routed through the worker; that residual risk is recorded in `docs/trusted-computing-base.md`.

- [x] Download over HTTPS only, with size limits, into quarantine.
- [x] Record original URL, redirect chain, final URL/domain, content type and download time.
- [x] Record official release page, expected publisher, expected checksum and expected signature identity as supplied expectations with their source (CLI/manifest), carried into the report; a release page is evidence only, never proof.
- [x] Compute SHA-256 plus SHA-1 and MD5 for lookups.
- [x] Verify supplied checksums and GPG, minisign or cosign signatures against the expected signing identity.
- [x] Check Windows Authenticode for scanned artifacts: signature valid, certificate chain trusted, publisher matches the expected vendor, file unmodified since signing, timestamp present where required.
- [x] Identify file type by magic bytes, flag extension mismatches and collect metadata.
- [x] Unpack ZIP and other archives safely with zip-bomb and path-traversal guards.
- [x] Write unit tests for tampered, mismatched, unsigned and malformed files.
- [x] Add tests for artifact signature failures, checksum mismatch, wrong signer, archive traversal, zip bomb, encrypted archive and nested archive depth.
- [x] Close the local-file TOCTOU gap: re-hash before and after scanner execution, or scan an immutable quarantine snapshot; mark INCOMPLETE if the bytes change.
- [x] Add provenance expectation inputs to the CLI and a YAML manifest, and carry them into the report.
- [x] Add archive child artifacts, depth/size limits and aggregate parent verdict.

**Technical notes:**

- **Expectation inputs.** Add `--expected-sha256`, `--expected-publisher`, `--release-page`, `--signature <file-or-url>`, `--signing-identity <fingerprint-or-identity>` and `--manifest <yaml>`. Record where each expectation came from. Do not infer "official" from a domain name; a release page is evidence to show the user, not proof.
- **Checksum verification.** Compare in constant time. SHA-256 is the trust anchor; SHA-1/MD5 are lookup identifiers only. A supplied checksum mismatch is a hard REJECT. No supplied checksum is not a pass; it leaves provenance incomplete/REVIEW.
- **Authenticode for artifacts.** Reuse the PowerShell inspector with `-LiteralPath`, JSON output and a timeout. Check `Status == Valid`, signer certificate subject/thumbprint, chain trust, publisher/company and timestamp. Do not parse localized status text; use the enum. Map: invalid/tampered or signer mismatch against a supplied expectation -> REJECT; unsigned or no expectation -> REVIEW; valid signature matching expectation -> complete informational finding. Non-PE files are "not applicable" only when the policy says so; if a signature was mandatory, missing applicability is incomplete.
- **Detached signatures.** Use pinned GPG, minisign or cosign binaries through the Phase 1 worker. Verify a detached signature over the exact artifact bytes. Require an expected fingerprint/key ID (GPG/minisign) or certificate identity plus OIDC issuer (cosign). Never auto-fetch and trust keys from a keyserver. Missing signature file, unknown key, bad signature or identity mismatch is flagged; a bad signature against a supplied identity is REJECT.
- **Safe archives.** Extract only into a fresh quarantine subdirectory. Reject absolute paths, `..`, drive-letter paths, symlinks and hard links. Enforce maximum entry count, per-entry size, total uncompressed size, compression ratio, nesting depth and total scan size. Encrypted or unsupported archives are INCOMPLETE. Each extracted file becomes a child artifact with `parent_sha256`, `container_path` and `depth`; the pipeline scans children with the same plugins and aggregates the worst verdict and any incomplete child.
- **TOCTOU.** For local files, re-hash immediately before and after each external scanner and after the plugin loop; if the digest changes, discard the result as INCOMPLETE. Offer an explicit snapshot/quarantine-copy mode for untrusted paths. Downloaded artifacts are already immutable in quarantine.
- **Duplicate downloads.** Keep the first provenance for identical bytes, as implemented; report the duplicate URL separately if needed.

**Exit test:** tampered, checksum-mismatched, wrongly signed, unsigned and malicious-archive files are flagged with a test for each case; a valid signed artifact with matching expectations completes provenance checks; a local file changed during scanning cannot produce PASS.

---

### Phase 3: Scanning and reputation

**Current state:** Phase 3 is implemented except for one exit-gate item blocked on human approval and the unpinned `guarddog` binary (see 3C). **3A:** shared external-scanner adapter framework plus real Defender, ClamAV and YARA plugins, all routed through the Phase 1 worker and gated by `tools.lock`. Defender `MpCmdRun.exe` is trusted. ClamAV 1.5.5 and YARA 4.6.0 are pinned in `tools.lock` with explicit weak `sha256-pin` entries because their Windows binaries are unsigned; both are `pending` human approval (`approved_at`/`approved_by` intentionally absent), so their real-engine tests skip and the two-engine EICAR gate is not yet met. **3B:** VirusTotal and MalwareBazaar hash-only lookups, VirusTotal explicit per-scan opt-in upload (`--upload-to-virustotal` / GUI **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox, default off, no config key: after a confirmed 404, re-hash the exact file handle, `POST /files` or verified `/files/upload_url` for >32 MB, poll `/analyses/{id}`, validate and cache the final report with upload provenance; cached no-record bypassed; upload/poll/timeout/cancel/network failures are LOW INCOMPLETE and not cached; confidential never uploads), OSV.dev over parsed lockfiles, generic provider cache with TTL/rate-limit/`Retry-After`/version keys, explicit lookup refresh (`--refresh-lookups` / GUI **Refresh cached lookups** clears cached result rows for selected `external_lookup` plugins while preserving throttle/back-off metadata and is skipped for confidential scans), and the per-file confidential skip. **3C:** `vet package` (PyPI/npm) and `vet repo` (GitHub tarballs) with registry integrity checks, static install-script inspection, package/repository provenance, typosquat detection, Scorecard HTTP API and a guarddog worker adapter. Exit-test status: EICAR by two trusted engines is blocked on ClamAV/YARA approval; known-clean, unavailable-scanner and no-execution checks pass. Full details and evidence are in `docs/architecture_design.md` §11 and `docs/trusted-computing-base.md`.

#### 3A. Local scanning engines

- [x] Add a shared external-scanner adapter framework on top of the Phase 1 worker: command construction, timeout, exit-code handling, output parsing, finding normalization, tool/signature-database metadata.
- [x] Run Microsoft Defender on-demand scans through the pinned `MpCmdRun.exe` and collect results; keep real-time protection on; use non-remediating options where supported by the pinned build.
- [x] Add the ClamAV wrapper (`clamscan` or `clamdscan`) with signature-database version capture and explicit size/time limits.
- [x] Add the YARA wrapper with pinned `signature-base` rules, a rule manifest (source, commit, SHA-256, license) and rule-management tests.
- [ ] Add EICAR integration tests: EICAR is caught by at least two engines. **Partial / blocked on human approval.** Runtime-EICAR tests exist in `tests/integration/test_real_engines.py` (no EICAR file is committed; the ZIP is generated in a temp directory). Defender catches EICAR (`Virus:DOS/EICAR_Test_File`, exit 2, archive unchanged). A throwaway temp-lockfile probe (outside the repo; no approval fields were written to `tools.lock`) confirmed ClamAV 1.5.5 catches EICAR (`Eicar-Test-Signature`, exit 1, database `28222`) and that Defender+ClamAV satisfy the two-engine gate; YARA's pinned signature-base rules match no EICAR rule. The repo ClamAV and YARA pins are still `pending` (unsigned binaries, explicit weak `sha256-pin`, no fabricated approval), so their tests and the two-engine gate skip until a human reviews `docs/tool-verification/clamav.md` / `yara.md`, records real approval fields in `tools.lock` and runs `vet tools verify`.
- [x] Add a known-clean fixture test and an unavailable-scanner test that produces REVIEW/incomplete.
- [x] Add unit tests with fake workers for clean, detected, timeout, crash, malformed output, missing tool and untrusted tool.

**Technical notes:**

- **Defender.** Invoke `MpCmdRun.exe -Scan -ScanType 3 -File <path>` (verify exact flags against the pinned build). Investigate and use a non-remediating flag such as `-DisableRemediation` if supported, so the quarantined sample is not deleted. Capture the exit code and parse stdout/stderr; because output may be localized, validate the parser against the installed build and treat unknown output as incomplete. Capture `AntivirusSignatureVersion`, `AMEngineVersion` and `AMProductVersion` via `Get-MpComputerStatus` (or the supported equivalent) and store the signature version in `PluginRun.signature_db_version`. Never change Defender settings or disable real-time protection. A timeout or service failure is INCOMPLETE.
- **ClamAV.** Pin the binary and record its verification method. Exit code 0 means clean, 1 means detection, 2 means error; any other result is incomplete. Capture `clamscan --version` and the signature database version. `freshclam` is an update operation, not part of a scan; schedule it separately and re-verify the tool after updates. Configure maximum file/scan size; exceeding a limit is INCOMPLETE, not clean.
- **YARA.** Prefer the pinned external `yara`/`yarac` binary over an unpinned native Python binding. Keep rules in a manifest with source URL, commit, SHA-256 and license. Compile rules at startup or verify a compiled ruleset hash. Parse rule matches and map rule metadata to severity; a missing or stale ruleset is INCOMPLETE. Custom rules arrive in Phase 4.
- **EICAR.** Generate the EICAR test string at test runtime in a temporary directory; do not commit a file that Defender may quarantine from the repository. Mark real-engine tests as Windows integration tests and skip them only when the pinned tool is not installed, while keeping fake-worker unit tests in the default suite.
- **Clean fixture.** Use a small signed Windows system binary copied to a temp directory, or another documented fixture with a known hash. Do not download an arbitrary "clean" tool from the internet during tests.

#### 3B. Reputation and external lookups

- [x] Add VirusTotal hash-only lookups by default, never uploading the file unless the user explicitly opts in per scan; make every external lookup configurable. **Opt-in upload exception (amends the original no-upload rule):** `--upload-to-virustotal` on `scan`/`download`/`package`/`repo` and the GUI **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox (default off; no config key enables uploads) trigger an upload only after a confirmed VirusTotal 404 of a non-confidential local file, then poll the analysis and report/cache the final report with upload provenance; any failure is INCOMPLETE and not cached, and confidential scans never upload. Config tuning keys under `virustotal`: `upload_poll_interval_seconds` (20.0), `upload_poll_timeout_seconds` (300.0), `upload_max_file_size_mb` (650).
- [x] Skip external lookups for confidential files with a per-file marker/config, without disabling the plugin globally; a skipped lookup is INCOMPLETE/REVIEW.
- [x] Add MalwareBazaar hash lookups (hash-only; never download samples).
- [x] Add OSV-Scanner and OSV.dev dependency checks (shared with Phase 4; implement once).
- [x] Extend the cache to a generic provider cache with TTL, rate limits, `Retry-After`, config/version keys and no caching of malformed or incomplete results.
- [x] Mark every result complete or incomplete.

**Technical notes:**

- **MalwareBazaar.** Use the hash lookup endpoint only (`query=get_info`, `hash=<sha256>`), with an optional auth key from an environment variable. Never call sample-download endpoints. Map `ok` to a detection finding, `hash_not_found`/`no_results` to incomplete REVIEW, and API/auth/network failures to incomplete REVIEW. Cache found and not-found results with separate TTLs.
- **VirusTotal.** Default path is the hash-only `GET /files/{sha256}` request. Keep the current protections: require matching `data.id`, validate integer stats, honor `Retry-After`, do not cache malformed responses, and redact API keys from logs. A 404 is accepted as "no record" only when the JSON body has `error.code == "NotFoundError"` and a message naming the exact queried SHA-256; any other 404 is an uncached INCOMPLETE error. Confirmed no-record details/evidence record `http_status`, `provider_error_code`, `queried_sha256` and `queried_at`. **Opt-in upload exception:** with `--upload-to-virustotal` / the GUI checkbox only, a confirmed 404 of a non-confidential local file triggers upload: re-hash the exact file handle (size + SHA-256; refuse missing/unreadable/empty/changed/too-large files), `POST {base_url}/files` for <=32 MB or `GET {base_url}/files/upload_url` then upload to an HTTPS URL verified to be on the configured VirusTotal host/port with no userinfo, poll `GET /analyses/{id}` with cancellation-aware waits within `upload_poll_interval_seconds`/`upload_poll_timeout_seconds`, validate completed stats/results, then fetch and validate the final `GET /files/{sha256}` report and cache it with upload provenance (`uploaded_by_vet`, `analysis_id`, `uploaded_at`, `upload_endpoint`, `analysis_attempts`, `queried_sha256`, `lookup_http_status`, `lookup_error_code`). Unconfirmed 404s never upload. Any upload/poll/timeout/cancel/network/429/5xx/malformed/final-report failure is LOW INCOMPLETE and never cached; an accepted upload keeps `uploaded_by_vet: True` and `analysis_id` in details for audit; 429 records only `Retry-After` metadata. Upload URLs/capability tokens and API keys are never logged or cached. `upload_max_file_size_mb` (default 650) caps uploads.
- **Cached lookups.** Found and not-found answers are reused within their TTL. `--refresh-lookups` (on `scan`, `download`, `package`, `repo`) and the GUI **Refresh cached lookups** checkbox clear cached result rows for the selected `external_lookup` plugins before scanning, preserve `_meta:last_request`/`_meta:not_before` throttle metadata, leave other providers' caches untouched, and skip clearing for confidential scans. Cached-negative evidence explains that a later upload can make the answer stale and points to the refresh option; fresh/confirmed-404 evidence states the HTTP status, provider error code, exact SHA-256 and query time, asks to check the uploaded file's SHA-256 / analysis completion (or notes the opt-in upload flag/checkbox), and also points to refresh. Unconfirmed 404 responses are rejected and never cached. When upload is opted in, a cached confirmed no-record answer is bypassed so the upload can happen; a cached found report (including one from an earlier upload) is still reused and its evidence notes its provenance.
- **Confidential files.** A config/CLI/GUI/manifest marker (`--confidential`, manifest `confidential: true`, config `privacy.default_confidential`, GUI **Confidential**) skips all `external_lookup` plugins and records each skip as an explicit INCOMPLETE finding (never silently omitted); archive children inherit it. Confidential artifacts never upload to VirusTotal even when the upload opt-in is set: the shared pipeline clears the flag, the plugin refuses, and no request is made.

#### 3C. Package and repository provenance

- [ ] Add repo and package provenance: OpenSSF Scorecard, repository age and maintainers, `guarddog` for npm and PyPI, typosquat detection. **Partial / guarddog unpinned.** Implemented and tested: package/repository subject model, registry integrity (PyPI SHA-256, npm SRI), static install-script evidence, repository age/archive/maintainer metadata from the GitHub API, typosquat heuristic (weak, REVIEW at most), Scorecard via the public HTTP API (design exception: no pinned CLI required; API failure/404 is INCOMPLETE) and a `guarddog` external-worker adapter (fake-worker tests cover clean, findings, timeout, crash, malformed, missing tool and non-package cases). The real `guarddog` binary is not installed or pinned in `tools.lock`, so the real plugin fails closed as pending and is not in the recommended package profile.
- [x] Add `vet package <registry> <name>` for PyPI and npm.
- [x] Add `vet repo <https-url>` for GitHub repositories.
- [x] Add tests for package/repo intake, lockfile parsing, registry hash/integrity checks and no-execution guarantees.

**Technical notes:**

- **`vet package`.** Query the registry metadata API over HTTPS, resolve the exact version, download the sdist/wheel or npm tarball into quarantine, verify registry-provided hashes/integrity (PyPI SHA-256, npm SRI), and scan the archive with the normal pipeline. Inspect install scripts (`preinstall`/`postinstall` for npm, `setup.py`/build hooks for Python) as static evidence; never run them. `guarddog` runs as a pinned external tool on the package source. Typosquat detection compares the requested name against a curated list of popular names using edit distance and homoglyph normalization; it is a weak heuristic and maps to REVIEW, never PASS by itself. Popularity is not trust.
- **`vet repo`.** Accept only HTTPS repository URLs. Fetch a commit archive (for example GitHub's codeload tarball) rather than cloning with hooks, or clone with hooks disabled and no submodule execution. Record the resolved commit SHA. Do not build, install or run repository code. Run Scorecard (API or pinned CLI), repository age/maintainer metadata via the hosting API (optional token, rate-limited), OSV on lockfiles, and the opt-in Phase 4 source scanners (implemented; tools pending pins). Missing repository metadata is incomplete, not clean.
- **Subject model.** Store package/repo metadata in a typed subject object and keep the downloaded archive as the artifact under inspection. Reports must show registry, package/version or repo/commit, and the exact artifact hash.

**Exit test:** EICAR is caught by at least two engines, a well-known clean tool scores clean, and an unavailable scanner produces REVIEW. Package and repository commands must never execute downloaded code.

**Exit-test status (2026-12-28): Partial — blocked on human tool-pin approval.** A signed Windows system binary (`System32\whoami.exe`) is copied to a temp directory and scores clean (PASS, complete) with every trusted installed local engine (currently Defender; the test automatically includes ClamAV/YARA once their pins are trusted). An unavailable scanner and a pending pin both produce `REVIEW (incomplete)` without starting a worker. `vet package` / `vet repo` tests prove downloaded package and repository code is never executed or installed, install scripts are static evidence only, and lockfile parsing is fail-closed. EICAR is caught by Defender today, and a throwaway temp-lockfile probe confirmed Defender+ClamAV both catch EICAR; however the gate test in `tests/integration/test_real_engines.py` requires two pins actually trusted in `tools.lock` and skips until a human approves the pending ClamAV and/or YARA weak `sha256-pin` entries. YARA's pinned signature-base rules have no EICAR rule; Defender+ClamAV are the two engines for this gate after approval.

---

### Phase 4: Advanced static analysis

**Current state:** Phase 4 adapters, plugins, rules and fixtures are implemented, but **all nine new external tools are unpinned/pending human approval** (no Phase 4 binary is installed or pinned in `tools.lock`), so real invocation fails closed as pending/untrusted. Dependency scanning with OSV is listed in both Phase 3 and Phase 4 in the original plan; it was implemented once in Phase 3B as the built-in `osv` plugin (OSV.dev batch/detail API over parsed lockfiles), so the remaining Phase 4 dependency item is the separate `osv-scanner` binary and the SBOM/lockfile breadth it adds. Registered Phase 4 plugins/tools are `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner` (tool `osv-scanner`), `syft` and `grype` (with required extra tool `syft`). All are optional opt-ins (`default_enabled=False`) and are not added to the default package/repository profiles; all 13 external adapters run through the Phase 1 worker and verify their primary tool (plus Grype's extra `syft` tool) against `tools.lock` before starting the worker. Details are in `docs/architecture_design.md` and `docs/trusted-computing-base.md`.

- [x] Add `capa` to list binary capabilities (networking, persistence, keylogging). Implemented adapter/plugin with JSON parsing; recognized binary kinds only, otherwise complete neutral not-applicable. Capability findings are heuristic evidence and severity is capped at `MEDIUM`. *Tool unpinned/pending.*
- [x] Add `FLOSS` for suspicious strings and Detect It Easy for file formats and packers. Implemented adapters/plugins; FLOSS heuristic string patterns and DIE filetype/packer evidence map to the common severity scale (DIE filetype is INFO evidence-only; packer/protector/crypter/obfuscator/anti-debug are MEDIUM). *Tools unpinned/pending.*
- [x] Add source scanning: Semgrep, Bandit (Python) and gitleaks. Implemented adapters/plugins restricted to package/repository source trees; Semgrep verifies a pinned manifest and copies verified rules to a temporary directory, Bandit uses JSON recursion, and gitleaks runs with `--redact` and never stores Secret/Match/Line values (MEDIUM weak signals). *Tools unpinned/pending.*
- [x] Add dependency scanning with `osv-scanner` (or Trivy) for lockfiles and SBOMs. Implemented the `osv-scanner` binary adapter (the built-in OSV.dev `osv` plugin remains the lockfile scanner): package/repo source trees, recognized lockfiles and SPDX/CycloneDX SBOMs are supported; other inputs are neutral not-applicable. *Tool unpinned/pending.*
- [x] Generate an SBOM with Syft and scan it with Grype. Implemented Syft SPDX JSON generation (SBOM output is evidence only, clean evidence-only findings) and Grype scanning of generated or validated direct SPDX/CycloneDX SBOMs. Grype's pipeline verifies and injects the extra `syft` tool and fails closed if it is untrusted; a lockfile alone is neutral not-applicable for Grype. *Tools unpinned/pending.*
- [x] Write custom YARA and Semgrep rules for suspicious PowerShell, `curl | sh` in install scripts, persistence mechanisms and installer behaviour. Added four project-local YARA rules under `rules/yara/vet/` (hash-pinned in `rules/yara/manifest.yaml`, total 10 rules incl. six signature-base files) and four Semgrep rules under `rules/semgrep/rules/` with `rules/semgrep/manifest.yaml` (source, license, retrieval date, file hashes; no fabricated upstream commit).
- [x] Add test fixtures for each wrapper. Added negative, timeout/crash, malformed-output, missing/untrusted-tool, error-path, limit and applicability tests in `tests/unit/test_phase4_adapters.py`; positive/negative rule fixtures live under `tests/fixtures/rules/{yara,semgrep}/` with tests in `tests/unit/test_phase4_rules.py` and manifest validation tests in `tests/unit/test_semgrep_rules.py`.
- [x] Map every wrapper's findings to the common severity scale and add tests for the mapping. Covered by `test_phase4_adapters.py`, including CVSS/explicit severity mapping for osv-scanner/Grype, capped heuristics, redacted gitleaks findings and SBOM evidence-only findings. *Real-tool validation remains pending pinned approved tools.*

**Technical notes:**

- All tools must be pinned in `tools.lock` and run through the Phase 1 worker. Prefer JSON output: capa JSON, FLOSS JSON, DIE JSON, Semgrep JSON, Bandit JSON, gitleaks JSON, osv-scanner JSON, Syft SPDX/CycloneDX JSON and Grype JSON. Until a human installs, pins and approves the nine Phase 4 binaries (with genuine verification evidence), the adapters fail closed as pending/untrusted and the real-engine tests are not available to run.
- Binary analyzers run on files; source scanners run only on repository/package source trees, never on arbitrary binaries. Source scanners extract only the package/repository archive through the safe archive extractor and never execute build scripts, package managers or tests.
- Capability findings are not automatically malware. Persistence, credential access, keylogging and unexpected network capability map to evidence-bearing findings; capa capability severity is capped at `MEDIUM` (`weak_signal=True`, `capability_heuristic=True`, `severity_capped`), and FLOSS/DIE heuristics are weak evidence. A single capability is a heuristic and normally REVIEW. Combine with other findings in the risk engine.
- Pin rule sets and tool versions. A missing ruleset, unsupported file type or tool failure is INCOMPLETE or not-applicable, never clean. Semgrep and YARA preflight fail closed on a missing, changed or stale manifest/ruleset; Semgrep manifest staleness is controlled by `semgrep.max_rule_age_days` (default 365).
- Custom rules live in `rules/yara/` (project-local rules under `rules/yara/vet/`) and `rules/semgrep/` (rules under `rules/semgrep/rules/`) with positive and negative fixtures. Each rule has an ID, severity, description and test.
- SBOM generation is evidence, not a verdict. Grype findings map through OSV/CVE severity and remain subject to hard rules.

**Exit-test status (2026-12-29): Partial — implementation and offline tests complete; real-tool validation blocked on human tool pins/approval.** Every wrapper has fake-worker fixtures and common-severity mapping tests; missing/untrusted tools and malformed output produce INCOMPLETE, not PASS; rule fixtures pass for both YARA and Semgrep. Because no Phase 4 tool is pinned in `tools.lock`, real-tool execution currently fails closed as pending (never clean), and no real Phase 4 engine integration test can run until each binary is installed, reviewed, pinned and approved by a human.

---

### Phase 5: Risk engine, policy and reports

**Current state (2027-01-01):** Implemented. Frozen `RiskPolicy` (`policy_version=1.0`), deterministic hard rules and capped weighted score, per-finding `rule_id`/`fingerprint` and score breakdown, required-check coverage guard (`coverage=partial` capped at REVIEW and not approval-eligible), SHA-256-keyed allowlist/blocklist with scoped/expiring suppressions, `vet block` / `vet allow` commands, report schema v3 in JSON/HTML/SQLite (v1/v2 -> v3 migration), GUI coverage/score presentation, deterministic-verdict tests and golden JSON/HTML reports. `PluginRun.signature_db_version` is plumbed through storage and reports; Defender and ClamAV populate it from local scanner metadata. Reports also show package/repository subject details, tool/worker metadata and archive children.

- [x] Normalize all findings to a common severity scale.
- [x] Implement the weighted score plus the hard rules from the verdict table.
- [x] Report clean scans and incomplete scans as different states.
- [x] Add the hash allowlist and blocklist, keyed by SHA-256.
- [x] Add `vet approve <sha256> --note` that records the decision with a timestamp.
- [x] Add `vet history`.
- [x] Produce terminal, JSON and HTML reports with scanner versions, signature-database versions, timestamps and an explanation of the verdict.
- [x] Add `policy_version`, score breakdown, coverage and report schema version to reports and storage.
- [x] Enforce full-coverage PASS: diagnostic subset scans are `coverage=partial`, capped at REVIEW and not approval-eligible.
- [x] Add deterministic-verdict tests: same artifact, plugin/tool/signature-database/config versions produce the same verdict and score.
- [x] Add allow/block CLI commands and tests: blocklist always REJECT; allowlist never overrides REJECT or incomplete; scoped suppression is visible in the report.
- [x] Add report schema migration tests and golden JSON/HTML reports.

**Exit test (2027-01-01): Met at the policy/pipeline level.** `1505 passed, 6 skipped`, Ruff clean; deterministic verdict/score, coverage guard, hash decisions, schema v3 migration and golden reports are tested. External-tool human approvals (ClamAV/YARA pins, nine Phase 4 tools, `guarddog`) and real Phase 4 engine validation remain open blockers tracked below; they do not weaken the Phase 5 fail-closed behavior.

**Technical notes:**

- **Risk policy.** Introduce a frozen `RiskPolicy` dataclass with severity weights, per-check caps, score thresholds, required-check profiles and hard-rule flags. Evaluate hard rules first: any critical/high detection, blocklist hit, mandatory-signature failure or incomplete required check determines the verdict before score. Use the score only for complete, non-hard-rule findings. Initial weights are defaults to calibrate with fixtures (for example info 0, low 1, medium 5, high 20, critical 50, capped at 100); changing weights or thresholds bumps `policy_version`. Store the policy version and breakdown in every report.
- **Determinism.** The verdict must be a pure function of the report's findings, coverage, policy version and hash decisions. Do not use wall-clock time, randomness or plugin iteration order in the verdict. Plugin order is fixed by the registry; findings are sorted deterministically for scoring.
- **Allowlist and blocklist.** Add `vet block <sha256> --note` and `vet allow <sha256> --note [--check <name>] [--rule <id>] [--expires <date>]`. A blocklist hit is a hard REJECT. An allowlist entry is a human decision that may suppress only the named REVIEW-level finding fingerprint; it never suppresses critical/high findings, incomplete checks, blocklist hits or signature failures. Every suppression appears in the report. Expired entries are ignored. Approval remains separate from allowlisting.
- **Coverage.** The core computes required plugins from the scan profile. `--plugin` selects a diagnostic subset; the report records `coverage=partial`, caps the verdict at REVIEW and blocks approval. A disabled external lookup or confidential skip is incomplete. A plugin that is not applicable to the file type must return a complete neutral finding with an explicit applicability reason.
- **Reports.** Include artifact identity and provenance, expectation inputs, signature verification, archive children, tool and signature-database versions, findings with rule IDs, coverage, score breakdown, policy version, allow/block hits, incomplete reasons and the human approval record. HTML stays self-contained and escapes all artifact-derived text. JSON is versioned and stable for automation.
- **Approval.** Keep approval tied to the exact SHA-256. Refuse approval for `coverage=partial` scans; keep `--force` only for REJECT with a clear warning that it records human judgement, not a clean result.

**Exit test:** the same file with the same plugin/tool/signature-database/config versions always gives the same verdict and score, and the report explains why. This completes the first usable version of `vet` once Phase 2 and Phase 3 gates are also met.

---

### Phase 6: Dynamic analysis — deferred until Phases 0–5 are stable

**Current state:** Not started. Do not start this phase while static detection and provenance gates are open. Dynamic analysis is opt-in and never runs on the host.

- [ ] Evaluate CAPEv2 first; it may replace most of this phase.
- [ ] Build a disposable Windows VM with snapshot and revert, holding no personal credentials or important files.
- [ ] Monitor processes, filesystem, registry and network (Sysmon, Procmon, Wireshark).
- [ ] Add a "fake internet" mode with mitmproxy to see which hosts the tool contacts.
- [ ] Convert observations into `Finding`s (persistence attempts, unknown hosts, writes outside its folder).
- [ ] Test with a harmless script that writes files and makes network calls.
- [ ] Add explicit opt-in, VM isolation checks and a hard refusal to run without a disposable VM.

**Technical notes:** the host pipeline only submits a sample to the VM and reads back structured observations; it never executes the sample locally. Network egress from the VM is isolated or proxied through the fake internet. Findings use the same severity scale and risk policy. A VM failure or missing observation is INCOMPLETE.

**Exit test:** the harmless test script's behaviour is observed and reported correctly, and no sample executes on the host.

---

### Phase 7: Automation, rescanning and hardening

**Current state:** The optional Windows GUI is delivered early. Downloads monitoring, scheduled updates, re-scanning, incident-response documentation and known-safe/known-bad validation are not implemented.

- [ ] Add a Downloads-folder monitor that scans new files automatically; it never executes or installs them.
- [ ] Schedule scanner and signature-database updates.
- [ ] Re-scan approved software on a schedule and whenever a scanner version or signature database changes.
- [ ] Write a README with an incident-response note for when something slips through.
- [ ] Test against known-safe tools and known-bad samples (MalwareBazaar samples handled only inside the VM).
- [x] Optional: a Windows GUI (delivered early; see cross-cutting workstream).
- [ ] Add a rescan job store and notifications when an approved hash's verdict changes or a required check becomes incomplete.
- [ ] Add backup/restore and standalone permission checks for the SQLite database and quarantine metadata. **Partial.** Permission hardening is implemented and enforced on every `Database.initialize()` and quarantine setup (dedicated state directory, DB files/sidecars, POSIX modes, failure becomes `StorageError`/`QuarantineError`); backup/restore and a standalone audit command remain.
- [ ] Add CI that runs unit tests on Windows and Linux, plus Windows integration tests when pinned tools are installed.

**Technical notes:**

- **Downloads monitor.** Use a polling or filesystem watcher with debounce: wait until size and mtime are stable, then copy into quarantine and scan the immutable copy. Never scan a file still being written as if it were complete. Notify through the GUI/CLI; never auto-approve or auto-install.
- **Updates.** Updating a scanner changes its binary and makes it pending. Schedule update checks and signature-database refreshes separately; after an update, run `vet tools verify` and require a human re-pin. Never auto-trust a new scanner version. For Defender, platform and signature updates are controlled by Windows; vet only observes and re-verifies.
- **Rescanning.** Store approvals by SHA-256 and rescan when the schedule fires, a tool version changes or a signature database changes. A rescan creates a new report; it never mutates the old one. If the new verdict is worse or incomplete, surface it prominently. Approval remains a human record, not a permanent clean status.
- **Known-safe/known-bad.** Keep EICAR and harmless scripts in the normal test suite; keep live malware only in the Phase 6 VM. Document how to handle a false positive and a missed detection.

**Exit test:** a new download is scanned automatically without execution or installation, and re-scanning runs on a schedule and after scanner/signature updates.

---

## 6. Cross-cutting workstreams

### 6.1 Desktop GUI

The GUI is already implemented with Tkinter, optional `tkinterdnd2` drag-and-drop and a Browse fallback. `vet-gui.cmd`, `vet gui [TARGET]`, `python -m vet.gui` and the `vet-gui` script all call `GuiScanService`, which reuses the core pipeline and HTML renderer.

- [x] Drag a file onto a desktop window or browse to it; scan without a command line.
- [x] Keep verdict, storage and rendering in the core; GUI never writes SQLite or approves automatically.
- [x] Show verdict, findings, reasons, hashes and an HTML report action.
- [x] Show provenance, signature status, coverage, score breakdown and archive child results once the core provides them. Implemented: package/repository subject rows (registry, name/version, integrity, scripts; repo URL/commit/metadata gaps), artifact signature summary, archive child results, scanner/tool rows, explicit unavailable/pending-tool notices, and Phase 5 coverage/policy version/score breakdown/allow-block decisions with the approval button disabled for `coverage=partial` scans.
- [x] Add an explicit human approval action with a required note and confirmation; it must call the same approval service as the CLI and never auto-approve.
- [x] Add progress/cancel for long scans and clear messaging when a scanner is unavailable or a tool is pending.
- [x] Keep the Browse fallback when drag-and-drop is unavailable; test both paths and the launcher.

### 6.2 Security and privacy

- [x] Maintain a threat model and TCB document covering core code, dependencies, pinned tools, external services and residual risks.
- [x] Keep secrets in environment variables or a user-only config; never log API keys, URL credentials, query strings or fragments.
- [x] Document the accepted SSRF/private-host limitation for user-supplied download URLs; do not silently expand it.
- [x] Add a per-file confidential marker that skips all external lookups and records the skip as incomplete.
- [x] Review dependencies and pin/update them deliberately; run static checks on vet itself. Runtime, dev, GUI and hatchling build-backend dependencies are hash-pinned in `requirements.lock` (CPython 3.12/Windows, constrained to the versions tested on 2026-12-29); `scripts/setup.ps1` and the README install with `--require-hashes -r requirements.lock` followed by `--no-deps --no-build-isolation -e .`. `pyproject.toml` stays version-ranged, and lock updates are deliberate reviews. Ruff runs clean on `src` and `tests`.
- [x] Verify quarantine and database permissions on Windows and document behavior on other platforms. Shared `src/vet/core/permissions.py` removes inherited ACLs via `icacls` and re-checks for inherited `(I)` entries on Windows, or enforces `0700`/`0600` with no group/world bits on POSIX. `Database.initialize()` re-hardens dedicated state directories (including existing DB files and `-wal`/`-shm`/`-journal` sidecars) on every open, hardens only database files in shared directories, and turns a failure into `StorageError`. Documented in the TCB/README and tested in `tests/unit/test_permissions.py` (Windows ACL tests plus POSIX tests skipped on Windows).

### 6.3 Testing strategy

- Default suite: fast unit tests with fake workers, fake HTTP transports, fixed clocks and synthetic fixtures.
- Windows integration suite: real pinned Defender, ClamAV, YARA and Authenticode checks; skipped only when the pinned tool is absent, never silently treated as PASS. (Current machine: ClamAV/YARA real-engine tests also skip while their pins await human approval; the unavailable/pending tests still run.)
- EICAR generated at runtime; no live malware in the repository or on the host.
- Golden tests for terminal/JSON/HTML reports, schema migrations, deterministic verdicts and fail-closed paths.
- Every new plugin needs: clean fixture, detection fixture, missing-tool test, timeout/crash test, malformed-output test and severity-mapping test.

### 6.4 Documentation

- [x] Keep `README.md`, `docs/trusted-computing-base.md`, tool-verification records and `docs/系统设计与使用指南.md` in sync with behavior. README, TCB, tool records, runbook, architecture document and the Chinese guide now reflect Phases 0-4 at the adapter/rule level, opt-in VirusTotal upload, hash-pinned dependencies and database/state permission hardening, with explicit pending-pin notes for ClamAV/YARA, `guarddog` and the nine Phase 4 tools; the Chinese guide is synchronized as of 2026-12-29 (see `docs/architecture_design.md` §1.3 / §13.2).
- [x] Add a re-pin runbook for updated scanners, an incident-response note, and a clear explanation of PASS/REVIEW/REJECT and incomplete checks.
- [x] Keep [`docs/architecture_design.md`](docs/architecture_design.md) in sync with the implemented architecture and mark every plan area it covers as implemented, partial or planned; it is the implementation-side companion to the Chinese user guide.
- [x] Record every design exception (for example, Defender and Scorecard) in the plan or TCB document.

---

## 7. Dependency order

No calendar is implied. The order below is the shortest path that preserves the gates:

1. **Phase 1 boundary:** worker subprocess, plugin trust classes, generalized tool verification, re-pin runbook.
2. **Phase 2 provenance:** expectation inputs, artifact Authenticode, checksum/detached signatures, safe archive expansion, TOCTOU fix.
3. **Phase 3A detection:** Defender and ClamAV adapters, EICAR two-engine test, clean/unavailable tests.
4. **Phase 3B reputation and 3C package/repo:** MalwareBazaar, confidential marker, OSV, `vet package`, `vet repo`.
5. **Phase 4 static analysis:** capa, FLOSS, DIE, Semgrep, Bandit, gitleaks, SBOM/Grype, custom rules.
6. **Phase 5 policy:** weighted score, coverage guard, allow/blocklists, policy/report versioning, deterministic tests.
7. **Phase 7 automation:** Downloads monitor, scheduled updates, rescanning, incident response, CI.
8. **Phase 6 dynamic analysis:** only after Phases 0–5 are stable; CAPEv2 evaluation first.

GUI, reporting and documentation are updated continuously alongside the phase that changes their data, but they do not gate or replace the security phases.

---

## 8. Definition of done for the first usable version

The first usable version is complete when all of the following are true:

- Phase 0 and Phase 1 gates are met, including the external worker boundary and documented residual sandbox risk.
- Phase 2 provenance and artifact verification gate is met: tampered, mismatched, wrongly signed, unsigned and malicious-archive cases are flagged with tests.
- Phase 3 gate is met: EICAR is caught by at least two trusted local engines, a known-clean fixture is clean, and an unavailable scanner yields REVIEW.
- Phase 5 gate is met: hard rules and weighted score are deterministic, coverage is enforced, allow/blocklists are hash-keyed, and reports explain the verdict with versions and policy metadata.
- The GUI and CLI use the same pipeline and produce the same verdict for the same inputs.
- No artifact is executed or installed during inspection; nothing is uploaded by default. The single exception is the explicit per-scan VirusTotal upload opt-in (`--upload-to-virustotal` / GUI checkbox, default off, never for confidential scans), and its failures are INCOMPLETE and not cached. Approval is tied to the exact SHA-256 and never changes the verdict.

**Status (2027-01-01):** the Phase 5 gate above is met by the implemented policy, coverage and hash-decision code and tests; the first usable version as a whole still awaits the human tool approvals recorded under Phases 3 and 4 (two trusted local engines for EICAR, plus the nine Phase 4 pins and `guarddog`).
