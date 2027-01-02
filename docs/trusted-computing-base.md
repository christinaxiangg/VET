# Trusted computing base

`vet` only gives a verdict as trustworthy as the components that produce it.
This document lists what `vet` trusts, why, how that trust is checked, and
what is deliberately *not* trusted. A PASS from `vet` means "no known
problems were found by these checks"; it never means the software is safe.

## Summary

| Component | Why it is trusted | How it is verified | If it fails |
| --- | --- | --- | --- |
| Windows user account and access control | `vet` runs as the current non-admin user; Windows enforces file and process permissions | OS; quarantine root and dedicated `.vet` state directories plus database files/sidecars are ACL-hardened through `src/vet/core/permissions.py` (`icacls` inheritance removed, current user only, inherited `(I)` entries rejected); `vet` never elevates | Quarantine setup or database initialization fails with an error (`QuarantineError` / `StorageError`); no silent fallback |
| Windows Authenticode and certificate stores | Verifies signed tools and scanned artifacts | Windows PowerShell `Get-AuthenticodeSignature`; local Windows certificate stores, Microsoft Root Program (for Defender: Windows Production PCA 2023) | Tool verification fails closed (`inspection_failed` / `signature_invalid`); artifact signature check is INCOMPLETE or REJECT |
| Windows Update / Defender servicing | Delivers the Defender platform and security intelligence | Platform version checked against the pin; the `defender` plugin invokes the pinned `MpCmdRun.exe` with `-DisableRemediation` and captures platform/engine/signature-database versions per scan | Updated binary no longer matches the pin and becomes untrusted until re-verified; an unknown/absent signature version is INCOMPLETE |
| HTTPS and TLS | Protects downloaded artifacts and opt-in VirusTotal uploads in transit, plus external API calls | `httpx` with certificate verification on, using Python `ssl` and the CA bundle shipped with `certifi` (override with standard `SSL_CERT_FILE` / `SSL_CERT_DIR`). VirusTotal upload URLs must be HTTPS on the configured VirusTotal host/port | Request/upload fails; no plaintext fallback or upload-URL downgrade |
| Hashing | Identifies artifacts and pins tools by content | Python `hashlib` (OpenSSL-backed SHA-256, SHA-1, MD5); `hmac.compare_digest` for pin and checksum comparison | n/a; an unreadable file is INCOMPLETE |
| ZIP/tar archive parsing | Unpacks archives so each member can be scanned as its own artifact | Python stdlib `zipfile`/`tarfile` plus `vet`'s streaming safe extractor: path validation, traversal/absolute/drive/backslash/NUL rejection, symlink/hardlink/special-member rejection, encrypted-archive rejection, duplicate-name rejection, declared and streamed size/compression-ratio limits, depth limit, exclusive file creation | Unsafe or oversized archive: HIGH complete REJECT; unsupported/encrypted/corrupt: LOW INCOMPLETE (REVIEW); partial extraction is removed |
| SQLite state | Stores scans, findings, approvals, hash allow/block decisions, caches, tool verification history | Python stdlib `sqlite3`; local files under `.vet/`; schema v3 with idempotent v1/v2 -> v3 migration; `Database.initialize()` re-hardens a dedicated state directory (owner-only ACL on Windows / `0700` on POSIX) and every existing database file plus `-wal`/`-shm`/`-journal` sidecars (`icacls` user-only / `0600`) on every open. A custom `db_path` in a shared directory hardens only the database files and leaves the parent directory and unrelated files untouched. | Storage errors, including permission-hardening failures (`Cannot secure database storage ...`), are reported as operational errors |
| `vet` core logic | Decides verdicts, enforces trust gating and writes reports | Code review and automated tests (`pytest`, `ruff`), including deterministic verdict/score, coverage-guard, hash-decision, schema-migration and golden-report tests | A plugin error or empty result is INCOMPLETE, never PASS |
| Risk policy and coverage guard | Applies hard rules, the capped weighted score (`policy_version=1.0`), required-check profiles and approval eligibility | `src/vet/core/risk.py` (`RiskPolicy`, `evaluate`, `resolve_coverage`, `compute_score`, `apply_hash_decisions`) uses sorted findings, frozen weights and explicit `CoverageInfo` / `HashDecisionSet` values; no wall-clock time or plugin iteration order enters the verdict. `record_approval` refuses `coverage=partial` reports. | Incomplete checks are REVIEW, diagnostic subsets are capped at REVIEW and not approvable; a same-user edit to `risk.required_plugins` can weaken coverage locally, and `default` requires only `virustotal` |
| Hash allowlist/blocklist | Records SHA-256-keyed human decisions that suppress scoped REVIEW-level findings or hard-reject a hash | `src/vet/core/approval.py` and SQLite `blocklist`/`allowlist` tables; full 64-hex digest, required note, optional `--check`/`--rule`/`--expires`; `apply_hash_decisions` never suppresses HIGH/CRITICAL, incomplete, signature or blocklist findings; every applied suppression appears in the report | A same-user writer can insert/alter local hash decisions (no signatures/auth); expired allowlist entries are ignored; approval remains a separate decision |
| Pinned external tools | Real local scanners and external adapters run only through pins: Defender `MpCmdRun.exe`, ClamAV `clamscan.exe`, YARA `yara64.exe`; `guarddog` and the nine Phase 4 adapters (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) are registered but not pinned yet | `tools.lock`: path, version, SHA-256, verification method (`authenticode`, `gpg`, `minisign`, `cosign` or explicit weak `sha256-pin`), expected signer/publisher or signing identity, 7-item checklist, evidence and human approval. Defender is trusted (9 Authenticode checks). ClamAV 1.5.5 and YARA 4.6.0 are unsigned Windows binaries pinned as explicit weak `sha256-pin` entries and are **pending human approval**. The nine Phase 4 tools and guarddog have no pins. See the [Defender](tool-verification/microsoft-defender.md), [ClamAV](tool-verification/clamav.md) and [YARA](tool-verification/yara.md) records and [the re-pin runbook](tool-repin-runbook.md) | Unpinned, mismatched, pending/unapproved or unverifiable tools cannot contribute to a PASS; the scan gets `REVIEW (incomplete)` and no worker starts, including when a required extra tool (Grype's `syft`) is untrusted |
| YARA ruleset manifest | Pinned rules determine YARA matches; a missing/stale ruleset would silently turn YARA clean | `rules/yara/manifest.yaml` pins source (`Neo23x0/signature-base`), commit `1e703c529e2cad86c564aed3b973f7b5ffcdcc32`, retrieved date, DRL 1.1 license and SHA-256 of each of the six vendored `signature-base` `.yar` files plus four project-local `vet/` rules (`suspicious_powershell.yar`, `install_scripts.yar`, `persistence.yar`, `installer_behaviour.yar`) with project-local source/license (10 files total). Core preflight and the worker re-verify the manifest, file hashes, non-empty rule set, path containment and `max_rule_age_days` | Missing, changed, empty or stale rules are INCOMPLETE before/without a clean result |
| Semgrep ruleset manifest | Pinned rules determine Semgrep matches; a missing/stale ruleset would silently turn Semgrep clean | `rules/semgrep/manifest.yaml` pins four project-local VET rule files (`suspicious_powershell.yaml`, `install_scripts.yaml`, `persistence.yaml`, `installer.yaml`) with top-level `source` (HTTPS VET rules URL), `license`, `retrieved_at` and per-file `path`/`sha256`/`source`/`license`. Core preflight validates schema/path containment/hashes/non-empty age limit; the worker copies rules to a temp directory, re-hashes the copies before running Semgrep and cleans temp files | Missing, malformed, changed, empty or stale rules are INCOMPLETE without starting the worker |
| External scanner worker | Isolates external scanner execution from the pipeline process | Child process with JSON protocol, allowlisted environment (no `VET_*`, API keys or database path), temporary working directory, timeout, bounded output, Windows Job Object / POSIX process-group tree termination. Adapters: `defender`, `clamav`, `yara`, `guarddog`, `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype` (plus `selftest` in tests). Required and `extra_tools` (e.g. Grype -> Syft) are verified before preflight; verified extra-tool paths are sent as `request["tools"]` only when extras exist. Phase 4 source adapters extract package/repository archives with the safe extractor into temporary trees and validate SBOM JSON; gitleaks output is redacted. Cancellation terminates the process tree | Timeout, crash, malformed/empty output, untrusted tool/extra tool, preflight failure, unsafe/unreadable/empty source tree or cancellation becomes an INCOMPLETE finding |
| Reputation and metadata services | VirusTotal, MalwareBazaar, OSV.dev, GitHub API/codeload, PyPI/npm registries and OpenSSF Scorecard API supply evidence; package/repository intake fetches bytes over HTTPS | Only SHA-256 hashes go to VT/MalwareBazaar by default (MalwareBazaar and all other lookups are hash/metadata-only, never upload/download samples). VirusTotal upload is an explicit per-scan opt-in only (`--upload-to-virustotal` / GUI **Upload missing files to VirusTotal**, default off, no config key): only after a confirmed hash-matched `NotFoundError` 404 of a non-confidential file, `vet` re-hashes the exact file handle and uploads the bytes (`POST /files`, or a verified HTTPS VirusTotal-host `/files/upload_url` for >32 MB), polls `/analyses/{id}`, validates and caches the final report with upload provenance; upload/poll/timeout/cancel/network/429/5xx/malformed failures are LOW INCOMPLETE and not cached (an accepted upload before a later failure is recorded in finding details). OSV receives parsed package name/version; GitHub/PyPI/npm/Scorecard receive public metadata; tokens/keys and upload-URL capability tokens are optional/one-time values, never logged or cached; strict response validation, TTL/throttle/`Retry-After`, fail-closed incomplete on any error, and no caching of malformed/incomplete results; explicit `--refresh-lookups` / GUI refresh clears cached result rows for selected `external_lookup` providers while preserving throttle/back-off metadata and is skipped for confidential scans; opt-in upload bypasses a cached no-record answer but reuses cached found reports. `--confidential` / manifest / config marker skips every `external_lookup` plugin with an explicit INCOMPLETE finding and is cleared/refused for uploads | Missing key/disabled/confidential/rate-limit/404/network/malformed/upload failure is INCOMPLETE (REVIEW), never clean; registry checksum/SRI mismatch is REJECT, missing digest is INCOMPLETE; uploaded files join VirusTotal's dataset |
| Python runtime and libraries | Runs all of the above | Project `.venv`: CPython 3.12.10; runtime, dev, GUI and editable-build dependencies are hash-pinned in `requirements.lock` (Typer 0.29.5, Rich 15.0.0, PyYAML 6.0.5, httpx 0.29.0; optional GUI `tkinterdnd2` 0.7.0; development-only pytest 9.2.0 and Ruff 0.17.8; Hatchling 1.33.0 build backend) and installed with `pip install --require-hashes -r requirements.lock` plus `pip install --no-deps --no-build-isolation -e .`. `pyproject.toml` remains version-ranged; the lock was generated for CPython 3.12 on Windows constrained to the versions tested on 2026-12-29. | Unhashed or mismatched artifacts are refused by pip; install/build failure stops setup. The lock pins versions and hashes but does not attest the CPython build, wheel contents/publisher identity or the mutable `.venv` (see gaps). |

## Trust boundaries

- **Artifact bytes are untrusted input.** `vet` reads, hashes and inspects
  magic bytes and signature metadata only. It never executes an artifact and
  never installs software. File bytes leave the machine only when the user
  explicitly opts in to VirusTotal upload for that scan (see below); archives
  are expanded only by the safe extractor
  into a fresh read-only subtree of `quarantine/.extracted/`; each extracted
  member is scanned recursively as an `archive_member` child artifact with a
  depth limit. Phase 4 source scanners extract package/repository archives as
  data into temporary source trees using the same guarded extractor and archive
  limits; they never run package managers, build scripts, install hooks or
  project tests. Phase 4 binary/source/dependency/SBOM findings are heuristic
  evidence, not a safety verdict; `capa` severity is capped at MEDIUM,
  FLOSS/DIE/gitleaks/Semgrep/Bandit/OSV/Grype weak signals are marked, gitleaks
  never stores matched secret values, and Syft output is evidence only.
  Downloads are stored under `quarantine/` with the read-only attribute set and
  a user-only ACL.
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
- **External reputation/metadata services are sources of evidence, not trust
  anchors.** VirusTotal and MalwareBazaar results are parsed defensively
  (a VirusTotal 404 counts as "no record" only when its JSON body is a
  hash-matched `NotFoundError`; any other 404 is uncached INCOMPLETE) and
  mapped to severities. By default only SHA-256 hashes are sent and no sample
  upload/download path runs. The one deliberate exception is the explicit
  per-scan VirusTotal upload opt-in (`--upload-to-virustotal` or the GUI
  **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox,
  both default off and never enabled by a config key): after a confirmed
  VirusTotal no-record 404 for a non-confidential local file, `vet` re-verifies
  the exact file handle's size and SHA-256, uploads the bytes (direct `POST
  /files` for files up to 32 MB; for larger files it fetches
  `GET /files/upload_url` and accepts only an HTTPS URL on the configured
  VirusTotal host/port with no userinfo), polls `GET /analyses/{id}` with
  cancellation-aware waits, then validates and caches the final
  `GET /files/{sha256}` report with upload provenance. Uploaded file bytes are
  disclosed to VirusTotal and join its dataset; upload URLs (capability
  tokens) and the API key are never logged or cached; any upload, poll,
  timeout, cancellation, network, 429, 5xx, malformed-response or final-report
  failure is LOW INCOMPLETE and never cached (an upload accepted before a later
  failure still records `uploaded_by_vet: True` and `analysis_id` for audit).
  A confidential artifact never uploads even with the flag, skips every
  `external_lookup` plugin and records each skip as INCOMPLETE with explicit
  details, including for archive children (which inherit confidentiality).
  OSV returns vulnerability evidence for parsed lockfile dependencies
  (only names/versions leave the machine). GitHub metadata (age, archived
  flag, maintainers, resolved commit), PyPI/npm registry metadata and
  OpenSSF Scorecard scores are untrusted external evidence; missing metadata,
  missing records, disabled lookups, rate limits, network errors, server errors
  and malformed responses are INCOMPLETE and force REVIEW.
- **Package and repository code is never executed or installed.** `vet
  package` downloads the registry archive over HTTPS, verifies the
  registry-provided digest/SRI and inspects package metadata/install scripts
  (`preinstall`/`install`/`postinstall`, `setup.py`/`pyproject.toml`/
  `setup.cfg`) as **static evidence only**. `vet repo` accepts only GitHub
  HTTPS URLs, queries the HTTPS API and downloads a codeload tarball; it never
  runs `git clone`, hooks, submodules, builds, installs or tests. Phase 4
  opt-in source scanners (`semgrep`, `bandit`, `gitleaks`, `osv_scanner`,
  `syft`, `grype`) likewise only read safely extracted package/repository
  source trees as data; they never invoke package managers, build scripts,
  install hooks or tests. `osv_scanner`/`grype` also accept recognized
  lockfiles/SPDX or CycloneDX SBOMs only where specified (Grype is neutral
  not-applicable to a lockfile alone). Typosquat detection is a weak heuristic
  (REVIEW at most); popularity is never trust.
- **Plugins are split into trust classes.** The 23 registered plugins are
  split by `metadata.execution`. Built-in plugins (`dummy`, `virustotal`,
  `malwarebazaar`, `osv`, `artifact`, `archive`, `package_provenance`,
  `repo_provenance`, `typosquat`, `scorecard`) are first-party code and part
  of vet's trusted computing base; they run in-process with
  `execution="builtin"` and return `list[Finding]` without a database handle
  or verdict control. External scanner adapters (`defender`, `clamav`, `yara`,
  `guarddog`, `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`,
  `osv_scanner`, `syft`, `grype`) subclass `ExternalScannerPlugin` with
  `execution="external"`; their `run` method is never called in-process and
  the pipeline runs them through the worker only after checking any declared
  primary and `extra_tools` tools against `tools.lock` and running the
  plugin's preflight hook (YARA/Semgrep rule manifests). An untrusted extra
  tool (Grype's `syft`) blocks the worker with an explicit INCOMPLETE finding
  even in direct-SBOM mode. Third-party in-process plugin loading is disabled
  in code (`load_third_party_plugin` always raises). An adapter exception,
  empty result, preflight failure or failed worker response becomes INCOMPLETE.
  Cancellation stops remaining plugins/archive children and terminates a
  running worker process tree.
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

- **External service verdicts and metadata by themselves.** A clean
  VirusTotal/MalwareBazaar/OSV/Scorecard result, registry metadata or GitHub
  metadata is evidence only; none can make an incomplete scan pass, and
  missing results remain INCOMPLETE. Package/repository metadata and install
  scripts are untrusted input (displayed as escaped static evidence).
- **Cached provider answers within TTL.** Generic provider cache entries are
  reused until their configured TTL and can be stale if the provider's data
  changed (for example a file uploaded after a cached "no record" result).
  Cached-negative findings say so and point to `--refresh-lookups` / GUI
  **Refresh cached lookups**, which deletes result rows for the selected
  `external_lookup` providers while keeping throttle/back-off metadata and is
  skipped for confidential scans. When a scan opts in to VirusTotal upload, a
  cached "no record" row is bypassed so the missing file can actually be
  uploaded; a cached found report (including one produced by an earlier
  upload) is still reused and its evidence states its upload provenance.
  Upload failures and unconfirmed 404s are never cached; only 429 `Retry-After`
  metadata is kept. Default cache reuse within TTL remains by design.
- **Unpinned helper binaries and Phase 4 tools.** `guarddog` and the nine
  Phase 4 adapters (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`,
  `osv-scanner`, `syft`, `grype`) are registered as external adapters but are
  not pinned in `tools.lock`; any scan requesting them fails closed as pending
  and none is in the recommended package/repo profiles. Phase 4 rule manifests
  and fixtures are reviewed repository configuration, not upstream-attested
  vulnerability intelligence, and Phase 4 findings are heuristic evidence that
  can miss issues or produce false positives; they do not establish that an
  artifact is safe or malicious by themselves.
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
  trustworthy. `requirements.lock` hash-pins runtime, dev, GUI and build-backend
  packages for CPython 3.12 on Windows and setup installs with
  `--require-hashes`, but `pyproject.toml` stays version-ranged, the CPython
  build and wheel provenance are not attested, and other Python/platform
  combinations require a deliberate lock regeneration and review. This is a
  reduced but still open supply-chain gap.
- An attacker with the same user's rights can modify `.venv`, `.vet/vet.db`,
  `tools.lock`, `config/default.yaml`, `rules/yara/manifest.yaml`,
  `rules/semgrep/manifest.yaml` or the pinned rule files, or replace
  `gpg`/`minisign`/`cosign` on `PATH`. Owner-only ACLs/POSIX modes on
  quarantine and state paths protect against other local accounts, not against
  that same-user attacker.
  Protecting against a local same-user attacker is outside the current threat
  model; use a separate account, disk encryption and OS hardening for that.
- `vet` is a user-mode tool: it never requests administrator rights and does
  not disable Defender's real-time protection or change Defender settings.
- The public APIs (VirusTotal, MalwareBazaar, OSV, GitHub, PyPI, npm,
  Scorecard) are reachable over TLS when these plugins run. Optional tokens
  (`VET_VIRUSTOTAL_API_KEY`, `VET_MALWAREBAZAAR_API_KEY`, `VET_GITHUB_TOKEN`)
  are read from the environment or user-only config, redacted in logs/config
  dumps and never written to reports, caches or findings.

## Known gaps and future hardening

- **External scanners are process-isolated, same user, not OS-sandboxed.**
  The worker runs as the current non-admin user with a temporary working
  directory, allowlisted environment, timeout, bounded output and process-tree
  termination (Windows Job Object with `taskkill /F /T /PID` fallback; POSIX
  process group kill). It receives no database path and no API keys, and a
  compromised scanner could still read/write files accessible to that user.
  AppContainer, a restricted token or a dedicated low-privilege account is
  future work and remains an explicit residual risk. This applies to the real
  Defender, ClamAV, YARA and guarddog adapters, all nine Phase 4 adapters
  (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`,
  `syft`, `grype`) and `selftest`. External tools (including source/SBOM
  scanners) can still read files and reach the network as the current user.
- **ClamAV and YARA are weak `sha256-pin` entries awaiting human approval.**
  Their Windows binaries are unsigned, so the lockfile records only a content
  hash (explicitly labelled WEAK) with checklist/evidence but no fabricated
  `approved_at`/`approved_by`. Until a human approves them they stay `pending`
  and contribute nothing to PASS. YARA's pinned signature-base snapshot has no
  EICAR rule; the Phase 3 two-engine EICAR gate is therefore blocked until a
  human approves ClamAV (Defender + ClamAV), after which the gate test runs.
  YARA rule freshness depends on `max_rule_age_days` and on the repository
  manifest being reviewed when rules are refreshed (6 signature-base + 4
  project-local `vet/` files).
- **`guarddog` is not pinned or installed.** The worker adapter and plugin are
  covered by fake-worker tests (clean, findings, timeout, crash, malformed,
  missing tool), but the real binary has no `tools.lock` entry and the plugin
  fails closed as pending. OpenSSF Scorecard is queried through its public
  HTTPS API rather than a pinned CLI; 404/rate-limit/API failures are
  INCOMPLETE. Both are design exceptions recorded here and in the plan.
- **Phase 4 adapters, rules and manifests are implemented, but all nine tools
  are unpinned and unvalidated against real binaries.** `capa`, `floss`, `die`,
  `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft` and `grype` have
  opt-in plugins/adapters, config sections, source extraction/SBOM validation,
  YARA/Semgrep manifests and positive/negative fixtures, covered by offline
  fake-worker/rule tests only. They have no `tools.lock` entries, no
  verification records and no human approvals; every Phase 4 plugin fails
  closed as pending (`REVIEW (incomplete)`) before a worker starts, and no
  real Phase 4 integration tests exist yet. Pin and human-approve each binary
  through the re-pin runbook with reviewed evidence before relying on them,
  and refresh rule manifests through reviewed hash/age updates (`semgrep`
  manifest also has a `max_rule_age_days` staleness check).
- **External lookups share metadata, and opted-in uploads share file bytes.**
  VirusTotal and MalwareBazaar receive SHA-256 hashes by default; OSV receives
  parsed package names/versions; GitHub/PyPI/npm/Scorecard receive public
  package/repository metadata. If the user explicitly opts in per scan
  (`--upload-to-virustotal` / GUI **Upload missing files to VirusTotal**),
  VirusTotal also receives the full file bytes after a confirmed no-record 404
  and the file joins its dataset (potentially shared with VirusTotal partners);
  this is privacy-relevant and cannot be undone. Confidential mode skips all
  external lookups and never uploads, but is not a network sandbox: the
  package/repository intake itself must still contact PyPI/npm/GitHub to fetch
  the artifact. Logs redact API keys and URL secrets (including VirusTotal
  upload-URL capability tokens), but hosts, paths, package names and hashes
  may appear in logs/reports.
- **Package/repository support is GitHub/PyPI/npm only.** `vet repo` accepts
  only public `https://github.com/owner/repo[.git|/tree/<ref>]` URLs via the
  GitHub HTTPS API and codeload tarball (no arbitrary git hosts, no private
  repositories unless the API is accessible with the supplied token, no git
  protocol/hooks/submodules). `vet package` supports PyPI and npm metadata
  APIs; registry availability, yanked-file policies and optional-API-key rate
  limits remain external dependencies. `vet package`/`vet repo` never execute
  downloaded code, but a tarball/archive is still untrusted input handled by
  the same quarantine and safe-extraction rules.
- **Detached signature verifiers are not pinned.** Pin `gpg`, `minisign` and
  `cosign` (and route their invocation through the worker boundary) before
  treating detached signature results as a hardened boundary.
- **Dependency locking is hash-pinned but not attested.** `requirements.lock`
  covers runtime, dev, GUI and Hatchling build-backend packages for CPython
  3.12/Windows and is enforced by `pip --require-hashes`, but it does not
  attest the CPython interpreter build, wheel publisher identity or the
  mutable `.venv`, and other Python/platform versions need a reviewed lock
  regeneration. Record the interpreter build and consider running `vet` from a
  signed, reproducible package.
- **Archive limits are per archive and per member.** Entry count (1000),
  per-entry size (64 MiB), total uncompressed size (256 MiB), compression
  ratio (100:1) and nesting depth (2) are enforced fail-closed, with partial
  extraction trees removed on failure; limit findings report exact
  thousands-grouped bytes and MiB plus the controlling config key. Raising the size limits in config is an
  explicit operator decision for trusted large archives and increases local
  resource use. There is not yet a global wall-clock budget for scanning a
  highly nested archive in a single command.
- **Approvals and `tools.lock` entries are human-readable records**, not
  cryptographically signed attestations; protect the repository and review
  changes. Re-pinning follows [the re-pin runbook](tool-repin-runbook.md).
- **Tool and artifact Authenticode verification uses Windows PowerShell**, so
  on non-Windows platforms pinned Authenticode tools fail closed as
  `inspection_failed` and artifact Authenticode checks are INCOMPLETE.
- **Only ZIP and tar archives** (tar, tar.gz, tar.bz2, tar.xz) are unpacked.
  7z, RAR, encrypted ZIP, corrupt archives and other formats are INCOMPLETE
  (REVIEW), never PASS.
- **The SQLite audit trail can be edited by the local user.** Database files
  and dedicated state directories are hardened to owner-only ACLs/modes on
  every initialization (and shared-directory databases have only their DB
  files/sidecars hardened), but a same-user attacker can still edit or replace
  the database; it is a convenience record, not tamper-evident storage.

## Reviewing changes to the trusted computing base

Changes to the trust verifier, `tools.lock` handling, risk engine, scan
pipeline, external adapters/worker (including `extra_tools` verification and
Phase 4 source extraction/SBOM validation), the VirusTotal upload/poll path,
YARA/Semgrep rules and manifests, gitleaks redaction, package/repository intake
or provenance plugins, archive extraction, provenance expectations, download
policy, quarantine, database permission hardening (`core/permissions.py`,
`storage/db.py`), dependency lock or reporting should be reviewed with extra
care:

1. Run `pytest` and `ruff check src tests`.
2. Run `vet tools verify` and confirm every pinned tool that is expected to be
   trusted still is (ClamAV/YARA and all nine Phase 4 tools remain `pending`
   until a human pins/approves them).
3. Update the relevant verification record, YARA/Semgrep rule manifest and
   `tools.lock` evidence when a tool or ruleset changes, following
   [the re-pin runbook](tool-repin-runbook.md); keep Phase 4 rule fixtures and
   manifest tests in sync.
4. Regenerate `requirements.lock` only after reviewing the dependency changes,
   and verify a fresh venv with `pip install --require-hashes -r
   requirements.lock` followed by `pip install --no-deps --no-build-isolation
   -e .` before updating the test baseline.
5. Keep this document in sync with what the code actually trusts.
