# vet architecture and implementation design

> **Document role.** This is the implementation-side companion to the
> Chinese user guide and to the requirement plan. It explains how `vet` is
> put together, how the parts depend on each other, and how each function is
> implemented at the current baseline.
>
> **Baseline.** `vet 0.1.0`, 2027-01-01. Phases 0-5 of the revised plan are
> implemented. Phase 3's two-engine EICAR gate is still blocked on human
> approval of the ClamAV/YARA weak `sha256-pin` entries, and the optional
> `guarddog` binary is not yet pinned. Phase 4's nine advanced static-analysis
> plugins, worker adapters, YARA/Semgrep rulesets and fixtures are implemented
> and covered by offline tests, but none of those nine external tools is pinned
> in `tools.lock` yet, so each fails closed as pending until a human pins and
> approves it. Phase 5's deterministic weighted risk policy, coverage guard,
> hash allow/block lists and report schema v3 are implemented and tested.
> Runtime/dev/GUI/build dependencies are hash-pinned in
> `requirements.lock`, and quarantine plus SQLite state/database files are
> owner-only permission-hardened on every open. Later phases and unbuilt parts
> are marked **Partial** or **Planned**.
>
> **Primary references.** Requirement plan:
> [`vet_build_plan_and_checklist_new.md`](../vet_build_plan_and_checklist_new.md).
> Usage guide:
> [`docs/系统设计与使用指南.md`](%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E4%B8%8E%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97.md).
> TCB and residual risks:
> [`docs/trusted-computing-base.md`](trusted-computing-base.md).

## 1. Purpose, scope, and reading guide

### 1.1 Why this document exists

The requirement plan says **what** `vet` must do, which invariants are
non-negotiable, and in which order the work should land. The Chinese user
guide explains **how to install, run and interpret** the tool from a user's
point of view. This document fills the gap between them:

- the system context and trust boundaries;
- the layered structure and the responsibility of each module;
- the end-to-end runtime paths behind each command and GUI action;
- the implementation of the risk engine, plugins, trust manager, worker,
  archive extractor, storage and reporting layers;
- the fail-closed failure catalogue and the remaining security risks;
- a trace from current code to the requirement plan and future phases.

It treats the code and tests as the primary evidence. Where an older
document or checklist item disagrees with the current code, this document
records the difference instead of hiding it.

### 1.2 Status vocabulary

| Label | Meaning |
| --- | --- |
| **Implemented** | Present in `src/vet`, exercised by tests, and usable through the CLI or GUI. |
| **Partial** | A working subset exists, but the plan or design calls for more. |
| **Planned** | Specified in the requirement plan but not built. |
| **Residual risk** | A knowingly accepted limitation, recorded so it is not mistaken for protection. |

### 1.3 Relationship to the Chinese user guide

The Chinese guide
[`docs/系统设计与使用指南.md`](%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E4%B8%8E%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97.md)
is synchronized with the **2026-12-29** baseline. It covers Phases 0-4 at the
implemented adapter/rule level plus the later cross-cutting work: all 23
registered plugins and execution classes, the external worker boundary and
`extra_tools` verification, provenance expectations and artifact verification,
safe archive recursion, TOCTOU re-hashing/snapshots, package and repository
intake, generalized `tools.lock` methods and the trusted Defender/pending
ClamAV/YARA entries, opt-in VirusTotal upload and confidential mode, lookup
refresh, report schema v3 (weighted risk policy, coverage guard, hash
allow/block lists, policy versioning), CLI/GUI command and option changes,
`requirements.lock` installation, SQLite/quarantine permission hardening, and
the Phase 4 binary/source/dependency/SBOM adapters, YARA/Semgrep rule manifests
and fixtures (with all nine Phase 4 tools still unpinned/pending).

The guide is the detailed Chinese usage and operations companion; this
document, the README, the TCB, the requirement plan and the code/tests remain
the authority for implementation status. When behavior changes, update all of
them as described in §13.3 rather than leaving the guide as a dated snapshot.

### 1.4 The system in one paragraph

A user chooses a local file, a download URL, or a drag-and-drop target in the
desktop window. **Intake** reads it without executing it and produces an
immutable `Artifact` (hashes, magic-byte file type, source provenance and any
human-supplied expectations). The **scan engine** is the single orchestrator:
it selects plugins, applies integrity checks, auto-enables provenance checks
when expectations exist, expands archives through a guarded extractor, gates
any tool-requiring plugin through **`tools.lock` and `TrustManager`**, and
runs external scanners through a bounded worker subprocess. Plugins return
only `Finding` objects. The **risk engine** turns the complete and incomplete
findings into a `PASS`, `REVIEW` or `REJECT` decision plus reasons. The core
stores an immutable `Report` in SQLite and renders it as terminal, JSON or
self-contained HTML; the CLI maps the verdict to exit codes 0/1/2 and
operational errors to 3. Approval is a separate, later human record keyed by
the exact SHA-256; it never changes the stored verdict.

### 1.5 Reading paths

- **Ten-minute mental model:** §2.1, §2.3, §4.1 and §5.1.
- **Understanding a real scan:** §3, §5.1-§5.5 and §6.3.
- **Understanding security and residual risk:** §3.3, §8, §9 and the
  [TCB document](trusted-computing-base.md).
- **Adding a check or adapter:** §10, then §12.
- **Checking plan status or contributing:** §11 and §13.

## 2. Design drivers, invariants, and the verdict model

### 2.1 Layered verification and the meaning of PASS

`vet` is a verification orchestrator, not an antivirus engine. It composes
evidence layers that answer different questions:

| Layer | Question | Current providers |
| --- | --- | --- |
| Provenance | Do the bytes match what the user expected, and who signed them? | `artifact` plugin: supplied SHA-256, Windows Authenticode, detached GPG/minisign/cosign, release-page evidence |
| Reputation and dependencies | What do public lookups report about this exact SHA-256 or parsed lockfile dependencies? | `virustotal` (hash-only lookup by default; explicit per-scan opt-in upload of a missing file) and `malwarebazaar` hash-only lookups; `osv` over parsed lockfiles; `typosquat`, package/repository provenance and `scorecard` (REST API) |
| Local scanning | What do detection engines find in the bytes? | `defender` (trusted, real EICAR test), `clamav` and `yara` (pinned as weak `sha256-pin`, pending human approval; fake-worker + throwaway real-path tested), `guarddog` (adapter/fake-worker tested, binary unpinned) |
| Advanced static, source and dependency analysis | What capabilities, strings, packers, source patterns, secrets, known vulnerabilities or SBOM evidence do the bytes carry? | Opt-in Phase 4 adapters `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype` (implemented and offline-tested; all nine external tools unpinned/pending; source analysis only on package/repository trees, never executed/installed/built) |
| Package/repository subject | What was downloaded and what static metadata/scripts does it carry? | `vet package` (PyPI/npm digest/SRI, static scripts) and `vet repo` (GitHub metadata/commit/contributors, codeload tarball); never executed or installed |
| Archival content | What is inside an archive? | `archive` plugin: safe ZIP/tar expansion and recursive child scans |
| Tool trust | Is the scanner itself trustworthy? | `tools.lock`, `TrustManager`: Defender `MpCmdRun.exe` trusted; ClamAV `clamscan` and YARA `yara64` weak `sha256-pin` entries pending human approval; `guarddog` and the nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) unpinned/pending |
| Integrity | Are the bytes the same bytes that were hashed? | Pre/post re-hashing for in-place local scans; immutable quarantine snapshots |

**PASS means “no known problems were found by the checks that ran.”** It
never means “this software is safe”. The layers are additive evidence, not a
proof of benign behavior.

### 2.2 Non-negotiable invariants and where they live

| Invariant | How the implementation enforces it | Primary locations | Caveat |
| --- | --- | --- | --- |
| **Fail closed** | Plugin exceptions, empty results, untrusted tools, missing/invalid rule manifests, extra-tool failures, worker crashes/timeouts/overflow, archive extraction failures and lookup errors all become `INCOMPLETE` findings, never clean results. Unsupported inputs are either an explicit neutral complete not-applicable result (`applicable=False`) or `INCOMPLETE`, never a clean detection result. | `core/pipeline.py`, `scanners/worker.py`, `core/risk.py`, `scanners/*.py` | The required-check profiles in §2.4 define which checks must be selected for full coverage; additional checks remain opt-in. |
| **Never execute or install artifacts; upload only on explicit opt-in** | Artifacts are opened read-only, classified from magic bytes, hashed and, for archives, unpacked as data. No code path executes a target or installer. Phase 4 source scanners (`semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`) run only on package/repository artifacts extracted as data into temporary source trees; vet never invokes package managers, build scripts, install hooks or project tests. VirusTotal is a hash-only `GET /files/{sha256}` unless the current scan explicitly opts in with `--upload-to-virustotal` or the GUI **Upload missing files to VirusTotal** checkbox (default off; no config key enables it). Even then only a confirmed 404 (`NotFoundError` for the exact SHA-256) of a non-confidential local file triggers an upload, after the exact file handle being sent is re-hashed and re-checked; MalwareBazaar and every other lookup remain hash/metadata-only. | `intake/local.py`, `intake/archive.py`, `scanners/virustotal.py`, `scanners/external.py`, `core/pipeline.py`, `core/workflow.py`, `trust/signatures.py` | The opt-in is a deliberate, documented exception to the earlier absolute no-upload rule. Uploaded bytes join VirusTotal's dataset; confidential scans never upload; upload failures are INCOMPLETE and never cached (see §6.6, §9.2, TCB). External tools inspect files via the worker; detached verifiers are subprocesses that read the artifact as data. Phase 4 capability/string/format/source/SBOM findings are heuristic evidence, gitleaks output is redacted, and all nine Phase 4 tools remain unpinned/pending. |
| **Core owns the verdict and storage** | Only `ScanEngine` builds `Report` and calls `Database.save_report`; only `evaluate()` decides the verdict. Plugins return `list[Finding]` and at most receive an `Artifact` plus a namespaced `PluginCache`. | `core/pipeline.py`, `core/risk.py`, `storage/db.py`, `scanners/base.py` | Built-in plugins are first-party code and part of the TCB; third-party in-process plugin loading is disabled in code. |
| **Trust is explicit, never popularity** | Tools are trusted only when every `tools.lock` check passes. Human expectations come from CLI flags or a YAML manifest and are recorded with their source. A release-page URL is evidence only and is never fetched or treated as proof. | `trust/lockfile.py`, `trust/verifier.py`, `intake/expectations.py`, `scanners/artifact.py` | `tools.lock`, config and local state are trusted configuration; a same-user attacker can edit them (see §9). |
| **Identity is the exact SHA-256** | Artifacts, quarantine files, approval rows, cache keys and tool pins are keyed or compared by SHA-256, using `hmac.compare_digest` for pin/checksum comparisons where applicable. Filenames are display-only. | `intake/hashing.py`, `intake/quarantine.py`, `core/pipeline.py`, `cli/cmd_approve.py`, `trust/verifier.py` | SHA-256 proves byte identity, not safety. |
| **Least privilege** | Runs as a normal user; shared `core/permissions.py` removes inherited ACLs via `icacls` and rejects inherited `(I)` entries on Windows, or enforces `0700`/`0600` with no group/world bits on POSIX. Used for quarantine directories, dedicated `.vet` state directories, and database files plus `-wal`/`-shm`/`-journal` sidecars (shared-directory DBs harden only the DB files); hardening failures become `QuarantineError`/`StorageError`. Worker gets an allowlisted environment and fresh temporary cwd; no database path or API key enters the worker. | `core/permissions.py`, `intake/quarantine.py`, `storage/db.py`, `scanners/worker.py`, `core/config.py` | The worker runs as the same user; process isolation is not an OS sandbox. Owner-only state permissions do not protect against a same-user attacker. |
| **Record evidence** | Findings carry severity, status, title, evidence and structured `details`; `PluginRun` records version/tool/timing; `tool_verifications` records each pin check; downloads keep redirect chain and provenance; reports are versioned. | `core/models.py`, `core/pipeline.py`, `storage/db.py`, `reporting/*` | SQLite and quarantine metadata are not cryptographically tamper-evident. |
| **Operational errors are distinct from verdicts** | Expected `VetError` failures produce a clean stderr message and exit 3; unexpected exceptions are allowed to surface as bugs. Usage errors are remapped to exit 3 so they cannot be mistaken for `REJECT`. | `core/errors.py`, `cli/output.py`, `cli/main.py` | In scan-like commands, an operational error means no saved report from that run. |

### 2.3 Data types and verdict rules

The data model in `src/vet/core/models.py` uses frozen dataclasses and
`StrEnum` values:

- `Severity`: `INFO < LOW < MEDIUM < HIGH < CRITICAL`;
- `CheckStatus`: `COMPLETE` or `INCOMPLETE`;
- `Verdict`: `PASS`, `REVIEW` or `REJECT`.

`Finding.__post_init__` coerces `severity` and `status` to valid enum values
(an unknown literal raises rather than silently bypassing the rules),
deep-copies `details` so a plugin cannot mutate a finding after returning it,
populates `rule_id` from `details["rule_id"]` / `details["rule"]`, and derives
a stable 16-hex-character `fingerprint` from `(check, rule_id, severity,
status, title)` (excluding evidence/details so allowlist entries survive
volatile paths and timestamps). The pipeline deep-copies plugin findings again
at the boundary.

`evaluate(findings, *, policy=DEFAULT_POLICY, coverage=None, decisions=None,
sha256=None)` in `src/vet/core/risk.py` is a pure function of sorted findings,
coverage, policy and non-expired hash decisions:

1. Sort findings by `(check, severity.rank, status, rule_id, fingerprint,
   title, evidence)` so verdict, score and reasons never depend on plugin
   iteration order or wall-clock time.
2. Apply hard rules first: a SHA-256 blocklist hit or any HIGH/CRITICAL
   finding (including a mandatory-signature failure) yields `REJECT`.
3. Apply scoped allowlist suppressions only to COMPLETE LOW/MEDIUM non-signature
   findings for the exact SHA-256; suppressed findings contribute zero score
   and produce `SUPPRESSED:` reasons. Allowlisting never overrides REJECT,
   incomplete checks, signature failures or blocklist hits.
4. Compute the deterministic weighted score from unsuppressed COMPLETE
   findings (`info 0`, `low 1`, `medium 5`, `high 20`, `critical 50`, cap 100)
   under the frozen `RiskPolicy` (`policy_version = 1.0`; custom weights or
   thresholds bump the version deterministically). Every contribution is
   recorded in `score_breakdown`.
5. Cap at `REVIEW` if any check is INCOMPLETE or `coverage=partial`; otherwise
   `REJECT` from a hard rule wins, `REVIEW` for a positive score, `PASS` for
   zero score with full coverage.

Consequences:

- **HIGH/CRITICAL findings reject even when marked INCOMPLETE** (`complete=False`).
- **An empty findings list is REVIEW and incomplete**, never PASS; a plugin
  must return at least one finding.
- **PASS requires full coverage, all findings COMPLETE, and no unsuppressed
  finding above informational severity.**
- **A diagnostic subset (`--plugin` omitting a required check) is
  `coverage=partial`, capped at `REVIEW`, and refused by `vet approve` even
  with `--force`.**

Reasons are generated in a fixed order: `BLOCKLIST:` / `REJECT:` (including
mandatory-signature failures), `Also noted:`, `REVIEW:`, `INCOMPLETE:`,
`SUPPRESSED:`, `COVERAGE:` (`coverage=full|partial`) and `SCORE:`. The PASS
reason is:

> `No findings above informational severity, and every required check completed.`

| Finding mix / coverage | Verdict | `complete` |
| --- | --- | --- |
| `INFO COMPLETE` only, full coverage (for example, clean VirusTotal result) | PASS | `True` |
| `INFO COMPLETE` only, `coverage=partial` (`--plugin dummy` by default) | REVIEW | `True` |
| Unsuppressed `LOW/MEDIUM COMPLETE` only | REVIEW | `True` |
| Suppressed `LOW/MEDIUM COMPLETE`, zero score, full coverage | PASS | `True` |
| `LOW/MEDIUM INCOMPLETE` only | REVIEW | `False` |
| `HIGH/CRITICAL COMPLETE` or `INCOMPLETE` or blocklist hit | REJECT | `True` / `False` |
| no findings at all | REVIEW | `False` |

### 2.4 Required-check profiles and coverage guard

`RiskPolicy.required_check_profiles` lists the required plugins per scan
profile: `default` = `("virustotal",)` (matching `default_plugin_names()`),
`package` = `PACKAGE_PLUGIN_NAMES`, `repo` = `REPO_PLUGIN_NAMES`. Config
`risk.required_plugins` overrides the profile (`null` = use profile, `[]` =
disable the guard, non-empty list = explicit required set). `ScanEngine`
computes `CoverageInfo` from the effective plugin list and stores it in the
report alongside `policy_version`, `score` and `score_breakdown`; `record_approval`
refuses `coverage=partial` reports.

The only `default_enabled=True` plugin is still `virustotal`; Phase 3 local
engines, reputation lookups and package/repository plugins are opt-in
(`default_enabled=False`) or part of the recommended package/repo profiles.
A clean VirusTotal record is an `INFO COMPLETE` finding and produces `PASS` on
the default profile; `vet scan file --plugin dummy` is a diagnostic subset and
is capped at `REVIEW` unless `dummy` is explicitly made required in config. A
confidential scan never passes because each skipped external lookup is
recorded as INCOMPLETE. A missing VirusTotal API key, disabled lookup, network
error or missing record is `LOW INCOMPLETE` and therefore `REVIEW`.

## 3. System context and trust boundaries

### 3.1 Actors, components and external systems

| Actor or system | Role | Trust position |
| --- | --- | --- |
| Local user | Chooses files/URLs, supplies expectations, runs commands, reads reports, records approvals. | Trusted to make their own approval decision; their expectations are human input, not proof. |
| Artifact under inspection | A local file, downloaded file or archive member. | Untrusted input; never executed or installed. |
| Download server | Serves bytes over HTTPS. | Untrusted content source. TLS authenticates the endpoint and protects transport; neither proves the software is safe. |
| Reputation/metadata APIs (VirusTotal, MalwareBazaar, OSV.dev, OpenSSF Scorecard) | Return hash reputation, vulnerability, dependency and score evidence. | Untrusted external evidence. By default only SHA-256 hashes leave the machine for VT/MalwareBazaar (no uploads/sample downloads); with the explicit per-scan VirusTotal upload opt-in only, a confirmed no-record non-confidential file is uploaded to VirusTotal and joins its dataset. OSV receives parsed package names/versions; Scorecard receives the repository/commit identity. Disabled or confidential lookups are INCOMPLETE and confidential scans never upload. |
| Package/repository services (PyPI, npm, GitHub API/codeload) | Supply package/repository metadata and archives to quarantine. | Untrusted content/metadata sources over HTTPS; intake verifies registry digests where provided, records missing metadata, and never executes/installs downloaded code. Optional tokens are never logged. |
| Windows OS, ACLs, Job Objects, certificate stores | Enforce file permissions, process-tree termination, Authenticode status and trust roots. | In the TCB; a compromised Windows install or certificate store defeats these checks. |
| PowerShell and `Get-AuthenticodeSignature` | Inspects Authenticode metadata for artifacts and tools. | Invoked by the core as an OS mechanism; inherits the process environment. |
| Pinned external tools (local engines, guarddog and Phase 4 adapters) | Defender `MpCmdRun.exe`, ClamAV `clamscan.exe`, YARA `yara64.exe`; `guarddog` and the nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) are registered adapters with no pins yet. | Not trusted by default; must verify against `tools.lock` before the worker starts. Defender is trusted; ClamAV/YARA are explicit weak `sha256-pin` entries pending human approval; guarddog and all nine Phase 4 tools are unpinned/pending and fail closed without a worker. Grype also requires a separately verified `syft` extra tool. |
| YARA ruleset manifest (`rules/yara/manifest.yaml`) | Pins 10 rule files (6 vendored `signature-base` files plus 4 project-local `vet/` files) with provenance, hashes and retrieval date. | Trusted repository configuration reviewed like code; hashes, non-empty set, file containment and age limit are verified by core preflight and the worker; failures are INCOMPLETE. |
| Semgrep ruleset manifest (`rules/semgrep/manifest.yaml`) | Pins 4 project-local VET rule files (`source`, `license`, `retrieved_at`, `files` entries with per-file SHA-256/source/license). | Trusted repository configuration reviewed like code; manifest structure, path containment, hashes, non-empty set and age limit are verified by core preflight; the worker re-hashes verified rule copies before running Semgrep; failures are INCOMPLETE. |
| Detached-signature verifiers | `gpg`, `minisign` or `cosign` checking artifact signatures. | Currently resolved from `PATH`; trusted local executables, not yet pinned or worker-routed. |
| Local state (`vet.db`, quarantine, logs, `tools.lock`, config, `.venv`) | Persistence, configuration and trust anchors. | Quarantine and dedicated `.vet` state directories plus database files/sidecars are owner-only permission-hardened via `core/permissions.py` (shared-directory databases harden only DB files); still not tamper-evident against a same-user attacker. |
| Desktop browser | Opens a locally written HTML report. | The HTML is self-contained, escaped, script-free and makes no external requests. |

### 3.2 Context diagram

```text
                               +----------------------+
                               |      Local user      |
                               | CLI / desktop GUI    |
                               +----------+-----------+
                                          | intent, expectations, approval
                                          v
 +------------------+          +----------+-----------+          +----------------------+
 | Local file       |   read   |                      |  HTTPS   | Download server      |
 | (untrusted)      | -------> |                      | -------> | (untrusted content)  |
 +------------------+          |                      |          +----------------------+
                               |         vet          |
 +------------------+  state   |  intake -> checks    |  SHA-256 +----------------------+
 | quarantine/      | <------> |  -> verdict -> DB    | -------> | VirusTotal API       |
 | .vet/ config/    |          |  -> reports          |          | (untrusted evidence) |
 | tools.lock       |          +----+------------+----+          +----------------------+
 +------------------+               |            |
                                    |            | local OS identity/process mechanisms
                                    v            v
                         +------------------+  +---------------------------+
                         | worker process   |  | PowerShell Authenticode,  |
                         | pinned scanners  |  | gpg / minisign / cosign   |
                         +------------------+  +---------------------------+
```

### 3.3 Trust boundaries and controls

| Boundary | What crosses it | Controls in the current code | Residual / assumption |
| --- | --- | --- | --- |
| Untrusted file → intake | Bytes, filename, extension, archive member names. | Read-only opens; 4 KiB magic-byte classification; extension-mismatch flag; safe extractor rejects traversal/absolute/drive/ADS/backslash/duplicate/symlink/hardlink/special entries; declared and actual size/ratio/entry limits. | Extension mismatch is displayed but is not itself a finding. Archive limits are per archive; no global scan time budget. |
| Network → intake | HTTPS bodies, headers, redirects. | HTTPS-only, host required, no embedded credentials; manual redirect handling with every target re-validated; redirect count and size caps; streaming hashes; URL secrets stripped from logs/errors. | Private, loopback and metadata addresses are allowed by design (user-supplied URL, no SSRF boundary). Host, path and quarantine path are still logged. |
| Core → external lookups | The artifact's SHA-256 and provider API key (VT/MalwareBazaar); parsed dependency name/version (OSV); repository/commit (Scorecard); package/repository metadata query (GitHub/registries). With the explicit VirusTotal upload opt-in only: the artifact's file bytes via `POST /files` or a verified VirusTotal HTTPS upload URL (files >32 MB), the analysis ID, and the resulting report. | Hash-only VT/MalwareBazaar endpoints by default (never upload/download samples); VirusTotal upload only after a confirmed `NotFoundError` 404 for the exact SHA-256 and only when the per-scan flag/checkbox is set (no config key; never on confidential scans, archive children inherit confidentiality); re-hash the exact file handle (size + SHA-256) before sending; reject upload URLs that are not HTTPS on the configured VirusTotal host/port or contain credentials; upload/poll/timeout/cancel/network/429/5xx/malformed failures are LOW INCOMPLETE and not cached; optional API/token values and upload-URL capability tokens never logged or cached; strict response validation; generic provider cache with TTL/version/config keys, local throttling and `Retry-After`; explicit `--refresh-lookups` / GUI refresh deletes cached result rows for selected `external_lookup` providers while preserving throttle/back-off metadata (never on confidential scans); upload opt-in bypasses a cached no-record row but still reuses a cached found report. Per-file confidential marker skips every `external_lookup` plugin with explicit LOW INCOMPLETE findings (children inherit it). | Hash lookups reveal the hash to the provider, OSV/GitHub/registry/Scorecard reveal names/identities; opt-in upload sends full file bytes to VirusTotal and the file joins its dataset (may be shared with partners); cached reputation can be stale within TTL unless refreshed; public API rate limits can make scans incomplete; an upload accepted before a later failure is recorded in the finding (`uploaded_by_vet`, `analysis_id`) even though the result is incomplete. |
| Core → plugin | Immutable `Artifact`; optional namespaced `PluginCache`; built-in plugin runs in-process. | Plugin contract; output deep-copied; invalid/empty/exception becomes `INCOMPLETE`; plugins never receive `Database`, API keys, approvals or verdict control; third-party in-process loading disabled. | Built-ins are TCB code. A bug in a built-in is a core bug and can only be contained by the wrapper into INCOMPLETE, not sandboxed. |
| Core → worker → external tool | JSON request with artifact path, SHA-256, file type, adapter and non-secret options; verified extra-tool paths for adapters declaring `extra_tools`; tool output. | Required tool and every extra tool verified against `tools.lock` first; plugin preflight (for example YARA/Semgrep manifest/hash/age) before the worker starts; fresh temporary cwd; allowlisted environment; timeout; 256 KiB output cap; process-tree termination; cancellation terminates the tree; validated response with forced `check=adapter`; no database path or `VET_*`/API-key environment. Adapters: `defender`, `clamav`, `yara`, `guarddog`, `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype` (+ `selftest`). Source scanners extract package/repository archives with the guarded extractor into temporary trees and never execute source, package managers, build scripts or tests; Syft/Grype output is validated as SPDX/CycloneDX evidence; gitleaks findings store only redacted metadata. | Worker and tool run as the same user, not in an OS sandbox. ClamAV/YARA pins are pending human approval; guarddog and all nine Phase 4 tools are unpinned/pending. Phase 4 external tools can still reach the network and read local files as the user; their reports are heuristic evidence, not a verdict. |
| Core/worker → rule manifests | Pinned YARA/Semgrep manifest paths, rule file bytes/hashes, retrieval age and provenance. | `rules/yara/manifest.yaml` and `rules/semgrep/manifest.yaml` are validated in core preflight before the worker starts; YARA/Semgrep adapters re-verify supplied rule SHA-256 values in the worker (Semgrep also copies rules to a temp directory and re-hashes the copies); missing/changed/stale/malformed/empty/traversing paths are INCOMPLETE. | Rule manifests are trusted repository configuration; a same-user attacker able to rewrite both manifest and rules can alter results, and rule snapshots can age into INCOMPLETE until refreshed. |
| Core → `tools.lock` / tool binary | Pin data, binary content, Authenticode metadata, signatures, versions. | Strict TOML loader; unknown keys/methods rejected; every check must pass; failed check reasons recorded; verification history stored in SQLite. | `tools.lock` and the local state are only as safe as the local user account and OS. `sha256-pin` is deliberately weak. |
| Core → PowerShell Authenticode inspector | Artifact/tool path, PowerShell script, JSON result. | `-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand` with UTF-16LE script; timeout; status enum mapping, not localized text. | Inspector inherits the full process environment and relies on the local Windows certificate stores; non-Windows hosts return `Unsupported` (fail closed). |
| Core → detached verifier | Artifact path, signature path, expected identity/issuer, verifier subprocess. | Explicit argv, timeout, no keyserver lookup; exact identity comparison; `valid`, `invalid`, `identity_mismatch` and `unavailable` mapped separately. | `gpg`/`minisign`/`cosign` come from `PATH`, are not pinned in `tools.lock`, are not worker-routed and inherit the process environment/local keyring. |
| Finding text → terminal/JSON/HTML | Dynamic names, URLs, evidence, details, error text. | Terminal uses `rich.text.Text` for dynamic values; HTML escapes every value with `html.escape(..., quote=True)`, has inline CSS, no scripts and no external resource loads; JSON uses standard serialization. | Download/VT code redacts URL secrets and API keys; quarantine paths, URL hosts/paths and other metadata can still appear in logs and reports. |
| User → approval | A SHA-256, note, optional `--force` (CLI) or note + confirmation + explicit force checkbox (GUI). | Shared `core.approval.record_approval` service: full 64-hex SHA-256 required; non-empty note; latest scan for the hash must exist; REJECT refused unless forced; verdict never changes; warning when latest verdict is not PASS. | No authentication of the approver and no database write protection; `--force` deliberately permits a documented override. |
| Core → SQLite and local files | Reports, findings, approvals, caches, tool checks, quarantine files, logs. | Per-operation short-lived connections, foreign keys, busy timeout, transactions, `StorageError` translation; `Database.initialize()` re-hardens dedicated state directories and every existing DB file/sidecar via `core/permissions.py` (owner-only ACL / `0700`–`0600`; shared-dir DB only files; failure aborts with `StorageError`); quarantine uses the same helper for its root. | SQLite is not tamper-evident or signed; owner-only permissions protect against other local accounts, not same-user editing; shared directories keep their parent ACL/mode. |

## 4. Layered architecture and code map

### 4.1 Layered view

Dependencies run conceptually downward; orchestration wires the layers
together. There is no service locator or global database singleton: callers
construct the objects they need, which also makes fakes and fixed clocks easy
to inject in tests.

```text
+--------------------------------------------------------------------------------------+
| Entrypoints                                                                          |
|   cli/*     Typer app, commands, CliState, exit codes, report presentation          |
|   gui/*     Tkinter window, drag/drop fallback, GuiScanService, pure helpers         |
+------------------------------------------+-------------------------------------------+
                                           | calls core public operations
+------------------------------------------v-------------------------------------------+
| Orchestration and domain                                                             |
|   core.pipeline (ScanEngine)   core.risk (evaluate)   core.models (immutable data)   |
|   core.config (YAML/env)       core.logging            core.errors (VetError tree)   |
+----------+-------------------+------------------+------------------+------------------+
           |                   |                  |                  |
           v                   v                  v                  v
+------------------+ +-----------------+ +------------------+ +----------------------+
| Intake           | | Scanners        | | Trust            | | Storage / reporting  |
| hashing,         | | base/registry,  | | lockfile,        | | Database,            |
| filetype, local, | | dummy,          | | verifier,        | | SqlitePluginCache,   |
| expectations,    | | virustotal,     | | authenticode,    | | terminal, JSON,      |
| download,        | | artifact,       | | signatures       | | escaped HTML         |
| quarantine,      | | archive, worker | +------------------+ +----------------------+
| archive          | +--------+--------+
+------------------+          |
                              v
                   +---------------------+
                   | OS / external tools |
                   +---------------------+
```

The plugin registry is the explicit composition seam: it maps plugin names
to concrete builders in `scanners/` and gives each plugin a storage handle
scoped to the cache. `core.pipeline` imports the intake, scanner, storage and
trust modules it coordinates; that is intentional orchestration, not a
dependency leak.

### 4.2 Source code map

| Path | Responsibility | Key functions / classes |
| --- | --- | --- |
| `src/vet/__init__.py`, `__main__.py` | Version (`0.1.0`) and `python -m vet` entry point. | `VET_VERSION`, `main()` |
| `src/vet/cli/main.py` | Typer app, global `--config`/`--version`, command registration, exit-code-3 remap for usage errors. | `app`, `main_callback`, `_remap_usage_error_exit_code` |
| `src/vet/cli/context.py`, `output.py` | Lazy config/log/database state; console, exit codes, validation, report output. | `CliState`, `fail`, `validate_report_options`, `present_report`, `verdict_exit_code` |
| `src/vet/cli/cmd_*.py` | One module per command: `scan`, `download`, `package`, `repo`, `report`, `history`, `approve`, `gui`, `tools`. | `scan`, `download`, `package`, `repo`, `report`, `history`, `approve`, `gui`, `tools_list`, `tools_verify` |
| `src/vet/gui/__main__.py`, `app.py` | Tkinter launcher and window state machine; injected service/open-URI hooks for tests; plugin/confidential/archive/refresh/opt-in-upload options, package/repo inputs, progress/cancel, approval dialog, notices and subject/signature/tool/archive rendering. | `run_gui`, `create_root`, `VetApp`, `ScrollableFrame` |
| `src/vet/gui/service.py`, `presentation.py` | Reuses the shared core workflow on a worker thread; pure display helpers with no Tk imports. | `GuiScanService.scan`, `.scan_package`, `.scan_repo`, `.approve`, `ScanOutcome.write_html`, `choose_drop_target`, `scanner_notices`, `scanner_run_text`, `subject_rows`, `signature_text`, `archive_children`, `verdict_*` helpers |
| `src/vet/core/models.py` | Immutable data model, JSON round-trips, UTC timestamp helpers, typed package/repository subjects and signature records. | `Artifact`, `Finding`, `PluginRun`, `Report`, `Approval`, `PackageSubject`, `RepoSubject`, `Severity`, `CheckStatus`, `Verdict`, `to_iso`, `from_iso` |
| `src/vet/core/config.py`, `logging.py`, `errors.py` | Strict YAML/env configuration (external lookups, engines, Phase 4 static/source/dependency engine sections, package/repo, guarddog, privacy, tools); rotating `vet.*` log setup; user-facing error hierarchy. | `load_config`, `Config.redacted`, `setup_logging`, `VetError` |
| `src/vet/core/permissions.py` | Shared owner-only permission hardening for state/quarantine directories and files. | `PermissionHardeningError`, `harden_directory`, `harden_file`, `icacls_executable` |
| `src/vet/core/risk.py` | Deterministic finding-to-verdict rules and reasons. | `evaluate` |
| `src/vet/core/pipeline.py` | Single scan orchestrator, plugin gating/dispatch, required+extra tool verification, preflight, confidential skips, upload-opt-in forwarding (cleared for confidential), cancellation, TOCTOU integrity, archive coordination, report persistence, structured workflow logging. | `ScanEngine.scan_path`, `scan_artifact`, `_scan_with_plugins`, `_run_plugin`, `_handle_archive`, `_verify_tool`, `new_scan_id` |
| `src/vet/core/workflow.py`, `approval.py` | Shared CLI/GUI workflows: plugin resolution and local/package/repo scan orchestration (including `refresh_lookups` and `upload_to_virustotal` forwarding); shared human-approval validation and persistence. | `scan_local`, `scan_package`, `scan_repo`, `resolve_scan_plugins`, `record_approval`, `ApprovalOutcome` |
| `src/vet/intake/hashing.py`, `filetype.py`, `local.py` | Chunked hashes; magic-byte classification + extension check; local artifact construction and snapshot-to-quarantine. | `hash_file`, `Hasher`, `classify_bytes`, `detect_file_type`, `build_local_artifact`, `snapshot_to_quarantine` |
| `src/vet/intake/expectations.py` | Parse CLI expectations and YAML manifests (including `confidential`); validate before any scan/network. | `build_expectation`, `ExpectationError` (defined in `core.errors`) |
| `src/vet/intake/download.py` | HTTPS-only download, manual redirects, streaming size cap, sanitized failures, quarantine commit. | `download_to_quarantine`, `validate_download_url` |
| `src/vet/intake/package.py`, `repo.py` | HTTPS package (PyPI/npm) and GitHub repository intake into quarantine; digest/SRI verification, static script/metadata extraction, optional API tokens never logged, missing metadata recorded, nothing executed or installed. | `fetch_package`, `fetch_repo`, `parse_repo_url`, package/repository subject helpers |
| `src/vet/intake/quarantine.py` | Hardened quarantine layout, atomic commit, sidecars, extraction directories, tree removal; directory hardening delegates to `core.permissions` and wraps failures as `QuarantineError`. | `Quarantine`, `harden_directory`, `remove_tree` |
| `src/vet/intake/archive.py` | Guarded ZIP/tar extraction and `looks_like_archive`. | `extract_archive`, `looks_like_archive` |
| `src/vet/scanners/base.py`, `registry.py` | Plugin protocol (including the optional `bind_cancel_event` hook and `extra_tools` declaration), metadata, trust classes, builder registry for 23 plugins, plugin selection, per-scan `upload_to_virustotal` builder option. | `ScannerPlugin`, `ExternalScannerPlugin`, `PluginMetadata`, `available_plugins`, `resolve_plugin_names`, `build_plugins` |
| `src/vet/scanners/dummy.py`, `virustotal.py`, `artifact.py`, `archive.py` | Baseline built-in plugins (`VirusTotal` includes default hash-only lookup and explicit opt-in upload/poll flow). | `DummyCheck`, `VirusTotalPlugin`, `ArtifactProvenancePlugin`, `ArchivePlugin` |
| `src/vet/scanners/malwarebazaar.py`, `osv.py`, `lockfiles.py`, `provider_cache.py`, `package_provenance.py`, `repo_provenance.py`, `typosquat.py`, `scorecard.py` | Phase 3B/3C built-in plugins and shared provider cache/lockfile parsers. | `MalwareBazaarPlugin`, `OsvPlugin`, `parse_lockfile`, `ProviderCache`, `PackageProvenancePlugin`, `RepoProvenancePlugin`, `TyposquatPlugin`, `ScorecardPlugin` |
| `src/vet/scanners/engines.py`, `external.py`, `yara_rules.py`, `semgrep_rules.py` | External engine plugins and 13 worker-side adapters (`defender`, `clamav`, `yara`, `guarddog`, `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`), argument construction/output parsing/finding normalization, guarded source-tree extraction and SBOM validation, and YARA/Semgrep rule-manifest verification. | `DefenderPlugin`, `ClamAVPlugin`, `YaraPlugin`, `GuarddogPlugin`, `CapaPlugin`, `FlossPlugin`, `DiePlugin`, `SemgrepPlugin`, `BanditPlugin`, `GitleaksPlugin`, `OsvScannerPlugin`, `SyftPlugin`, `GrypePlugin`, `ADAPTERS`, `load_rule_manifest`, `ruleset_for_worker`, `load_semgrep_rule_manifest` (`load_rule_manifest` in `semgrep_rules.py`), `semgrep_ruleset_for_worker` |
| `src/vet/scanners/worker.py` | External tool process boundary and JSON protocol (worker module dispatches to `external.ADAPTERS`; requests may carry verified `tool` and `tools` paths). | `execute_worker`, `worker_environment`, `_parse_response`, `main` |
| `src/vet/trust/lockfile.py`, `models.py`, `verifier.py` | Parse/validate `tools.lock`; pin and verification records; single tool-verification path. | `load_lockfile`, `ToolPin`, `TrustManager.verify`, `verify_all` |
| `src/vet/trust/authenticode.py`, `signatures.py` | Windows Authenticode inspector; GPG/minisign/cosign detached verification. | `inspect_pe_windows`, `verify_detached_signature` |
| `src/vet/storage/db.py` | SQLite schema v3 (idempotent v1/v2 -> v3 migration), repositories, hash allow/block tables, cache (including result-only refresh), plugin cache handle, state/DB permission hardening on every initialize. | `Database`, `Database.initialize`, `_secure_permissions`, `Database.cache_clear_results`, `SqlitePluginCache` |
| `src/vet/reporting/serialize.py`, `terminal.py`, `html_report.py` | Schema-v2 JSON, Rich terminal output, self-contained HTML. | `report_to_dict`, `report_to_json`, `render_terminal`, `render_html` |

### 4.3 Composition and dependency injection

- **CLI:** `CliState` is created in the root callback and lazily loads
  `Config` and calls `setup_logging` on first `.config` access; `.db` lazily
  constructs `Database`. Commands then construct `ScanEngine` explicitly.
- **Pipeline:** `ScanEngine(config, db, *, trust=None, clock=utc_now)` accepts
  an optional pre-built `TrustManager` and clock. When no trust manager is
  injected, `_trust_manager()` lazily loads `tools.lock` and builds one with
  the configured PowerShell path and timeout. Tests inject fake trust
  managers, inspectors and clocks.
- **Plugins:** `build_plugins(config, db, names)` resolves names in order and
  calls the builder for each, passing `SqlitePluginCache(db, provider=name)`.
  `build_builtin_plugin(name, config, db)` is the direct path used when the
  pipeline auto-enables `artifact`.
- **GUI:** `run_gui` builds `GuiScanService(config_path)` and injects it into
  `VetApp`; tests can inject a fake service and a fake `open_uri`. The GUI
  service reloads configuration and logging on each scan and creates a fresh
  `Database` rather than sharing CLI state.
- **Intake/trust helpers:** the artifact plugin can receive an injected
  inspector or signature verifier; the VirusTotal plugin accepts an injected
  `httpx.Client` and `now_fn`; the worker and detached verifier accept fake
  runners in tests.

## 5. Runtime walkthroughs

### 5.1 `vet scan <file>`: local scan path

```text
vet scan FILE [--plugin ...] [expectations] [--snapshot] [--scan-archives]
  |
  +-> CliState.config (load YAML + env, set up logging)
  +-> validate_report_options(--format, --output)
  +-> build_expectation(CLI flags + optional --manifest)      [before reading target]
  +-> _resolved_plugins(--plugin, --scan-archives)
  |
  v
ScanEngine.scan_path(FILE, plugins, snapshot, expectation)
  +-> build_local_artifact(FILE)                read-only hashes + type + local_path
  +-> [expectation is attached]                 replace(artifact, expectation=...)
  +-> [snapshot] snapshot_to_quarantine(...)    verified immutable copy, quarantined=True
  |
  v
ScanEngine.scan_artifact(artifact, plugins)
  +-> build_plugins(...)                        one namespaced SqlitePluginCache per plugin
  +-> _scan_with_plugins(artifact, plugins)
  +-> db.save_report(report)                    scan row + parent findings in one transaction
  |
  v
db.get_latest_approval(report.artifact.sha256)
  +-> present_report(...)                       terminal / JSON / HTML
  +-> exit 0 (PASS), 1 (REVIEW) or 2 (REJECT)
```

Details of the middle step, `_scan_with_plugins`:

1. **Effective plugin list.** Start with the selected plugin list. If
   `artifact.expectation` is non-empty and no selected plugin is named
   `artifact`, append a fresh built-in `artifact` plugin. The selected order
   is preserved, so the auto-added provenance check runs last.
2. **In-place detection.** A scan is “in place” only when the artifact is not
   quarantined, has no parent (`parent_sha256 is None`), has a
   `source.local_path`, and is at `depth == 0`. Downloads, snapshots and
   archive members are immutable and skip re-hashing.
3. **Pre-scan integrity check.** For an in-place artifact, re-hash the file
   before any plugin runs. A mismatch or unreadable file becomes the single
   integrity finding and all plugin execution is skipped.
4. **Plugin loop.** For each plugin:
   - `ArchivePlugin` is intercepted by `_run_archive_plugin`, which delegates
     to `_handle_archive` and can recurse into child artifacts (§5.4);
   - every other plugin goes through `_run_plugin` (§6.3);
   - after each plugin whose `metadata.execution == "external"`, re-hash an
     in-place artifact; stop early on mismatch;
   - after the loop, re-hash an in-place artifact once more.
5. **Discard on change.** If any integrity check failed, all findings,
   plugin runs and children are replaced by a single `LOW / INCOMPLETE`
   finding with `check="integrity"`. The report therefore cannot PASS and
   contains no result derived from stale bytes.
6. **Signature enrichment.** If no integrity failure occurred, the first
   finding whose `details["signature"]` parses as a `SignatureInfo` is copied
   onto `artifact.signature` for top-level display in reports. This is
   presentation enrichment; the original finding remains authoritative.
7. **Evaluate and build the report.** `evaluate(findings)` returns
   `verdict`, `complete` and `reasons`. `now = clock()` supplies `scan_id`
   (`YYYYMMDD-HHMMSS-<6 random hex>`) and `created_at`. The report embeds the
   artifact, findings, runs, children and `report_schema_version = 2`.
8. **Persist and present.** `scan_artifact` saves the root report. The CLI
   then loads the latest approval **by the artifact's full SHA-256** (not by
   filename), attaches it only at presentation time, renders the report and
   exits with the verdict code.

Important failure behavior: invalid expectations, an unknown plugin, a bad
config, a missing target file or a storage failure raises a `VetError`; the
CLI prints `Error: ...` to stderr and exits 3. A plugin-level failure does
not abort the scan: it becomes an `INCOMPLETE` finding and still yields a
saved report.

### 5.2 `vet download <url>`: download and quarantine path

1. Validate `--format`/`--output`; reject any explicit `--format` or
   `--output` together with `--no-scan`; build and validate expectations
   **before** any network access.
2. Resolve configuration with a possible `--max-size-mb` replacement.
3. `download_to_quarantine(url, quarantine, config)`:
   - ensure the quarantine root is hardened and its subdirectories exist;
   - validate the URL (HTTPS, host, no embedded credentials);
   - follow 301/302/303/307/308 redirects manually, re-validating each
     target and recording a `RedirectHop`;
   - stream the body in 64 KiB chunks into `.incoming/<uuid>.part`, hashing
     while writing and enforcing the declared-content-length cap and the
     actual-byte cap;
   - on error, remove the partial file; on success, commit it to
     `files/<sha256>` and write `meta/<sha256>.json`.
4. With `--no-scan`, print the download summary and exit **0**. No verdict
   exists, so this is not a clean result.
5. Otherwise attach the expectation to the quarantined artifact
   (`quarantined=True`, download `SourceInfo` preserved) and call
   `ScanEngine.scan_artifact`, which runs the same `_scan_with_plugins` path
   as §5.1, then load the latest approval, render and exit 0/1/2.

Duplicate bytes keep the first stored file and the first provenance sidecar.
If the file exists but its sidecar is missing, a repeat commit repairs the
sidecar and removes the new incoming copy; it does not replace the file.

### 5.3 Provenance expectations and verification path

Expectations are inputs, not proof. They arrive from CLI flags and/or a YAML
manifest; CLI fields override manifest fields per field.
`build_expectation` validates every value before any scan or download, and
`expectation_source` records `cli`, `manifest`, `cli+manifest` or empty.

```text
CLI flags / YAML manifest
  -> ProvenanceExpectation on Artifact
  -> non-empty expectation => auto-enable built-in `artifact` plugin
  -> checksum check + optional release-page evidence + signature check
  -> findings (+ details["signature"] on the signature finding)
  -> core signature enrichment -> Report.artifact.signature
```

`ArtifactProvenancePlugin.run` always performs the checksum check, adds a
release-page finding when a URL was supplied, and performs one signature
check selected as follows:

- `signature_type` is `authenticode`, or it is absent and
  `expected_publisher` is present -> Windows Authenticode;
- `signature_type` is `gpg`, `minisign` or `cosign` -> detached verification;
- otherwise -> `LOW INCOMPLETE` (no signature check was performed).

| Check | Condition | Finding | Effect |
| --- | --- | --- | --- |
| Checksum | No expected SHA-256 | `LOW INCOMPLETE` | REVIEW |
| Checksum | SHA-256 matches (constant-time comparison) | `INFO COMPLETE` | none |
| Checksum | SHA-256 differs | `CRITICAL COMPLETE` | REJECT |
| Release page | Any supplied URL | `INFO COMPLETE`, evidence-only flag, never fetched | none |
| Authenticode | Inspector status is empty, `Unsupported`, `Error` or `UnknownError` | `LOW INCOMPLETE` | REVIEW |
| Authenticode | Status `NotSigned` | `MEDIUM COMPLETE` | REVIEW |
| Authenticode | `Valid` but no expected publisher | `LOW INCOMPLETE` | REVIEW |
| Authenticode | `Valid` and normalized company matches expected publisher | `INFO COMPLETE` | none |
| Authenticode | `Valid` and company does not match | `CRITICAL COMPLETE` | REJECT |
| Authenticode | Any other non-`Valid` status (`HashMismatch`, `NotTrusted`, etc.) | `CRITICAL COMPLETE` | REJECT |
| Detached | Verifier returns `valid` and `valid=True` | `INFO COMPLETE` | none |
| Detached | `invalid` or `identity_mismatch` | `CRITICAL COMPLETE` | REJECT |
| Detached | `unavailable`, missing file/executable, timeout | `LOW INCOMPLETE` | REVIEW |

A supplied signature type with missing required signature fields is rejected
earlier by `build_expectation` (`ExpectationError`, exit 3), not turned into
a finding. A matching checksum or valid signature only shows consistency or
signing identity; it is never treated as proof that the software is harmless.

### 5.4 Archive expansion path and verdict aggregation

`--scan-archives` (or `--plugin archive`) selects the built-in
`ArchivePlugin`. Its `run` method always raises because the pipeline
intercepts it. `_run_archive_plugin` calls `_handle_archive` and maps any
unexpected exception to a `LOW INCOMPLETE` “Archive check failed to complete”
finding.

`_handle_archive` flow:

1. `looks_like_archive(path, file_type)` is false -> `INFO COMPLETE` “Not an
   archive”, no children.
2. Artifact `depth >= archive.max_depth` -> `LOW INCOMPLETE` “Archive nesting
   depth limit reached”; no extraction.
3. Create a fresh extraction directory under
   `quarantine/.extracted/<parent_sha256>/<nonce>/`; failure -> `LOW
   INCOMPLETE`.
4. Call `extract_archive(path, extraction_dir, limits)`:
   - unsafe structure or a size/entry/ratio limit -> `HIGH COMPLETE` “Unsafe
     archive rejected” (REJECT), extraction tree removed;
   - unsupported/encrypted/corrupt archive -> `LOW INCOMPLETE` “Archive could
     not be safely unpacked”, tree removed;
   - other exception -> `LOW INCOMPLETE`, tree removed.
5. On success, add `INFO COMPLETE` “Archive safely unpacked (N file(s))”
   with `details["extracted_dir"]`.
6. For each extracted regular file: hash it, detect its type, and build a
   child `Artifact` with `subject_kind="archive_member"`,
   `parent_sha256=artifact.sha256`, `container_path`, `depth+1`,
   `quarantined=True`, an empty `ProvenanceExpectation` and empty
   `SourceInfo`. Scan it recursively with `_scan_with_plugins(child,
   base_plugins)`; because `archive` is in `base_plugins`, nested archives
   recurse until the depth limit.
7. A read failure or a child-scan exception becomes a `LOW INCOMPLETE`
   aggregate finding for that member; other members still run. Child reports
   are embedded in `children`; their findings are not persisted as top-level
   `scans` rows.

Child verdict aggregation (`_aggregate_child_finding`, recorded with
`check="archive"`):

| Child report | Aggregate finding | Parent effect |
| --- | --- | --- |
| `REJECT`, `complete=True` | `HIGH COMPLETE` “Archive member rejected” | REJECT |
| `REJECT`, `complete=False` | `HIGH INCOMPLETE` “Archive member rejected” | REJECT, parent `complete=False` |
| Not complete and not REJECT | `LOW INCOMPLETE` “Archive member scan incomplete” | REVIEW, parent `complete=False` |
| `REVIEW`, `complete=True` | `MEDIUM COMPLETE` “Archive member requires review” | REVIEW |
| `PASS`, `complete=True` | `INFO COMPLETE` “Archive member passed” | none |

The summary finding and the aggregate findings are all evaluated again by
the parent’s `evaluate(findings)` call; the aggregate severities are chosen
so the parent inherits the worst child result and any incompleteness.

Extraction trees from **successful** unpacks are intentionally left under
`quarantine/.extracted/` so findings can reference them; there is no cleanup
job yet. Failed extraction trees are removed immediately.

### 5.5 Tool-gated external plugin path

All 13 real external adapters (`defender`, `clamav`, `yara`, `guarddog`,
`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`,
`grype`) use the same boundary; the worker’s `selftest` adapter is kept for
protocol tests:

```text
plugin.metadata.execution == "external"
  -> must subclass ExternalScannerPlugin and declare requires_tool
  -> TrustManager.verify(requires_tool) against tools.lock
  -> result stored in tool_verifications (trusted or not)
  -> not trusted/pending: LOW INCOMPLETE "Skipped: required tool ... is not trusted"
     (evidence lists the pending/approval reason; no worker is started,
      and extra tools are not checked)
  -> trusted:
       for each extra_tools entry (logical_name -> tools.lock name):
         TrustManager.verify(extra_tool_name) against tools.lock
         -> result stored in tool_verifications (trusted or not)
         -> not trusted/missing path:
              LOW INCOMPLETE "Skipped: required extra tool '<name>' is not trusted"
              (details={"extra_tool": name}; no worker is started, even if the
               adapter would only use the extra tool in another mode)
       plugin.preflight(artifact)                 # e.g. YARA/Semgrep manifest preflight
       -> problem: LOW INCOMPLETE without starting the worker
       -> preflight exception: LOW INCOMPLETE "External plugin preflight failed"
       plugin.build_worker_request(artifact) + plugin.worker_command()
         (request includes "tool" only when needs_tool_path=True)
         (request includes "tools" only when extra_tools paths were verified)
       -> execute_worker(request, command, timeout=metadata.timeout_seconds,
                         cancel_event=...)        # cancellation kills process tree
       -> validate protocol, ok, non-empty findings, forced check=adapter
       -> surface tool_version/signature_db_version/exit_code onto PluginRun
       -> deep-copy findings into the scan; or LOW INCOMPLETE on any failure
  -> record PluginRun with tool, tool_version, signature_db_version,
     tool_verified, exit_code, timed_out, worker_version, sandbox_mode="process"
```

All nine Phase 4 plugins (`capa`, `floss`, `die`, `semgrep`, `bandit`,
`gitleaks`, `osv_scanner`, `syft`, `grype`) are optional opt-ins with
`default_enabled=False` and are not part of `PACKAGE_PLUGIN_NAMES` or
`REPO_PLUGIN_NAMES`. Their tool names are `capa`, `floss`, `die`, `semgrep`,
`bandit`, `gitleaks`, `osv-scanner` (adapter `osv_scanner`), `syft` and
`grype`; `grype` declares `extra_tools={"syft": "syft"}`. None is pinned in
`tools.lock` in this baseline, so each currently fails closed at the trust
check as pending and starts no worker. YARA and Semgrep preflight findings are
titled `Pinned YARA ruleset is missing, changed or stale` and `Pinned Semgrep
ruleset is missing, changed or stale`.

Confidential handling happens before plugin dispatch: if `artifact.confidential`
is set, every plugin whose metadata declares `external_lookup=True` (VT,
MalwareBazaar, OSV, Scorecard and any future external provider) is skipped with
an explicit `LOW INCOMPLETE` finding `External lookup skipped: <name>` and a
`PluginRun`; it is never silently omitted. Archive children inherit
`confidential`. Cancellation is checked between plugins and archive children;
a cancelled scan records an INCOMPLETE `cancelled` finding and stops remaining
plugins.

Lookup refresh is decided before plugin dispatch and after the confidential
marker is applied. With `refresh_lookups=True` and a non-confidential
artifact, the engine collects the selected plugins whose metadata says
`external_lookup=True`, calls `Database.cache_clear_results(providers)` to
delete those providers' current and legacy cached result rows while keeping
their `_meta:last_request` / `_meta:not_before` throttling rows, and logs
`scan refresh lookups providers=<list> cleared=<N>`. A confidential artifact
logs `scan refresh lookups skipped: artifact is confidential` and clears
nothing; it still skips every external lookup plugin.

Upload opt-in is also decided before plugin dispatch: the workflow passes
`upload_to_virustotal` to the engine; the engine clears it when the artifact is
confidential and passes it to `build_plugins(..., upload_to_virustotal=...)`
only for the selected VirusTotal plugin. When the option is set but
`virustotal` is not among the selected plugins, it logs
`upload to virustotal requested but the virustotal plugin is not selected` and
ignores it. For each external plugin run the engine binds the current cancel
event with `ScannerPlugin.bind_cancel_event(...)` (and clears it in `finally`)
so the upload poll loop can stop promptly. A confidential artifact logs
`scan upload to virustotal skipped: artifact is confidential` and performs no
network request even when the flag is set.

A built-in plugin may also declare `requires_tool`; the same verification
gate applies before its in-process `run` is called. If `tools.lock` cannot be
loaded for a tool-requiring plugin, that plugin is skipped with `LOW
INCOMPLETE` (“Trust store unavailable: ...”), not with a scan-wide crash.
`vet tools list` is different: a broken lockfile there is an operational
error (exit 3).

For an in-place local artifact, the core re-hashes immediately before the
plugin loop, after every external plugin and after the loop, because an
external process is the main window in which another process could modify
the file between checks.

### 5.6 Approval, report and history path

```text
vet approve <sha256> --note "..."   /   GUI Approve... dialog (note + confirm + force)
  -> shared core.approval.record_approval(db, sha256, note, force=...)
  -> full 64-hex SHA-256 required, non-empty note required
  -> latest scan for that hash must exist
  -> REJECT refused unless forced (--force / explicit GUI force checkbox)
  -> INSERT into approvals (sha256, note, approved_at, scan_id)
  -> print/dialog approval info; warn if latest verdict is not PASS; verdict unchanged

vet report <scan-id-prefix> [--format ...]
  -> exact match or unique prefix (ambiguous prefix is an error)
  -> load stored Report; load latest approval for artifact.sha256
  -> render terminal / JSON / HTML

vet history [--limit N] [--json]
  -> newest-first compact summaries from the scans table
```

Key design points:

- The `Report` dataclass has **no approval field**. `report_to_dict(report,
  approval=None)` (and JSON/HTML/terminal renderers) attach the latest
  approval for the artifact SHA-256 at read/presentation time.
- Consequently, re-rendering an old report can show an approval recorded
  *after* that report. The approval row points at the `scan_id` that was
  latest when the approval was recorded, but rendering always resolves the
  latest approval by hash.
- `vet approve` only requires that a scan exists; it warns instead of
  refusing when the latest verdict is REVIEW. `--force` is the explicit
  override for REJECT, and the warning text notes when it was used.
- Approvals are append-only rows (no update/delete API in the CLI); the
  latest is selected by `approved_at DESC, id DESC`.

### 5.7 Desktop GUI path

```text
vet gui [TARGET] / vet-gui.cmd / python -m vet.gui
  -> argparse target + optional --config/--version
  -> create_root: tkinterdnd2 root if available, else plain Tk; missing Tk -> GuiUnavailableError
  -> VetApp(root, GuiScanService(config), drag_drop=..., ...)
  -> optional TARGET scheduled via root.after(80, request_scan(TARGET))
  -> mainloop()
```

On **Browse**/drop, **Scan package** or **Scan repo**, the UI thread reads Tk
variables (`plugins_var`, `confidential_var`, `scan_archives_var`,
`refresh_lookups_var`, `upload_to_virustotal_var` — labelled **Upload missing
files to VirusTotal (opt-in; sends file bytes)**, default off — package
registry/name/version or repo URL/ref) and
calls `request_scan` /
`request_package_scan` / `request_repo_scan`. A request is refused while a
scan is busy; the window switches to a scanning state with an indeterminate
progress bar and a **Cancel scan** button, creates a fresh `threading.Event`
and starts a daemon `vet-gui-scan` thread running `_scan_worker`; it polls a
`queue.Queue` with `root.after`. The worker thread calls
`GuiScanService.scan` / `.scan_package` / `.scan_repo`, which:

1. reload `Config` and `setup_logging` (YAML edits take effect on the next
   scan; environment changes need a process restart);
2. validate local targets before opening SQLite (missing file/directory is a
   clean error);
3. delegate to the shared core workflow (`core.workflow.scan_local`,
   `scan_package`, `scan_repo`) with plugin selection, confidential marker,
   archive option, lookup refresh flag, upload opt-in flag, optional
   expectation and the cancellation event — the same code path and verdict
   rules as `vet scan`/`vet package`/`vet repo`;
4. load the latest approval for the artifact SHA-256;
5. return `ScanOutcome(report, approval, reports_dir)` where
   `reports_dir = db_path.parent / "reports"`.

The UI thread receives the outcome or an error from the queue and renders
one of four states: empty, scanning, error or result. A cancelled scan returns
an INCOMPLETE report and is shown with a cancelled status. The result shows
the verdict badge (with “(incomplete)” when applicable), title/detail/reasons,
action buttons (“Open HTML report”, “Copy SHA-256”, “Approve…”, “Choose another
file.”), scanner availability/pending notices, package/repository subject
rows, artifact signature summary, archive child results, tool rows, file
details (name, type plus extension-mismatch notice, size, SHA-256, path,
latest approval line) and a “Checks (N)” list. “Open HTML report” calls
`ScanOutcome.write_html()` to write `.vet/reports/<scan_id>.html` and asks the
OS to open the local file URI. **Approve…** opens a modal dialog for the
current artifact’s SHA-256 requiring a note + confirmation checkbox (and an
explicit force checkbox only for REJECT); it calls `GuiScanService.approve`,
which calls the shared `core.approval.record_approval`. The GUI never writes
SQLite directly, never approves automatically and never executes the
artifact.

The GUI shows the Phase 5 coverage status/profile, `policy_version`, score
breakdown and allow/block decisions, and disables the approval button for
`coverage=partial` scans (the shared approval service refuses them too). It
scans local files in place (CLI `--snapshot`) and does not offer `vet download`
or a manifest picker; package/repo inputs cover the normal fields and options
named above.

## 6. Subsystem implementation

### 6.1 Configuration, logging and errors

**Configuration (`core/config.py`).** Resolution order is built-in defaults,
then a YAML file, then environment overrides:

- config file path: `--config` / `-c`, else `VET_CONFIG`, else
  `./config/default.yaml` if it exists;
- relative paths *inside* a config file resolve against the config file's
  directory; relative paths from environment variables resolve against the
  current working directory;
- unknown sections/keys and type or range errors raise `ConfigError`;
- `Config` is frozen; `Config.redacted()` masks `api_key` as `***`.

There are 27 YAML config sections (the `Config` dataclass also carries the
internal resolved `source_path`, for 28 dataclass fields total):

| Section | Fields (defaults) |
| --- | --- |
| `storage` | `db_path` (`.vet/vet.db`) |
| `quarantine` | `path` (`quarantine`) |
| `logging` | `level` (`INFO`), `file` (`.vet/logs/vet.log`; a `None`/disabled target yields a `NullHandler`) |
| `download` | `max_size_mb` (512), `max_redirects` (10), `timeout_seconds` (30.0), `user_agent` (`vet/0.1.0`) |
| `archive` | `max_depth` (2), `max_entries` (1000), `max_entry_size_mb` (64), `max_total_size_mb` (256), `max_compression_ratio` (100.0) |
| `virustotal` | `enabled` (`true`), `api_key` (`""`), `base_url` (`https://www.virustotal.com/api/v3`), `timeout_seconds` (20.0), `cache_ttl_seconds` (86400), `not_found_cache_ttl_seconds` (3600), `min_interval_seconds` (15.0), `upload_poll_interval_seconds` (20.0), `upload_poll_timeout_seconds` (300.0), `upload_max_file_size_mb` (650), `cache_version` (1). These tune the opt-in upload flow only; no key enables uploads globally. |
| `malwarebazaar` | `enabled` (`true`), `api_key` (`""`), `base_url` (`https://mb-api.abuse.ch/api/v1/`), `timeout_seconds` (20.0), `cache_ttl_seconds` (86400), `not_found_cache_ttl_seconds` (3600), `min_interval_seconds` (15.0), `cache_version` (1) |
| `osv` | `enabled` (`true`), `base_url` (`https://api.osv.dev`), `timeout_seconds` (20.0), `cache_ttl_seconds` (86400), `min_interval_seconds` (0.0), `cache_version` (1), `max_lockfile_bytes` (2097152) |
| `scorecard` | `enabled` (`true`), `base_url` (`https://api.securityscorecards.dev`), `timeout_seconds` (20.0), `cache_ttl_seconds` (86400), `min_interval_seconds` (0.0), `cache_version` (1) |
| `defender` | `timeout_seconds` (180.0) |
| `clamav` | `timeout_seconds` (180.0), `max_file_size_mb` (64), `max_scan_size_mb` (128), `database_dir` (`None`/empty means the database beside the pinned binary) |
| `yara` | `timeout_seconds` (120.0), `rules_manifest` (`rules/yara/manifest.yaml`; repo config uses `../rules/yara/manifest.yaml`), `max_rule_age_days` (365) |
| `capa` | `timeout_seconds` (180.0) |
| `floss` | `timeout_seconds` (180.0) |
| `die` | `timeout_seconds` (120.0) |
| `semgrep` | `timeout_seconds` (300.0), `rules_manifest` (`rules/semgrep/manifest.yaml`; repo config uses `../rules/semgrep/manifest.yaml`), `max_rule_age_days` (365) |
| `bandit` | `timeout_seconds` (180.0) |
| `gitleaks` | `timeout_seconds` (120.0) |
| `osv_scanner` | `timeout_seconds` (180.0) |
| `syft` | `timeout_seconds` (180.0) |
| `grype` | `timeout_seconds` (240.0) |
| `package` | `pypi_base_url` (`https://pypi.org/pypi`), `npm_base_url` (`https://registry.npmjs.org`), `timeout_seconds` (30.0), `cache_ttl_seconds` (300), `max_metadata_bytes` (8388608) |
| `repo` | `github_api_base_url` (`https://api.github.com`), `codeload_base_url` (`https://codeload.github.com`), `token` (`""`), `timeout_seconds` (30.0), `cache_ttl_seconds` (300) |
| `guarddog` | `timeout_seconds` (180.0) |
| `risk` | `required_plugins` (`null` = policy profile, `[]` = no coverage guard, or explicit plugin list) |
| `privacy` | `default_confidential` (`false`) |
| `tools` | `lockfile` (`tools.lock`), `powershell` (`powershell.exe`), `inspect_timeout_seconds` (30.0) |

Environment overrides: `VET_CONFIG`, `VET_DB_PATH`, `VET_QUARANTINE_DIR`,
`VET_TOOLS_LOCK`, `VET_LOG_LEVEL`, `VET_LOG_FILE`,
`VET_VIRUSTOTAL_API_KEY`, `VET_VIRUSTOTAL_ENABLED`,
`VET_MALWAREBAZAAR_API_KEY`, `VET_MALWAREBAZAAR_ENABLED`,
`VET_GITHUB_TOKEN`, `VET_CLAMAV_DATABASE_DIR`. `Config.redacted()` masks the
VirusTotal API key, MalwareBazaar API key and GitHub token as `***` (or `""`
when empty).

The repository's `config/default.yaml` uses paths relative to `config/`
(`../.vet/vet.db`, `../quarantine`, `../.vet/logs/vet.log`,
`../tools.lock`), which resolve to repository-root locations. With no config
file present, built-in defaults are relative to the current directory.

**Logging (`core/logging.py`).** `setup_logging` configures the `vet` logger
with `propagate=False`, a rotating UTF-8 file handler (1,000,000 bytes, three
backups) and, if that cannot be set up, a `NullHandler`; logging must never
block a CLI command. Each call replaces the logger's handlers. `httpx` and
`httpcore` are set to `WARNING`. The console is not used for log output so
JSON/HTML on stdout stays clean. URL query/fragment/userinfo redaction is
applied in download/VT code before text reaches logs or errors; hosts, paths
and quarantine locations are still logged.

**Errors (`core/errors.py`).** `VetError` is the root of expected user-facing
errors: `ConfigError`, `IntakeError` (with `DownloadError` →
`UnsafeUrlError`, `DownloadTooLargeError`), `QuarantineError`,
`ExpectationError`, `PluginError` → `UnknownPluginError`, `LockfileError`,
`StorageError`, and the GUI's `GuiUnavailableError`. Archive extraction has
`ArchiveError` → `ArchiveUnsafeError`, `ArchiveLimitError`,
`ArchiveUnsupportedError`. Expected errors are caught at CLI/GUI boundaries;
unexpected exceptions propagate so bugs stay visible.

### 6.2 Intake

#### 6.2.1 Hashing and file-type classification

- `intake/hashing.py`: reads in 1 MiB chunks and returns SHA-256, SHA-1 and
  MD5; SHA-256 is the artifact identity. `Hasher` supports streaming updates
  (used by download).
- `intake/filetype.py`: reads the first 4096 bytes and classifies PE
  EXE/DLL (using PE characteristics), generic MZ, ELF, Mach-O/universal
  binary, MSI CLSID, OLE, ZIP, gzip, bzip2, xz, 7z, RAR, PDF, text (UTF-16
  BOM or at least 95% printable; shebang gets a script description) or
  `unknown`. It compares the magic-derived kind with a table of extensions
  that “promise” a kind. A mismatch is stored in `FileTypeInfo` and shown in
  reports/GUI, but **is not itself a Finding** and does not affect the
  verdict in the current baseline.

#### 6.2.2 Local artifacts and snapshots

`build_local_artifact(path)` requires an existing regular file, resolves the
path, hashes it read-only, detects its type and sets
`SourceInfo(local_path=str(resolved))`. It does not copy, move, lock or
execute the file.

`snapshot_to_quarantine(artifact, quarantine)` is the explicit stronger mode
(`--snapshot`): it streams the local file into `.incoming`, comparing size
and SHA-256 with the already-hashed artifact as it copies, then commits it to
`files/<sha256>` and returns a new artifact whose `path` is the quarantine
file, `size_bytes` matches, `quarantined=True`, and `source.local_path`
records the original local path.

#### 6.2.3 Expectations

`intake/expectations.py` accepts `sha256`, `publisher`, `release_page`,
`signature`, `signature_type`, `signing_identity` and `signing_issuer`.
Unknown manifest keys are rejected. A manifest is YAML; a signature path is
resolved relative to the manifest's directory. CLI fields override manifest
fields per field, and `expectation_source` records which source(s) were used.

Validation rules enforced before any scan or network access:

- SHA-256 must be 64 hexadecimal characters;
- release page must be an absolute `https://` URL with a hostname (shape
  only; vet never fetches it);
- signature types are `authenticode`, `gpg`, `minisign` or `cosign`;
- `authenticode` forbids `signature`, `signing_identity` and `signing_issuer`;
- detached types require a signature file and a signing identity, and
  `cosign` additionally requires a signing issuer;
- supplying signature-related fields without a signature type is rejected.

Any violation raises `ExpectationError`; callers treat it as an operational
error and do not start scanning (or downloading).

#### 6.2.4 Download

`validate_download_url` accepts only HTTPS URLs with a hostname and no
embedded username/password. Redirects (301/302/303/307/308) are followed
manually with `follow_redirects=False` on the httpx client; each `Location`
is resolved with `urljoin` and re-validated; the hop count is capped; each
hop is recorded as `RedirectHop(url, status_code, location)`.

The body is streamed in 64 KiB chunks through `Hasher` into
`.incoming/<uuid>.part`. The configured size limit is checked against
`Content-Length` before reading and against actual bytes as they stream.
HTTP error statuses and network failures raise `DownloadError`; the partial
file is removed. Error messages and logs pass through URL redaction so query
strings, fragments and embedded credentials are not leaked.

On success the partial file is committed to quarantine. The resulting
`Artifact` has `quarantined=True` and a `SourceInfo` with `original_url`,
`redirect_chain`, `final_url`, `final_domain`, `content_type` and
`downloaded_at`. Identical bytes already present keep their original file
and provenance sidecar (with the repair behavior in §5.2).

#### 6.2.5 Quarantine

`Quarantine(root)` owns this layout:

```text
<root>/
  files/<sha256>                  read-only stored file
  meta/<sha256>.json              sidecar provenance (no quarantine path)
  .incoming/<uuid>.part           in-progress download
  .extracted/<parent_sha>/<nonce>/  guarded archive extraction
```

`ensure()` hardens the root and creates the subdirectories. The local
`harden_directory` wrapper delegates to `core.permissions.harden_directory` and
wraps any `PermissionHardeningError` as `QuarantineError` (no silent fallback).
On Windows, that helper runs `icacls <path> /inheritance:r /grant:r
<DOMAIN\USER>:(OI)(CI)F` and verifies that the resulting ACL listing contains
no inherited `(I)` entries; POSIX directories become `0700` with no group/world
bits. `commit` writes the sidecar via an atomic temp-file replace, sets files
read-only (`0444` on POSIX) and rolls back the committed file if sidecar
writing fails. `read_entry` raises `QuarantineError` on corrupt metadata;
`list_entries` returns newest first; `remove_tree` clears read-only flags
before deleting extraction trees.

### 6.3 Scan engine and plugin orchestration

**Plugin registry and selection (`scanners/registry.py`).**
`available_plugins()` exposes 23 plugins in alphabetical order: `archive`,
`artifact`, `bandit`, `capa`, `clamav`, `defender`, `die`, `dummy`, `floss`,
`gitleaks`, `grype`, `guarddog`, `malwarebazaar`, `osv`, `osv_scanner`,
`package_provenance`, `repo_provenance`, `scorecard`, `semgrep`, `syft`,
`typosquat`, `virustotal`, `yara`. Only `virustotal` has
`default_enabled=True`. The nine Phase 4 plugins are all `default_enabled=False`
and are not in `PACKAGE_PLUGIN_NAMES` or `REPO_PLUGIN_NAMES`; those recommended
profiles remain the Phase 3 sets (see §2.3 and §11.2 for opt-in status).

- `resolve_plugin_names(names)`: `None` or no usable names -> defaults;
  otherwise splits comma-separated and repeated values, trims/lowercases,
  rejects unknown names with `UnknownPluginError`, and de-duplicates while
  preserving the first-seen order.
- `build_plugins(config, db, names)`: resolves names and builds one plugin
  per name, each with `SqlitePluginCache(db, provider=name)`.
- `build_builtin_plugin(name, config, db)`: direct construction for internal
  use, currently the auto-enabled `artifact` plugin.
- `load_third_party_plugin` always raises `PluginError`; there is no
  arbitrary module/package loading path.

The CLI helpers `_resolved_plugins(plugin, scan_archives)` call
`resolve_plugin_names(plugin)` when `--scan-archives` is set and append
`archive` if missing. Therefore `--scan-archives` alone means
`[virustotal, archive]`, while `--scan-archives --plugin dummy` means
`[dummy, archive]`.

**Plugin contract (`scanners/base.py`).** `PluginMetadata` fields are `name`,
`version`, `description`, `kind`, `default_enabled`, `requires_tool`,
`external_lookup`, `execution` (`builtin` or `external`), `applicability`
(unused by policy so far) and `timeout_seconds` (used for external worker
execution). `ScannerPlugin.run(artifact) -> list[Finding]` is the only entry
point. `ExternalScannerPlugin` adds `build_worker_request`, `worker_command`,
`preflight`, `needs_tool_path` and `extra_tools` (a mapping from logical
request name to `tools.lock` tool name, for example
`{"syft": "syft"}` on Grype); its inherited `run` raises to prevent accidental
in-process execution. The core verifies every extra tool before preflight and
injects verified extra-tool paths as `request["tools"]` only when extras
exist; the adapter never resolves tools itself.

**Dispatch (`ScanEngine._run_plugin`).** Each non-archive plugin goes through
this order:

1. `metadata.execution` not in `{builtin, external}` -> `LOW INCOMPLETE`
   “Plugin has an invalid execution class”.
2. `external`:
   - not an `ExternalScannerPlugin` instance or no `requires_tool` ->
     `LOW INCOMPLETE` “External plugin is not configured for worker
     execution”;
   - verify required tool; untrusted -> `LOW INCOMPLETE` “Skipped: required
     tool '<tool>' is not trusted” (no extra-tool check, preflight or worker);
   - if the required tool is trusted, verify every `extra_tools` entry against
     `tools.lock` (storing each verification result); an untrusted/absent
     extra tool or missing verified path -> `LOW INCOMPLETE` “Skipped:
     required extra tool '<name>' is not trusted” with
     `details={"extra_tool": name}` (applies even to Grype direct-SBOM mode,
     because the adapter always probes Syft's version);
   - run `plugin.preflight(artifact)`; a problem finding blocks the worker
     (YARA/Semgrep manifest failures are `LOW INCOMPLETE` findings titled
     `Pinned YARA/Semgrep ruleset is missing, changed or stale`), and a
     preflight exception becomes `LOW INCOMPLETE` “External plugin preflight
     failed”;
   - build worker request/command; exception -> `LOW INCOMPLETE` “External
     plugin failed to build a worker request”; inject verified `tool` when
     `needs_tool_path=True` and `tools` only when extra-tool paths exist;
   - execute worker; outcome not OK or no findings -> `LOW INCOMPLETE`
     “External scanner worker failed” with `timed_out`/`exit_code` details;
     cancellation -> `LOW INCOMPLETE` “Scan cancelled by the user”;
   - success -> deep-copy returned findings (including adapter-provided
     `INCOMPLETE` findings such as malformed output or step limits; adapter
     not-applicable results are neutral complete findings with
     `details["applicable"]=False`).
3. `builtin`:
   - if `requires_tool`, verify it; untrusted -> same “Skipped” INCOMPLETE
     finding;
   - call `plugin.run(artifact)` and deep-copy findings; exception ->
     `LOW INCOMPLETE` “Plugin failed to complete”;
   - empty list -> `LOW INCOMPLETE` “Plugin returned no findings”.

`PluginRun` always records `name`, `version`, `kind`, `duration_ms`, and,
where available, `tool`, `tool_version`, `signature_db_version`,
`tool_verified`, `exit_code`, `timed_out`, `worker_version` and
`sandbox_mode`. For external runs, `sandbox_mode` is `"process"` once worker
execution starts.

**Lookup refresh (`refresh_lookups=True`).** `ScanEngine.scan_path` and
`scan_artifact` accept `refresh_lookups` (default `False`). After plugin
selection and confidential-marker application, a non-confidential scan gathers
the selected plugins with `metadata.external_lookup=True` and calls
`Database.cache_clear_results(providers)`. This deletes current
provider/version/config-scoped and legacy plain cache result rows for just
those providers while leaving `_meta:last_request`/`_meta:not_before` rows and
other providers' caches intact. The step logs `scan refresh lookups
providers=<list> cleared=<N>`; a confidential scan logs `scan refresh lookups
skipped: artifact is confidential`, clears nothing, and still skips every
external lookup plugin. Because throttle metadata is preserved, refresh cannot
bypass local `min_interval_seconds` throttling or a provider's `Retry-After`
back-off.

**Tool verification before use (`_verify_tool`).** `_verify_tool(name)` lazily
creates the single `TrustManager` for the engine, calls
`manager.verify(name, now=clock())`, stores the result with
`db.record_tool_verification(result)` (trusted or not) and returns
`(trusted, observed_version, reasons)`. A missing or invalid lockfile makes
the tool unavailable for that plugin: `(False, None, ("Trust store
unavailable: ...",))`.

### 6.4 Risk engine

`evaluate` is the only verdict authority; its logic and reason format are
shown in §2.3–§2.4. It is pure, has no I/O, and uses only the immutable
findings, `RiskPolicy`, `CoverageInfo` and non-expired `HashDecisionSet` it is
given. It computes the capped weighted score and per-finding breakdown,
records `rule_id`/`fingerprint` and every applied allowlist suppression, and
enforces the coverage cap. The pipeline loads hash decisions from SQLite and
computes coverage from the effective plugin list before calling `evaluate`.

### 6.5 Artifact provenance plugin (implemented)

`ArtifactProvenancePlugin` (`kind="provenance"`, `default_enabled=False`,
builtin execution) receives an injected inspector/verifier or uses
`inspect_pe_windows` and `verify_detached_signature`. It returns a checksum
finding and one signature finding, plus an optional release-page finding.
The checksum and signature findings are present even when expectations are
missing, and are then INCOMPLETE.

- **Checksum:** compares `artifact.sha256` with the supplied expected digest
  using `hmac.compare_digest` after lowercasing.
- **Release page:** stored as `INFO COMPLETE` with `evidence_only=True` and
  `proof=False`; no HTTP request is made.
- **Authenticode:** calls the PowerShell inspector with the artifact path and
  configured timeout. An inspector exception or unexpected return becomes an
  `INSPECTION_ERROR`-equivalent `FileSignatureInfo`, which maps to `LOW
  INCOMPLETE`. Status is compared by enum/string (`Valid`, `NotSigned`,
  `Unsupported`, `Error`, `UnknownError`, etc.), never localized message text.
  Publisher matching normalizes whitespace and case; a valid signature with
  no expected publisher is INCOMPLETE because there is nothing to match.
- **Detached:** verifies the supplied signature file against the exact
  artifact bytes and the expected identity (plus issuer for cosign).
  Verifier exceptions and unexpected result types become `unavailable`
  (`LOW INCOMPLETE`), not crashes.
- **`SignatureInfo`:** every signature finding carries a serialized
  `SignatureInfo` in `details["signature"]`. For Authenticode,
  `chain_trusted` and `verified` mean status `Valid`; `timestamp_present`
  reflects a non-empty timestamper subject; signer subject/thumbprint,
  issuer, publisher company, signature type and detail are populated. For
  detached signatures, the identity/issuer, status and `verified` flag are
  recorded instead. The pipeline copies the first parseable signature detail
  into `Report.artifact.signature`.

### 6.6 VirusTotal reputation plugin (implemented)

`VirusTotalPlugin` (`kind="reputation"`, default enabled, `external_lookup =
True`) receives `VirusTotalConfig`, a `SqlitePluginCache` under provider
`virustotal`, an optional `httpx.Client`, `now_fn` (default `utc_now`), and an
`upload` opt-in flag (default `False`). `build_plugins(...,
upload_to_virustotal=...)` passes the per-scan flag/checkbox only to the
VirusTotal plugin; no configuration key can enable uploads globally.

- **Request (default):** if disabled or no API key -> `LOW INCOMPLETE`.
  Otherwise only `GET {base_url}/files/{sha256}` with `x-apikey` and
  `accept: application/json`; no file bytes leave the machine. The key is
  never logged.
- **Opt-in upload after a confirmed 404:** only when the per-scan
  `--upload-to-virustotal` flag or GUI **Upload missing files to VirusTotal
  (opt-in; sends file bytes)** checkbox was set, the artifact is not
  confidential, and the initial lookup returned a confirmed 404
  (`NotFoundError` naming the exact queried SHA-256):
  1. `vet` opens the local file, serializes the upload from that handle, and
     re-checks size + SHA-256 against the artifact (and the scanned snapshot,
     when present). Missing/unreadable/empty files, a hash or size mismatch,
     or files larger than `upload_max_file_size_mb` (default 650 MB) are LOW
     INCOMPLETE before any upload request is sent. `bind_cancel_event` is
     checked before uploading.
  2. Files up to 32 MiB use `POST {base_url}/files` (multipart `file` field).
     Larger files first `GET {base_url}/files/upload_url`; the returned URL is
     accepted only if it is HTTPS on the configured VirusTotal host (and
     default/explicit port), has no userinfo and parses; otherwise the upload
     is refused without sending bytes. Upload-URL capability tokens are never
     logged or cached.
  3. The upload response must be `{"data": {"type": "analysis", "id":
     "<non-empty, <=512 chars, no whitespace>"}}`; malformed responses are
     LOW INCOMPLETE and not cached.
  4. `GET {base_url}/analyses/{quote(analysis_id)}` is polled every
     `upload_poll_interval_seconds` (default 20 s) up to
     `upload_poll_timeout_seconds` (default 300 s), sleeping in <=1 s slices
     that check the scan's cancel event. `queued`/`in-progress` continue;
     `completed` requires all eight integer `stats` keys and a `results`
     mapping; any other status or malformed body is LOW INCOMPLETE. Poll
     401/403/429/5xx/network errors and timeout/cancellation are LOW
     INCOMPLETE, never cached; 429 records only `Retry-After` metadata.
  5. After a validated completed analysis, `vet` fetches and strictly
     validates the final `GET {base_url}/files/{sha256}` report, caches it
     with upload provenance, and renders it with the normal severity mapping.
  6. A cached confirmed no-record answer is bypassed when upload is opted in
     so the upload can happen; a cached found report (including one produced
     by an earlier upload) is still reused and its evidence states its
     provenance. An unconfirmed 404 never triggers an upload even when opted
     in. If the upload was accepted before a later poll/report failure, the
     incomplete finding still records `uploaded_by_vet: True` and
     `analysis_id` as audit evidence, but nothing is cached.
- **Cache and throttling:** cache key is the SHA-256. Provider metadata keys
  `_meta:last_request` (timestamp) and `_meta:not_before` (server backoff)
  are stored as cache entries. The request timestamp is recorded before
  sending. A negative elapsed time (clock moved backwards) is treated as
  throttled. Local requests are spaced by `min_interval_seconds`; a 429
  updates the backoff from `Retry-After`.
- **HTTP/result mapping:** a 404 is treated as a definitive "no record" only
  when its JSON body has `error.code == "NotFoundError"` and an
  `error.message` naming the exact queried SHA-256. That confirmed negative is
  cached with the not-found TTL and maps to `LOW INCOMPLETE` (no record is
  not clean). Any other 404 (HTML proxy page, missing/mismatched error detail,
  wrong hash) is `LOW INCOMPLETE` "VirusTotal returned an unexpected 404
  response" and is never cached. 401, 403, 429, 5xx, other statuses and
  network errors -> `LOW INCOMPLETE` and are not cached as valid reports. A
  200 response must be a JSON object with `data` as an object,
  `data.type == "file"`, `data.id` equal to the SHA-256 case-insensitively,
  `attributes` as an object and `last_analysis_stats` with all eight integer
  keys (`malicious`, `suspicious`, `undetected`, `harmless`, `timeout`,
  `confirmed-timeout`, `failure`, `type-unsupported`). Malformed 200
  responses are INCOMPLETE and not cached.
- **Cached payload:** found reports store normalized stats, detection preview,
  names, `meaningful_name`, reputation, last analysis date and type
  description. Reports produced by an opt-in upload additionally store upload
  provenance: `uploaded_by_vet: true`, `analysis_id`, `uploaded_at` (UTC ISO),
  `upload_endpoint` (`files` or `files/upload_url`), `analysis_attempts`,
  `queried_sha256`, `lookup_http_status: 404` and `lookup_error_code:
  "NotFoundError"`. Lookup-only found reports store `uploaded_by_vet: false`
  (or omit it); cached evidence only claims `vet` uploaded the file when the
  provenance says so. Confirmed no-record results store `found: false`,
  `http_status: 404`, `provider_error_code: "NotFoundError"`,
  `queried_sha256` and `queried_at`; upload failures are never cached as a
  negative or a report (only 429 `Retry-After` metadata is recorded). Found
  reports use `cache_ttl_seconds` (24 h); no-record results use
  `not_found_cache_ttl_seconds` (1 h). Expired entries are deleted on read;
  `ttl_seconds <= 0` is not cached.
- **Refresh and cached negatives:** cached found and no-record answers are
  reused until their TTL, except that when the current scan opts in to upload,
  a cached no-record row is bypassed (a cached found row is still reused).
  A cached no-record finding (`No VirusTotal record for this hash (cached)`)
  explains that the answer may be stale if the file was uploaded afterwards and
  points to `--refresh-lookups` (GUI: Refresh cached lookups). The uncached
  (fresh HTTP 404) finding states that no report exists for the exact SHA-256,
  asks the user to check that the uploaded file has the same SHA-256 (or wait
  if analysis is still pending), mentions the same refresh option and notes
  that `--upload-to-virustotal` / the GUI upload checkbox can upload a missing
  file. Both fresh and cached negative evidence include the HTTP status,
  provider error code, queried SHA-256 and query time. Refreshing deletes
  result rows only (see §5.5, §6.3 and §6.10), never throttle/back-off
  metadata. The key is actually
  `virustotal:v<version>:<config-digest>:result:<sha256>` plus the provider
  metadata keys; legacy plain keys are also cleared on refresh.
- **Severity:** malicious count >= 3 -> `CRITICAL COMPLETE`; malicious 1-2
  -> `MEDIUM COMPLETE`; no malicious but suspicious >= 1 -> `LOW COMPLETE`;
  zero -> `INFO COMPLETE`. Found-result details include `found`, `cached`,
  `stats`, `total_engines`, `detections`, `names`, `meaningful_name`,
  `reputation`, `last_analysis_date`, `type_description`, a VirusTotal
  permalink and, for uploads and their cache reuse, the upload provenance
  fields above. No-record details include `found`, `cached`, `http_status`,
  `provider_error_code`, `queried_sha256`, `queried_at` and the permalink.
  Incomplete upload details record `uploaded_by_vet` (true once the upload was
  accepted), `analysis_id`, `analysis_attempts`, `analysis_status`,
  `poll_attempts`/`poll_http_status`, `upload_http_status`,
  `upload_endpoint`, `report_http_status`, `cancelled` and reason codes such as
  `local_hash_mismatch`; raw transport error text and API/upload-URL secrets
  are never included.

### 6.7 Trust subsystem: `tools.lock`, verification and signatures

#### 6.7.1 `tools.lock` model and loading

`tools.lock` is TOML with `version = 1` (the only accepted top-level keys
are `version` and `tool`). Each `[[tool]]` entry requires `name`, `kind`,
`pinned_version`, `sha256` and `path`; unknown keys, duplicate names,
missing/blank required fields, invalid SHA-256, unknown verification methods
and malformed checklist/evidence data raise `LockfileError`.

Optional fields are `verification_method` (default `authenticode`),
`signature_type` (defaults by method to `Authenticode`, `GPG`, `minisign`,
`cosign` or `sha256-pin`), `signing_identity`, `signing_issuer`,
`detached_signature`, `publisher`, `signer_subject`, `signer_thumbprint`,
`approved_at`, `approved_by`, `evidence` and `checklist`. `approved_at`
must be ISO-8601 when present. `evidence` must be a non-empty list of
non-blank strings. The checklist must contain only the seven fields:
`official_source`, `maintainers`, `active_maintenance`, `security_policy`,
`known_vulnerabilities`, `permissions_required`, `network_behaviour`.

| Method | Required method-specific fields | Checks performed (all must pass for `trusted`) |
| --- | --- | --- |
| `authenticode` (default) | `publisher`, `signer_subject`, `signer_thumbprint` | file exists; SHA-256; inspection succeeded; signature status `Valid` with non-empty expected `signature_type` matching case-insensitively; version matches; signer subject + thumbprint; publisher/company; checklist; approval |
| `sha256-pin` (weak) | none beyond base fields | file exists; SHA-256; method check (passes with an explicit WEAK warning); checklist; approval |
| `gpg`, `minisign`, `cosign` | `signing_identity`, `detached_signature`; `cosign` also `signing_issuer` | file exists; SHA-256; detached signature status; checklist; approval |

The version equality check for an Authenticode tool uses `product_version`
when present, otherwise the first token of `file_version`. Signer subject,
thumbprint and publisher comparisons are normalized (whitespace/case folding
for text; spaces stripped and uppercased for thumbprints).

#### 6.7.2 `TrustManager.verify`

`TrustManager` is the single verification path used by both the scan
pipeline and `vet tools`. `verify(tool_name, now=None)`:

- if the tool is not pinned: returns `status="pending"`, `trusted=False`
  with a reason, without running live checks;
- runs the checks for the pin's verification method, including the seven-field
  checklist and the human approval (`approved_at` present);
- `trusted` is true **only if every check passes**;
- the result `status` comes from the first failed check in the method's
  priority order; `reasons` contains only failed checks (or an all-passed
  message on success);
- records `observed_version`, expected/observed SHA-256, path, every
  `CheckResult`, reasons, `verified_at` and `verification_method`.

Status values are `trusted`, `pending`, `approval_missing` (defined constant;
approval failures currently surface as `pending` in the priority tables),
`checklist_incomplete`, `file_missing`, `hash_mismatch`, `version_mismatch`,
`signature_invalid`, `signer_mismatch` and `inspection_failed`. Unknown
verification methods fail with `inspection_failed` (and are rejected at
load time anyway). `verify_all()` loops over pinned names; `pinned_names` is
insertion-ordered.

`Database.record_tool_verification` stores every verification attempt in
`tool_verifications` as audit history. `vet tools list` records all pinned
tools and exits 0 even if some are untrusted (it warns); `vet tools verify`
records the selected tools and exits 1 if any requested tool is untrusted,
0 if all are trusted or none are pinned.

#### 6.7.3 Authenticode inspector

`trust/authenticode.py:inspect_pe_windows(path, powershell="powershell.exe",
timeout=30.0)`:

- on non-Windows: returns status `Unsupported` (which maps to fail-closed
  INCOMPLETE for artifact signature checks);
- otherwise runs PowerShell with `-NoLogo -NoProfile -NonInteractive
  -ExecutionPolicy Bypass -EncodedCommand <base64 of a UTF-16LE script>`;
- the inspector subprocess inherits the full current process environment
  plus `VET_INSPECT_PATH` (the path is passed via environment, not by
  interpolating it into script source);
- returns a `FileSignatureInfo` with status, status message, signature type,
  signer subject/thumbprint/issuer, timestamper subject, OS-binary flag,
  company, description, product/file version and file size;
- thumbprints are uppercased and stripped of spaces; execution/parse errors
  become status `Error`.

#### 6.7.4 Detached signature verifiers

`trust/signatures.py:verify_detached_signature(method, artifact_path,
signature_path, *, identity, issuer="", timeout=30.0, runner=None,
executable=None)` returns a `DetachedSignatureResult` with status `valid`,
`invalid`, `identity_mismatch` or `unavailable`, never raises expected
verifier failures and never fetches keys from a network keyserver.

- `gpg`: executable `gpg` from `PATH`; argv `--batch --no-tty --status-fd 1
  --verify <sig> <artifact>`; success requires exit 0 and a `[GNUPG:]
  VALIDSIG <fingerprint>` line; a different fingerprint is
  `identity_mismatch`; a non-zero exit or missing VALIDSIG is `invalid`.
- `minisign`: executable `minisign`; argv `-V -m <artifact> -x <sig> -P
  <identity>`.
- `cosign`: executable `cosign`; argv `verify-blob --signature <sig>
  --certificate-identity <identity> --certificate-oidc-issuer <issuer>
  <artifact>`.
- missing executable, timeout or `OSError` -> `unavailable`; non-zero exit
  from minisign/cosign -> `invalid`.

Identity/issuer are supplied by the human expectation or tool pin; there is
no keyserver lookup. The verifier executables are currently not pinned in
`tools.lock` and not routed through the worker (residual risk, §9).

The current `tools.lock` pins three tools:

- `microsoft-defender-mpcmdrun` — Authenticode method (9 checks), platform path
  `%ProgramData%\Microsoft\Windows Defender\Platform\4.18.26110.10-0\MpCmdRun.exe`,
  version `4.18.26110.10`; human-approved and **trusted**. The `defender`
  plugin consumes this pin through the worker.
- `clamav-clamscan` 1.5.5 — explicit weak `sha256-pin` (unsigned Windows
  binary), checklist/evidence but **pending** human approval (no
  `approved_at`/`approved_by`). Consumed by the `clamav` plugin; pending means
  `REVIEW (incomplete)` and no worker starts.
- `yara-yara64` 4.6.0 — explicit weak `sha256-pin` (unsigned Windows binary),
  checklist/evidence but **pending** human approval. Consumed by the `yara`
  plugin together with `rules/yara/manifest.yaml`.

`guarddog` is registered as a plugin/adapter but has no pin, so it fails
closed as pending. The nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`,
`bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) are likewise registered
adapters with no `tools.lock` entries yet; they fail closed as pending
(Skipped: required tool ... is not trusted) and no real Phase 4 binary is
approved or installed by the repository. `vet tools list` and
`vet tools verify` show only pinned tools (currently the three above) and
their trusted/pending states.

#### 6.7.5 Ruleset manifests

Rules can change findings, so both external rulesets are pinned manifests
reviewed like code:

- **YARA (`rules/yara/manifest.yaml`):** 10 files total — six vendored
  `signature-base` rules pinned to commit
  `1e703c529e2cad86c564aed3b973f7b5ffcdcc32` under DRL-1.1, plus four
  project-local VET rules under `vet/` (`suspicious_powershell.yar`,
  `install_scripts.yar`, `persistence.yar`, `installer_behaviour.yar`) with
  project-local license/source. Top-level `source`, `commit`, `license`,
  `retrieved_at`, `files` and each file's `path`/`sha256`/`source`/`license`
  are validated. The core preflight (`load_rule_manifest` /
  `ruleset_for_worker`) and the worker re-verify file hashes, path
  containment, non-empty ruleset and `yara.max_rule_age_days` age limit.
- **Semgrep (`rules/semgrep/manifest.yaml`):** four project-local VET rule
  files (`suspicious_powershell.yaml`, `install_scripts.yaml`,
  `persistence.yaml`, `installer.yaml`) under a manifest with top-level
  `source` (HTTPS URL to the VET repository rules directory), `license`,
  `retrieved_at` and `files` entries carrying `path`/`sha256`/`source`/
  `license` (no fabricated upstream commit). `semgrep_rules.load_rule_manifest`
  validates strict keys, HTTPS sources, non-empty list, path containment (no
  absolute/`..`/colon), duplicate paths, 64-hex SHA-256 digests, file existence
  and hashes, and `semgrep.max_rule_age_days`; failures raise
  `SemgrepRuleManifestError`, which `SemgrepPlugin.preflight` turns into `LOW
  INCOMPLETE` `Pinned Semgrep ruleset is missing, changed or stale`. The
  worker receives only the verified rules metadata, copies the rules into a
  temporary directory, re-hashes the copies, and removes temporary files in a
  `finally` block.

### 6.8 External scanner worker

`scanners/worker.py` implements a one-request/one-response JSON protocol
between the core and a child Python process. Constants:
`PROTOCOL_VERSION = 1`, `WORKER_VERSION = "1.0.0"`, default timeout 30 s,
`MAX_OUTPUT_BYTES = 256 * 1024` (256 KiB).

Request shape:

```json
{
  "protocol": 1,
  "adapter": "selftest",
  "artifact": { "...": "serialized Artifact fields needed by the adapter" },
  "tool": "tool name or null",
  "options": {},
  "timeout_seconds": 30
}
```

The pipeline injects `"tool": "<verified primary tool path>"` when the
plugin sets `needs_tool_path=True`, and `"tools": {"<logical_name>":
"<verified extra-tool path>"}` only for plugins declaring `extra_tools` (Grype
uses `"tools": {"syft": "<verified syft path>"}`). Adapters never resolve
executables from `PATH`.

Response shape:

```json
{
  "protocol": 1,
  "ok": true,
  "findings": [{"check": "selftest", "severity": "info", "status": "complete",
                "title": "...", "evidence": "...", "details": {}}],
  "tool_version": "1.2.3",
  "signature_db_version": "2026-12-25",
  "exit_code": 0,
  "duration_ms": 5,
  "worker_version": "1.0.0"
}
```

Parent-side execution (`execute_worker`):

1. Create a fresh temporary working directory. Its path is used as cwd and
   as `TEMP`, `TMP` and `TMPDIR`.
2. Build the environment from the allowlist only: `SYSTEMROOT`, `WINDIR`,
   `PATH`, `PATHEXT`, `TEMP`, `TMP`, `COMSPEC`, `OS`,
   `PROCESSOR_ARCHITECTURE`, `NUMBER_OF_PROCESSORS`, `LANG`, `LC_ALL`. No
   `VET_*` variables, API keys, database path or user profile variables are
   inherited beyond what those keys imply.
3. Start the worker (`[sys.executable, "-m", "vet.scanners.worker"]` by
   default) with piped stdin/stdout/stderr. Write the request JSON to stdin
   and close it.
4. Pump stdout/stderr in background threads in 64 KiB chunks, enforcing the
   256 KiB output cap. The cap is checked **before** polling for process
   exit and rechecked after pump threads join, so a worker that floods output
   and exits before the next poll is still classified as an overflow, never
   parsed as valid output.
5. Wait until exit, deadline or overflow. On overflow or timeout, terminate
   the whole process tree: on Windows a Job Object with
   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000`, with `taskkill /F /T /PID`
   as fallback; on POSIX a new session (`start_new_session=True`) killed with
   `os.killpg(..., SIGKILL)`.
6. `_parse_response` validates the protocol version, `ok is True`, non-empty
   findings, each finding a dict with dict details, coerces `Finding` values
   and forces `check=adapter`, so a worker cannot impersonate another check.
   Optional tool/signature versions, exit code and duration are captured.
   Malformed, empty, non-zero-exit or failed-`ok` outcomes are `WorkerOutcome`
   failures with an error string; the pipeline maps them to `LOW INCOMPLETE`.

Worker-side `main()` reads JSON from stdin, checks protocol/adapter and
dispatches through `ADAPTERS`, which merges `scanners.external.ADAPTERS` with
`selftest`. The selftest adapter can simulate timeout, crash, malformed output,
empty output and output flood via options, and otherwise returns a finding with
cwd/environment evidence.

Real adapter entries in `scanners/external.py` share the same execution
framework: explicit argv construction, subprocess timeouts (`overall timeout`
minus a margin so the worker can return an INCOMPLETE response before the
parent kills it), exit-code handling, output parsers, finding normalization
(`complete`/`incomplete`, severity mapping), a `MAX_REPORT_FINDINGS = 100` cap
(an extra `INCOMPLETE` finding reports the truncation), and
tool/signature-database metadata. Each adapter verifies the requested tool
path and, where relevant, its own inputs before running. Phase 4 source
adapters share `_extract_source_tree`, which safely unpacks package/repository
artifacts with `extract_archive` using the configured archive limits into a
temporary tree and treats extraction failure or an empty archive as
INCOMPLETE; temporary trees/reports are removed in `finally`. Phase 4 adapters
also verify the tool version before the scan via `--version`/`version` (a
failed/unparseable version probe is INCOMPLETE). Source artifacts are data
only: vet never runs package managers, build scripts, install hooks or tests.
Adapters returning a not-applicable result produce a neutral complete `INFO`
finding with `details["applicable"]=False`.

Local detection adapters:

- `defender`: `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`
  plus non-remediating flags; exit 0 with Defender/engine/signature versions is
  clean, exit 2 with parsed threat names is CRITICAL complete, timeout/crash/
  malformed/unparseable or missing version metadata is INCOMPLETE.
- `clamav`: `clamscan` with `--no-summary --infected`, database dir and
  size limits; exit 0 clean, exit 1 detections CRITICAL complete, size-limit
  output and exit 2/other are INCOMPLETE; captures `clamscan --version` and
  database version.
- `yara`: verifies each rule file's SHA-256 against the manifest entries,
  runs `yara64 --version` first (failure => INCOMPLETE "YARA version could not
  be verified"), then `yara64 -w -m --no-follow-symlinks <rules...> <artifact>`;
  parses rule metadata to severity (default LOW), caps reported matches with
  an INCOMPLETE limit finding, and reports `tool_version` (for example
  `4.6.0`).
- `guarddog`: runs the pinned `guarddog` binary for PyPI/npm package artifacts
  only; non-package artifacts are complete neutral not-applicable, unsupported
  ecosystems and missing/unparseable output are INCOMPLETE. No real binary is
  pinned yet, so production use stays pending.

Phase 4 advanced static, source and dependency adapters (all opt-in and all
currently pending tool pins):

- `capa`: runs only when the artifact file type is one of the recognized
  binary kinds (`pe-exe`, `pe-dll`, `pe`, `mz`, `elf`, `macho`); other
  recognized non-binary files get neutral not-applicable. Runs capa `--version`
  then capa `-j <artifact>`, parses a JSON object with a `rules` mapping
  (accepting a wrapper `data` object), and maps rule metadata severity capped
  at `MEDIUM` (keyword fallback is `MEDIUM` for suspicious capabilities else
  `LOW`); findings carry `weak_signal=True`, `capability_heuristic=True` and
  `severity_capped` when metadata severity exceeded `MEDIUM`. Empty rules are
  clean complete; malformed/nonzero/timeout/version failures are INCOMPLETE.
- `floss`: same binary-kind applicability. Runs FLOSS `--version` then
  `floss -j <artifact>`, requires a `strings` object whose group values are
  strings or objects with `string`/`value`, and matches only heuristic
  suspicious-string patterns (PowerShell/shell/download-pipe/persistence/
  credentials = MEDIUM; URL/base64 = LOW). Findings are `weak_signal=True`,
  `heuristic=True`; no suspicious matches is complete clean with string/group
  counts; malformed/nonzero/timeout/version failures are INCOMPLETE.
- `die`: runs on any artifact: DIE `--version` then `die -j <artifact>`,
  accepting top-level JSON or a `detectiteasy` object with `filetype` and/or
  `detects` (list or mapping). File format is `INFO` evidence-only; detection
  entries of kind/name packer/protector/crypter/obfuscator/anti-debug are
  `MEDIUM` with `weak_signal=True`/`heuristic=True`, other detections `INFO`;
  malformed/nonzero/timeout/version failures are INCOMPLETE.
- `semgrep`: only package/repository subjects; other artifacts are neutral
  not-applicable. Requires verified pinned rules (core preflight already
  checked the manifest); worker re-hashes supplied rules, copies them to a
  temp directory and re-hashes the copies, extracts the source tree, probes
  Semgrep `--version`, runs `semgrep scan --json --metrics=off
  --disable-version-check --no-git-ignore --config <rule>... <tree>`. A
  non-empty `errors` list, malformed JSON, timeout, nonzero exit or hash
  mismatch is INCOMPLETE; unknown/INFO severity defaults to `MEDIUM` with
  `weak_signal=True`; results carry rule id/check id/path/line/category.
- `bandit`: only package/repository subjects. Extracts source tree, probes
  Bandit `--version`, runs `bandit -q -r <tree> -f json`; exits 0 and 1 are
  accepted (1 only with findings; 1 without findings is INCOMPLETE), a
  non-empty `errors` list or malformed output is INCOMPLETE; severity maps
  from `issue_severity`, unknown defaults `MEDIUM` with `weak_signal=True`;
  details include test id/name/file/line/confidence.
- `gitleaks`: only package/repository subjects. Extracts source tree, probes
  gitleaks `version`, runs `gitleaks detect --no-git --source <tree>
  --report-format json --report-path <temp> --redact --exit-code 0`; missing
  report, report >4 MiB, malformed JSON or nonzero exit is INCOMPLETE. Every
  finding is `MEDIUM` with `redacted=True` and `weak_signal=True`; only rule
  id, file, line and tags are stored — never `Secret`, `Match`, `Line` or raw
  matched values.
- `osv_scanner`: package/repository subjects scan recursively after safe
  extraction; recognized lockfiles scan with `-L`; SPDX/CycloneDX SBOMs are
  detected by name/content, copied to a temporary file with an SBOM suffix and
  scanned with `-L`; other artifacts are neutral not-applicable. Probes
  osv-scanner `--version`, runs `scan source ... --format=json --verbosity=error`
  accepting exit 0/1 (1 without vulnerabilities is INCOMPLETE); parses
  `results[].packages[].vulnerabilities[]`, mapping explicit severity/CVSS or
  defaulting to `MEDIUM` with `weak_signal=True`; malformed/nonzero/timeout
  are INCOMPLETE.
- `syft`: only package/repository subjects; extracts source tree, probes
  Syft `version`, runs `syft <tree> -o spdx-json`, validates an SPDX JSON
  object (`spdxVersion` SPDX-* and `packages` list), and returns an evidence-
  only clean finding with SPDX version and package count (`evidence_only=True`).
  Malformed output/nonzero/timeout are INCOMPLETE.
- `grype`: package/repository subjects are converted to an SPDX SBOM by the
  separately verified Syft extra tool (after Syft's version probe) and then
  scanned; SPDX/CycloneDX SBOM artifacts are validated directly (JSON object,
  16 MiB max) and scanned; a recognized lockfile alone is neutral
  not-applicable with title `Grype is not applicable to this lockfile alone`;
  other files are neutral not-applicable. The adapter probes both Grype and
  Syft `version` even in direct-SBOM mode, runs `grype sbom:<path> -o json`,
  requires a `matches` list, maps vulnerability severity/CVSS or defaults to
  `MEDIUM` with `weak_signal=True`, and treats any parse/validation/tool
  failure or timeout as INCOMPLETE.

`PluginRun.tool_version` and `signature_db_version` are populated from the
adapter response, so terminal, JSON, HTML and GUI tool rows show observed
engine and signature-database versions for real engines.

Isolation claim: this is **process isolation under the same user account**,
not an OS sandbox. The worker has no database path or API key, but it can
still access files the user can access.

### 6.9 Safe archive extraction

`intake/archive.py` never calls `ZipFile.extractall` or `TarFile.extractall`.
`looks_like_archive(path, file_type)` is true for archive-like magic kinds,
archive extensions, ZIP signatures and tar detection. `extract_archive`
supports ZIP and tar (including tar.gz/bz2/xz streams); 7z, RAR, non-tar
gzip/bzip2/xz, encrypted archives and corrupt archives raise
`ArchiveUnsupportedError` (mapped to INCOMPLETE).

Guard sequence:

- **Name validation before writing:** reject empty names, NUL bytes,
  backslashes, colon (drive letter or NTFS alternate data stream), leading
  slash and any `..` component. Normalize into safe path parts; directory
  entries are skipped as files.
- **Declared-size checks before extraction:** per-entry size, running total
  size and compression ratio relative to the archive size. Negative sizes
  are rejected. Actual bytes are counted per chunk while streaming, so a
  lying header cannot bypass the limits. Size-limit diagnostics show the exact
  byte counts (thousands-grouped) plus MiB for large values (observed and
  limit), name the controlling `archive.*` config key, and debug-log the raw
  comparison operands; limits are inclusive at the boundary.
- **Target preparation:** reject symlink components and pre-existing files;
  create directories `0700`; create regular files with exclusive mode `"xb"`
  (never overwrite); set POSIX files to `0444`. Entry names must stay under
  the fresh destination directory.
- **ZIP:** enforce `max_entries`; reject the encrypted flag (`0x1`) as
  unsupported; inspect external attributes for symlinks/special files;
  casefold duplicate names are rejected; directory entries are skipped;
  stream regular files into the prepared targets.
- **tar:** reject symlink, hardlink and special entries; reject duplicate
  names; stream regular files into prepared targets.
- On any extraction failure, the destination tree is removed. Successful
  trees remain under `quarantine/.extracted/<parent_sha>/<nonce>/` with no
  cleanup job yet. The pipeline's mapping of extractor errors is in §5.4.

Limits are per archive/member (plus depth), with no global wall-clock or
total-scan-byte budget yet. Defaults are 2 levels, 1000 entries, 64 MiB per
entry, 256 MiB total uncompressed and a 100:1 compression ratio; exceeding any
of them is a genuine fail-closed HIGH REJECT, not a comparison warning. An
operator who trusts a larger archive can raise `archive.max_entry_size_mb` or
`archive.max_total_size_mb` in config and re-scan, accepting the increased
disk/time cost; the defaults stay conservative for untrusted input.

### 6.10 SQLite storage

`storage/db.py` defines `SCHEMA_VERSION = 2`. `Database(path)` creates the
parent directory, opens short-lived connections per operation with
`foreign_keys=ON` and a 5000 ms busy timeout, and translates sqlite/OS/JSON/
value/type/key errors into `StorageError` via a decorator. Writes commit or
roll back explicitly.

Permission hardening: `Database.initialize()` calls `_secure_permissions()`
after creating/migrating the schema. On every initialize it decides whether
the database's parent is a dedicated vet state directory (its entries must all
be the database name, `-wal`/`-shm`/`-journal` sidecars, `logs` or `reports`);
if so it hardens that directory with `core.permissions.harden_directory`
(Windows `icacls` inheritance removed, current user only and no inherited
`(I)` entries; POSIX `0700`). In every case it hardens each existing database
file and sidecar (`harden_file`: Windows user-only ACL, POSIX `0600`). A
custom `db_path` in a shared directory therefore hardens only the database
files and leaves the parent and unrelated files untouched. Hardening failures
are wrapped as `StorageError("Cannot secure database storage ...")`, so the
database is never used with weaker permissions. This re-checks replaced or
re-ACLed files on each open instead of trusting a one-time setup.

| Table | Role | Key columns / notes |
| --- | --- | --- |
| `schema_meta` | Schema version marker. | `key`, `value` (`version`) |
| `scans` | One row per top-level report. | `id` (scan ID), `created_at`, `vet_version`, `verdict`, `complete`, `target_name`, `artifact_sha256`, `artifact_json`, `reasons_json`, `plugins_json`, `children_json`; indexes on SHA-256 and created time |
| `findings` | Top-level report findings. | `scan_id` FK to `scans(id)` `ON DELETE CASCADE`, `position`, `check_name`, `severity`, `status`, `title`, `evidence`, `details_json`; index on scan |
| `approvals` | Append-only human approvals. | `id`, `sha256`, `note`, `approved_at`, `scan_id`; index on SHA-256 |
| `reputation_cache` | Namespaced plugin/provider cache with expiry. | primary key `(provider, cache_key)`, `payload_json`, `fetched_at`, `expires_at` |
| `tool_verifications` | Audit history of tool verification attempts. | `id`, `tool_name`, `status`, `trusted`, `pinned_version`, `observed_version`, expected/observed SHA-256, `path`, `checks_json`, `reasons_json`, `verified_at`, `verification_method`; index on tool |
| `kv` | Generic key/value table. | Present in schema; no current product feature uses it |

Repository behavior:

- `save_report(report)` inserts the `scans` row and all parent `findings` in
  one transaction. Archive children are serialized into `children_json` on
  the root row; they are **not** separate `scans` rows and therefore do not
  appear in `vet history`. Child `scan_id`s are still generated and visible
  in the parent JSON/HTML/terminal report.
- `get_report(scan_id)`, `find_scan_ids(prefix)` (escapes LIKE wildcards,
  newest first), `latest_scan_for_hash(sha256)` (`ORDER BY created_at DESC,
  rowid DESC`), `list_scans(limit=20)`.
- `add_approval(sha256, note, scan_id=None, ...)` inserts an approval row;
  `get_latest_approval(sha256)` selects `ORDER BY approved_at DESC, id DESC`;
  `list_approvals(limit=50)`.
- `cache_get(provider, key)` deletes and returns `None` for expired entries;
  `cache_set` skips `ttl_seconds <= 0` and replaces existing keys.
  `cache_clear_results(providers)` deletes current and legacy plain result rows
  for the named providers while preserving `_meta:last_request` /
  `_meta:not_before` metadata (prefixed or legacy) and returns the number of
  result rows removed. `SqlitePluginCache` wraps only `cache_get`/`cache_set`
  for a fixed provider name.
- `record_tool_verification`, `latest_tool_verification`,
  `list_tool_verifications` read/write the trust audit table.
- `kv_get` / `kv_set` are available but unused by current features.

Migration: `_migrate` accepts only schema version `1` or `2`; any other
version raises `StorageError`. A fresh database is stamped with version 2.
Migration idempotently adds `scans.children_json` (default `'[]'`) and
`tool_verifications.verification_method` (default `'authenticode'`) when
missing, then updates version 1 to 2. This is how the pre-Phase-2 database
continues to open. SQLite is not encrypted, signed or tamper-evident.

### 6.11 Reporting and approval presentation

The reporting package is pure rendering over a `Report` plus an optional
`Approval`; it never scans, writes SQLite or mutates the verdict.

- **JSON (`reporting/serialize.py`):** `report_to_dict(report,
  approval=None)` is `report.to_dict()` plus a top-level `approval` key
  (`null` or the approval object). `report_to_json` uses `indent=2`,
  `ensure_ascii=False`. `Report.to_dict()` itself does not contain approval.
  JSON includes every finding's full `details` and nested `children` reports.
- **Terminal (`reporting/terminal.py`):** Rich output with labeled sections:
  artifact, supplied expectations (labeled human input, not proof),
  signature summary, verdict (verdict + completeness + reasons), findings,
  checks run, archive members (flattened with depth), approval and the
  disclaimer. Dynamic values are wrapped in `rich.text.Text` so Rich markup
  cannot be injected by filenames, URLs or evidence. Archive children are
  flattened via `_flatten_children`. Helpers also render tool verification,
  tools tables, download summaries and history.
- **HTML (`reporting/html_report.py`):** one self-contained document with
  inline CSS, no scripts and no external resources. Every dynamic value goes
  through `_e = html.escape(..., quote=True)`. Sections include verdict,
  artifact, supplied expectations, signature, findings, redirect chain,
  checks run, archive members, approval and a footer disclaimer. HTML
  summarizes findings rather than embedding raw `details` tables; JSON is the
  full-detail export.
- **Approval overlay:** `present_report` and `report`/`scan`/`download`
  commands resolve `db.get_latest_approval(artifact.sha256)` at
  presentation time. `ScanOutcome` in the GUI uses the same service-level
  lookup. Re-rendering an old report therefore shows the latest approval for
  that SHA-256, not necessarily the approval state at scan time.

### 6.12 Command-line interface

`src/vet/cli/main.py` builds one Typer application. The root callback accepts
`--config/-c` (env `VET_CONFIG`) and eager `--version/-V`; it stores a
`CliState`. `_remap_usage_error_exit_code()` changes Click/Typer usage-error
exit code from 2 to 3 because 2 is reserved for `REJECT`.

| Command | Purpose | Exit behavior |
| --- | --- | --- |
| `vet scan TARGET [options]` | Read-only local scan through shared `scan_local`; supports plugin selection, expectations/manifest, `--snapshot`, `--scan-archives`, `--confidential`, `--refresh-lookups`, `--upload-to-virustotal` (opt-in, default off), report format/output. | 0 PASS, 1 REVIEW, 2 REJECT, 3 operational error |
| `vet download URL [options]` | HTTPS download into quarantine, optionally scanned with the same options, `--max-size-mb`, `--no-scan`, `--confidential`, `--refresh-lookups`, `--upload-to-virustotal`. | verdict code when scanned; 0 for `--no-scan`; 3 operational error |
| `vet package REGISTRY NAME [--version V] [options]` | PyPI/npm archive fetch into quarantine, registry digest/SRI check, recommended package profile, `--refresh-lookups`, `--upload-to-virustotal`, shared `scan_package`; never installs/runs package code. | verdict code; 3 operational error |
| `vet repo URL [--ref REF] [options]` | GitHub HTTPS repository metadata + codeload tarball into quarantine, recommended repository profile, `--refresh-lookups`, `--upload-to-virustotal`, shared `scan_repo`; no clone/hooks/code execution. | verdict code; 3 operational error |
| `vet report SCAN_ID` | Load stored report by exact ID or unique prefix; latest approval attached; supports formats/output. | 0 on success; 3 unknown/ambiguous/error |
| `vet history [--limit N] [--json]` | Newest-first compact scan summaries (`N` from 1 to 500, default 20). | 0 or 3 |
| `vet approve SHA256 --note TEXT [--force]` | Record human approval tied to the full SHA-256 and latest scan. | 0 or 3 |
| `vet gui [TARGET]` | Launch the desktop UI via lazy import; optional initial target. | 0 or 3; returns GUI exit code if nonzero |
| `vet tools list [--json]` | Verify every pinned tool, record results, print table/JSON; warns about untrusted tools. | 0 unless operational error 3 |
| `vet tools verify [TOOL] [--json]` | Verify one or all pinned tools, record results, print details. | 0 if all requested tools are trusted or none pinned; 1 if any untrusted; 3 on error |

Cross-cutting CLI behavior:

- `--format/-f` accepts `terminal`, `json` or `html`; `--output/-o` is valid
  only with JSON/HTML, never with terminal. `--output` creates parent
  directories and writes UTF-8, printing a short “Report (fmt) written to ...”
  confirmation; without `--output`, JSON/HTML go to stdout.
- `download --no-scan` rejects any explicit `--format` or `--output`.
- `fail(message)` prints `Error: <message>` to stderr and exits 3, keeping
  stdout clean for report output. Dynamic values use Rich `Text`/`escape`.
- Expected `VetError` exceptions are caught by command bodies; unexpected
  non-`VetError` exceptions are deliberately not caught globally.
- `exit codes`: `0 PASS`, `1 REVIEW`, `2 REJECT`, `3 operational/usage
  error`. Shell and CI automation should branch on these codes, not parse
  terminal text.
- Entry points: `vet = vet.cli.main:main`, `vet-gui =
  vet.gui.__main__:main`; `python -m vet` also works. Runtime dependencies are
  `typer`, `rich`, `pyyaml` and `httpx`; optional GUI extra `tkinterdnd2`;
  `pyproject.toml` keeps version ranges while `requirements.lock` hash-pins
  runtime, dev, GUI and the Hatchling build backend for CPython 3.12/Windows.

### 6.13 Desktop GUI implementation

- **Launcher (`gui/__main__.py`):** argparse accepts an optional `target`,
  `--config/-c` and `--version`. `create_root` tries
  `tkinterdnd2.TkinterDnD.Tk()` and falls back to `tk.Tk()` when the optional
  drag-and-drop package is missing; missing Tk raises `GuiUnavailableError`.
  `run_gui` enables Windows DPI awareness (best effort), constructs
  `VetApp(root, GuiScanService(config_path), drag_drop=..., ...)`, schedules
  an initial target after 80 ms, runs `mainloop()` and returns 0. Startup
  `VetError` is printed to stderr, or shown through Windows `MessageBoxW` for
  the console-less launcher, and exits 3.
- **Service (`gui/service.py`):** framework-independent orchestration
  described in §5.7. Local scans validate missing files/directories before
  touching SQLite; package/repository scans call `core.workflow.scan_package` /
  `scan_repo`; `approve` calls `core.approval.record_approval`.
  `ScanOutcome.write_html()` creates the reports directory and writes
  `render_html(report, approval)` as UTF-8; `OSError` becomes `StorageError`.
- **Presentation helpers (`gui/presentation.py`):** pure functions with no
  Tk imports: `DropTarget`/`choose_drop_target` (one file only; extracts a
  file from multiple dropped items and reports ignored items), verdict badge
  text (adds “(incomplete)” when `complete=False`), title/detail/meta,
  approval summary, file-type text, reason tone, `subject_rows` (package/
  repository provenance), `signature_text`, `scanner_run_text`,
  `scanner_notices` (unavailable/pending/required-tool messages, deduplicated)
  and `archive_children`. These are unit tested without a display.
- **Window (`gui/app.py`):** `ScrollableFrame` plus `VetApp`, with injected
  service/open-URI for tests. State transitions go through an internal
  queue: `request_scan`/`request_package_scan`/`request_repo_scan` read Tk
  variables on the main thread (plugins, Confidential, Scan archives and
  Refresh cached lookups, plus package/repo fields), refuse concurrent scans, set scanning UI
  (indeterminate progress bar + Cancel scan), create a cancellation event,
  start the daemon `vet-gui-scan` thread and poll with `root.after`; the UI
  thread handles the result/error and renders the empty/scanning/error/result
  states. Closing the window uses the normal close handler. The result view
  shows verdict badge/title/details/reasons, “Open HTML report”, “Copy
  SHA-256”, “Approve…”, “Choose another file.”, notices, package/repository
  subject rows, signature, archive children, tool rows, file details
  (including extension mismatch), the Phase 5 risk policy/coverage/score
  breakdown/allow-block card, the latest approval line and the “Checks
  (N)” list. The approval dialog validates note/confirmation, only offers
  force for REJECT and calls the injected service’s shared approval method;
  the approve button is disabled for `coverage=partial` reports.
- **Current boundaries:** no download or `--snapshot` UI. Cancel checks
  between plugins/archive children and terminates a running worker process
  tree; a cancelled scan is INCOMPLETE. `tkinterdnd2` absence degrades to
  Browse only (covered by tests and launcher tests); Tk failure is reported
  cleanly.

## 7. Data model, storage and on-disk layout

### 7.1 Model relationships

```text
Artifact
  +-- FileTypeInfo          kind, description, extension, mismatch, expected_kind
  +-- SourceInfo            download provenance OR local_path
  +-- ProvenanceExpectation human-supplied expectations + source labels
  +-- SignatureInfo?        enriched from a signature finding

Report
  +-- Artifact
  +-- Finding[]             check, severity, status, title, evidence, details
  +-- PluginRun[]           plugin/tool versions, timing, exit/timeout, worker info
  +-- Report[] children     archive members, recursively
  +-- report_schema_version = 2

Approval                    separate row keyed by sha256; scan_id points to a scan
ToolPin -> tools.lock       source configuration, not a database table
ToolVerification            audit rows in tool_verifications
Plugin cache                reputation_cache keyed by (provider, cache_key)
```

Other model details:
- `Artifact` fields: `path`, `name`, `size_bytes`, `sha256`, `sha1`, `md5`,
  `file_type`, `source`, `quarantined`, `expectation`, `signature`,
  `subject_kind` (currently `"file"` or `"archive_member"`), `parent_sha256`,
  `container_path`, `depth`.
- `PluginRun` fields: `name`, `version`, `duration_ms`, `kind`, `tool`,
  `tool_version`, `signature_db_version`, `tool_verified`, `exit_code`,
  `timed_out`, `worker_version`, `sandbox_mode`.
- Timestamps are UTC, truncated to whole seconds; JSON uses trailing `Z`.
  Loading accepts ISO-8601 with `Z` or offset.

### 7.2 Report JSON shape (schema v3)

Abbreviated example:

```json
{
  "report_schema_version": 3,
  "scan_id": "20261225-101500-a1b2c3",
  "created_at": "2026-12-25T10:15:00Z",
  "vet_version": "0.1.0",
  "verdict": "REVIEW",
  "complete": false,
  "reasons": ["INCOMPLETE: virustotal did not produce a complete result: ...",
              "COVERAGE: coverage=full; ...", "SCORE: 0/100 (policy 1.0) ..."],
  "artifact": {
    "path": "...", "name": "example.exe", "size_bytes": 123,
    "sha256": "...", "sha1": "...", "md5": "...",
    "file_type": {"kind": "pe-exe", "description": "PE executable", "extension": ".exe",
                  "extension_mismatch": false, "expected_kind": "pe-exe"},
    "source": {"local_path": "..."},
    "quarantined": false,
    "expectation": {"expected_sha256": "...", "expectation_source": "cli"},
    "signature": null,
    "subject_kind": "file", "parent_sha256": null,
    "container_path": null, "depth": 0,
    "package": null, "repository": null
  },
  "findings": [
    {"check": "virustotal", "severity": "low", "status": "incomplete",
     "title": "...", "evidence": "...", "details": {},
     "rule_id": "", "fingerprint": "3e44640a3d675cc2"}
  ],
  "plugins": [{"name": "virustotal", "version": "1.0.0", "duration_ms": 12, "kind": "reputation"}],
  "children": [],
  "policy_version": "1.0",
  "score": 0,
  "score_breakdown": {
    "policy_version": "1.0", "score": 0, "max_score": 100, "capped": false,
    "contributions": [{"check": "virustotal", "severity": "low", "weight": 0,
                       "rule_id": "", "fingerprint": "3e44640a3d675cc2",
                       "suppressed": false, "reason": "incomplete finding"}]
  },
  "coverage": {
    "status": "full", "profile": "default",
    "required_plugins": ["virustotal"], "selected_plugins": ["virustotal"],
    "missing_plugins": [], "reason": "..."
  },
  "allow_block": {"blocklist_hit": null, "suppressions": []},
  "approval": null
}
```

The CLI JSON export adds `approval` at the top level; `Report.to_dict()`
alone does not include it. Legacy v1/v2 reports keep their original
`report_schema_version` when loaded and migrate forward in SQLite without
fabricating Phase 5 fields; golden JSON/HTML fixtures live under
`tests/fixtures/golden/`.

### 7.3 SQLite mapping and transaction boundaries

- A top-level `Report` is one `scans` row plus one `findings` row per parent
  finding, inserted in a single transaction. JSON columns hold the artifact,
  reasons, plugin runs and child reports. `verdict`, `complete`,
  `artifact_sha256`, `target_name` and `created_at` are denormalized columns
  for history and lookup.
- `children_json` stores complete child `Report` objects (including their
  findings/plugins/children); only the root `scan_id` appears in `scans`.
- Phase 5 columns on `scans` hold `policy_version`, `score`,
  `score_breakdown_json`, `coverage_json`, `allow_block_json` and
  `report_schema_version` (nullable for legacy rows, interpreted as 2);
  `findings` adds `rule_id` and `fingerprint`. `blocklist` and `allowlist`
  tables hold SHA-256-keyed human decisions (expiry stored as UTC ISO-8601).
- `approvals` are independent rows; `scan_id` is informational linkage to
  the scan that was latest when the approval was recorded; there is no
  foreign-key cascade from approvals to scans.
- Tool verifications are audit log rows; they do not gate future scans by
  themselves. Each scan re-verifies a required tool live before use.
- The plugin cache is the only path by which plugin code can touch storage;
  it is scoped to one provider name and only reads/writes expiring cache
  entries. Plugins never receive `Database`.
- Migrations are idempotent column/table additions and a version update
  (v1 -> v2 -> v3). There is no `schema_migrations` table and no
  down-migration.

### 7.4 On-disk layout and retention

With the repository config (`config/default.yaml`), paths resolve from the
config directory. With no config file, built-in defaults are relative to the
current working directory.

```text
<root>/
  config/default.yaml                 default config (repo)
  tools.lock                          pinned tool trust file
  requirements.lock                   hash-pinned Python dependencies (CPython 3.12/Windows)
  .vet/
    vet.db                            SQLite schema v3 (owner-only ACL/mode)
    logs/vet.log                      rotating log (1,000,000 bytes x 3 backups)
    reports/<scan_id>.html            HTML exports written by the GUI
  quarantine/
    files/<sha256>                    stored read-only file
    meta/<sha256>.json                provenance sidecar
    .incoming/<uuid>.part             in-progress download (removed on failure)
    .extracted/<parent_sha>/<nonce>/  successful (or temporarily in-progress) archive trees
```

Retention rules in the current baseline:

- Quarantined download files and sidecars stay until the user deletes them;
  repeated download of identical bytes keeps the first stored provenance.
- Reports stay in SQLite; there is no prune command. `vet history` limits
  only display; `vet report` loads by ID/prefix.
- CLI JSON/HTML files go wherever `--output` says; GUI HTML exports go to
  `.vet/reports/` and are overwritten for the same scan ID.
- Successful archive extraction trees are left under `.extracted/` with no
  cleanup job; failed trees are removed immediately.
- Logs rotate by size (three backups); there is no retention job beyond that.
- Database and dedicated state-directory permissions are re-hardened on every
  `Database.initialize()` (see §6.10); there is still no backup/restore or
  standalone permission-audit command (plan Phase 7).

### 7.5 Artifact lifecycle

| Stage | Identity / location | What is recorded | What can change it |
| --- | --- | --- | --- |
| Local intake | Original path, read-only | SHA-256/1/MD5, type, `SourceInfo.local_path` | File could change after hashing; guarded by TOCTOU checks or `--snapshot` |
| Snapshot | `quarantine/files/<sha256>` | Verified size + SHA-256, `quarantined=True` | Immutable relative to the scan (quarantine ACL/read-only), no re-hash |
| Download | `quarantine/files/<sha256>` | URL, redirect hops, final URL/domain, content type, download time | Immutable for scanning; sidecar retained |
| Archive member | `.extracted/<parent_sha>/<nonce>/...` | Parent SHA-256, container path, depth, empty expectation/source | Re-scanned as child; parent report embeds it |
| Stored report | SQLite `scans` + `findings` | Verdict, completeness, reasons, findings, runs, children, schema version | Append-only in practice; no update API; not tamper-evident |
| Approval | SQLite `approvals` | Exact SHA-256, note, timestamp, scan ID | Append-only; latest attached at render time; verdict unchanged |

## 8. Fail-closed failure catalogue

Verdict effects below assume there are no other findings; a stronger finding
can still dominate (for example, any HIGH/CRITICAL finding rejects). “Complete”
is the `Report.complete` value contributed by the listed outcome.

| Condition | Result | Complete | Net effect (alone) | Where |
| --- | --- | --- | --- | --- |
| No findings at all | `REVIEW`, no finding reasons beyond “No checks produced a result” | `False` | REVIEW | `core/risk.py` |
| Built-in plugin raises | `LOW INCOMPLETE` “Plugin failed to complete” | `False` | REVIEW | `core/pipeline.py` |
| Plugin returns `[]` | `LOW INCOMPLETE` “Plugin returned no findings” | `False` | REVIEW | `core/pipeline.py` |
| Invalid `metadata.execution` | `LOW INCOMPLETE` “Plugin has an invalid execution class” | `False` | REVIEW | `core/pipeline.py` |
| External metadata wrong/no `requires_tool` | `LOW INCOMPLETE` “External plugin is not configured for worker execution” | `False` | REVIEW | `core/pipeline.py` |
| Required tool not trusted (built-in or external) | `LOW INCOMPLETE` “Skipped: required tool '<tool>' is not trusted” | `False` | REVIEW | `core/pipeline.py` |
| Required extra tool not trusted/unavailable (Grype `syft`) | `LOW INCOMPLETE` “Skipped: required extra tool '<name>' is not trusted” with `details={"extra_tool": name}`; worker not started | `False` | REVIEW | `core/pipeline.py` |
| `tools.lock` missing/invalid while a tool-requiring plugin runs | Tool unavailable; plugin `LOW INCOMPLETE` with “Trust store unavailable: ...” | `False` | REVIEW | `core/pipeline.py` → `trust/verifier.py` |
| YARA/Semgrep ruleset manifest missing, changed, malformed, empty or stale | `LOW INCOMPLETE` “Pinned YARA/Semgrep ruleset is missing, changed or stale” (`ruleset_valid=False` for Semgrep; no worker started) | `False` | REVIEW | `scanners/engines.py` preflight, `yara_rules.py`/`semgrep_rules.py` |
| External preflight raises | `LOW INCOMPLETE` “External plugin preflight failed” | `False` | REVIEW | `core/pipeline.py` |
| External `build_worker_request`/`worker_command` raises | `LOW INCOMPLETE` “External plugin failed to build a worker request” | `False` | REVIEW | `core/pipeline.py` |
| Worker timeout, crash, non-zero exit, malformed/empty/failed-`ok` output, overflow | `LOW INCOMPLETE` “External scanner worker failed” (details include `timed_out`, `exit_code`) | `False` | REVIEW | `scanners/worker.py` → `core/pipeline.py` |
| Phase 4 adapter tool/version failure, malformed JSON or report, scan errors, timeouts, missing gitleaks report/oversized report, unsafe/unreadable/empty source tree, malformed/oversized SBOM | Adapter returns `LOW INCOMPLETE` finding (or worker failure) with evidence; no clean result | `False` | REVIEW | `scanners/external.py` |
| Phase 4 adapter not applicable (capa/FLOSS non-binary kind; source scanners on non-package/repository artifact; osv_scanner on unsupported artifact; Grype lockfile alone) | Neutral complete `INFO COMPLETE` not-applicable finding with `details["applicable"]=False` | `True` | none | `scanners/external.py` |
| Phase 4 adapter output exceeds 100 reported findings | First 100 findings kept; extra `LOW INCOMPLETE` report-limit finding (`XX findings reported; only the first 100 are listed.`) | `False` | REVIEW | `scanners/external.py` |
| Worker returns zero findings | `_parse_response` turns it into `ok=False`; parent emits `LOW INCOMPLETE` “External scanner worker failed” with evidence “Worker returned no findings; an empty result is treated as incomplete.” | `False` | REVIEW | `scanners/worker.py` → `core/pipeline.py` |
| In-place file changes or becomes unreadable during scan | Single `LOW INCOMPLETE` `check="integrity"`; all findings, runs and children discarded | `False` | REVIEW | `core/pipeline.py` |
| Archive expansion requested on non-archive | `INFO COMPLETE` “Not an archive” | `True` | none | `core/pipeline.py` |
| Archive `depth >= max_depth` | `LOW INCOMPLETE` “Archive nesting depth limit reached” | `False` | REVIEW | `core/pipeline.py` |
| Extraction directory creation fails | `LOW INCOMPLETE` “Archive extraction directory could not be created” | `False` | REVIEW | `core/pipeline.py` |
| Unsafe archive (traversal, absolute/drive/ADS/backslash, symlink/hardlink/special, duplicate, limit exceeded) | `HIGH COMPLETE` “Unsafe archive rejected”; tree removed | `True` | REJECT | `intake/archive.py` → `core/pipeline.py` |
| Unsupported/encrypted/corrupt archive (7z, RAR, non-tar compressed, ZIP encryption, bad data) | `LOW INCOMPLETE` “Archive could not be safely unpacked”; tree removed | `False` | REVIEW | `intake/archive.py` → `core/pipeline.py` |
| Archive member cannot be hashed/read, or its scan raises | `LOW INCOMPLETE` aggregate finding for that member | `False` | REVIEW | `core/pipeline.py` |
| Child archive report aggregation | See §5.4 table: `HIGH COMPLETE`, `HIGH INCOMPLETE`, `LOW INCOMPLETE`, `MEDIUM COMPLETE` or `INFO COMPLETE` | Inherited from child | Worst child / incomplete | `core/pipeline.py` |
| VirusTotal disabled or missing API key | `LOW INCOMPLETE` | `False` | REVIEW | `scanners/virustotal.py` |
| VirusTotal confirmed 404 (`NotFoundError` for the exact SHA-256) | `LOW INCOMPLETE` (cached as `found=false` with lookup provenance for the no-record TTL) | `False` | REVIEW | `scanners/virustotal.py` |
| VirusTotal unconfirmed 404 (HTML, wrong/missing error detail) | `LOW INCOMPLETE` "unexpected 404 response"; never cached | `False` | REVIEW | `scanners/virustotal.py` |
| VirusTotal 401/403/429/5xx/network error or malformed 200 | `LOW INCOMPLETE`; malformed/current-failure responses not cached as clean | `False` | REVIEW | `scanners/virustotal.py` |
| Checksum expectation missing | `LOW INCOMPLETE` | `False` | REVIEW | `scanners/artifact.py` |
| Checksum matches / differs | `INFO COMPLETE` / `CRITICAL COMPLETE` | `True` | none / REJECT | `scanners/artifact.py` |
| Authenticode inspector unusable (`""`, `Unsupported`, `Error`, `UnknownError`) or no expected publisher with `Valid` | `LOW INCOMPLETE` | `False` | REVIEW | `scanners/artifact.py` |
| Authenticode `NotSigned` | `MEDIUM COMPLETE` | `True` | REVIEW | `scanners/artifact.py` |
| Authenticode publisher mismatch or any non-`Valid`, non-`NotSigned` status | `CRITICAL COMPLETE` | `True` | REJECT | `scanners/artifact.py` |
| Detached signature valid / invalid or identity mismatch / unavailable or missing | `INFO COMPLETE` / `CRITICAL COMPLETE` / `LOW INCOMPLETE` | `True` / `True` / `False` | none / REJECT / REVIEW | `scanners/artifact.py` |
| Bad YAML config, invalid expectation, unknown plugin, download failure, lockfile error in `vet tools`, storage failure | Operational `VetError`; CLI stderr `Error: ...`, exit 3; no report for that run | n/a | exit 3 | `cli/output.py` and commands |
| Extension/magic mismatch | Display flag only (`FileTypeInfo.extension_mismatch`); **not a finding** | n/a | none | `intake/filetype.py`, renderers |

Two kinds of failure must stay distinct:

1. **A check failed or was unavailable.** It produces an `INCOMPLETE`
   finding, the report is stored, and the verdict is usually `REVIEW` (or
   `REJECT` if a HIGH/CRITICAL finding is present). A broken check never
   aborts the whole scan.
2. **The operation itself failed** (`VetError`: config, expectation,
   download, lockfile in tools commands, unknown plugin, storage, absent
   target). The command prints a clean error and exits 3. In `download`, a
   successful quarantine commit can exist even if the later scan fails
   operationally; the artifact is not silently deleted. Unexpected non-
   `VetError` exceptions are bugs and are allowed to surface as tracebacks.

## 9. Security model, residual risks and non-goals

### 9.1 Trusted computing base in brief

The canonical list and rationale are in
[`docs/trusted-computing-base.md`](trusted-computing-base.md). In summary,
`vet` trusts:

- the Windows user account/access control, OS process and Job Object
  mechanisms, OS certificate stores and PowerShell Authenticode reporting;
- TLS via `httpx`/Python `ssl`/the CA bundle, and Python `hashlib`;
- Python's `zipfile`/`tarfile` parsing combined with vet's streaming safe
  extractor;
- SQLite and the local files under `.vet/`;
- vet's own core code and all first-party built-in plugins (`dummy`,
  `virustotal`, `malwarebazaar`, `osv`, `artifact`, `archive`,
  `package_provenance`, `typosquat`, `repo_provenance`, `scorecard`);
- pinned external tools (Defender, ClamAV, YARA, guarddog and the nine Phase 4
  adapters) only after every required/extra `tools.lock` check passes; the
  Phase 4 nine and guarddog remain unpinned/pending;
- YARA/Semgrep rule manifests (`rules/yara/manifest.yaml`,
  `rules/semgrep/manifest.yaml`) as reviewed repository configuration whose
  hashes/age are verified by core preflight and the worker;
- `tools.lock` as reviewed configuration, and the worker boundary as a
  process boundary (not an OS sandbox);
- the current user's local `gpg`/`minisign`/`cosign` executables and keyring
  for detached signature verification (an explicit residual risk).

Artifact bytes, filenames/extensions, archive members, server responses,
VirusTotal results, detached-signature claims without an expected identity,
and human-supplied expectations are not trusted as proof of safety. Popularity
is never evidence.

### 9.2 Residual risk register

| Residual risk | Current behavior | Consequence | Tracking / next step |
| --- | --- | --- | --- |
| Worker is process-isolated, not OS-sandboxed | Same non-admin user, fresh cwd, allowlisted env, timeout, output cap, process-tree termination; no DB/API key | A compromised external tool can still read user files and reach the network | Plan Phase 1/6.2: AppContainer, restricted token or low-privilege account; recorded in TCB |
| Detached verifiers from `PATH`, unpinned, not worker-routed | `gpg`/`minisign`/`cosign` invoked directly, inheriting the full process environment and local keyring | A tampered verifier/keyring can report a false `valid`; not a sandboxed trust boundary | Pin verifiers and route through worker in later hardening; TCB lists it |
| PowerShell inspector inherits full process environment | Invoked with encoded command and timeout; `VET_INSPECT_PATH` carries the target path | Environment-level interference and certificate-store compromise affect results | Same-user threat bounds; no OS sandbox |
| Local state is not tamper-evident | Dedicated `.vet` state dirs, DB files/sidecars and quarantine are owner-only hardened at initialize/setup (`core/permissions.py`), but `.vet/vet.db`, logs, reports, `tools.lock`, `config/default.yaml` and `.venv` remain same-user writable and SQLite has no signing/audit chain | Another local account is blocked by the ACLs/modes, but a same-user attacker can still alter trust pins, reports, DB rows or verifier binaries | Permission hardening is implemented; backup/restore and a standalone permission audit remain Phase 7 |
| Downloads allow private/loopback/metadata hosts | HTTPS + host + no credentials enforced; no SSRF block | Intended for a user-supplied URL on the local machine; unsafe if embedded as a service fetching untrusted URLs | Accepted limitation in README/plan §6.2; do not expose as a service |
| URL metadata in logs/reports | Query/fragment/userinfo redacted in download/VT paths; host, path and quarantine location are logged/recorded | Local log/report readers can see which hosts/files were inspected | Accepted/documented; do not put secrets in URLs |
| External lookup disclosure and cache staleness | VirusTotal/MalwareBazaar receive only SHA-256 by default (no upload/sample download); explicit per-scan VirusTotal upload opt-in sends full file bytes after a confirmed 404 and adds the file to VirusTotal's dataset; OSV receives parsed names/versions; GitHub/registries/Scorecard receive metadata. Per-file `--confidential`/manifest/config marker skips every `external_lookup` plugin with explicit INCOMPLETE findings (children inherit it) and never uploads even when the opt-in is set; generic cache with provider/version/config keys and TTLs | Providers still learn the hash or metadata when not confidential; an opted-in upload discloses the file's contents to VirusTotal (and potentially its partners) permanently; cached reputation can be stale within TTL; package/repo intake still needs registry/GitHub access to fetch the artifact | Accepted limitation, with upload gated behind an explicit default-off flag/checkbox per scan; public API failures/rate limits/upload errors are INCOMPLETE and not cached; confidential mode is not a complete network sandbox |
| Archive resource limits are per archive/member | Entry/total/ratio/depth limits and streaming checks; no global wall-clock/total scan budget; successful `.extracted` trees accumulate; only ZIP/tar | Crafted multi-archive inputs can still consume time/disk; 7z/RAR/encrypted/corrupt remain INCOMPLETE | Add global budget/cleanup later; do not treat unsupported archives as clean |
| Non-Windows hosts lack Authenticode | `inspect_pe_windows` returns `Unsupported` | Artifact or tool signature checks fail closed (INCOMPLETE) outside Windows | Windows-first product; document as expected |
| Release page and expectations are human input | URL shape validated, never fetched; checksum/signature expectations come from CLI/manifest | Wrong or malicious expectations can produce false assurance/REJECT | Clearly labeled in UI/reports; no “official domain” inference |
| Dependencies are hash-pinned but not attested; verifier binaries are unpinned | `requirements.lock` pins runtime/dev/GUI/build-backend versions and hashes (CPython 3.12/Windows, installed with `--require-hashes`); `pyproject.toml` stays version-ranged; CPython build/wheel provenance and the mutable `.venv` are not attested; detached verifiers (`gpg`/`minisign`/`cosign`) remain unpinned | A compromised interpreter/wheel or same-user `.venv`/verifier change defeats the pins; another Python/platform needs a reviewed lock regeneration | Review lock updates deliberately; record interpreter build / consider attested artifacts; pin detached verifiers and route them through the worker |
| Approvals are unauthenticated and mutable by the local user | Append-only CLI rows, exact SHA-256, required note, REJECT needs `--force`, verdict unchanged, latest attached at render time; DB files and dedicated state dirs are owner-only hardened, but same-user edits remain possible | A same-user writer can insert/alter approvals or DB rows; re-rendering old reports shows newer approval | No signatures/auth on approvals; plan Phase 7 backup/restore and standalone permission audit |
| Coverage reflects the configured required-check profile, not all possible checks | `RiskPolicy.required_check_profiles` (`default` = virustotal; package/repo = recommended profiles), `risk.required_plugins` override, `coverage=partial` cap and approval refusal | A profile that requires only `virustotal` can still yield PASS without local engines if VirusTotal is clean; diagnostic subsets are capped at REVIEW | Raise `risk.required_plugins` to demand more checks; read PASS as “required checks that ran found no known problems” |
| Extension mismatch is display-only | Stored in `FileTypeInfo`, rendered in terminal/HTML/GUI, not turned into a Finding | A renamed executable can show PASS if the checks that ran found nothing | Make it a finding in a later policy change if desired |
| GUI has no download or snapshot UI | Shared workflow and approval service, options, package/repo inputs, progress/cancel, pending notices, subject/signature/tool/archive display, explicit approval dialog and Phase 5 coverage/policy/score/allow-block display are implemented | Not a full policy console or downloads monitor | Remaining plan §7 automation items |
| Phase 3 engine pins await human approval and guarddog is unpinned | Real Defender (trusted), ClamAV and YARA (weak `sha256-pin`, pending) adapters exist; guarddog adapter exists but no binary/pin; YARA rules pinned by manifest | Defender catches EICAR and clean fixtures pass; ClamAV/YARA cannot contribute to PASS until a human approves their pins; guarddog fails closed; YARA signature-base has no EICAR rule | Approve ClamAV/YARA pins via the runbook, re-run `tests/integration/test_real_engines.py` (two-engine gate = Defender + ClamAV), pin guarddog separately |
| Phase 4 adapters/rules exist but all nine external tools are unpinned; heuristic evidence limits | `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype` plugins/adapters, config sections, source extraction/SBOM validation, YARA (10 files incl. 4 project-local) and Semgrep (4 project-local) manifests and positive/negative fixtures are implemented and covered by offline fake-worker/rules tests. No Phase 4 binary is installed/pinned; all nine fail closed as pending (`REVIEW (incomplete)`), and no real Phase 4 engine integration tests exist yet. | Phase 4 analyses cannot contribute findings to a scan until each tool is pinned and human-approved; capability/string/format/source/SBOM results are heuristic evidence (capa capped at MEDIUM; FLOSS/DIE/gitleaks weak signals; gitleaks values redacted; Syft SBOM is evidence only); Grype depends on the separately verified `syft` tool; Semgrep/YARA rules are project-local/VET-reviewed configuration, not upstream-attested vulnerability intelligence | Pin/approve each Phase 4 tool through the re-pin runbook with human-reviewed evidence and add real-engine validation; refresh rule manifests via reviewed hash updates; never fabricate pins/approvals or treat heuristic findings as proof of safety |
| Phase 4 source/SBOM processing scope | Source scanners run only on package/repository artifacts extracted safely into temporary trees (under archive limits); lockfiles/SBOMs only for osv_scanner/Grype where specified; no package managers/build scripts/tests are ever executed; SBOM JSON validation caps direct SBOM inputs at 16 MiB; temp trees/rules/reports are cleaned up in `finally` | Malicious source archives can still consume extraction CPU/disk up to archive limits, and external scanners may reach the network; findings reflect only the tools' static rules/databases and can miss issues or produce false positives | Accepted Phase 4 limitation; coverage/weighted policy is implemented in Phase 5, OS sandbox remains future hardening |

### 9.3 Non-goals and explicit constraints

- `vet` never executes, installs, builds or runs package scripts from an
  artifact, repository or archive member.
- `vet` does not upload artifact bytes by default. Hash lookups send only the
  SHA-256, OSV sends parsed package names/versions, and
  package/repository/Scorecard calls send metadata. A deliberate, documented
  exception exists: the explicit per-scan VirusTotal upload opt-in
  (`--upload-to-virustotal` / GUI **Upload missing files to VirusTotal**)
  uploads a non-confidential local file after a confirmed VirusTotal no-record
  404; it is never a config default, never applies to confidential scans, and
  raw transport/secret data is not logged. MalwareBazaar and all other lookups
  remain hash/metadata-only with no upload path.
- `vet` is not a sandbox for untrusted software and not a proof-of-safety
  oracle. `PASS` never justifies skipping real-time protection, backups,
  least-privilege execution or a VM for unvetted software.
- `vet` does not protect against a compromised OS, administrator, same-user
  attacker, malicious Python runtime/venv, or compromised certificate store.
- Phase 4 static/source/dependency adapters are present as opt-in plugins with
  unpinned tools; vet still does not execute or install analyzed software, run
  package managers/build scripts/tests, or treat static heuristic findings as a
  safety verdict. Dynamic analysis, weighted policy, allow/blocklists, download
  monitoring, rescan jobs and an OS sandbox are later phases or accepted
  hardening gaps, not hidden parts of the current system.

## 10. Extension guide

### 10.1 Adding a built-in plugin

Built-in plugins are first-party TCB code. Follow the README's “Adding a
plugin” section and the plan's Phase 6.3 test expectations.

1. Implement `ScannerPlugin` in `src/vet/scanners/<name>.py` with a
   `PluginMetadata`. Choose `kind` (`check`, `scanner`, `reputation`,
   `static`, `archive`, `provenance`), set `default_enabled=False` unless it
   is safe to run on every scan, and leave `execution="builtin"` only for
   reviewed code that truly belongs in-process.
2. Register the metadata in `available_plugins()` and a builder in
   `_BUILDERS` in `src/vet/scanners/registry.py`. Use
   `build_builtin_plugin` only for internal auto-enablement.
3. Implement `run(artifact) -> list[Finding]`. Always return at least one
   finding, mark every uncertainty `INCOMPLETE` (usually `LOW`), put
   machine-readable evidence in `details`, and never decide a verdict or open
   the database. The only optional storage handle is `self.cache`.
4. If the plugin needs an external tool, do **not** run it in-process: make
   the plugin an external adapter (§10.2), or declare `requires_tool` so the
   core verifies it first. Remember that built-in `requires_tool` still runs
   in-process after verification.
5. Bump `metadata.version` for behavior changes and add tests: clean fixture,
   detection/positive fixture, malformed/unavailable cases, timeout/crash
   behavior (for external adapters), and severity/status mapping.
6. Update README, this architecture document's §6/§11, the requirement
   checklist when a phase item completes, and (if needed) the Chinese guide.

### 10.2 Adding an external scanner adapter

1. Subclass `ExternalScannerPlugin` with `execution="external"` and
   `requires_tool="<name in tools.lock>"`, for example:

   ```python
   class MyScanner(ExternalScannerPlugin):
       metadata = PluginMetadata(
           name="myscanner", version="1.0.0", description="...",
           kind="scanner", default_enabled=False,
           execution="external", requires_tool="myscanner",
           timeout_seconds=60.0,
       )

       def build_worker_request(self, artifact: Artifact) -> dict:
           return {
               "protocol": 1,
               "adapter": "myscanner",
               "artifact": {"path": artifact.path, "sha256": artifact.sha256},
               "tool": self.metadata.requires_tool,
               "options": {},
               "timeout_seconds": 60.0,
           }
   ```

   Keep the request JSON-serializable and free of secrets. `worker_command`
   defaults to `[sys.executable, "-m", "vet.scanners.worker"]`; override only
   in tests or a deliberately different trusted launcher. If the adapter needs
   a second verified tool, declare `extra_tools = {"<logical_name>":
   "<tools.lock name>"}` (as Grype does for Syft): the core verifies extras
   before preflight and injects `request["tools"]` only when extras exist; the
   adapter must read verified paths from `request["tools"]`/`request["tool"]`
   rather than resolving executables from `PATH`.
2. Implement the adapter function in `scanners/external.py` and register it in
   that module's `ADAPTERS` map (which `scanners/worker.py` merges with the
   test-only `selftest` adapter). Real adapters (`defender`, `clamav`, `yara`,
   `guarddog`, `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`,
   `osv_scanner`, `syft`, `grype`) show the pattern: explicit argv, timeout
   margin, exit-code parsing, output parsing, finding normalization, version
   probing and tool/signature-database metadata. The worker must return the
   protocol response with at least one finding on success and a
   non-zero/`ok=false`/error outcome when the tool fails; an empty result is
   treated as INCOMPLETE. The parent forces `check=adapter`, so adapter findings
   cannot pretend to come from another check. For source scanners, use the
   guarded archive extractor into a temporary tree and never execute project
   code, package managers, build scripts or tests; for rule-based scanners,
   override `preflight(artifact)` to verify the pinned manifest/hashes/age
   before the worker starts (YARA and Semgrep do this) and re-verify supplied
   rule hashes in the adapter; cap report volume with an explicit INCOMPLETE
   limit finding. Set `needs_tool_path=True` when the request should carry
   `tool` (the resolved pinned path) to the worker. Return explicit neutral
   complete not-applicable findings (`applicable=False`) only for inputs the
   adapter knowingly does not cover, and fail closed for unsupported/malformed
   input rather than treating it as clean.
3. Pin the tool in `tools.lock` with the right method (`authenticode`,
   `gpg`, `minisign`, `cosign`, or explicit weak `sha256-pin` for unsigned
   binaries), version, SHA-256, expected signer/identity, complete seven-field
   checklist and evidence. Add real `approved_at`/`approved_by` only after a
   human reviews the evidence; never fabricate approval. Add/verify the tool's
   verification record under `docs/tool-verification/` and the re-pin steps
   in `docs/tool-repin-runbook.md`. Until approved, the plugin must fail closed
   as pending (`REVIEW (incomplete)`) and its real-engine tests should skip
   with an explicit blocked message.
4. Register the plugin in `available_plugins()`/`_BUILDERS` (with
   `default_enabled` decided by policy). Verify the tool through
   `vet tools verify` and test fake-worker clean/detected/timeout/crash/
   malformed/empty/flood cases, untrusted-tool gating, missing-tool
   behavior, environment isolation and the metadata captured in
   `PluginRun`.
5. Remember the boundary: the worker is process-isolated as the same user,
   not an OS sandbox; until sandboxing exists, state that in docs and avoid
   claiming otherwise.

### 10.3 Adding or changing a verification method

- Extend `trust/models.py` method constants/validation, `_TOOL_KEYS` and
  `_parse_tool` in `trust/lockfile.py`, and the verification dispatch and
  priority table in `trust/verifier.py`.
- Reuse `trust/authenticode.py` or `trust/signatures.py` rather than calling
  a tool ad hoc from a plugin. `TrustManager` must remain the single
  verification path so scan gating and `vet tools` cannot diverge.
- Unknown methods must keep failing closed. A hash-only method must stay
  explicitly weak and cannot pretend to establish publisher identity.
- Add lockfile parser tests, per-check pass/fail tests, priority/status tests,
  reason text tests and a re-pin/verification document.

### 10.4 Adding reports, commands or GUI views

- New renderers consume `Report` (and optional `Approval`) only; keep
  escaping and “no scripts/external resources” for HTML, and Rich `Text` for
  terminal dynamic data.
- New CLI commands validate report/format options up front, catch `VetError`
  through `fail`, preserve the 0/1/2/3 exit contract, keep stdout clean for
  machine output and keep verdict logic in the core.
- New GUI views call `GuiScanService`/core services and render results; they
  must not write SQLite or approve automatically. Keep pure presentation
  helpers free of Tk imports for unit tests.
- If a new field belongs in the persisted report, bump
  `REPORT_SCHEMA_VERSION`, add an idempotent SQLite migration and update
  serialization/round-trip tests, HTML/terminal outputs and the golden-report
  gap noted in §12.

### 10.5 Rules of thumb

- Fail closed: when unsure, return `INCOMPLETE` with evidence, not a clean
  result.
- Never let a plugin return a verdict, touch approvals/scans/findings tables
  or run arbitrary third-party code in-process.
- Never execute or upload the artifact; never infer trust from popularity,
  filenames, domains or a valid signature alone.
- Preserve the exact-SHA-256 identity from intake through storage, approvals
  and reports.
- Treat versions, tools, checklists and reports as evidence that must be
  recorded, reviewed and tested. Default to `default_enabled=False` for
  new opt-in checks.

## 11. Requirement traceability and roadmap

### 11.1 Requirement-plan to implementation map

The requirement document is
[`vet_build_plan_and_checklist_new.md`](../vet_build_plan_and_checklist_new.md).
It remains the authority for requirements and phase gates; this table maps
each area to where it is realized and its actual status.

| Plan section | Implementation and architecture location | Status | Note |
| --- | --- | --- | --- |
| §1 Purpose and invariants | §2.2, §2.3, §9; `core/risk.py`, `core/pipeline.py`, `scanners/worker.py`, `trust/verifier.py` | **Implemented**, with one planned exception | The fail-closed, core-ownership, no-execution, no-upload-by-default-with-explicit-per-scan-VirusTotal-opt-in, exact-SHA-256 and least-privilege rules are enforced. The §1 coverage rule (`coverage=partial`, capped REVIEW, not approvable) is **not implemented**; see §2.4. |
| §3.1 Components | §4.1–§4.3 | **Implemented** | CLI, GUI, intake, pipeline, built-in plugins, external tools boundary, external services and artifacts all exist in the listed layers. |
| §3.2 Plugin contract | §6.3, §6.5, §6.6, `scanners/base.py`, `registry.py` | **Implemented** | Deep-copied findings, forced enum values, empty→INCOMPLETE, exception→INCOMPLETE, no DB handle, namespaced cache, external adapters routed to worker with required+extra tool verification, third-party in-process loading disabled. `applicability` metadata exists but policy does not enforce it yet; Phase 4 adapters enforce applicability themselves and return neutral not-applicable findings. |
| §3.3 External scanner worker | §6.8, `scanners/worker.py`, `scanners/external.py`, `scanners/engines.py`, `scanners/yara_rules.py`, `scanners/semgrep_rules.py` | **Implemented** boundary with 13 real adapters; **Partial** overall | Protocol, allowlisted environment, temp cwd, timeout, output cap, process-tree termination, cancellation, extra-tool injection and response validation are implemented and tested. Adapters: `defender` (trusted, EICAR tested), `clamav` and `yara` (pinned pending human approval; fake-worker and throwaway real-path verified), `guarddog` (adapter/fake tests, binary unpinned), and Phase 4 `capa`/`floss`/`die`/`semgrep`/`bandit`/`gitleaks`/`osv_scanner`/`syft`/`grype` (adapters/fake-worker + rules/SBOM tests, all nine tools unpinned/pending). YARA/Semgrep preflight verifies manifests/hashes/age; source extraction and SBOM validation are guarded. OS sandboxing is an explicit residual risk. |
| §3.4 Data flow | §5.1–§5.5, §7.1 | **Implemented** with current tool-trust limits | The flow CLI/GUI → intake → pipeline → findings → coverage/hash decisions → evaluate → report → SQLite/rendering is the actual code path, including required-plugin coverage and deterministic weighted scoring. |
| §4.1 Artifact and provenance | §7.1, `core/models.py`, `intake/expectations.py`, `intake/package.py`, `intake/repo.py`, `scanners/artifact.py` | **Implemented** with a model adaptation | `SourceInfo` and `ProvenanceExpectation` are separate typed objects on `Artifact` rather than one combined `Artifact.provenance`. Package and repository artifacts carry typed `PackageSubject`/`RepoSubject` metadata (registry/name/version/integrity/scripts or repo URL/commit/metadata gaps) with the downloaded archive as the inspected artifact. Signature records and archive member fields exist. |
| §4.2 Report and findings | §7.1–§7.2, `core/models.py` | **Implemented** | `report_schema_version` (3), `Report.children`, `PluginRun` tool/signature/exit/timeout/worker/sandbox fields (Defender/ClamAV populate `signature_db_version`), `policy_version`, `coverage`, `score`, `score_breakdown`, `allow_block` (blocklist hit + suppressions), `Finding.rule_id`/`fingerprint`, and package/repository subject sections in terminal/JSON/HTML/GUI. |
| §4.3 New tables | §6.10, `storage/db.py` | **Partial** | Present: `schema_meta`, `scans` (with `children_json` and Phase 5 policy/coverage/score columns), `findings` (with `rule_id`/`fingerprint`), `approvals`, `blocklist`, `allowlist`, `reputation_cache`, `tool_verifications`, `kv`. Not present: `rescan_jobs`, `rescan_runs`, `archive_children`, `schema_migrations`. `kv` has no product use yet. |
| §4.4 Compatibility | §6.10, §7.2, `storage/db.py`, `trust/lockfile.py` | **Implemented** | Report JSON is versioned at schema 3; SQLite migrates v1→v2→v3 idempotently; legacy rows keep their original `report_schema_version` (2) and get defaults for new columns; `tools.lock` remains v1 with optional method fields readable backward-compatibly. |
| §5 Phases | §11.2 | Mixed | Phases 0-5 delivered at the code/test level; Phase 3 two-engine EICAR gate remains blocked on ClamAV/YARA human approval and Phase 4's nine tools remain unpinned/pending; later automation phases partial/planned. |
| §6.1 Desktop GUI | §5.7, §6.13, `gui/` | **Implemented** with documented boundaries | Delivered: drag/drop + Browse fallback, background scan, verdict/reasons/hash/checks, HTML report action, shared local/package/repo workflow, plugin/confidential/archive options, progress/cancel, pending/unavailable notices, package/repo subject, signature, tool and archive-child display, Phase 5 coverage/policy/score breakdown/allow-block display, explicit approval dialog using the shared service (disabled for `coverage=partial`), launcher/fallback tests. No download/snapshot UI or manifest picker. |
| §6.2 Security and privacy | §3.3, §8, §9, `docs/trusted-computing-base.md` | **Partial** | Implemented: worker environment isolation, secret redaction, config redaction, shared quarantine/state/DB permission hardening (`core/permissions.py`, `Database.initialize()` re-hardens dedicated state dirs and DB files/sidecars; shared-dir DBs harden only DB files), HTML escaping, SSRF limitation documented, hash-only VT/MalwareBazaar lookups by default, explicit per-scan VT upload opt-in (re-hash exact handle, verified HTTPS upload URL, secrets/capability tokens never logged or cached, failures not cached), per-file/confidential config marker skipping all external lookups and refusing uploads, token redaction (VT/MalwareBazaar/GitHub), hash-pinned `requirements.lock` for runtime/dev/GUI/Hatchling on CPython 3.12/Windows, Phase 4 source-only extraction without executing code/build scripts/tests, gitleaks secret redaction, YARA/Semgrep ruleset manifests verified in core and worker, and extra-tool verification before worker launch. Pending: OS sandbox, Phase 4 nine tool pins/approvals, pinned worker/detached verifiers, interpreter/wheel attestation and backup/restore/standalone permission audit. |
| §6.3 Testing strategy | §12, `tests/` | **Partial** | Fast unit tests use fakes, fixed clocks, synthetic fixtures and fake HTTP/worker runners; Windows Authenticode, permission-hardening and real-engine tests exist and skip off-platform, with ClamAV/YARA real tests skipping only while pins are pending human approval and the two POSIX permission tests skipped on Windows; Tk tests skip when Tk cannot start. Phase 4 adapters/rules have offline fake-worker, manifest, fixture and SBOM tests; no real Phase 4 tool integration tests exist because all nine tools are unpinned. Phase 5 deterministic-verdict, coverage, allow/block, schema migration and golden JSON/HTML report tests are implemented; the Windows/Linux CI matrix remains pending. |
| §6.4 Documentation | This document, README, TCB, tool records, runbook, Chinese guide | **Implemented / in sync** | README, TCB, runbook, tool records, this document and the Chinese guide reflect Phases 0-5 at the adapter/rule/policy level, opt-in VirusTotal upload, hash-pinned dependencies and state/DB permission hardening (2027-01-01). Pending approval/guarddog/Phase 4 tool-pin notes are explicit. |
| Phase 6.4 cross-cutting | §10, §12, §13 | **Implemented** for current code | New plugin/adapter/trust/report guidance and documentation sync rules are captured here. |

### 11.2 Phase status

| Phase | Status | What exists now | What remains / gate note |
| --- | --- | --- | --- |
| Phase 0: Foundations | **Complete** | Package layout, Typer CLI, models, plugin interface, SQLite v2, config/logging, quarantine, dummy check, tests/Ruff baseline. | Exit tests met. |
| Phase 1: Trust management and execution boundary | **Complete with documented residual** | Trusted/pending states, `tools.lock` v1, checklist, Defender pin, `tools list`/`verify`, built-in/external trust classes, worker subprocess, generalized methods (`authenticode`, `gpg`, `minisign`, `cosign`, weak `sha256-pin`), re-pin runbook, worker-boundary tests. | OS-level sandbox is not implemented and is recorded as a residual risk in the TCB; worker is process-isolated as the same user. |
| Phase 2: Intake, provenance and artifact verification | **Complete with documented limits** | HTTPS/manual redirects/size limits/quarantine, expectations CLI + manifest, checksum, Authenticode for artifacts, detached GPG/minisign/cosign, safe ZIP/tar recursion with limits, TOCTOU re-hash, snapshot, CLI `--scan-archives`, child report aggregation, schema v2 (now v3). | Only ZIP/tar; 7z/RAR/encrypted/corrupt are INCOMPLETE. Detached verifier binaries are not yet pinned/worker-routed. |
| Phase 3A: Local scanning engines | **Implemented; exit gate blocked on human approval** | Shared adapter framework in `scanners/external.py`; real Defender, ClamAV and YARA plugins through the worker; pinned YARA signature-base manifest/rules with preflight/age/hash checks; fake-worker tests for every adapter; real-engine tests for Defender EICAR, known-clean fixture, unavailable/pending scanner; ClamAV/YARA runtime-EICAR tests written. | Defender EICAR passes. ClamAV 1.5.5 and YARA 4.6.0 are pinned as weak `sha256-pin` but pending human approval, so their real tests and the two-engine EICAR gate skip; a throwaway temp-lockfile probe confirmed ClamAV detects EICAR (Defender+ClamAV gate) and YARA clean/marker paths. YARA's pinned signature-base has no EICAR rule. |
| Phase 3B: Reputation | **Implemented** | VirusTotal and MalwareBazaar hash-only lookups (separate cache TTLs, optional keys never logged/cached), VirusTotal explicit opt-in upload (`--upload-to-virustotal` on `scan`/`download`/`package`/`repo` and GUI **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox, default off, no config key: re-hash exact handle, `POST /files` or verified `/files/upload_url`, poll `/analyses/{id}`, validate and cache final report with upload provenance; cached no-record bypassed; upload/poll/timeout/cancel failures LOW INCOMPLETE not cached; confidential never uploads), OSV.dev over parsed lockfiles, generic provider cache (provider/version/config keys + TTL/rate limit/`Retry-After`), explicit lookup refresh (`--refresh-lookups` / GUI checkbox clears cached result rows for selected `external_lookup` providers while preserving throttle/back-off metadata; skipped for confidential scans), per-file confidential skip (all `external_lookup` plugins, inherited by archive children, explicit INCOMPLETE), result complete/incomplete status everywhere. | Public API rate/availability can make scans incomplete by design; external lookups share hash or package metadata unless confidential is set; opt-in uploads send full file bytes to VirusTotal and join its dataset; cached provider answers can be stale within TTL unless refreshed; an accepted upload followed by a failure is recorded but not cached. |
| Phase 3C: Package and repo provenance | **Implemented except guarddog pin** | `vet package` (PyPI/npm) and `vet repo` (GitHub tarballs), shared intake/verification workflow, typed package/repository subjects, registry SHA-256/SRI integrity + static script evidence, repository age/archived/maintainers metadata with missing-metadata gaps, typosquat heuristic, Scorecard HTTP API, guarddog worker adapter (fake-worker tested), shared CLI/GUI approval service and full no-execution tests. | Real `guarddog` binary is not installed/pinned in `tools.lock`, so that optional plugin fails closed as pending and is outside the recommended package profile. Scorecard uses the public API by design (no pinned CLI); API failure/404 is INCOMPLETE. |
| Phase 4: Advanced static analysis | **Implemented at adapter/rules/fixtures level; real-tool validation blocked on pins** | Nine opt-in external plugins/adapters (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`) with worker-side parsing/normalization, applicability checks, heuristics/severity caps/redaction/SBOM evidence, guarded source extraction, extra-tool verification (`grype` -> `syft`), Semgrep ruleset preflight/verification, YARA manifest with 10 entries (6 signature-base + 4 project-local `vet/`), Semgrep manifest with 4 project-local rules, positive/negative rule fixtures, 27 YAML config sections, and offline fake-worker/rules/SBOM tests. | All nine external tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`, `grype`) remain unpinned in `tools.lock` (no fabricated pins/approvals) and fail closed as pending `REVIEW (incomplete)`; real engine integration tests and real-tool validation are blocked until each binary is pinned/approved; no package-manager/build-script/test execution ever occurs. |
| Phase 5: Risk engine, policy and reports | **Implemented** | Severity normalization, hard rules, separate `complete`, frozen `RiskPolicy` (`policy_version=1.0`), deterministic weighted score and breakdown, `rule_id`/`fingerprint`, coverage guard (`coverage=partial` capped at REVIEW, approval refused), SHA-256 hash allowlist/blocklist with scoped/expiring suppressions, `vet block`/`vet allow`, report schema v3, deterministic-verdict tests, v1/v2 -> v3 migration tests and golden JSON/HTML reports. | External human tool approvals from Phases 3/4 remain (two trusted local engines, nine Phase 4 tools, `guarddog`); Phase 5 itself has no remaining code items. |
| Phase 6: Dynamic analysis | **Not started** | None. | Deferred until Phases 0-5 are stable and external approval blockers are resolved; no VM harness/network capture/fake internet. |
| Phase 7: Automation, rescanning and hardening | **Not started / early partial** | Hash-pinned dependency lock (`requirements.lock`), hash-pinned tool/state permissions (`core/permissions.py` + `Database.initialize()`) and optional desktop GUI delivered early. | No Downloads-folder monitor, scanner/signature update scheduling, rescan jobs/runs, notifications, backup/restore, standalone permission audit or CI matrix. |
| §6.1 GUI | **Implemented** with documented boundaries | Working scan UI with Phase 1-5 data presentation (including pending notices for the nine Phase 4 adapters and coverage/policy/score/allow-block display), package/repo inputs, options, progress/cancel and explicit approval dialog (see §6.13). | No download/snapshot GUI or manifest picker. |

### 11.3 Implementation deltas and known stale plan items

- **Coverage rule:** implemented via `RiskPolicy.required_check_profiles` and
  `risk.required_plugins`. PASS now requires full coverage for the configured
  profile; diagnostic subsets are `coverage=partial`, capped at `REVIEW` and
  not approval-eligible. `default` requires `virustotal`, so a clean default
  VT-only scan can still PASS without local engines — raise
  `risk.required_plugins` to demand more checks.
- **Report schema:** v3 adds `policy_version`, `score`, `score_breakdown`,
  `coverage`, `allow_block`, `Finding.rule_id` and `Finding.fingerprint`;
  legacy v1/v2 rows and JSON dicts keep their schema version on load.
- **Provenance model:** the code uses separate `SourceInfo` (where bytes came
  from) and `ProvenanceExpectation` (what the human supplied) instead of one
  `Artifact.provenance` object. This keeps observed source separate from
  unverified expectations.
- **Children storage:** archive children are embedded in
  `scans.children_json`; the plan's `archive_children` table does not exist.
- **Approval rendering:** approvals are not part of `Report`; they are
  attached from the latest approval row by SHA-256 at read/presentation time.
- **Defender/ClamAV/YARA:** all three are implemented as real worker adapters
  and pinned in `tools.lock`. Defender is trusted. ClamAV and YARA are explicit
  weak `sha256-pin` entries (unsigned Windows binaries) with checklist/evidence
  but no fabricated `approved_at`/`approved_by`; they are pending human
  approval. Consequently the Phase 3 two-engine EICAR gate test skips (only
  Defender is trusted) even though a throwaway temp-lockfile probe confirmed
  Defender+ClamAV detect EICAR. YARA's pinned signature-base snapshot has no
  EICAR rule; it is verified by clean and marker tests once approved.
- **Guarddog and Scorecard design exceptions:** `guarddog` has a worker
  adapter and fake-worker tests but no pinned/installed binary, so it fails
  closed as pending and is not in `PACKAGE_PLUGIN_NAMES`. Scorecard uses the
  public HTTPS API for the resolved commit instead of a pinned CLI; 404/rate
  limit/API/malformed responses are INCOMPLETE and never cached. Both are
  recorded in the TCB and plan.
- **Phase 4 adapters/rules are implemented but all nine tools are unpinned:**
  `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`
  (tool name `osv-scanner`), `syft` and `grype` are registered as optional
  external plugins (`default_enabled=False`, not in `PACKAGE_PLUGIN_NAMES` or
  `REPO_PLUGIN_NAMES`). The repository's `tools.lock` is unchanged from Phase
  3 (three pins only); no Phase 4 binary has been approved/pinned, so every
  Phase 4 plugin currently fails closed as pending before preflight/worker.
  `GrypePlugin` also declares `extra_tools={"syft": "syft"}`; the pipeline
  verifies the extra tool before preflight and injects `request["tools"]` only
  when extras exist, and the Grype adapter probes Syft's version even for
  direct SBOM input. Config has 27 YAML sections (plus internal `source_path`);
  `capa`/`floss`/`bandit`/`osv_scanner`/`syft` default to 180 s, `die`/
  `gitleaks` 120 s, `semgrep` 300 s with `rules_manifest` and
  `max_rule_age_days=365`, and `grype` 240 s.
- **Phase 4 rule manifests and fixtures:** `rules/yara/manifest.yaml` now has
  10 entries — 6 vendored `signature-base` files plus 4 project-local `vet/`
  rules with project-local source/license — and `rules/semgrep/manifest.yaml`
  pins 4 project-local rules with top-level `source`/`license`/`retrieved_at`/
  `files` and per-file SHA-256/source/license (no fabricated upstream commit;
  source URL points at the VET repository rules directory). Positive/negative
  fixtures live under `tests/fixtures/rules/{yara,semgrep}/`; offline tests
  cover manifest validation, rule contents, adapter parsing/heuristics/limits
  and SBOM/source handling. Semgrep preflight title is `Pinned Semgrep ruleset
  is missing, changed or stale`; YARA keeps `Pinned YARA ruleset is missing,
  changed or stale`.
- **Phase 4 analysis boundaries and evidence:** `capa`/`floss` run only on
  recognized binary kinds (`pe-exe`, `pe-dll`, `pe`, `mz`, `elf`, `macho`) and
  otherwise return neutral complete not-applicable (`applicable=False`).
  `semgrep`/`bandit`/`gitleaks`/`syft` run only on package/repository subjects;
  `osv_scanner` runs on package/repository source trees, recognized lockfiles
  or SPDX/CycloneDX SBOMs; `grype` runs on package/repository source trees or
  SPDX/CycloneDX SBOMs (a lockfile alone is neutral not-applicable with
  `Grype is not applicable to this lockfile alone`). Source trees are extracted
  with the guarded archive extractor into temporary directories (archive config
  limits apply; empty/unsafe extraction is INCOMPLETE) and no package manager,
  build script, install hook or test is ever executed. capa severity is capped
  at `MEDIUM` with `weak_signal=True`/`capability_heuristic=True`/
  `severity_capped`; FLOSS/DIE/gitleaks/Semgrep/Bandit/OSV/Grype findings carry
  weak/heuristic markers where applicable; gitleaks stores only rule id/file/
  line/tags (`redacted=True`, never secret/match/line values); Syft output is
  evidence-only SPDX validation; adapters cap reports at 100 findings with an
  INCOMPLETE limit finding.
- **Approval service and shared workflow:** CLI and GUI both use
  `core.approval.record_approval` and `core.workflow.scan_local` /
  `scan_package` / `scan_repo`, so verdict and approval rules cannot drift.
- **Confidential marker:** `Artifact.confidential` is set from CLI/GUI flag,
  config `privacy.default_confidential`, or manifest `confidential: true`;
  every plugin declaring `external_lookup=True` is skipped with an explicit
  LOW INCOMPLETE finding and `PluginRun`, and archive children inherit the
  marker. Package/repository intake fetches still happen (they are not lookup
  plugins) so the artifact can be retrieved and scanned.
- **Lookup refresh:** CLI `--refresh-lookups` on `scan`, `download`, `package`
  and `repo` and the GUI **Refresh cached lookups** checkbox clear cached
  result rows for the selected `external_lookup` providers and preserve
  throttle/back-off metadata; the shared pipeline skips clearing for
  confidential scans. This addresses stale cached "no record" answers (for
  example a file later uploaded to VirusTotal) without changing default cache
  reuse within TTL.
- **Opt-in VirusTotal upload (amends the earlier no-upload invariant):**
  uploading is a per-scan user decision only: `--upload-to-virustotal` on
  `scan`, `download`, `package` and `repo`, the GUI **Upload missing files to
  VirusTotal (opt-in; sends file bytes)** checkbox (default off), and the shared
  workflow/pipeline forward it to `build_plugins(..., upload_to_virustotal=...)`.
  There is deliberately no config key that enables uploads, and confidential
  scans clear the flag (and the plugin refuses confidential artifacts). The
  plugin re-hashes the exact file handle, sends `POST /files` (or fetches and
  validates `/files/upload_url` as HTTPS on the configured VirusTotal host/port
  for >32 MB files), polls `/analyses/{id}`, then fetches and validates the
  final `/files/{sha256}` report and caches it with upload provenance. Only a
  confirmed `NotFoundError` 404 triggers upload; unconfirmed 404s never do.
  Cached no-record answers are bypassed when upload is opted in while cached
  found reports are reused. A failure after upload acceptance records
  `uploaded_by_vet: True` and `analysis_id` but is INCOMPLETE and never cached;
  a 429 records only `Retry-After` metadata. Upload URLs and API keys are never
  logged or cached; upload config tuning lives under `virustotal.upload_*`.
- **Signatures in reports/JSON:** `Artifact.signature` and `PackageSubject`/
  `RepoSubject` are additive report fields; the schema was bumped to v3 for
  Phase 5 policy/coverage/score/hash-decision fields, while legacy v2 reports
  load with defaults for the new fields.
- **Detached signatures:** verification is implemented directly by
  `ArtifactProvenancePlugin` using `trust/signatures.py`, not through the
  worker; `gpg`/`minisign`/`cosign` are resolved from `PATH`.
- **Dependency lock:** runtime, dev, GUI and Hatchling build-backend packages
  are hash-pinned in `requirements.lock` for CPython 3.12/Windows, constrained
  to the versions exercised by the full suite on 2026-12-29. `setup.ps1` and
  the README install with `pip install --require-hashes -r requirements.lock`
  then `pip install --no-deps --no-build-isolation -e .`; `pyproject.toml`
  stays version-ranged. The lock pins versions/hashes but does not attest the
  CPython build or wheel provenance, and other Python/platform combinations
  need a reviewed regeneration.
- **State/database permissions:** `core/permissions.py` is the shared
  owner-only hardening helper (Windows `icacls` inheritance removed/user-only
  with inherited `(I)` verification; POSIX `0700`/`0600`). Quarantine wraps its
  failures as `QuarantineError`; `Database.initialize()` re-hardens dedicated
  state directories (DB name, sidecars, `logs`, `reports`) and every existing
  DB file/sidecar on each open, hardens only DB files in shared directories,
  and turns failures into `StorageError`. Backup/restore and a standalone
  permission audit remain open.
- **Plan checklist:** the plan is the active requirements authority and was
  updated alongside the code. Items that are genuinely blocked or partial
  (two-engine EICAR approval, guarddog pin, Phase 4 nine tool pins/real
  validation, coverage/score UI, backup/restore/standalone permission audit,
  interpreter/wheel attestation) remain unticked with explicit Partial notes.
- **Old plan:** `vet build plan and checklist.md` is the original plan and
  Sprint 1 note; the “new” plan is the active requirement document.

The dependency order for remaining work stays as the plan's §7: finish the
Phase 3 human-approval gate (approve ClamAV/YARA pins, run real-engine tests),
complete Phase 4 real-tool validation by pinning/approving the nine external
tools (implementation, rules and offline tests are already in place), then
automation (Phase 7), with OS sandboxing,
guarddog pinning, reviewed dependency-lock regeneration / interpreter
attestation and backup/restore/standalone permission audit as cross-cutting
hardening.

## 12. Verification and test map

### 12.1 Commands and baseline

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src tests
```

The recorded baseline at this document's date (2027-01-01) is **1505 passed,
6 skipped** (Windows, CPython 3.12.10) with Ruff clean. Four skips are in
`tests/integration/test_real_engines.py`: the ClamAV EICAR test, the two YARA
real-engine tests and the two-engine EICAR gate, because the ClamAV/YARA weak
`sha256-pin` entries are pending human approval. The other two are the POSIX-only permission tests in
`tests/unit/test_permissions.py` skipped on Windows. The real Defender EICAR,
known-clean fixture and unavailable/pending-scanner tests run and pass, as do
all fake-worker adapter tests, Phase 4 offline adapter/rule/SBOM tests and the
Windows ACL/DB permission tests. No Phase 4 real-engine tests exist yet because
all nine Phase 4 tools are unpinned/pending. Follow the README Development
section for the environment.

### 12.2 Test architecture

- Unit tests use synthetic files created in temporary directories, fixed or
  injected clocks (`clock`, `now_fn`), fake inspectors/signature verifiers,
  fake worker runners and fake HTTP transports. No test requires a live
  network or executes a real artifact.
- Integration tests drive the real Typer CLI through its test runner and the
  real `ScanEngine`/`Database` against temporary config/quarantine paths.
- GUI service tests run the real service with the core; GUI app tests use a
  hidden Tk root (shared) and skip if Tk cannot be created. Presentation
  helpers are tested without Tk.
- Windows-specific tests cover PowerShell Authenticode inspection and pinned
  tool verification; they skip on other platforms. The default worker-boundary
  and adapter tests exercise the child process, allowlist and every adapter
  with fake runners (clean, detected, timeout, crash, malformed, missing tool,
  untrusted tool). `tests/integration/test_real_engines.py` adds real pinned
  engine tests on Windows; a real-engine test skips only when the pinned
  executable is absent or its pin is not trusted (for example ClamAV/YARA
  pending human approval), never silently as PASS.
- Phase 3 tests use fake HTTP transports for VirusTotal, MalwareBazaar, OSV,
  Scorecard, PyPI/npm and GitHub; fixed clocks; runtime-generated EICAR inside
  a temporary ZIP (never committed); and copies of a signed Windows system
  binary for the known-clean fixture. Package/repository tests assert that no
  install script, setup hook or repository code is executed.
- Phase 4 tests are offline: fake workers/commands cover the nine adapter
  output/error/limit/applicability/redaction/extra-tool paths; manifest and
  fixture tests cover YARA/Semgrep hashes, age, layout, positive/negative rules
  and source extraction/SBOM validation without installing or running any
  Phase 4 binary. No test requires a live network or executes package/repo
  code.
- Phase 5 tests cover deterministic verdict/score under finding permutations,
  custom policy versions and score capping, hard rules (blocklist, mandatory
  signature, incomplete, partial coverage), scoped/expiring allowlist
  suppressions, `vet block`/`vet allow` CLI commands, v1/v2 -> v3 SQLite
  migration, and golden JSON/HTML reports in
  `tests/unit/test_phase5_{policy,storage,reporting,gui}.py` and
  `tests/integration/test_cli_phase5.py`.

### 12.3 Test file map

| Area | Unit tests | Integration tests and focus |
| --- | --- | --- |
| Models, verdict rules | `test_models.py`, `test_risk.py`, `test_phase5_policy.py` | Schema round-trips, severity/status coercion, no-findings REVIEW, reject dominance, completeness/reason formatting, weighted score, policy version, rule IDs/fingerprints, coverage guard, allow/block hard rules and scoped suppressions, determinism |
| Config, logging, errors | `test_config.py` | YAML/env precedence, path resolution, redaction, validation failures, `risk.required_plugins` |
| Hashing, file type | `test_hashing.py`, `test_filetype.py` | Streaming hashes, magic detection, text heuristic, extension mismatch flags |
| Expectations and manifests | `test_expectations.py` | YAML keys/unknown keys, CLI override, signature-type rules, validation before scan/network |
| Download, quarantine and state permissions | `test_download.py`, `test_quarantine.py`, `test_permissions.py` | HTTPS/redirects/size caps, error cleanup, URL redaction, duplicate/repair, sidecar rollback, shared `core.permissions` helper (Windows `icacls` inheritance removal/verification, failure → `PermissionHardeningError`; POSIX `0700`/`0600`, two tests skipped on Windows), dedicated `.vet` dir + DB/sidecar hardening, shared-dir leaves parent/unrelated files untouched, hardening failure → `StorageError` |
| Archive extraction and recursion | `test_archive.py` | Traversal/absolute/drive/ADS/symlink/hardlink/duplicate/encrypted/zip-bomb/depth/size cases, partial tree cleanup, nested aggregation |
| Pipeline and TOCTOU | `test_pipeline.py`, `test_pipeline_phase2.py` | Plugin selection/order, auto `artifact`, integrity invalidation, snapshot, archive children, signature enrichment, schema v3 with coverage/score/hash decisions |
| Plugin boundary and worker | `test_plugin_boundary.py`, `test_worker.py` | Trust classes, no DB/API-key leakage, untrusted tool never starts worker, timeout/crash/malformed/empty/flood, environment/cwd, protocol validation |
| Provenance plugin | `test_artifact_provenance.py` | Checksum match/missing/mismatch, Authenticode status mapping/publisher match, detached valid/invalid/identity mismatch/unavailable, signature info details |
| Tool trust | `test_trust.py`, `test_trust_methods.py`, `test_lockfile.py`, `test_signatures.py` | Strict TOML validation, Authenticode 9-check behavior, generalized methods, weak hash-only labeling, per-check failures/priority, detached verifier status parsing |
| Storage | `test_storage.py`, `test_storage_migration.py`, `test_phase5_storage.py` | Save/get/list/history, cascade, approvals latest, cache TTL, result-only cache clearing preserving throttle metadata and other providers, tool verification audit, v1→v2→v3 migration idempotency, blocklist/allowlist tables and expiry filtering, storage error translation |
| Reporting | `test_reporting.py`, `test_reporting_phase2.py`, `test_phase5_reporting.py` | Terminal/HTML escaping, sections, children flattening, JSON schema v3 round-trip, approval overlay, no raw HTML injection, golden JSON/HTML reports |
| VirusTotal / external lookups | `test_virustotal.py`, `test_malwarebazaar.py`, `test_osv.py`, `test_lockfiles.py`, `test_provider_cache.py`, `test_package_plugins.py`, `test_repo_plugins.py` | Default-off never uploads; opt-in upload only after confirmed 404: re-hash/size/empty/too-large checks, direct `POST /files` and verified `/files/upload_url` path (`>32 MiB`), untrusted/malformed upload URL rejection, upload HTTP 400/401/403/429/5xx/network/invalid responses, analysis poll timeout/interval/cancel/HTTP/network/malformed/status/stats failures, final report HTTP/network/invalid failures, provenance kept for failures after upload acceptance, no result caching and 429 `Retry-After`-only metadata, cached-negative bypass vs cached-found reuse, confidential no-HTTP even when opted in, secret/upload-URL leak checks, malicious mapping with upload evidence, CLI (`scan`/`download`/`package`/`repo`) and GUI service/window forwarding (default off, confidential clears), plus default hash-only: disabled/missing key, confirmed vs unconfirmed 404 (HTML/wrong/missing error detail never cached), 401/403/429/5xx/network/malformed, cache/TTLs/provider-version/config keys, lookup provenance fields, throttle/`Retry-After`, cached-negative refresh guidance, `--refresh-lookups` CLI/GUI bypass of cached 404 (preserving metadata), severity mapping, OSV lockfile parsing fail-closed, typosquat/provenance/Scorecard mapping, confidential skip, archive children inheritance |
| Local engine adapters and worker | `test_external_adapters.py`, `test_yara_rules.py`, `test_worker.py` | Fake-worker clean/detected/timeout/crash/malformed/missing/untrusted for Defender/ClamAV/YARA/guarddog; YARA version/version-failure; YARA manifest hash/commit/license/age/empty tests (10 files incl. 4 `vet/`); preflight blocks before worker |
| Phase 4 adapters, rules and SBOM | `test_phase4_adapters.py`, `test_phase4_rules.py`, `test_semgrep_rules.py` | Fake-worker/manifest tests for capa/FLOSS/DIE/Semgrep/Bandit/gitleaks/osv_scanner/Syft/Grype: pending/untrusted and extra-tool gating, binary/source applicability, malformed/error/timeout/limit paths, capa severity cap, FLOSS/DIE heuristics, gitleaks redaction, Semgrep rules copy/re-hash/temp cleanup, source extraction failures/archive limits, SBOM validation/lockfile not-applicable, Semgrep manifest validation and positive/negative YARA/Semgrep fixtures |
| Package/repository intake and CLI | `test_package_intake.py`, `test_repo_intake.py` | PyPI SHA-256/npm SRI verify-mismatch-missing, static install scripts (never executed), argument validation before network, GitHub URL parsing, API metadata/commit/contributors, optional tokens never logged, missing metadata recorded, tarball failure cleanup |
| Shared workflow and approval | `test_workflow_approval.py` | Plugin profile resolution, local/package/repo orchestration, refresh forwarding and pipeline cache clearing/confidential skip, cancellation between plugins/children, confidential skips, shared approval rules (note/SHA/prior scan/REJECT force) |
| GUI helpers and service | `test_gui_presentation.py`, `test_phase5_gui.py` | Drop target selection, badge/title/detail/meta, approval summary, file-type text, reason tone, subject rows, signature/tool/archive helpers, scanner notices, coverage/score/allow-block rows and approval eligibility; `test_gui_service.py` runs the shared workflow, package/repo, confidential/archive forwarding, cancel event, approval and HTML export |
| GUI window | — | `test_gui_app.py`: hidden-root drop/browse/scan/render/error/actions, no concurrent scan, HTML open path, fallback behavior, options forwarding (including Refresh cached lookups and the opt-in Upload missing files to VirusTotal checkbox, default off), package/repo buttons, cancel, pending-tool/tool rows/subject/signature/archive rendering, approval dialog (note/confirmation/force/errors) |
| CLI commands | — | `test_cli_scan.py`, `test_cli_download.py`, `test_cli_package_repo.py`, `test_cli_reports.py` (report + history), `test_cli_approve.py`, `test_cli_provenance.py`, `test_cli_gui.py`, `test_cli_tools.py`, `test_cli_phase5.py` (block/allow, coverage refusal, deterministic scans, expiry) |
| Windows-specific / real engines | — | `test_windows_authenticode.py` (PowerShell inspector and live Defender pin verification), `test_real_engines.py` (real Defender EICAR, ClamAV/YARA tests when pins are trusted, known-clean System32 `whoami.exe`, two-engine EICAR gate, unavailable/pending scanner => REVIEW/incomplete; skipped off Windows or when pin untrusted/absent) |

### 12.4 Gaps and what to test when changing code

Not yet covered or only partially covered: real ClamAV/YARA EICAR and
marker/clean runs in the default suite while their pins await human approval
(the tests exist and skip with an explicit blocked message; a throwaway probe
verified the real paths); the two-engine EICAR gate (same blocker); real
guarddog execution (binary unpinned); real Phase 4 engine integration tests for
`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`, `syft`
and `grype` (all nine tools unpinned/pending; offline fake-worker/rule tests
only); real malicious-sample detections; CI on Windows and Linux,
backup/restore and a standalone permission-audit command, and
interpreter/wheel attestation. Phase 5 deterministic weighted-score, coverage,
hash-decision, migration and golden JSON/HTML report tests are covered.
`tests/integration/test_real_engines.py` has 4 skips on 2027-01-01 for these
approval/pin reasons, and `tests/unit/test_permissions.py` has 2 POSIX-only
skips on Windows; none are treated as PASS or as failed checks.

When changing behavior, run the full suite and Ruff, then add or update tests
at the lowest layer that can prove the rule, plus an end-to-end CLI/GUI test
when the user-visible contract changes. For a new failure path, assert both
the finding's severity/status and the resulting verdict/complete/reason; for
a new worker adapter, assert that an untrusted tool leaves the worker
unstarted and that leaked environment variables/DB paths are absent.

## 13. Related documents and cross-reference map

### 13.1 Document map

| Document | Audience | Role | Authority / sync state |
| --- | --- | --- | --- |
| [`README.md`](../README.md) | Users, operators, contributors | Project status, install, commands, quick start, safety notes, development, further reading | Current with Phases 0-5 at adapter/rule/policy level, opt-in VirusTotal upload, hash-pinned `requirements.lock` and state/DB permission hardening (plus pending-approval/unpinned notes for Phase 3/4 tools); user-facing entry point |
| [`docs/系统设计与使用指南.md`](%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E4%B8%8E%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97.md) | Chinese-speaking users/operators | Detailed usage, concepts, command reference, FAQ, design and operations guide | **Synchronized 2027-01-01** with Phases 0-5 at adapter/rule/policy level, VT opt-in upload, package/repo, generalized tools, schema v3, permissions, dependency lock and Phase 3/4 pending tool-pin notes; see §1.3 / §13.2 |
| [`vet_build_plan_and_checklist_new.md`](../vet_build_plan_and_checklist_new.md) | Maintainers | Requirements, invariants, architecture direction, phases, checklist, definition of done | Active requirements authority; Phase 5 checked off with explicit human-approval/pin blockers for Phases 3/4. |
| [`docs/architecture_design.md`](architecture_design.md) | Maintainers, reviewers, advanced users | This document: implementation-side architecture, flows, failure model, traceability | Current at Phases 0-5 adapter/rule/policy level including opt-in VirusTotal upload (2027-01-01); update with behavior/schema changes |
| [`docs/trusted-computing-base.md`](trusted-computing-base.md) | Security reviewers, maintainers | TCB components, trust assumptions, boundaries, residual risks | Canonical security companion; updated for Phase 3 engines, Phase 4 adapters/rules, YARA/Semgrep manifests, external services, pending pins, guarddog/Scorecard gaps |
| [`docs/tool-repin-runbook.md`](tool-repin-runbook.md) | Maintainers/operators | Re-pin procedure when a scanner updates | Current; includes pending ClamAV/YARA notes and unsigned-tool `sha256-pin` procedure |
| [`docs/tool-verification/microsoft-defender.md`](tool-verification/microsoft-defender.md) | Maintainers/auditors | Hand-verification evidence for the pinned Defender build | Update when the pin changes |
| [`docs/tool-verification/clamav.md`](tool-verification/clamav.md) | Maintainers/auditors | Verification record for ClamAV `clamscan` 1.5.5 | Pinned as weak `sha256-pin`, pending human approval |
| [`docs/tool-verification/yara.md`](tool-verification/yara.md) | Maintainers/auditors | Verification record for YARA `yara64` 4.6.0 | Pinned as weak `sha256-pin`, pending human approval |
| [`rules/yara/manifest.yaml`](../rules/yara/manifest.yaml) | Maintainers/auditors | Pinned YARA ruleset provenance/hashes (10 files: 6 signature-base + 4 `vet/` project-local) | Reviewed like code; refreshed via YARA rule-management tests |
| [`rules/yara/vet/`](../rules/yara/vet) | Maintainers/auditors | Four project-local VET YARA rules (PowerShell, install scripts, persistence, installer behaviour) | Pinned by `rules/yara/manifest.yaml`; hash updates must be reviewed |
| [`rules/semgrep/manifest.yaml`](../rules/semgrep/manifest.yaml) | Maintainers/auditors | Pinned Semgrep ruleset manifest (4 project-local rules; source/license/retrieved_at/files) | Reviewed like code; refreshed via Semgrep manifest tests |
| [`rules/semgrep/rules/`](../rules/semgrep/rules) | Maintainers/auditors | Four project-local VET Semgrep rules (PowerShell, install scripts, persistence, installer) | Pinned by `rules/semgrep/manifest.yaml`; hash/age updates must be reviewed |
| [`config/default.yaml`](../config/default.yaml) | Operators | Default repository configuration | Keep defaults documented in §6.1 |
| [`tools.lock`](../tools.lock) | Maintainers/auditors | Pinned tool trust anchors | Reviewed like code; never trust by popularity |
| [`requirements.lock`](../requirements.lock) | Maintainers/operators | Hash-pinned runtime/dev/GUI/Hatchling dependencies for CPython 3.12/Windows | Regenerate deliberately after dependency review; `pyproject.toml` stays version-ranged; not an interpreter/wheel attestation |
| `vet build plan and checklist.md` | Historical | Original plan and Sprint 1 notes | Historical only |

### 13.2 Chinese guide section map

The Chinese guide was rewritten/synchronized on 2026-12-29. This table maps
each section to its English counterpart and records what it now covers.

| Guide section (Chinese) | Topic | Current counterpart in this document | Sync note (2027-01-01) |
| --- | --- | --- | --- |
| 1 (TL;DR) | One-page overview | §1.4, §2.1, §2.4 | Covers PASS caveat, opt-in VT upload, fail-closed behavior, Phase 4 adapters/rules with nine pending tools, and the current baseline |
| 2 (定位与核心原则) | Product positioning and principles | §2.1–§2.4, §9 | Implemented-status matrix for Phases 0-4 at adapter/rule level, pending ClamAV/YARA approval, unpinned guarddog and nine pending Phase 4 tools |
| 3 (总体架构与数据流) | Layered architecture, `scan`/`download`/package/repo flows | §3, §4, §5 | Includes worker boundary and `extra_tools`/`request["tools"]`, provenance, archives, auto `artifact` plugin, TOCTOU/snapshot, package/repository flows, Phase 4 source extraction/SBOM evidence and Phase 4 configuration paths |
| 4 (核心数据模型与裁决规则) | Models and verdict rules | §2.3, §2.4, §6.4, §7.1–§7.2 | Schema v3, `policy_version`, weighted score/breakdown, coverage guard, hash allow/block lists, `children`, expectations/signature, `PluginRun` worker fields and package/repository subjects |
| 5 (插件系统与 VirusTotal) | Plugin protocol and VT | §6.3, §6.5, §6.6, §10 | All 23 plugins alphabetically, execution classes/worker, `extra_tools`, Phase 4 plugin applicability/heuristics/redaction/SBOM evidence, encrypted VT upload opt-in/confidential/refresh, package/repo/reputation checks |
| 6 (信任管理) | `tools.lock` and verification | §6.7, §3.3 | Generalized verification methods, trusted Defender, pending weak ClamAV/YARA pins, unpinned guarddog, nine unpinned Phase 4 tools, YARA 10-file/Semgrep 4-file manifests and worker gating |
| 7 (下载、隔离与来源记录) | URL policy, quarantine, provenance | §5.2, §6.2.4–§6.2.5 | Current; includes shared permission helper, SQLite state hardening and the note that scanning a quarantine file directly does not read the download sidecar |
| 8 (配置、环境变量与数据目录) | Config/env/paths | §6.1, §7.4 | All 27 config sections/keys and environment variables, Phase 4 engine/manifest settings, `risk.required_plugins`, archive/VT-upload settings, schema v3 files and `.vet` permissions |
| 9 (安装与快速上手) | Install/quick start/GUI | §6.12, §6.13 | Hash-pinned `requirements.lock` install, current CLI flags, `vet package`/`vet repo`, GUI package/repo/options/cancel/approval dialog |
| 10 (推荐的真实软件验证流程) | Recommended verification workflow | §5.3, §5.6, §9 | Workflow plus coverage/limit caveats, pending ClamAV/YARA pins, nine pending Phase 4 tools and opt-in upload privacy |
| 11 (命令参考) | CLI reference | §6.12 | All commands and flags including provenance, `--snapshot`, `--scan-archives`, `--confidential`, `--refresh-lookups`, `--upload-to-virustotal`, `package`/`repo`, all 23 `--plugin` names and `--force` |
| 12 (退出码、stdout/stderr、脚本) | Exit codes and scripting | §6.12, §5.1 | 0/1/2/3 semantics with usage errors remapped to 3 |
| 13 (SQLite 存储与审计记录) | SQLite schema and audit | §6.10, §7.3 | Schema v2 (`children_json`, `verification_method`), provider cache keys, subject JSON and DB/state permission hardening |
| 14 (安全模型、已知限制与最佳实践) | Security model and limits | §3.3, §9, TCB | Worker/detached-verifier residuals, opt-in upload disclosure/confidential mode, pending engine/tool pins, guarddog, Phase 4 heuristic/redaction/source/SBOM limits, dependency-lock scope and owner-only DB/state ACLs |
| 15 (故障排查 FAQ) | Troubleshooting | §8, §9, §12 | Current failure catalogue plus pending engines and Phase 4 tools, subprocess worker, blocking upload URL, DB permission and dependency-lock symptoms |
| 16 (开发、测试与扩展) | Development, tests, extension | §10, §12, §13 | Current 1470 passed/6 skipped baseline, test map, Phase 4 adapter/rule/SBOM tests and extension paths (`extra_tools`, rule manifests), worker/adapter/trust-method extension paths, dependency-lock regeneration and permission-helper changes |
| Appendix A (术语表) | Glossary | §2, §7, §9 | Includes coverage gap, worker, provenance expectation, provider cache, package/repository subject, weak `sha256-pin`, confidential marker, CT/TOCTOU, permission hardening, dependency lock, Phase 4 adapter/extra tool/SBOM evidence |
| Appendix B (源码与文档索引) | Source/doc index | §4.2, §13.1 | Lists Phase 1-4 modules (incl. `semgrep_rules.py`), `core/permissions.py`, `requirements.lock`, `rules/yara/manifest.yaml`, `rules/semgrep/manifest.yaml`, VET rule dirs, tool records and this architecture document |

### 13.3 Documentation synchronization matrix

| If you change... | Update at least... |
| --- | --- |
| A verdict rule, severity mapping, invariant or PASS meaning | `core/risk.py` tests, README safety/verdict text, TCB if trust assumptions change, this document §2/§8/§11, plan §1/Phase 5, Chinese guide §4/§12/§14 |
| A plugin or adapter | `scanners/registry.py` and worker `ADAPTERS`, README plugin/VT sections, this document §6/§10/§11/§12, plan checklist and exit-test notes, Chinese guide §5/§16; source/rule adapters also update `test_phase4_adapters.py`/manifest tests and both rule manifests if fixtures change |
| A tool pin or verification method | `tools.lock`, tool-verification record, `docs/tool-repin-runbook.md`, TCB, this document §6.7/§9, plan Phase 1 (and Phase 4 tool pins when approved), README tool trust section, Chinese guide §6/§14 |
| A YARA or Semgrep rule/manifest | `rules/yara/manifest.yaml` + `rules/yara/vet/` or `rules/semgrep/manifest.yaml` + rules, `test_yara_rules.py`/`test_semgrep_rules.py`/`test_phase4_rules.py` and fixture files, README rules/coverage text, TCB rules rows, this document §6.7.5/§6.8/§12, plan Phase 4, Chinese guide §5/§14/§16 |
| A schema, report or JSON field | `storage/db.py` migration + version, serialization/HTML/terminal renderers, round-trip/migration tests, this document §7, Chinese guide §13, plan §4 |
| A CLI command, flag, exit code or stdout contract | README commands/quick start, this document §5/§6.12/§8, Chinese guide §11/§12, integration tests |
| A security boundary, residual risk or accepted limitation | `docs/trusted-computing-base.md`, README safety notes, this document §3/§9/§11, plan §6.2/§11 exception record, Chinese guide §14 |
| A phase item completed or blocked on human approval | Plan checkbox/Current state (with an explicit Partial note when blocked), README Project status, TCB gaps, this document §11/§12, Chinese guide §2/§10/§16 |
| A dependency version, build backend or lock policy | Regenerate/review `requirements.lock` and verify a fresh venv with `--require-hashes` + editable `--no-deps --no-build-isolation`, README Requirements/Install/Development, TCB Python-runtime row/assumptions/gaps, this document §6.12/§12, plan §6.2, Chinese guide §9/§14/§16 |
| Quarantine, `.vet` state or SQLite permission handling | `core/permissions.py`, `intake/quarantine.py` or `storage/db.py` tests (`test_permissions.py`/`test_quarantine.py`), README Quarantine and Safety notes, TCB permissions/SQLite/gaps, this document §3/§6.2.5/§6.10/§7.4/§9, plan §6.2/§7, Chinese guide §7/§8/§13/§14 |

### 13.4 Final mental model

Think of `vet` as **one narrow waist with guards on both sides**:

- **Before the waist:** entrypoints parse intent; intake turns untrusted
  bytes and human expectations into a well-defined immutable `Artifact`
  without executing anything.
- **At the waist:** `ScanEngine` alone decides which checks may run, guards
  execution with tool trust and a worker boundary, guards integrity with
  re-hashing, and coordinates archive recursion; `evaluate()` alone turns
  the collected findings into a verdict with explicit completeness.
- **After the waist:** the core stores a versioned report in SQLite, renders
  it safely with the latest human approval overlaid, and maps the verdict to
  predictable exit codes. The GUI reuses this same path rather than owning a
  second decision process.

Everything else — `tools.lock`, the worker protocol, safe extraction,
quarantine layout, short SQLite transactions, the reporting escaping rules
and the callable plugin registry — exists to keep that narrow waist
fail-closed, auditable and hard to bypass. The open items in §9 and
§11 are deliberate, tracked gaps in that story, not hidden assumptions.

