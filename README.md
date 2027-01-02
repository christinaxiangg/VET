# vet

Layered verification of software downloaded from the internet: provenance,
reputation, scanning, tool trust and an explained verdict.

> **A PASS means `vet` found no known problems. It never means the software is
> safe.** Approval is a separate human decision tied to the exact SHA-256 of a
> file. `vet` never executes or installs the files it inspects. External
> lookups send only hashes/metadata by default; file bytes are uploaded to
> VirusTotal only when you explicitly opt in (`--upload-to-virustotal` / GUI
> **Upload missing files to VirusTotal**), and never for confidential scans.

`vet` is Windows-first (Windows 10/11) with a cross-platform core. It runs as a
normal user, never requests administrator rights, and leaves Microsoft
Defender's real-time protection enabled.

## Project status

Phases 0-4 of the revised plan are implemented at the adapter/rules/fixture
level, and Phase 5 (weighted risk policy, coverage guard, hash allow/block
lists, policy versioning and report schema v3) is implemented. Unresolved
external-tool blockers still fail closed rather than being silently waived:

- **EICAR by two trusted local engines:** Defender catches EICAR and is
  trusted. ClamAV 1.5.5 and YARA 4.6.0 are pinned in `tools.lock` as explicit
  weak `sha256-pin` entries (their Windows binaries are unsigned) and are
  **pending human approval**. Their real-engine tests and the two-engine gate
  skip until a human reviews [`docs/tool-verification/clamav.md`](docs/tool-verification/clamav.md)
  / [`docs/tool-verification/yara.md`](docs/tool-verification/yara.md), records
  real approval fields in `tools.lock` and re-runs `vet tools verify`. A
  throwaway check (not written to `tools.lock`) confirmed Defender+ClamAV both
  catch EICAR.
- **guarddog:** the external-worker adapter is implemented and tested with the
  fake worker, but no real `guarddog` binary is installed or pinned yet, so it
  fails closed as pending and is not in the recommended package profile.
- **Phase 4 advanced static analysis:** all nine adapters/plugins (`capa`,
  `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`,
  `grype`), custom YARA/Semgrep rules and positive/negative fixtures are
  implemented and tested offline. **None of the nine binaries is installed or
  pinned in `tools.lock`**, so every Phase 4 plugin is an optional opt-in
  (`default_enabled=False`), is not in the default package/repository profiles,
  and currently fails closed as pending/untrusted. `grype` additionally
  requires a verified `syft` pin.

**Working now**

- Typer CLI: `scan`, `download`, `package`, `repo`, `report`, `history`,
  `approve`, `gui`, `tools list`, `tools verify`
- Desktop GUI (Tkinter): drag/drop or Browse a local file, or enter a
  package/repository; shared plugin selection, confidential mode, archive
  scanning, progress/cancel, explicit approval dialog (same service as the
  CLI), provenance/signature/tool/archive-child display and HTML report
  export; `vet-gui.cmd` launches it without the command line
- Immutable data model (`Artifact`, `Finding`, `Report`, `PluginRun`,
  `Approval`, expectations, signature records, package/repository subjects),
  SQLite storage schema v3 (idempotent v1/v2 -> v3 migration) for scans,
  findings, approvals, hash allow/block decisions, reputation cache, tool
  verification history and key/value state;
  `Database.initialize()` re-hardens dedicated state directories and database
  files/sidecars to the current user on every open (shared-directory databases
  harden only the DB files), and permission failures become `StorageError`
- Hash-pinned dependency lock (`requirements.lock`) for runtime, dev, GUI and
  the Hatchling build backend on CPython 3.12/Windows, installed with
  `pip install --require-hashes`; `pyproject.toml` stays version-ranged and
  lock updates are deliberate reviews
- HTTPS-only download with manual redirect recording, size limits, streaming
  hashes and a read-only, hash-addressed quarantine with provenance sidecars
- Local file intake: SHA-256/SHA-1/MD5, magic-byte file type detection and
  extension-mismatch flags
- Package intake (`vet package` for PyPI and npm): HTTPS registry metadata,
  exact or latest version resolution, quarantine download, registry hash/SRI
  verification without hiding mismatches, static install-script inspection
  and typed package metadata (never installs or runs package code)
- Repository intake (`vet repo` for GitHub): public repository/commit/
  contributor metadata over the HTTPS API (optional token, never logged),
  codeload tarball download, resolved commit SHA, and explicit recording of
  missing metadata; never clones with hooks or runs repository code
- Provenance expectations from CLI flags or a YAML manifest (expected SHA-256,
  publisher, release page, signature file/type and signing identity) recorded
  in the report; release pages are shown as evidence only, never proof
- Artifact verification: constant-time checksum comparison, Windows
  Authenticode for scanned artifacts, and detached GPG / minisign / cosign
  signatures against an expected identity
- Safe ZIP and tar (gz/bz2/xz) archive expansion into quarantine with
  traversal, symlink/hardlink, encrypted, size, entry-count and compression
  ratio guards; extracted members become recursively scanned child artifacts
  embedded in the parent report
- Local TOCTOU protection: re-hash before plugins and after every external
  plugin (bytes changed means INCOMPLETE), or copy verified bytes into
  quarantine first with `--snapshot`
- Plugin trust classes: built-in plugins are TCB and run in-process; external
  scanner adapters run out-of-process through the worker protocol with an
  allowlisted environment, temporary working directory, timeout, output cap
  and process-tree termination; third-party in-process plugin loading is
  disabled in code
- Local scanning engines through the worker: Microsoft Defender
  (`MpCmdRun.exe`, non-remediating), ClamAV (`clamscan`, signature-database
  version + size limits) and YARA (`yara64` 4.6.0 with a pinned, manifest-
  verified ruleset: six `Neo23x0/signature-base` files plus four project-local
  rules under `rules/yara/vet/`; missing/changed/stale rules are INCOMPLETE)
- Phase 4 advanced static-analysis adapters through the worker (all optional
  opt-ins; binaries unpinned/pending): binary analysis (`capa` capabilities,
  `floss` suspicious strings, `die` file format/packers), source analysis
  (`semgrep`, `bandit`, `gitleaks`; package/repository source trees only,
  never executing code), dependency/SBOM analysis (`osv_scanner` on source
  trees, lockfiles and SPDX/CycloneDX SBOMs; `syft` SPDX SBOM generation as
  evidence only; `grype` scanning Syft-generated or validated direct SBOMs
  with a verified extra `syft` tool). Heuristic findings are weak evidence and
  capped, gitleaks matches are redacted, custom YARA/Semgrep rules have
  manifest-verified hashes and positive/negative fixtures, and missing,
  untrusted or malformed tool runs fail closed as INCOMPLETE
- Reputation and dependency lookups: VirusTotal (hash-only lookup by default;
  explicit opt-in upload of missing files), MalwareBazaar
  (hash-only, never downloads samples), OSV.dev over parsed lockfiles
  (`requirements.txt`, Poetry, Pipfile.lock, package-lock.json, yarn.lock,
  pnpm-lock.yaml, go.mod, Cargo.lock), all configurable, cached with
  provider/version/config keys and failing closed; `--confidential` (or config
  `privacy.default_confidential`) skips every external lookup and records the
  skip as INCOMPLETE
- Package/repository provenance: OpenSSF Scorecard HTTP API, repository age
  and maintainers, typosquat heuristic (weak, REVIEW at most) and a guarddog
  worker adapter for npm/PyPI source
- Generalized tool trust: `tools.lock` verification methods `authenticode`,
  `gpg`, `minisign`, `cosign` and explicit weak `sha256-pin`; `vet tools
  list` / `vet tools verify`, fail-closed gating of any plugin that declares a
  required tool, and a re-pin runbook. Defender is trusted; ClamAV and YARA
  are pinned but pending human approval
- Deterministic risk engine: hard rules first, then a capped weighted score
  (info 0, low 1, medium 5, high 20, critical 50, max 100) with a per-finding
  score breakdown and `policy_version`
- Coverage guard: required-check profiles per scan profile; `--plugin`
  diagnostic subsets record `coverage=partial`, are capped at `REVIEW` and
  cannot be approved
- Hash allowlist/blocklist keyed by exact SHA-256 (`vet block`, `vet allow`),
  with scoped, optionally expiring allowlist suppressions visible in reports
- Terminal, JSON (report schema v3) and self-contained escaped HTML reports,
  including supplied expectations, signature summary, package/repository
  subject, tool/signature-database/worker versions, rule IDs/fingerprints,
  coverage, score breakdown, allow/block decisions and flattened archive
  member results
- Approvals tied to an exact SHA-256 through one shared approval service for
  CLI and GUI (refused for `coverage=partial` scans)

**Not built yet** (later phases of the plan, or waiting on human approval)

- Phase 7 automation (downloads-folder monitor, scheduled updates, rescan jobs)
  and Phase 6 dynamic analysis
- Real `guarddog` binary pin/approval
- Real pins/approvals and real-engine validation for all nine Phase 4 binaries
  (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv-scanner`,
  `syft`, `grype`); the adapters, rules and fixtures are implemented, but the
  plugins fail closed as pending until a human installs, verifies and pins
  those tools
- OS-level sandboxing for external scanners: the worker is process-isolated
  as the same user, and detached-signature verifier binaries
  (`gpg`/`minisign`/`cosign`) are not yet pinned in `tools.lock` or routed
  through the worker
- Attestation of the CPython interpreter build and wheel provenance beyond the
  hash-pinned `requirements.lock` (the lock itself does not attest them)

See [`vet_build_plan_and_checklist_new.md`](vet_build_plan_and_checklist_new.md)
for the full revised roadmap.

## Requirements

- Windows 10/11 (primary); the core is cross-platform, but tool verification
  needs Windows PowerShell and Authenticode, so pinned tools fail closed on
  other platforms
- Python 3.11 or newer (developed and tested with CPython 3.12.10).
  `requirements.lock` targets the CPython 3.12/Windows development environment;
  another Python/platform combination needs a reviewed lock regeneration
- For the desktop GUI: Tkinter (Tcl/Tk 8.6; included in the standard
  python.org Windows installer) and optionally `tkinterdnd2` for native
  Explorer drag-and-drop. Without `tkinterdnd2` (or if the bundled tkdnd
  extension cannot load) the window still opens and falls back to click/Browse
- No administrator rights required

## Install

From the repository root, run the setup script once. It finds Python 3.11+,
creates `.venv` (if needed), installs the hash-pinned runtime, dev, GUI and
build-backend dependencies from `requirements.lock` with
`pip install --require-hashes -r requirements.lock`, installs `vet` in editable
mode with `--no-deps --no-build-isolation -e .`, and runs offline self-checks
(a dummy CLI scan plus a GUI import check):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup.ps1
```

An existing `.venv` that predates the GUI is updated automatically; if the
desktop GUI cannot be imported, setup prints a warning and the CLI still works.

Options: `-AddToPath` adds `.venv\Scripts` to your user `PATH` for new
terminals (so `vet` and `vet-gui` work by name), `-Reinstall` refreshes
dependencies, `-Recreate` rebuilds `.venv` from scratch, and `-SkipSmokeTest`
skips the self-check.

Manual equivalent:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-deps --no-build-isolation -e .
```

`requirements.lock` pins exact versions and hashes for runtime, dev, GUI and
the Hatchling editable-build backend for CPython 3.12 on Windows, constrained
to the versions exercised by the full test suite on 2026-12-29. Regenerate it
deliberately after reviewing dependency updates (the header documents the
`pip-compile --generate-hashes --all-build-deps --extra dev --extra gui`
command). The lock pins package versions and hashes but does not attest the
CPython build or wheel publisher identity.

This installs the `vet` CLI launcher (`.venv\Scripts\vet.exe`) and the desktop
GUI launcher (`.venv\Scripts\vet-gui.exe`, a `pythonw` GUI-subsystem executable
that opens no console window). Run them in whichever way is convenient:

- Desktop GUI without the command line: double-click `vet-gui.cmd` in the
  repository root, then drop a file onto the window. You can also drop a file
  onto `vet-gui.cmd` itself in Explorer.
- CLI from the repository root: `.\vet ...` uses the `vet.cmd` launcher and
  needs no activation or `PATH` change.
- By full path: `.\.venv\Scripts\vet.exe ...` (CLI) or
  `.\.venv\Scripts\vet-gui.exe` (GUI).
- With the venv activated: `.\.venv\Scripts\Activate.ps1`, then `vet ...` or
  `vet-gui` / `vet gui`.
- Through Python: `.\.venv\Scripts\python.exe -m vet ...` (CLI) or
  `.\.venv\Scripts\python.exe -m vet.gui ...` (GUI).

If bare `vet` reports "not recognized", `.venv\Scripts` is simply not on your
`PATH`; use `.\vet`, re-run setup with `-AddToPath`, or call
`.\.venv\Scripts\vet.exe` directly. The same applies to `vet-gui`.

## Desktop GUI

`vet` includes a Tkinter desktop window for scanning a downloaded file or a
package/repository without using the command line. The GUI never decides
verdicts or writes the database itself: the worker calls the shared core
workflow (`core.workflow.scan_local` / `scan_package` / `scan_repo` and the
same approval service as the CLI), so a GUI scan gets the same findings, risk
rules and fail-closed behaviour. It does not execute or install files.
External lookups send only hashes/metadata as documented below; file bytes are
sent to VirusTotal only when the opt-in **Upload missing files to VirusTotal**
checkbox is ticked (default off, and never for confidential scans).

1. Launch it by double-clicking `vet-gui.cmd` in the repository root (or run
   `.\vet-gui.cmd`). Alternatively run `vet gui`, `vet-gui`, or
   `python -m vet.gui`; pass a file path to scan it as soon as the window opens.
2. Choose what to scan:
   - **Local file:** drop the downloaded file onto the drop zone, or click the
     drop zone / the **Browse** button to pick a file. Only local files are
     accepted; one file is scanned at a time (if several items are dropped, the
     first existing file is used, otherwise the first item, and a notice
     reports what was ignored).
   - **Package or repository:** use the compact options card to enter a
     registry (`pypi`/`npm`), package name and optional version, or a GitHub
     URL and optional ref, then click **Scan package** / **Scan repo**.
   - **Options:** plugin names (optional; blank uses the normal default or the
     recommended package/repo profile), **Confidential (skip all external
     lookups)**, **Scan archives**, **Refresh cached lookups (fetch fresh
     external results)**, and **Upload missing files to VirusTotal (opt-in;
     sends file bytes)** are forwarded to the same core workflow as the CLI
     flags.
   While a scan is running, new requests are refused; **Cancel scan** signals
   the core cancellation event, stops remaining checks, terminates a running
   worker process tree, and reports the scan as cancelled/INCOMPLETE.
3. Read the result. The window shows:
   - a verdict badge and plain-language summary: `PASS`, `REVIEW`,
     `REVIEW (incomplete)`, or `REJECT`. An incomplete scan is always labelled
     **REVIEW (incomplete)** and never PASS;
   - **Why this verdict** with the risk engine's reasons;
   - action buttons directly below the reasons: **Open HTML report**, **Copy
     SHA-256**, **Approve…**, **Choose another file…**;
   - notices for unavailable or pending tools, package/repository subject rows
     (registry, name/version, integrity, install scripts; repo URL, commit,
     metadata gaps), signature summary, archive child results and tool rows;
   - **File details** (name, detected file type and any extension mismatch,
     size, SHA-256, path, approval summary) and **Checks (N)** with every
     finding's severity, COMPLETE/INCOMPLETE status and evidence.
4. **Open HTML report** writes a self-contained report to
   `<db folder>/reports/<scan_id>.html` (for the repo config:
   `.vet\reports\<scan_id>.html`) and opens it in the default browser. Reports
   are stored in SQLite as usual, so `vet history` and `vet report <scan-id>`
   can show the same scan later.
5. **Approve…** opens an explicit dialog for the scanned file's exact SHA-256.
   It requires a non-empty note and a confirmation checkbox; a REJECT scan also
   requires the explicit force checkbox, and REVIEW shows a warning. It calls
   the same shared approval service as `vet approve` and never auto-approves.

Notes and limits:

- Without `VET_VIRUSTOTAL_API_KEY` (or `virustotal.api_key`), the default
  VirusTotal check is INCOMPLETE, so a dropped file with the default profile
  normally produces `REVIEW (incomplete)`. That is the intended fail-closed
  result, not an error; configure a key (and restart the GUI after changing
  environment variables), use a keyless plugin such as `defender`/`yara`, or
  select `--confidential`/Confidential if no external lookup should run.
  A skipped confidential lookup is itself INCOMPLETE, never PASS.
- Pinned local engines that are untrusted or pending (for example ClamAV/YARA
  before human approval) are shown as INCOMPLETE with an explicit notice; they
  never contribute to PASS.
- External lookup results (VirusTotal, MalwareBazaar, OSV, Scorecard) are cached
  for their configured TTLs. A cached "No ... record" answer can become stale
  if the file or package was submitted to the provider afterwards. Tick
  **Refresh cached lookups** (CLI: `--refresh-lookups`) to clear cached result
  rows for the selected external lookup plugins and fetch fresh answers. Local
  rate limits and any provider `Retry-After` back-off still apply, and
  confidential scans never clear caches because they perform no external
  lookup.
- **Upload missing files to VirusTotal** is off by default and is never enabled
  by a config key. When ticked, `vet` first performs the normal hash lookup;
  only a confirmed VirusTotal 404 (`NotFoundError` naming the exact SHA-256)
  makes it re-hash the exact local file, upload the file bytes, poll the
  analysis and report/cache the completed report. Uploaded files are added to
  VirusTotal's dataset. It bypasses a cached "no record" answer, is skipped for
  confidential scans, and any upload/poll/timeout/cancel/network failure is
  INCOMPLETE and never cached.
- Configuration is reloaded on every scan, so edits to the config file take
  effect on the next scan. Edits to environment variables are process-wide and
  need a GUI restart. For a non-default config, run
  `vet --config PATH gui`, `python -m vet.gui --config PATH`, or
  `vet-gui.exe --config PATH` (the `.cmd` launcher accepts the same options).
- If `tkinterdnd2` is missing or its tkdnd library cannot load, the window
  still opens and says drag-and-drop is unavailable; use the click/Browse
  fallback. If Tkinter itself is missing, startup fails with a clear message
  (or a Windows message box when launched with `pythonw` / `vet-gui.exe`).
- The GUI is a launcher/presenter, not a new verdict path: it never
  auto-approves, never installs or runs the file, and never uploads file bytes
  unless the opt-in **Upload missing files to VirusTotal** checkbox is ticked
  (never for confidential scans). It shows coverage, policy version, score
  breakdown and allow/block decisions, and disables the approval button for
  `coverage=partial` scans.

## Quick start

The examples below assume `vet` resolves on your `PATH`; from the repository
root you can use `.\vet` instead without changing `PATH`. For a mouse-only
workflow, double-click `vet-gui.cmd` and drop a file onto the window.

```powershell
# Desktop GUI (or just double-click vet-gui.cmd, then drop a file on it)
.\vet-gui.cmd
vet gui .\Downloads\tool-setup.exe

# Offline diagnostic self-check (coverage=partial, capped at REVIEW, exit 1)
vet scan .\tests\fixtures\hello.txt --plugin dummy

# Default scan (VirusTotal). Without an API key the lookup is INCOMPLETE -> REVIEW
vet scan .\Downloads\tool-setup.exe

# With a VirusTotal API key (hash-only lookup; the file is not uploaded)
$env:VET_VIRUSTOTAL_API_KEY = "<your key>"
vet scan .\Downloads\tool-setup.exe --format html --output .\report.html

# Opt-in: if VirusTotal has no record of the hash, upload the file and wait for
# its analysis (the file joins VirusTotal's dataset; never for confidential scans)
vet scan .\Downloads\tool-setup.exe --upload-to-virustotal

# Cached "no record" answer seems stale after a later upload? Query fresh
vet scan .\Downloads\tool-setup.exe --refresh-lookups

# Verify supplied provenance expectations (flags or --manifest file.yaml)
vet scan .\Downloads\tool-setup.exe --plugin dummy `
    --expected-sha256 <full-sha256> `
    --expected-publisher "Example Corporation" `
    --release-page https://example.com/releases/1.2.3

# Scan an archive safely, or snapshot an unstable local file before scanning
vet scan .\Downloads\bundle.zip --plugin dummy --scan-archives
vet scan .\Downloads\tool-setup.exe --plugin dummy --snapshot

# Download over HTTPS into quarantine, record redirects, then scan
vet download https://example.com/tool-setup.exe --plugin dummy

# Download only
vet download https://example.com/tool-setup.exe --no-scan

# History and stored reports
vet history
vet report <scan-id-or-unique-prefix> --format json

# Human approval, tied to the exact SHA-256 and a required note
vet approve <full-sha256> --note "Verified against the official release page"

# Hash decisions (keyed by exact SHA-256)
vet block <full-sha256> --note "Known malicious file"
vet allow <full-sha256> --note "Reviewed installer" --check yara --rule installer_powershell --expires 2027-06-30
vet block --list
vet allow --list

# Verify the scanners vet depends on
vet tools list
vet tools verify
```

`--plugin <name>` selects an explicit check set. When that set omits a
required check for the scan profile (`virustotal` by default for local scans;
the recommended profiles for `vet package` / `vet repo`), the report records
`coverage=partial`, caps the verdict at `REVIEW` and refuses approval. To
change the required set for your installation, set `risk.required_plugins` in
`config/default.yaml` (`null` = use the policy profile, `[]` = disable the
coverage guard).

## Commands

### `vet scan <file> [provenance options] [--plugin NAME] [--scan-archives] [--snapshot] [--confidential] [--refresh-lookups] [--upload-to-virustotal] [--format terminal|json|html] [--output FILE]`

Inspects a local file **read-only**: the file is hashed and classified in place,
never executed or installed. Runs the default-enabled plugins (currently
`virustotal`) unless `--plugin` is given. `--plugin` is repeatable and accepts
comma-separated names; `dummy` is the opt-in self-check. Available plugins:
`virustotal`, `malwarebazaar`, `osv`, `defender`, `clamav`, `yara`, `guarddog`,
`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`,
`grype`, `package_provenance`, `repo_provenance`, `typosquat`, `scorecard`,
`artifact` (auto-added with expectations), `archive` (added by
`--scan-archives`) and `dummy`. Reports are always stored in SQLite.

Provenance and archive options:

- `--expected-sha256 HEX` - expected SHA-256 of the artifact (64 hex chars;
  mismatch is a hard REJECT, missing leaves the checksum check INCOMPLETE).
- `--expected-publisher NAME` - expected Authenticode publisher (or with an
  explicit `--signature-type`); valid-but-different publisher is REJECT.
- `--release-page URL` - official HTTPS release page to show as supplied
  evidence. It is never fetched or treated as proof.
- `--signature FILE` with `--signature-type gpg|minisign|cosign` and
  `--signing-identity VALUE` (plus `--signing-issuer URL` for `cosign`) -
  verify a detached signature over the artifact against that exact identity.
  With `--signature-type authenticode` (or with `--expected-publisher` and no
  explicit type; no `--signature` file is used), Windows Authenticode is
  checked instead.
- `--manifest FILE` - YAML mapping supplying the same fields: `sha256`,
  `publisher`, `release_page`, `signature`, `signature_type`,
  `signing_identity`, `signing_issuer`. Unknown keys are rejected. A relative
  `signature` path is resolved against the manifest directory; CLI values
  override manifest values field by field. Explicit CLI `--signature` paths
  are resolved against the current directory.
- Supplying any expectation automatically adds the built-in `artifact`
  provenance plugin after the selected plugins; it records checksum,
  signature expectation, release-page and signature findings and the
  `Artifact.signature` summary in the report.
- `--snapshot` first copies the bytes into quarantine while verifying size
  and SHA-256, then scans that immutable copy. Without it, a local in-place
  scan re-hashes before plugins and after every external plugin; changed bytes
  discard all findings and produce only an INCOMPLETE integrity finding
  (never PASS).
- `--scan-archives` adds the built-in `archive` plugin (without duplicating
  it if already selected). ZIP and tar (gz/bz2/xz) archives are unpacked only
  into a fresh read-only quarantine subdirectory; extracted members become
  `archive_member` child reports scanned with the same plugins and embedded
  in the parent report. Unsafe archives (path traversal, absolute/drive paths,
  links, special files, duplicate names) and size/entry/ratio limit
  violations are rejected; encrypted, corrupt, unsupported or too-deeply
  nested archives are INCOMPLETE (REVIEW), never PASS. Depth, entry, size and
  compression limits live under `archive` in the config (defaults:
  `max_depth: 2`, `max_entries: 1000`, `max_entry_size_mb: 64`,
  `max_total_size_mb: 256`, `max_compression_ratio: 100.0`). Limit diagnostics
  report the exact byte count (grouped with thousands separators) and MiB for
  both the observed value and the limit, plus the config key that controls it. Raising
  `archive.max_entry_size_mb` or `archive.max_total_size_mb` is an explicit
  decision for trusted large archives; partial extraction trees are still
  removed on any failure.
- `--confidential` marks the artifact so every `external_lookup` plugin
  (VirusTotal, MalwareBazaar, OSV, Scorecard and other external reputation
  lookups) is skipped and recorded as an explicit LOW INCOMPLETE finding
  (`External lookup skipped: <plugin>`), never silently omitted and never
  PASS. Archive children inherit the confidential marker. The same marker is
  available as `confidential: true` in a manifest, `privacy.default_confidential`
  in config, and the GUI Confidential checkbox. External plugins that are not
  lookups (for example cloud-independent local engines) are unaffected.
- `--refresh-lookups` clears cached result rows for the selected
  `external_lookup` plugins before scanning, so their next lookup queries the
  provider again. Cache metadata used for local throttling and provider
  `Retry-After` back-off is preserved, non-lookup plugins (and other providers'
  caches) are untouched, and a confidential scan never clears caches because it
  performs no external lookup. The GUI exposes the same option as **Refresh
  cached lookups (fetch fresh external results)**.
- `--upload-to-virustotal` is an explicit per-scan opt-in (default off; no
  config key enables it globally). When the normal hash lookup returns a
  confirmed VirusTotal 404, `vet` re-hashes the exact file handle it will
  upload (size + SHA-256 must still match), uploads the file (`POST /files`, or
  `GET /files/upload_url` followed by an upload to the verified HTTPS
  VirusTotal URL for files over 32 MB), polls `GET /analyses/{id}` until
  completed, then validates and reports the final `GET /files/{sha256}` report.
  Successful results are cached with provenance (`uploaded_by_vet`,
  `analysis_id`, `uploaded_at`, `upload_endpoint`, `analysis_attempts`,
  `queried_sha256`, `lookup_http_status`, `lookup_error_code`) and the evidence
  states that `vet` uploaded the file at the user's request. A cached confirmed
  "no record" answer is bypassed when this flag is set; a cached found report
  is still reused. Unconfirmed 404s, missing/changed/empty/too-large files,
  upload/poll/network/429/5xx failures, invalid payloads, poll timeouts and
  cancellation are LOW INCOMPLETE and never cached (a failure after the upload
  was accepted still records `uploaded_by_vet: true` and `analysis_id` for
  audit). Confidential artifacts never contact or upload to VirusTotal even
  with the flag; the GUI exposes the same option as **Upload missing files to
  VirusTotal (opt-in; sends file bytes)**.

Expectation options are validated before the file is read or any network call
is made; invalid values (bad SHA-256, non-HTTPS release page, unknown signature
type, missing signature file/identity/issuer combination, malformed manifest)
exit 3.

Exit code is the verdict code (0 PASS, 1 REVIEW, 2 REJECT) or 3 on an
operational error. Operational errors are printed to **stderr** and leave stdout
empty, so redirected `--format json`/`html` output never contains error text.
Report options are validated before any scanning starts.

### `vet gui [TARGET]`

Opens the desktop window described in [Desktop GUI](#desktop-gui). `TARGET` is
an optional local file to scan immediately on startup; `--config` / `-c` (a
global option, so place it before `gui`: `vet --config PATH gui`) selects the
YAML config file. The equivalent direct entry points are `vet-gui`,
`python -m vet.gui [TARGET] [--config PATH]`, and the repo-root `vet-gui.cmd`
launcher. The process exits 0 after the window closes normally, regardless of
the verdict shown in the window; it never executes the scanned file, never
approves it automatically and never prints a verdict to the console. Approval
is only recorded through the explicit **Approve…** dialog (note +
confirmation, force for REJECT), which calls the shared approval service.

### `vet package <registry> <name> [--version VER] [--plugin NAME] [--scan-archives] [--confidential] [--refresh-lookups] [--upload-to-virustotal] [--manifest FILE] [--format ...] [--output FILE]`

Fetches a PyPI (`pypi`) or npm (`npm`, scoped `@scope/name` supported) package
archive over HTTPS into quarantine, verifies the registry-provided digest
(PyPI SHA-256; npm SRI, with SHA-1 `shasum` only as a reported fallback), and
scans it with the normal pipeline. `--version`/`-v` selects an exact version;
omitting it uses the registry's latest. The default profile is
`virustotal, malwarebazaar, package_provenance, typosquat, osv` (plus
`artifact` if `--manifest` supplies expectations). `package_provenance`
reports registry integrity (mismatch is REJECT; missing/malformed digest is
INCOMPLETE), suspicious install lifecycles (`preinstall`/`install`/
`postinstall` for npm; `setup.py`/`pyproject.toml`/`setup.cfg` build hooks for
Python) as **static evidence only**, and records the typed package subject
(registry, name, version, integrity, scripts, artifact SHA-256) for reports.
Nothing is installed, built or executed; no lifecycle script or `setup.py` is
ever run. `--refresh-lookups` and `--upload-to-virustotal` apply to the
profile's external lookups exactly as in `vet scan` (confidential scans never
upload). `guarddog` can be requested with `--plugin guarddog` but
fails closed as pending until a human pins it in `tools.lock`. The opt-in
Phase 4 source/dependency/SBOM plugins (`semgrep`, `bandit`, `gitleaks`,
`osv_scanner`, `syft`, `grype`) can also be requested with `--plugin`; they
safely extract the package archive into a temporary source tree, never run
package code, and fail closed as pending until their binaries are pinned.

### `vet repo <https-url> [--ref REF] [--plugin NAME] [--scan-archives] [--confidential] [--refresh-lookups] [--upload-to-virustotal] [--manifest FILE] [--format ...] [--output FILE]`

Accepts only `https://github.com/owner/repo` (optionally `.git` or
`/tree/<ref>`) URLs. Fetches repository metadata, the resolved commit SHA and
contributors from the GitHub HTTPS API (optional `VET_GITHUB_TOKEN`, never
logged), downloads a codeload tarball into quarantine and scans it with the
normal pipeline. `--ref` selects a branch, tag or commit (overrides an embedded
`/tree/<ref>`). `--scan-archives` safely expands the tarball and scans every
member. The default profile is `virustotal, malwarebazaar, repo_provenance,
scorecard, osv` (plus `artifact` if a manifest supplies expectations).
`--refresh-lookups` and `--upload-to-virustotal` apply to the profile's
external lookups exactly as in `vet scan` (confidential scans never upload).
`repo_provenance` reports repository age, archived state and maintainers;
missing metadata is INCOMPLETE, never clean. `scorecard` queries the public
OpenSSF Scorecard HTTP API for the commit (no pinned CLI; 404/API failure is
INCOMPLETE). No `git` clone, hooks, submodules, build, install or repository
code execution occurs. The opt-in Phase 4 source/dependency/SBOM plugins
(`semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`) can be
requested with `--plugin`; they safely extract the repository archive into a
temporary source tree, never run repository code, and fail closed as pending
until their binaries are pinned.

### `vet download <url> [--plugin NAME] [--max-size-mb N] [--no-scan] [provenance options] [--scan-archives] [--confidential] [--refresh-lookups] [--upload-to-virustotal] [--format ...] [--output FILE]`

Downloads an HTTPS URL into quarantine, hashing while streaming, then scans the
quarantined artifact with the same pipeline as `vet scan`. `--no-scan` only
downloads and prints a provenance summary (exit 0 on success); combining it
with `--format` or `--output` is rejected before any request is made.
`--refresh-lookups` and `--upload-to-virustotal` are forwarded to the
post-download scan and have no effect with `--no-scan`.

`download` accepts the same expectation options as `scan` (`--expected-sha256`,
`--expected-publisher`, `--release-page`, `--signature`, `--signature-type`,
`--signing-identity`, `--signing-issuer`, `--manifest`) and `--scan-archives`.
Expectations are validated before any network request is made; the
expectations then apply to the quarantined artifact scan, and the binary's
signature can be checked with Authenticode or a detached signature just like a
local scan. Quarantined downloads are already immutable, so `--snapshot` is
not needed.

Download policy:

- Only `https://` URLs, including every redirect target. HTTP, other schemes,
  embedded credentials and redirect downgrades are refused before a request is
  made to the offending URL.
- Redirects are followed manually and every hop is recorded (URL, HTTP status,
  target).
- The size limit is enforced on both `Content-Length` and the actual streamed
  bytes; partial downloads are always removed.
- The final file is stored at `quarantine/files/<sha256>`, made read-only, and
  gets a provenance sidecar at `quarantine/meta/<sha256>.json`. If the same
  bytes are downloaded again, the existing file and first provenance record
  are kept, and the returned artifact reports that stored name/provenance. A
  duplicate commit also repairs a missing sidecar left by an interrupted
  commit. If publishing the sidecar fails, the committed file is removed so no
  unprovenanced artifact is left behind; if Windows `icacls` cannot verify the
  restrictive ACL, quarantine setup fails with an error.
- Error messages and logs strip query strings, fragments and embedded
  credentials from URLs, including URLs inside exception text.

### `vet history [--limit N] [--json]`

Lists stored scans newest first with scan ID, UTC time, verdict, artifact,
source and short SHA-256. `--json` prints the same as JSON.

### `vet report <scan-id-or-prefix> [--format terminal|json|html] [--output FILE]`

Re-renders a stored scan. An exact scan ID or a unique prefix is accepted; an
unknown or ambiguous prefix exits 3. `--output` is only valid with `json` or
`html`. JSON and HTML output written to stdout contain only the report, so they
can be redirected safely; logs go to the log file, never stdout.

### `vet approve <sha256> --note "..." [--force]`

Records a human approval for an exact, full 64-character SHA-256 that `vet` has
already scanned. The note is required. Approvals are never matched by filename.

- A `REVIEW` scan may be approved, with a warning that the verdict was not PASS.
- A `REJECT` scan is refused unless `--force` is given; even then a warning is
  printed and the approval records your own judgement, not a clean result.
- The latest approval is shown on the terminal/JSON/HTML report for that hash.

### `vet tools list [--json]` and `vet tools verify [TOOL] [--json]`

`tools list` verifies every pin and shows a compact table (it warns about
untrusted tools). `tools verify` shows every check for one or all pins and
exits 0 only if all requested tools are trusted, 1 otherwise. `--json` prints
the verification records, which are also stored in SQLite as an audit trail.

## Verdicts and exit codes

The risk engine applies hard rules first, then a deterministic weighted score
(`info 0`, `low 1`, `medium 5`, `high 20`, `critical 50`, capped at `100`,
`policy_version = 1.0`). The score never overrides a hard rule.

| Condition | Verdict | `complete` |
| --- | --- | --- |
| Blocklist hit for the exact SHA-256 | `REJECT` | true (unless an INCOMPLETE finding is also present) |
| Any CRITICAL or HIGH finding (including a mandatory-signature failure) | `REJECT` | true (unless an INCOMPLETE finding is also present) |
| Any unsuppressed LOW or MEDIUM finding, or a score >= 1 | `REVIEW` | true |
| Any INCOMPLETE finding (no key, no record, rate limit, network error, scanner untrusted/unavailable, plugin failure, plugin returned nothing) | `REVIEW` | false |
| `coverage=partial` with no hard-rule rejection | `REVIEW` | true (unless a check is incomplete) |
| No findings at all | `REVIEW` | false |
| Only INFO findings, full coverage and every check completed | `PASS` | true |

`complete = false` means at least one check did not produce a reliable result.
An incomplete scan is always at least `REVIEW`, never `PASS`, and the terminal
report labels it `REVIEW (incomplete)`. `coverage=partial` is reported
separately and blocks approval (even with `--force`).

**Hash decisions.** `vet block <sha256> --note "..."` is a hard `REJECT` that
no allowlist entry or approval overrides. `vet allow <sha256> --note "..."
[--check NAME] [--rule ID] [--expires YYYY-MM-DD]` may suppress only scoped
`REVIEW`-level findings for that exact hash; it never suppresses `HIGH`/
`CRITICAL`, incomplete checks, signature failures, blocklist hits or partial
coverage. Expired entries are ignored, approval remains a separate decision,
and every applied suppression is listed in the report (`allow_block`,
`SUPPRESSED:` reasons, score breakdown). Determinism: identical artifacts,
plugin/tool/signature-database/config versions, findings and hash decisions
always produce the same verdict, score and reasons.

| Exit code | Meaning |
| --- | --- |
| `0` | PASS (or successful non-scan command such as `history`, `report`, `approve`, `gui`, `download --no-scan`, `tools verify` when trusted; also a GUI window closed normally) |
| `1` | REVIEW, or `tools verify` found an untrusted/pending tool |
| `2` | REJECT |
| `3` | Operational error: bad arguments/options, invalid or missing config, missing file, unknown plugin, network/download failure, unknown/ambiguous report, refused approval, bad lockfile, or a GUI that cannot open |

Command-line usage errors also exit 3 so they can never be confused with a
REJECT verdict. Operational error messages go to stderr; stdout stays clean.
The GUI does not use process exit codes for verdicts: it displays the verdict
in the window and exits 0 on normal close; a startup failure exits 3 and, under
the console-less `vet-gui.exe` / `vet-gui.cmd` launcher, is also shown in a
Windows message box.

## How it works

```text
artifact ──► intake / safe archive expansion ──► plugins ──► risk engine ──► SQLite report
                                                  ▲
             core verifies any required tool in tools.lock first;
             external scanners run in the worker, built-ins in-process
```

1. **Intake** produces an immutable `Artifact` (path, name, size, SHA-256,
   SHA-1, MD5, magic-byte file type, provenance). Supplied provenance
   expectations from the CLI or a manifest are recorded on the artifact with
   their source. With `--snapshot` the verified bytes are copied to quarantine
   first.
2. **Provenance and archives.** Supplying any expectation automatically runs
   the built-in `artifact` plugin: checksum match/mismatch, Authenticode or
   detached-signature result, and release-page evidence. `--scan-archives`
   safely expands ZIP/tar archives, scans every member recursively as a
   child artifact, and embeds children in the parent report; the parent
   verdict aggregates the worst child result and any incomplete child.
3. **Plugins** receive only the `Artifact` and a namespaced expiring
   `PluginCache`. They cannot decide verdicts or write reports. Built-in
   plugins (`dummy`, `virustotal`, `malwarebazaar`, `osv`, `artifact`,
   `archive`, `package_provenance`, `repo_provenance`, `typosquat`,
   `scorecard`) are part of the TCB and run in-process. External adapters
   (`defender`, `clamav`, `yara`, `guarddog`, `capa`, `floss`, `die`,
   `semgrep`, `bandit`, `gitleaks`, `osv_scanner`, `syft`, `grype`;
   `execution="external"`) must declare their pinned tool; the pipeline
   verifies it (and any declared `extra_tools`, e.g. Grype's `syft`) against
   `tools.lock` first, then runs the adapter through the worker subprocess with
   an allowlisted environment, temporary working directory, timeout, output
   cap and process-tree termination. Third-party in-process plugin loading is
   disabled. An external plugin may also block before the worker starts via
   preflight (for example missing/changed/stale YARA or Semgrep manifests
   become INCOMPLETE). A `threading.Event` cancellation signal stops remaining
   plugins/archive children and terminates any running worker process tree;
   `--confidential` skips every `external_lookup` plugin with an explicit
   INCOMPLETE finding.
4. **TOCTOU.** For local in-place scans the core re-hashes before plugins and
   after every external plugin; if the bytes change, all findings are
   discarded and only an INCOMPLETE integrity finding remains.
5. **Risk engine** normalizes findings to INFO / LOW / MEDIUM / HIGH / CRITICAL
   and applies the fixed rules above, producing reasons that explain the
   verdict.
6. **Reporting** stores the report (and any archive children) in SQLite and
   renders terminal, JSON or HTML.

A plugin exception, worker crash/timeout, malformed/empty worker response or
an empty plugin result is converted to an INCOMPLETE finding ("fail closed"),
never silently treated as clean.

### Adding a plugin

Implement `ScannerPlugin` in `src/vet/scanners/<name>.py` with a
`PluginMetadata`, then register its metadata and builder in
`src/vet/scanners/registry.py`. Built-in plugins are first-party TCB code and
declare `execution="builtin"`. Set `default_enabled=False` for opt-in checks.
If the plugin shells out to an external tool, subclass
`ExternalScannerPlugin` with `execution="external"` and set `requires_tool` to
the tool name in `tools.lock`; declare any additional required binaries in
`extra_tools` (verified and passed to the worker as verified paths). The core
will not start the worker until every required tool verifies as trusted.
Arbitrary third-party plugin modules are not loaded in-process (there is no
registration path for them).

## VirusTotal lookup and opt-in upload

- Default endpoint: `GET https://www.virustotal.com/api/v3/files/{sha256}` with
  the `x-apikey` header. By default only the SHA-256 hash is sent and file
  bytes are never uploaded. Uploading is an explicit per-scan opt-in:
  `--upload-to-virustotal` on `scan`/`download`/`package`/`repo`, or the GUI
  **Upload missing files to VirusTotal (opt-in; sends file bytes)** checkbox.
  Both default to off, and no configuration key can enable uploads globally.
- Opt-in upload flow (only after a confirmed "no record" 404):
  1. `vet` opens the local file, re-hashes the exact handle that will be sent
     (size + SHA-256) and refuses to upload if the file is missing, unreadable,
     empty, changed since scanning, or larger than
     `virustotal.upload_max_file_size_mb` (default 650 MB).
  2. Files up to 32 MB use `POST /files`; larger files first fetch
     `GET /files/upload_url` and only accept an HTTPS URL on the configured
     VirusTotal host (never a downgraded, cross-host or credential-bearing URL).
  3. The analysis ID from the upload response is polled with
     `GET /analyses/{id}` every `virustotal.upload_poll_interval_seconds`
     (default 20s) up to `virustotal.upload_poll_timeout_seconds` (default
     300s), checking the scan's cancellation event while waiting.
  4. A completed analysis must include complete integer stats and a results
     mapping; `vet` then fetches and validates the final
     `GET /files/{sha256}` report and caches it with upload provenance
     (`uploaded_by_vet: true`, `analysis_id`, `uploaded_at`,
     `upload_endpoint`, `analysis_attempts`, `queried_sha256`,
     `lookup_http_status`, `lookup_error_code`). The evidence states that
     `vet` uploaded the file at the user's explicit request.
  5. When the flag/checkbox is set, a cached confirmed "no record" answer is
     bypassed so the upload can happen; a cached found report (including one
     produced by an earlier upload) is still reused and its evidence notes its
     provenance. Any unconfirmed 404 never triggers an upload.
  6. Upload, poll, timeout, cancellation, network, 429, 5xx, malformed-response
     and final-report failures are LOW INCOMPLETE and are never cached. If the
     upload was already accepted, the finding still records `uploaded_by_vet:
     true` and `analysis_id` as audit evidence; a 429 records only the
     `Retry-After` back-off metadata.
- Configure the key with `VET_VIRUSTOTAL_API_KEY` (preferred) or
  `virustotal.api_key`. The key is redacted from logs/config dumps and never
  stored in findings or the cache. Upload URLs (which carry a one-time
  capability token) are never logged or cached either.
- Free public API limits are 4 requests/minute and 500/day. `vet` spaces
  requests by `virustotal.min_interval_seconds` (default 15s), caches found
  reports for `cache_ttl_seconds` (default 24h) and "no record" for
  `not_found_cache_ttl_seconds` (default 1h) in SQLite. Only a fresh HTTP 404
  whose JSON body is VirusTotal's `NotFoundError` naming the exact queried
  SHA-256 counts as "no record"; its evidence includes the status, provider
  error code, queried SHA-256 and query time, and suggests checking that the
  uploaded file has the same SHA-256 and waiting if its analysis is still
  pending (or opting in with `--upload-to-virustotal`). Any other 404 (for
  example an HTML proxy page or an unconfirmed error) is INCOMPLETE and is
  never cached. Cached "no record" answers can become stale if the file is
  uploaded to VirusTotal afterwards; the cached-negative evidence says so. Run
  again with `--refresh-lookups` (GUI: **Refresh cached lookups**) to clear
  cached result rows for the selected external lookup plugins while preserving
  the local throttle and `Retry-After` metadata, then query VirusTotal fresh.
- Privacy: hashes sent to VirusTotal may enter its dataset. Files uploaded with
  the opt-in flag/checkbox are added to VirusTotal's dataset and may be shared
  with its partners; only upload files you are allowed to share. Disable the
  lookup with `virustotal.enabled: false` / `VET_VIRUSTOTAL_ENABLED=false`, or
  mark a scan confidential with `--confidential` / `confidential: true` in a
  manifest / `privacy.default_confidential: true` in config (also available as
  the GUI Confidential checkbox). A confidential scan skips every external
  lookup plugin and records each skip as INCOMPLETE/REVIEW, so it can never
  PASS, and it never uploads anything even if the upload opt-in is set.
- Responses are validated strictly: a 200 must be a `file` report whose `id`
  matches the requested SHA-256 and whose `last_analysis_stats` counters are
  all plain integers; a 404 must be a JSON `NotFoundError` whose message names
  the requested SHA-256. Anything else is INCOMPLETE and is never cached as a
  report or as a negative result. A `Retry-After` header on HTTP 429 is honored
  for subsequent requests, and a backwards system clock cannot bypass the
  local minimum interval.

| VirusTotal result | Severity | Status | Effect |
| --- | --- | --- | --- |
| `malicious >= 3` | CRITICAL | complete | REJECT |
| `malicious` 1-2 | MEDIUM | complete | REVIEW (weak signal, possible false positives) |
| no malicious, `suspicious >= 1` | LOW | complete | REVIEW |
| no detections | INFO | complete | neutral |
| no record (confirmed HTTP 404 `NotFoundError` for the exact SHA-256), upload not opted in | LOW | incomplete | REVIEW, incomplete |
| opt-in upload: confirmed 404, file uploaded, analysis completed, final report validated | same mapping as above | complete | same effect as above (evidence records the upload) |
| missing key / disabled / local throttle / 401 / 403 / 429 / 5xx / network error / malformed response / unconfirmed 404 | LOW | incomplete | REVIEW, incomplete |
| opt-in upload: missing/changed/empty/too-large/unreadable file, upload or upload-URL failure, rejected upload URL, invalid upload/analysis/final-report response, poll timeout, poll 429/5xx/network error, cancelled | LOW | incomplete | REVIEW, incomplete; never cached |

## Local engines, reputation and package/repository checks

All plugins below are opt-in (`default_enabled=False`) so ordinary scans keep
the default `virustotal` selection; select them with `--plugin` (or the GUI
plugin field, or the package/repo recommended profiles).

**Local scanning engines (external worker, pinned tool required):**

- `defender` — `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`
  (no Defender settings changed, real-time protection stays on). Exit 0 with
  signature metadata is clean; exit 2 with EICAR/threat names is CRITICAL
  complete detection; localized/unknown output, timeout, crash or missing
  signature metadata is INCOMPLETE. Captures Defender platform/engine and
  signature-database versions.
- `clamav` — `clamscan --no-summary --infected` with explicit per-file and
  scan-size limits (64/128 MiB by default) and a signature database directory
  (configured or beside the pinned binary). Exit 0 clean, 1 detection
  (CRITICAL complete with signature names), size-limit hits and exit 2/errors
  are INCOMPLETE, never clean. Captures ClamAV version and database version.
- `yara` — `yara64` 4.6.0 runs `--version` first and scans with the ten
  manifest-pinned `.yar` files: six vendored `.yar` files from
  `Neo23x0/signature-base` at commit
  `1e703c529e2cad86c564aed3b973f7b5ffcdcc32` (DRL 1.1) plus four
  project-local rules under `rules/yara/vet/` (`suspicious_powershell`,
  `install_scripts`, `persistence`, `installer_behaviour`; project-local
  license/source entries while the signature-base top-level commit/license
  metadata is preserved). `rules/yara/manifest.yaml` pins source, commit,
  retrieved date, license and each file's SHA-256; the core preflight and the
  worker re-verify the manifest (missing, changed, empty or older than
  `max_rule_age_days` is INCOMPLETE). Rule metadata `severity` maps to the
  common scale (default LOW for plain matches); the pinned rules do not
  include an EICAR rule.

**Phase 4 advanced static analysis (external worker, optional opt-in; all nine
binaries are currently unpinned/pending):**

- `capa` — `capa --version`, then `capa -j <file>`. Applies only to recognized
  binary kinds (`pe-exe`, `pe-dll`, `pe`, `mz`, `elf`, `macho`); other files
  get a complete neutral not-applicable finding. Capability matches are
  heuristic evidence, not a malware verdict: metadata severity is capped at
  `MEDIUM` (a lower `low` stays LOW), with `weak_signal`, `capability_heuristic`,
  `severity_capped`, `severity_metadata` and `attack` details. No matched
  capabilities is INFO complete; malformed JSON, errors, timeouts and crashes
  are INCOMPLETE.
- `floss` — `floss --version`, then `floss -j <file>`; recognized binary kinds
  only (complete neutral not-applicable otherwise). Extracted static/decoded
  strings are mapped by heuristic category: `powershell`, `shell_command`,
  `download_pipe`, `persistence` and `credentials` are MEDIUM; `url` and
  `base64` are LOW; every match is marked `weak_signal`/`heuristic`. No
  suspicious strings is INFO complete; malformed output, errors and timeouts
  are INCOMPLETE.
- `die` — `die --version`, then `die -j <file>`. File format/type is INFO
  `evidence_only`; packer/protector/crypter/obfuscator/anti-debug detects are
  MEDIUM weak heuristics; compiler/tool/linker metadata is INFO evidence.
  Missing/malformed output, errors and timeouts are INCOMPLETE.
- `semgrep` — package/repository source trees only (complete neutral
  not-applicable for other artifacts). Preflight loads
  `rules/semgrep/manifest.yaml` (`source`, `license`, `retrieved_at`, `files`;
  four project-local rules, no fabricated upstream commit) and fails closed as
  INCOMPLETE if the manifest/rules are missing, changed or older than
  `semgrep.max_rule_age_days` (default 365). The worker copies each verified
  rule file to a temporary directory and re-hashes the copy, safely extracts
  the source archive, and runs
  `semgrep scan --json --metrics=off --disable-version-check --no-git-ignore --config <rules...> <tree>`.
  Rule metadata `severity` maps to the common scale (unrecognized/missing
  severity defaults to MEDIUM weak); non-empty `errors` in the JSON output is
  INCOMPLETE; source is never executed.
- `bandit` — package/repository source trees only. `bandit --version`, then
  `bandit -q -r <tree> -f json`; `issue_severity` maps to the common scale
  (unrecognized severity defaults to MEDIUM weak). Exit 0/1 with JSON is
  accepted; non-empty `errors`, exit 1 without findings, malformed output,
  crash or timeout is INCOMPLETE. Python source is never executed.
- `gitleaks` — package/repository source trees only. `gitleaks version`, then
  `gitleaks detect --no-git --source <tree> --report-format json --report-path <tmp> --redact --exit-code 0`.
  Findings are redacted MEDIUM weak signals; only rule id, file, line and tags
  are stored — `Secret`, `Match` and `Line` values are never returned or
  persisted. Missing/malformed/oversized (4 MiB cap) reports, errors, crashes
  and timeouts are INCOMPLETE.
- `osv_scanner` — `osv-scanner --version`, then scans package/repository
  source trees (`scan source --recursive --format=json --verbosity=error
  <tree>`), recognized lockfiles (`scan source -L <path> --format=json
  --verbosity=error`), or SPDX/CycloneDX SBOMs (detected by suffix or
  `spdxVersion`/`bomFormat`, copied to a temporary SBOM file and scanned with
  `-L`). Other inputs are complete neutral not-applicable. Vulnerabilities map
  explicit/CVSS severity to the common scale; missing severity defaults to
  MEDIUM weak. Exit 1 without vulnerabilities, malformed output, errors,
  crashes and timeouts are INCOMPLETE.
- `syft` — package/repository source trees only. `syft version`, then
  `<tree> -o spdx-json`; validates SPDX (or CycloneDX) JSON and returns an
  INFO `evidence_only` finding with `spdx_version` and `package_count`. SBOM
  generation is evidence, not a verdict; invalid/malformed output, errors,
  crashes and timeouts are INCOMPLETE.
- `grype` — requires both the `grype` pin and the extra `syft` pin (the
  pipeline verifies and injects `extra_tools={"syft": "syft"}`; an untrusted
  or missing `syft` fails closed before the worker starts). The worker probes
  both versions. For package/repository sources it extracts the tree, runs the
  verified Syft tool to produce SPDX JSON, validates it, and runs
  `grype sbom:<tmp> -o json`; for a direct SPDX/CycloneDX SBOM it validates the
  input (16 MiB cap) and runs `grype sbom:<artifact> -o json`. A lockfile alone
  is a complete neutral not-applicable ("Grype is not applicable to this
  lockfile alone"); other non-source/non-SBOM inputs are also not-applicable.
  Explicit/CVSS severity maps to the common scale (missing severity defaults
  to MEDIUM weak), and findings record package/version/type plus
  `sbom_source`; invalid SBOM, malformed output, errors, crashes and timeouts
  are INCOMPLETE.
- **Custom rules and fixtures:** four YARA rules in `rules/yara/vet/` and four
  Semgrep rules in `rules/semgrep/rules/` cover suspicious PowerShell,
  `curl | sh`/install scripts, persistence mechanisms and installer behaviour.
  Both manifests pin SHA-256 hashes; positive and negative fixtures live under
  `tests/fixtures/rules/{yara,semgrep}/` and are exercised offline.
- **Common failure/limits behavior:** every adapter validates its tool's
  `--version` (or `version`) output first, maps findings to the common
  severity scale, caps output at 100 findings (a further INCOMPLETE "report
  limit" finding is emitted), and returns INCOMPLETE for missing/untrusted
  tools, malformed JSON, non-zero errors, crashes and timeouts. Source
  scanners extract package/repository archives through the safe extractor
  (failure or empty archive is INCOMPLETE) and never execute build scripts,
  package managers or tests. All tools are verified against `tools.lock`
  before the worker starts, and all nine Phase 4 binaries are currently
  unpinned/pending human approval.

**Reputation, dependency and provenance plugins:**

- `malwarebazaar` — hash-only `query=get_info&hash=<sha256>` POST to the
  MalwareBazaar API. Never calls sample-download endpoints. `ok` is a CRITICAL
  complete detection; `hash_not_found`/`no_results` and API/auth/network
  failures are INCOMPLETE; found and not-found results use separate cache
  TTLs; cached not-found results explain that later uploads can make them
  stale and point to `--refresh-lookups` / **Refresh cached lookups**; an
  optional `VET_MALWAREBAZAAR_API_KEY` is never logged or cached.
- `osv` — built-in OSV.dev batch/detail query over recognized lockfiles
  (`requirements.txt`, `poetry.lock`, `Pipfile.lock`, `package-lock.json`,
  `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `Cargo.lock`). Malformed/oversized/
  unreadable lockfiles are INCOMPLETE; non-lockfiles are a complete neutral
  not-applicable; missing severity defaults to MEDIUM REVIEW; detail lookup
  failures remain INCOMPLETE. Only package names/versions leave the machine.
- `package_provenance` — for package artifacts only: registry digest match is
  INFO, mismatch is HIGH REJECT, missing/malformed digest is INCOMPLETE;
  install scripts (`preinstall`/`install`/`postinstall`; Python
  `setup.py`/`pyproject.toml`/`setup.cfg`) are reported as static evidence
  only (suspicious patterns MEDIUM REVIEW) and are never executed. A
  provenance expectation with only `sha256` and no signature/publisher
  expectation stays REVIEW (incomplete), never PASS.
- `typosquat` — weak edit-distance/homoglyph heuristic against a curated
  popular-name list for the package registry; suspicious names are MEDIUM
  REVIEW, exact popular names neutral, unrelated names INFO. Never PASS by
  itself; popularity is not trust.
- `repo_provenance` — repository age, archived flag and maintainers from the
  GitHub metadata; very new or archived repositories are MEDIUM findings,
  missing metadata is INCOMPLETE, never clean.
- `scorecard` — OpenSSF Scorecard score via the public HTTPS API for the
  resolved commit (no pinned CLI); high score INFO, lower scores map to
  MEDIUM/HIGH findings; 404/rate limit/API/network/malformed responses are
  INCOMPLETE and not cached.
- `guarddog` — external-worker adapter for static source analysis of PyPI/npm
  packages; not applicable without a package subject. The real binary is not
  yet installed/pinned, so it currently fails closed as pending until pinned
  and approved.

All external lookups and `guarddog` respect the confidential marker. External
plugins still run only after their pinned tool verifies as trusted; an
untrusted or pending pin produces `REVIEW (incomplete)` without starting a
worker.

## Tool trust

Every external scanner that may influence a verdict must be pinned in
[`tools.lock`](tools.lock). A pin records the tool name and kind, pinned
version, SHA-256, path, approval date/author, the seven-question review
checklist, evidence and the fields for its verification method. The lockfile
stays at version 1: an entry without `verification_method` keeps the original
Authenticode pin semantics, and existing entries remain readable.

| `verification_method` | Required signer/signature fields | Default `signature_type` | Checks run |
| --- | --- | --- | --- |
| `authenticode` (default) | `publisher`, `signer_subject`, `signer_thumbprint` | `Authenticode` | `file`, `sha256`, `inspection`, `signature`, `version`, `signer`, `publisher`, `checklist`, `approval` |
| `gpg` | `signing_identity` (full fingerprint), `detached_signature` | `GPG` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `minisign` | `signing_identity` (base64 public key), `detached_signature` | `minisign` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `cosign` | `signing_identity`, `signing_issuer`, `detached_signature` | `cosign` | `file`, `sha256`, `signature`, `checklist`, `approval` |
| `sha256-pin` (weak) | none (hash-only) | `sha256-pin` | `file`, `sha256`, `method`, `checklist`, `approval` |

The lockfile reader rejects malformed pins: `approved_at` must be an ISO-8601
timestamp, `signature_type` may not be blank when written, `evidence` must
contain at least one non-blank note, and an unknown `verification_method` is an
error. A relative `detached_signature` path resolves against the directory
containing `tools.lock`; environment variables and `~` are expanded. Detached
signature verification runs `gpg --status-fd 1 --verify` (comparing the
`VALIDSIG` fingerprint), `minisign -V -P ...`, or `cosign verify-blob` with the
expected certificate identity and OIDC issuer; it never fetches keys from a
keyserver.

`sha256-pin` is deliberately weaker: its `method` check passes with a WEAK
content-hash-only warning, and the checklist, evidence and human approval
requirements still apply. Use a signature method whenever the vendor provides
one.

`vet tools verify` marks a tool trusted only if **every** check for its method
passes. For `authenticode` all nine checks must pass:

1. `file` - pinned path exists
2. `sha256` - file hash equals the pin (constant-time comparison)
3. `inspection` - PowerShell could read signature and version metadata
4. `signature` - Authenticode status `Valid` and expected signature type (an
   empty expected type fails closed)
5. `version` - version resource equals the pinned version
6. `signer` - certificate subject and thumbprint equal the pin
7. `publisher` - version-resource company equals the pin
8. `checklist` - all seven review answers are present
9. `approval` - a human approval date is recorded

`sha256-pin` requires `file`, `sha256`, `method` (which passes while labelling
the pin WEAK), `checklist` and `approval`. The detached methods require `file`,
`sha256`, `signature` (a `valid` detached result for the expected identity),
`checklist` and `approval`.

An unpinned tool is `pending`; a mismatched or missing file is
`hash_mismatch` / `version_mismatch` / `signer_mismatch` / `file_missing` /
`signature_invalid` / `inspection_failed` / `checklist_incomplete` /
`approval_missing`. None of these can contribute to a PASS. When a scanner
updates itself, its binary no longer matches the pin, so it automatically
becomes untrusted until a human re-verifies it and updates `tools.lock`. That
is intentional.

Pinned tools currently in [`tools.lock`](tools.lock):

| Tool | Pin | Status on 2026-12-29 | Record |
| --- | --- | --- | --- |
| `microsoft-defender-mpcmdrun` 4.18.26110.10 | `authenticode` (9 checks) | **trusted** (human-approved) | [`microsoft-defender.md`](docs/tool-verification/microsoft-defender.md) |
| `clamav-clamscan` 1.5.5 | `sha256-pin` (unsigned Windows binary; 5 checks, explicitly weak) | **pending** human approval | [`clamav.md`](docs/tool-verification/clamav.md) |
| `yara-yara64` 4.6.0 | `sha256-pin` (unsigned Windows binary; 5 checks, explicitly weak) | **pending** human approval | [`yara.md`](docs/tool-verification/yara.md) |

The ClamAV and YARA pins carry complete checklist/evidence but no
`approved_at`/`approved_by`; approval is deliberately left to a human reviewer
and is not fabricated. Until then their real-engine tests and the two-engine
EICAR gate skip, and any scan requesting those plugins returns
`REVIEW (incomplete)` with the pending reason. To approve, review the records,
add the real approval fields as described in
[`docs/tool-repin-runbook.md`](docs/tool-repin-runbook.md), then run
`vet tools verify clamav-clamscan` / `yara-yara64`. `guarddog` and all nine
Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`,
`osv-scanner`, `syft`, `grype`) are not yet pinned and therefore fail closed
as pending; their adapters, rules and fixtures are implemented, but no
approval or pin is fabricated. The general re-pin procedure is in
[`docs/tool-repin-runbook.md`](docs/tool-repin-runbook.md).

### Plugin and worker boundary

- **Built-in plugins** (`dummy`, `virustotal`, `malwarebazaar`, `osv`,
  `artifact`, `archive`, `package_provenance`, `repo_provenance`,
  `typosquat`, `scorecard`) are first-party TCB code with
  `metadata.execution="builtin"` and run in-process.
- **External scanner adapters** (`defender`, `clamav`, `yara`, `guarddog`,
  `capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`, `osv_scanner`,
  `syft`, `grype`) subclass `ExternalScannerPlugin` with
  `metadata.execution="external"`. Their `run` method is never called; the
  pipeline checks any `requires_tool` pin, verifies declared `extra_tools`
  (Grype requires `syft`), runs the plugin's preflight hook (if any) and then
  sends a JSON request (`protocol`, `adapter`, `artifact`, `tool`, optional
  `tools` for verified extra tools, `options`, `timeout_seconds`) to
  `python -m vet.scanners.worker` in a child process. The worker dispatches
  through `scanners/external.py` adapters (13 in total) that build explicit
  argv, enforce timeouts, parse exit codes/output, normalize findings and
  return tool/signature-database versions. A missing/denied/replaced tool or
  extra tool path or a tool that fails its preflight never reaches the
  worker's scanner invocation.
- The worker gets an allowlisted environment only (`SYSTEMROOT`, `WINDIR`,
  `PATH`, `PATHEXT`, `TEMP`, `TMP`, `COMSPEC`, `OS`,
  `PROCESSOR_ARCHITECTURE`, `NUMBER_OF_PROCESSORS`, `LANG`, `LC_ALL`), with
  `TEMP`/`TMP`/`TMPDIR` forced to a fresh temporary working directory. It
  never receives `VET_*` variables, API keys or the database path, and it has
  no database handle: the parent validates its JSON response, forces the
  finding's check name to the adapter, and writes any report.
- The parent enforces a default 30s timeout, a 256 KiB combined stdout+stderr
  cap, and kills the whole process tree (Windows Job Object with
  `taskkill /F /T /PID` fallback; POSIX process group). Timeout, crash,
  malformed/empty output, output flood or an untrusted tool becomes an
  INCOMPLETE finding.
- This is **process isolation, same user**, not an OS sandbox. A compromised
  external scanner could still read or write files available to the current
  non-admin user; AppContainer/restricted-token/low-privilege-account
  sandboxing is still future hardening (see the
  [trusted computing base](docs/trusted-computing-base.md)).
- Third-party in-process plugin loading is disabled: the registry exposes
  only built-in plugins and there is no loader for arbitrary plugin files or
  packages.

## Configuration

`vet` looks for a config file in this order:

1. `--config` / `-c`
2. `VET_CONFIG`
3. `./config/default.yaml` if it exists
4. built-in defaults

When launched from a source checkout, the desktop GUI also finds that
checkout's `config/default.yaml` if the current directory has no config file.
Relative paths in a config file are resolved against the directory containing
that file, keeping the repository config's paths anchored to the repository
root. Relative paths from environment variables resolve against the current
directory.

[`config/default.yaml`](config/default.yaml) documents every option:

| Section | Options |
| --- | --- |
| `storage` | `db_path` - SQLite database |
| `quarantine` | `path` - quarantine root |
| `logging` | `level` (`DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL`), `file` (empty/`null` disables) |
| `download` | `max_size_mb`, `max_redirects`, `timeout_seconds`, `user_agent` |
| `archive` | `max_depth` (2), `max_entries` (1000), `max_entry_size_mb` (64), `max_total_size_mb` (256), `max_compression_ratio` (100.0); over-limit archives are rejected fail-closed, so raise limits only for trusted large archives |
| `virustotal` | `enabled`, `api_key`, `base_url`, `timeout_seconds`, `cache_ttl_seconds`, `not_found_cache_ttl_seconds`, `min_interval_seconds`, `upload_poll_interval_seconds`, `upload_poll_timeout_seconds`, `upload_max_file_size_mb`, `cache_version` |
| `malwarebazaar` | `enabled`, `api_key`, `base_url`, `timeout_seconds`, `cache_ttl_seconds`, `not_found_cache_ttl_seconds`, `min_interval_seconds`, `cache_version` |
| `osv` | `enabled`, `base_url`, `timeout_seconds`, `cache_ttl_seconds`, `min_interval_seconds`, `cache_version`, `max_lockfile_bytes` |
| `scorecard` | `enabled`, `base_url`, `timeout_seconds`, `cache_ttl_seconds`, `min_interval_seconds`, `cache_version` |
| `defender` | `timeout_seconds` |
| `clamav` | `timeout_seconds`, `max_file_size_mb`, `max_scan_size_mb`, `database_dir` (empty = beside pinned binary) |
| `yara` | `timeout_seconds`, `rules_manifest`, `max_rule_age_days` |
| `capa` | `timeout_seconds` (180) |
| `floss` | `timeout_seconds` (180) |
| `die` | `timeout_seconds` (120) |
| `semgrep` | `timeout_seconds` (300), `rules_manifest`, `max_rule_age_days` (365) |
| `bandit` | `timeout_seconds` (180) |
| `gitleaks` | `timeout_seconds` (120) |
| `osv_scanner` | `timeout_seconds` (180) |
| `syft` | `timeout_seconds` (180) |
| `grype` | `timeout_seconds` (240) |
| `package` | `pypi_base_url`, `npm_base_url`, `timeout_seconds`, `cache_ttl_seconds`, `max_metadata_bytes` |
| `repo` | `github_api_base_url`, `codeload_base_url`, `token`, `timeout_seconds`, `cache_ttl_seconds` |
| `guarddog` | `timeout_seconds` |
| `risk` | `required_plugins` (`null` = policy profile defaults, `[]` = no coverage guard, or an explicit list of plugin names) |
| `privacy` | `default_confidential` (per-scan `--confidential` / manifest flag overrides) |
| `tools` | `lockfile`, `powershell`, `inspect_timeout_seconds` |

Environment overrides (later wins over the file):

| Variable | Effect |
| --- | --- |
| `VET_CONFIG` | Config file path |
| `VET_VIRUSTOTAL_API_KEY` | VirusTotal API key (preferred over the file) |
| `VET_VIRUSTOTAL_ENABLED` | `true`/`false` to enable or disable the lookup |
| `VET_MALWAREBAZAAR_API_KEY` | Optional MalwareBazaar auth key (hash lookups only) |
| `VET_MALWAREBAZAAR_ENABLED` | `true`/`false` to enable or disable the lookup |
| `VET_GITHUB_TOKEN` | Optional GitHub API token for repository metadata (never logged) |
| `VET_CLAMAV_DATABASE_DIR` | ClamAV signature database directory |
| `VET_DB_PATH` | SQLite database location |
| `VET_QUARANTINE_DIR` | Quarantine root |
| `VET_TOOLS_LOCK` | Path to `tools.lock` |
| `VET_LOG_LEVEL` | Log level |
| `VET_LOG_FILE` | Log file path; `none`/`off`/`disabled` disables file logging |

Unknown sections, unknown keys, wrong types and invalid values are rejected
with a clear error (exit 3) rather than ignored. Logs go to a rotating file
(never stdout) so JSON/HTML reports on stdout stay clean.

## Quarantine and provenance

```text
quarantine/
  files/<sha256>                      downloaded or --snapshot artifact, read-only
  meta/<sha256>.json                  download provenance sidecar
  .extracted/<parent_sha>/<nonce>/    safely extracted archive members, read-only
  .incoming/                          partial downloads/snapshots, always cleaned up
```

The quarantine root is restricted to the current user: on Windows, inherited
ACLs are removed with `icacls` and only the current user is granted full
control (children inherit that single entry); on POSIX directories are `0700`
and stored files `0444`. The SQLite state under `.vet/` is hardened by the same
shared `vet.core.permissions` helper: on every `Database.initialize()`, a
dedicated state directory (containing only the database, sidecars, `logs` and
`reports`) is restricted owner-only and each existing database file plus
`-wal`/`-shm`/`-journal` sidecars is hardened as well; a custom database placed
in a shared directory has only the database files hardened, leaving the parent
and unrelated files untouched. A permission-hardening failure is reported as
`StorageError` and aborts initialization rather than continuing with weaker
permissions. The sidecar records SHA-256, SHA-1, MD5, size, original
filename, original URL, the full redirect chain, final URL, final domain,
content type, download time and quarantine time. `vet scan` on a local file
never copies it into quarantine unless `--snapshot` is given (verified bytes
are then stored under `files/<sha256>` and scanned there). Archive expansion
creates a fresh `.extracted/<parent_sha>/<nonce>/` tree with read-only member
files; extracted members are `archive_member` child artifacts (with
`parent_sha256`, `container_path` and `depth`) embedded in the parent report,
and the parent case is never executed.

## Reports

- **Terminal** - artifact identity and provenance, verdict with reasons,
  findings, supplied expectations (clearly marked human input, not proof),
  signature summary, package/repository subject details (registry, name/
  version, integrity, install scripts, or repo URL/commit/metadata gaps and
  the exact artifact SHA-256), flattened archive members with depth, redirect
  chain, checks run with plugin/tool versions, extended worker fields (sandbox
  mode, exit code, worker version, TIMED OUT), approval status and the PASS
  disclaimer.
- **JSON** - the complete report (`report_schema_version: 3`, including
  `expectation`, `signature`, `package`/`repository` subject objects, nested
  `children`, extended plugin-run fields, `policy_version`, `coverage`, `score`,
  `score_breakdown`, `allow_block` and `rule_id`/`fingerprint`) plus the latest
  `approval`, suitable for scripting. Legacy v1/v2 reports load with
  empty/default values for the new fields.
- **HTML** - one self-contained file with inline CSS, no scripts or external
  resources, every dynamic value HTML-escaped; includes escaped expectation,
  signature, package/repository subject and archive-member sections. The GUI's
  **Open HTML report** button writes the same document to
  `<db folder>/reports/<scan_id>.html` and opens it with the default browser.

Reports include scan ID, timestamps, vet version, `report_schema_version` (3),
`policy_version`, weighted score and per-finding score breakdown, coverage
status/profile/required and missing checks, allow/block decisions and
suppressions, rule IDs and stable finding fingerprints, plugin versions, tool
name and verified version where applicable, signature-database version where
reported (Defender and ClamAV populate it), worker version/sandbox mode/exit
code/timeout for external runs, and the reason for the verdict. Archive
children are embedded in the parent report rather than stored as separate
top-level scans. A valid signature or matching expectation appears as evidence
only; it does not change the PASS disclaimer that no known problems were
found.

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\ruff.exe check .
```

The current baseline is **1505 passed, 6 skipped** (Windows, CPython
3.12.10, 2027-01-01) with Ruff clean. Four skips are the real-engine tests in
`tests/integration/test_real_engines.py` that wait on human approval for the
ClamAV/YARA pins plus the two-engine EICAR gate; the other two are the
POSIX-permission tests in `tests/unit/test_permissions.py` skipped on Windows.
All other real-engine tests (Defender EICAR, unavailable/pending scanner,
known-clean fixture with the trusted engine) and every fake-worker test run.
The warning is intentional in the test suite (invalid-input/expected-warning
path), not a failed check. No real Phase 4 tool binary is pinned or installed,
so Phase 4 coverage is offline fake-worker, manifest, rule-fixture and
config/pipeline-extra-tool testing rather than real-engine integration. The
suite covers unit tests (models, risk rules, hashing, file type, config
including the 27 YAML sections, quarantine and database/state permission
hardening, download, VirusTotal, MalwareBazaar, OSV and lockfile parsers,
provider cache and result-only lookup refresh, package/repository intake and
plugins, pinned YARA and Semgrep manifests, custom YARA/Semgrep rules and
positive/negative fixtures, Phase 4 fake-worker adapters
(`tests/unit/test_phase4_adapters.py`), external-engine fake-worker adapters,
pipeline extra-tool verification/injection, storage and v1 -> v2 -> v3
migration, deterministic risk policy / weighted score / coverage / allowlist
tests, golden JSON and HTML reports, lockfile and generalized trust methods,
detached signatures, expectations and manifests, artifact provenance, safe
archive extraction, pipeline TOCTOU/snapshot/archive recursion, confidential
skips, cancellation, worker protocol and plugin boundary, reporting and
report-schema-v3 roundtrips, workflow/approval and GUI presentation helpers)
and integration tests (CLI
scan/download/package/repo/report/history/approve/block/allow/gui/tools,
Phase 5 coverage/allow/block/expiry/determinism tests, provenance flags
and manifests, snapshots, archive scans, generalized `tools verify`, GUI scan
service, hidden-window Tk tests for
drop/scan/render/error/action/package/repo/cancel/approval/notice flows,
`python -m vet.gui`, mocked external transports, Windows Authenticode, real
Defender EICAR, known-clean fixture and pending/unavailable scanner paths).
Windows-only tests are skipped on other platforms; the Tk tests use a shared
hidden root and skip if Tk cannot be created in the environment.

Layout:

```text
src/vet/
  __main__.py   `python -m vet` entry point
  cli/          Typer app and commands (scan, download, package, repo, report, history, approve, gui, tools)
  core/         models, config, logging, errors, owner-only permission hardening, risk engine, scan pipeline, shared workflow, approval service
  gui/          Tkinter desktop window, scan service and presentation helpers
  intake/       hashing, file type, local files, download, quarantine, expectations, safe archives, package/repo intake
  scanners/     plugin interface, registry, built-ins (dummy, VirusTotal, MalwareBazaar, OSV, artifact, archive,
                package/repo provenance, typosquat, scorecard), engines/worker/external adapters
                (13 adapters incl. Phase 4 capa/floss/die/semgrep/bandit/gitleaks/osv_scanner/syft/grype),
                semgrep_rules.py (Semgrep rule manifest), YARA manifest verification
  reporting/    terminal, JSON, HTML
  storage/      SQLite repository (schema v3 migration, hash allow/block lists) and plugin cache
  trust/        Authenticode inspection, detached signatures, tools.lock parser, trust verifier
rules/yara/     vendored signature-base rules, project-local vet rules + SHA-256 manifest
rules/semgrep/  project-local Semgrep rules + SHA-256 manifest
scripts/setup.ps1  one-command Windows setup (venv, hash-pinned requirements.lock install, editable vet install, optional PATH, smoke + GUI checks)
vet.cmd            repo-root launcher for .venv\Scripts\vet.exe
vet-gui.cmd        repo-root desktop GUI launcher (forwards dropped-file/CLI args)
config/default.yaml
tools.lock
requirements.lock  hash-pinned runtime/dev/GUI/build-backend dependencies (CPython 3.12/Windows)
docs/           trusted computing base, architecture design, re-pin runbook, tool verification records and the Chinese guide
tests/          unit/, integration/, fixtures/
quarantine/     default quarantine root (contents gitignored)
```

## Safety notes and limitations

- **PASS is not proof of safety.** It means the checks that ran found no known
  problems. New malware can be unsigned, unknown to VirusTotal and undetected.
- **Never trust popularity.** Tools are trusted only through the evidence
  recorded in `tools.lock`.
- **The file is never run.** Keep it that way: scan first, approve only after
  checking the official source and hash, and run unvetted software in a VM or
  as a non-admin user.
- **Signed is not safe.** A valid signature shows who signed a file and that it
  was not modified afterwards; it does not show the software is harmless.
- **Supplied expectations are not proof.** A release page URL, checksum,
  publisher or signing identity comes from you (or your manifest). `vet` shows
  a release page as evidence only and never fetches or infers "official" from
  a domain name. A matching expectation completes a check; it does not raise
  the guarantee of a PASS.
- **Archives are untrusted input.** ZIP/tar members are unpacked only by the
  guarded extractor into read-only quarantine storage and scanned without
  being executed. Encrypted, unsupported or corrupt archives remain INCOMPLETE
  (REVIEW), and nested archives stop at the configured depth limit.
- **External lookups share metadata, not file bytes by default.** VirusTotal
  and MalwareBazaar receive only SHA-256 hashes by default; OSV receives
  package names and versions parsed from lockfiles; GitHub metadata calls send
  the repository URL/public metadata; Scorecard sends the repository/commit
  identity; package and repository downloads fetch from PyPI/npm/GitHub over
  HTTPS. If you explicitly opt in with `--upload-to-virustotal` or the GUI
  **Upload missing files to VirusTotal** checkbox, a confirmed VirusTotal
  no-record file is uploaded: its bytes leave the machine and the file joins
  VirusTotal's dataset. Confidential scans never perform external lookups and
  never upload, even if the upload opt-in is set. Use `--confidential`, the
  manifest `confidential: true`, the config `privacy.default_confidential`, or
  the GUI Confidential checkbox to skip every external lookup (recorded as
  INCOMPLETE, never PASS). External lookup failures or missing keys are
  INCOMPLETE, never clean. Cached provider answers can be stale within their
  TTL; use `--refresh-lookups` / **Refresh cached lookups** to fetch fresh
  external results when a cached no-record answer may be outdated. `guarddog`
  is not yet pinned and fails closed as pending.
- **Process isolation is not an OS sandbox.** Built-in plugins are reviewed
  first-party Python and run in-process; third-party in-process plugin loading
  is disabled. External scanner adapters run in a worker child process with an
  allowlisted environment, temporary working directory, timeout, output cap
  and process-tree termination, but as the **same non-admin user**; an
  AppContainer/restricted-token/low-privilege-account sandbox is not
  implemented. Detached-signature verifier binaries (`gpg`, `minisign`,
  `cosign`) are resolved from `PATH` and are not yet pinned in `tools.lock` or
  routed through the worker.
- **ClamAV and YARA pins are weak and pending.** Their Windows binaries are
  unsigned, so `tools.lock` records explicit `sha256-pin` entries without
  fabricated approval. They cannot contribute to PASS until a human approves
  them. YARA's rules are a snapshot (six signature-base files plus four
  project-local rules) with a manifest and age limit; missing, changed or
  stale rules are INCOMPLETE. Matching no YARA rule is not proof of safety.
- **Phase 4 tools are unpinned and their findings are heuristic evidence.**
  None of capa, FLOSS, DIE, Semgrep, Bandit, gitleaks, osv-scanner, Syft or
  Grype is installed or pinned in `tools.lock`; requesting those opt-in
  plugins fails closed as pending. capa capability severities are capped at
  MEDIUM; FLOSS string, DIE packer/format and gitleaks secret findings are
  weak evidence (gitleaks secrets are redacted and never stored), not automatic
  malware verdicts. Semgrep and YARA manifests pin rule hashes; missing,
  changed or stale rules are INCOMPLETE. Source scanners run only on safely
  extracted package/repository source trees and never execute build scripts,
  package managers or tests. Syft SBOM output is evidence only, and Grype
  requires both its own pin and the extra Syft pin.
- **Local state is not tamper-evident.** Dedicated state/quarantine directories
  and database files are hardened to owner-only ACLs/POSIX modes at
  initialization, and `requirements.lock` hash-pins installed dependencies, but
  the lock does not attest the CPython build or wheels. A local user with your
  rights can still edit `.vet/vet.db`, `tools.lock`, `.venv` or replace
  verifier executables on `PATH`. See
  [`docs/trusted-computing-base.md`](docs/trusted-computing-base.md) for the
  full list of assumptions and gaps.
- **Downloads do not block private or loopback hosts.** `vet download` accepts
  any syntactically valid HTTPS URL, including `localhost`, loopback, LAN or
  cloud-metadata addresses. It performs no server-side request forgery
  protection because the URL is supplied by the user running the command on
  their own machine; only point `vet download` at URLs you intend to fetch.
- **Logs strip URL secrets but not all metadata.** Query strings, fragments and
  embedded credentials are removed from download log lines, but the URL path
  and host are still logged (as is the quarantine location).

### If something slips through

1. Stop using the file and disconnect the machine from untrusted networks if
   you already executed it; do not run it again.
2. Preserve evidence: the quarantined file is at
   `quarantine/files/<sha256>` with its provenance sidecar; export the report
   with `vet report <scan-id> --format json --output incident.json` and keep
   `vet history --json`.
3. Re-check the hash on VirusTotal and review the verdict reasons; an
   INCOMPLETE finding or a missing record is not a clean result.
4. If the file was executed, treat credentials and sessions on that machine as
   exposed, rotate them from a different device, and run a full Microsoft
   Defender scan (real-time protection stays on). A PASS from `vet` never
   justified skipping that step.

## Further reading

- [`docs/architecture_design.md`](docs/architecture_design.md) (architecture and implementation companion to the Chinese guide and requirement plan)
- [`docs/trusted-computing-base.md`](docs/trusted-computing-base.md)
- [`docs/tool-repin-runbook.md`](docs/tool-repin-runbook.md)
- [`docs/tool-verification/microsoft-defender.md`](docs/tool-verification/microsoft-defender.md)
- [`docs/tool-verification/clamav.md`](docs/tool-verification/clamav.md) (pinned, pending human approval)
- [`docs/tool-verification/yara.md`](docs/tool-verification/yara.md) (pinned, pending human approval)
- [`docs/系统设计与使用指南.md`](docs/%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E4%B8%8E%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97.md) (detailed design and usage guide in Chinese; synchronized with the 2026-12-29 baseline — see `docs/architecture_design.md` §1.3 / §13.2)
- [`vet_build_plan_and_checklist_new.md`](vet_build_plan_and_checklist_new.md) (revised plan)
- [`vet build plan and checklist.md`](vet%20build%20plan%20and%20checklist.md)
