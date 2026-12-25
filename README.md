# vet

Layered verification of software downloaded from the internet: provenance,
reputation, scanning, tool trust and an explained verdict.

> **A PASS means `vet` found no known problems. It never means the software is
> safe.** Approval is a separate human decision tied to the exact SHA-256 of a
> file. `vet` never executes, installs or uploads the files it inspects.

`vet` is Windows-first (Windows 10/11) with a cross-platform core. It runs as a
normal user, never requests administrator rights, and leaves Microsoft
Defender's real-time protection enabled.

## Project status

Phases 0-2 of the revised plan are implemented.

**Working now**

- Typer CLI: `scan`, `download`, `report`, `history`, `approve`, `gui`,
  `tools list`, `tools verify`
- Desktop GUI (Tkinter): drag a downloaded file onto the window (or use
  Browse) to run the same read-only scan, store the report and show an
  explained verdict; `vet-gui.cmd` launches it without the command line
- Immutable data model (`Artifact`, `Finding`, `Report`, `PluginRun`,
  `Approval`, expectations and signature records), SQLite storage schema v2
  (idempotent migration from v1) for scans, findings, approvals, reputation
  cache, tool verification history and key/value state
- HTTPS-only download with manual redirect recording, size limits, streaming
  hashes and a read-only, hash-addressed quarantine with provenance sidecars
- Local file intake: SHA-256/SHA-1/MD5, magic-byte file type detection and
  extension-mismatch flags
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
- Generalized tool trust: `tools.lock` verification methods `authenticode`,
  `gpg`, `minisign`, `cosign` and explicit weak `sha256-pin`; `vet tools
  list` / `vet tools verify`, fail-closed gating of any plugin that declares a
  required tool, and a re-pin runbook
- Microsoft Defender (`MpCmdRun.exe`) hand-verified and pinned in `tools.lock`
- VirusTotal hash-only reputation lookup with local caching, rate limiting and
  fail-closed handling of every error path
- Risk engine with PASS / REVIEW / REJECT, separate `complete` state and
  human-readable reasons
- Terminal, JSON (report schema v2) and self-contained escaped HTML reports,
  including supplied expectations, signature summary and flattened archive
  member results
- Approvals tied to an exact SHA-256

**Not built yet** (later phases of the plan)

- Defender, ClamAV, YARA, MalwareBazaar, OSV and other scanner plugins
- `vet package` / `vet repo` commands
- Weighted scoring, hash allowlist/blocklist, downloads-folder monitor and
  dynamic analysis
- OS-level sandboxing for external scanners: the worker is process-isolated
  as the same user, and detached-signature verifier binaries
  (`gpg`/`minisign`/`cosign`) are not yet pinned in `tools.lock` or routed
  through the worker
- GUI presentation of the new provenance, signature and archive child sections

See [`vet_build_plan_and_checklist_new.md`](vet_build_plan_and_checklist_new.md)
for the full revised roadmap.

## Requirements

- Windows 10/11 (primary); the core is cross-platform, but tool verification
  needs Windows PowerShell and Authenticode, so pinned tools fail closed on
  other platforms
- Python 3.11 or newer (developed and tested with CPython 3.12.10)
- For the desktop GUI: Tkinter (Tcl/Tk 8.6; included in the standard
  python.org Windows installer) and optionally `tkinterdnd2` for native
  Explorer drag-and-drop. Without `tkinterdnd2` (or if the bundled tkdnd
  extension cannot load) the window still opens and falls back to click/Browse
- No administrator rights required

## Install

From the repository root, run the setup script once. It finds Python 3.11+,
creates `.venv` (if needed), installs `vet` in editable mode with the dev tools
and the desktop GUI extra (`.[dev,gui]`), and runs offline self-checks (a dummy
CLI scan plus a GUI import check):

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
.\.venv\Scripts\python.exe -m pip install -e ".[dev,gui]"
```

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

`vet` includes a Tkinter desktop window for scanning a downloaded file without
using the command line. The GUI never decides verdicts or writes the database
itself: the worker calls the same `build_local_artifact` + `ScanEngine` pipeline
as `vet scan`, so a GUI scan gets the same findings, risk rules and fail-closed
behaviour. It does not execute files, and VirusTotal lookups (when enabled) send
only the SHA-256 hash, never the file.

1. Launch it by double-clicking `vet-gui.cmd` in the repository root (or run
   `.\vet-gui.cmd`). Alternatively run `vet gui`, `vet-gui`, or
   `python -m vet.gui`; pass a file path to scan it as soon as the window opens.
2. Drop the downloaded file onto the drop zone, or click the drop zone / the
   **Browse** button to pick a file. Only local files are accepted; one file is
   scanned at a time (if several items are dropped, the first existing file is
   used, otherwise the first item, and a notice reports what was ignored).
   While a scan is running, new drops and Browse are refused until it finishes.
3. Read the result. The window shows:
   - a verdict badge and plain-language summary: `PASS`, `REVIEW`,
     `REVIEW (incomplete)`, or `REJECT`. An incomplete scan is always labelled
     **REVIEW (incomplete)** and never PASS;
   - **Why this verdict** with the risk engine's reasons;
   - action buttons directly below the reasons: **Open HTML report**, **Copy
     SHA-256**, **Choose another file…**;
   - **File details** (name, detected file type and any extension mismatch,
     size, SHA-256, path, approval summary) and **Checks (N)** with every
     finding's severity, COMPLETE/INCOMPLETE status and evidence.
4. **Open HTML report** writes a self-contained report to
   `<db folder>/reports/<scan_id>.html` (for the repo config:
   `.vet\reports\<scan_id>.html`) and opens it in the default browser. Reports
   are stored in SQLite as usual, so `vet history` and `vet report <scan-id>`
   can show the same scan later.

Notes and limits:

- Without `VET_VIRUSTOTAL_API_KEY` (or `virustotal.api_key`), the default
  VirusTotal check is INCOMPLETE, so a dropped file normally produces
  `REVIEW (incomplete)`. That is the intended fail-closed result, not an error;
  configure a key (and restart the GUI after changing environment variables) to
  get a complete lookup.
- The GUI shows the latest approval recorded for the exact SHA-256, but it
  cannot create or change approvals. Use
  `vet approve <sha256> --note "..."` on the command line first, then scan
  again.
- Configuration is reloaded on every scan, so edits to the config file take
  effect on the next file dropped. Edits to environment variables are
  process-wide and need a GUI restart. For a non-default config, run
  `vet --config PATH gui`, `python -m vet.gui --config PATH`, or
  `vet-gui.exe --config PATH` (the `.cmd` launcher accepts the same options).
- If `tkinterdnd2` is missing or its tkdnd library cannot load, the window
  still opens and says drag-and-drop is unavailable; use the click/Browse
  fallback. If Tkinter itself is missing, startup fails with a clear message
  (or a Windows message box when launched with `pythonw` / `vet-gui.exe`).
- The GUI is a launcher/presenter, not a new verdict path: it never
  auto-approves, never installs or runs the file, and never uploads file bytes.

## Quick start

The examples below assume `vet` resolves on your `PATH`; from the repository
root you can use `.\vet` instead without changing `PATH`. For a mouse-only
workflow, double-click `vet-gui.cmd` and drop a file onto the window.

```powershell
# Desktop GUI (or just double-click vet-gui.cmd, then drop a file on it)
.\vet-gui.cmd
vet gui .\Downloads\tool-setup.exe

# Self-check that needs no network or API key: PASS, exit code 0
vet scan .\tests\fixtures\hello.txt --plugin dummy

# Default scan (VirusTotal). Without an API key the lookup is INCOMPLETE -> REVIEW
vet scan .\Downloads\tool-setup.exe

# With a VirusTotal API key (hash-only lookup, the file is never uploaded)
$env:VET_VIRUSTOTAL_API_KEY = "<your key>"
vet scan .\Downloads\tool-setup.exe --format html --output .\report.html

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

# Verify the scanners vet depends on
vet tools list
vet tools verify
```

## Commands

### `vet scan <file> [provenance options] [--plugin NAME] [--scan-archives] [--snapshot] [--format terminal|json|html] [--output FILE]`

Inspects a local file **read-only**: the file is hashed and classified in place,
never executed or installed. Runs the default-enabled plugins (currently
`virustotal`) unless `--plugin` is given. `--plugin` is repeatable and accepts
comma-separated names; `dummy` is the opt-in self-check. Reports are always
stored in SQLite.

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
  compression limits live under `archive` in the config.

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
approves it and never prints a verdict to the console.

### `vet download <url> [--plugin NAME] [--max-size-mb N] [--no-scan] [provenance options] [--scan-archives] [--format ...] [--output FILE]`

Downloads an HTTPS URL into quarantine, hashing while streaming, then scans the
quarantined artifact with the same pipeline as `vet scan`. `--no-scan` only
downloads and prints a provenance summary (exit 0 on success); combining it
with `--format` or `--output` is rejected before any request is made.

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

The risk engine applies fixed hard rules; there is no configurable numeric
score that could be tuned to let something through.

| Condition | Verdict | `complete` |
| --- | --- | --- |
| Any CRITICAL or HIGH finding | `REJECT` | true (unless an INCOMPLETE finding is also present) |
| Any LOW or MEDIUM finding | `REVIEW` | true |
| Any INCOMPLETE finding (no key, no record, rate limit, network error, scanner untrusted/unavailable, plugin failure, plugin returned nothing) | `REVIEW` | false |
| No findings at all | `REVIEW` | false |
| Only INFO findings and every check completed | `PASS` | true |

`complete = false` means at least one required check did not produce a reliable
result. An incomplete scan is always at least `REVIEW`, never `PASS`, and the
terminal report labels it `REVIEW (incomplete)`.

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
   plugins (`dummy`, `virustotal`, `artifact`, `archive`) are part of the TCB
   and run in-process. External adapters (`execution="external"`) must
   declare their pinned tool; the pipeline verifies it against `tools.lock`
   first, then runs the adapter through the worker subprocess with an
   allowlisted environment, temporary working directory, timeout, output cap
   and process-tree termination. Third-party in-process plugin loading is
   disabled.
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
the tool name in `tools.lock`; the core will not start the worker until that
tool verifies as trusted. Arbitrary third-party plugin modules are not loaded
in-process (there is no registration path for them).

## VirusTotal hash-only lookup

- Endpoint: `GET https://www.virustotal.com/api/v3/files/{sha256}` with the
  `x-apikey` header. Only the SHA-256 hash is sent. File bytes are **never**
  uploaded and there is no upload code path.
- Configure the key with `VET_VIRUSTOTAL_API_KEY` (preferred) or
  `virustotal.api_key`. The key is redacted from logs/config dumps and never
  stored in findings or the cache.
- Free public API limits are 4 requests/minute and 500/day. `vet` spaces
  requests by `virustotal.min_interval_seconds` (default 15s), caches found
  reports for `cache_ttl_seconds` (default 24h) and "no record" for
  `not_found_cache_ttl_seconds` (default 1h) in SQLite.
- Privacy: hashes sent to VirusTotal may enter its dataset. Disable the lookup
  with `virustotal.enabled: false` / `VET_VIRUSTOTAL_ENABLED=false`, or choose
  plugins explicitly (for example `--plugin dummy`) to skip external lookups
  for confidential files.
- Responses are validated strictly: a 200 must be a `file` report whose `id`
  matches the requested SHA-256 and whose `last_analysis_stats` counters are
  all plain integers. Anything else is INCOMPLETE and is never cached. A
  `Retry-After` header on HTTP 429 is honored for subsequent requests, and a
  backwards system clock cannot bypass the local minimum interval.

| VirusTotal result | Severity | Status | Effect |
| --- | --- | --- | --- |
| `malicious >= 3` | CRITICAL | complete | REJECT |
| `malicious` 1-2 | MEDIUM | complete | REVIEW (weak signal, possible false positives) |
| no malicious, `suspicious >= 1` | LOW | complete | REVIEW |
| no detections | INFO | complete | neutral |
| no record (HTTP 404) | LOW | incomplete | REVIEW, incomplete |
| missing key / disabled / local throttle / 401 / 403 / 429 / 5xx / network error / malformed response | LOW | incomplete | REVIEW, incomplete |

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

The first pinned scanner is Microsoft Defender's `MpCmdRun.exe`. The hand
verification record, environment, commands and Defender-specific steps are in
[`docs/tool-verification/microsoft-defender.md`](docs/tool-verification/microsoft-defender.md);
the general re-pin procedure is in
[`docs/tool-repin-runbook.md`](docs/tool-repin-runbook.md).

### Plugin and worker boundary

- **Built-in plugins** (`dummy`, `virustotal`, `artifact`, `archive`) are
  first-party TCB code with `metadata.execution="builtin"` and run in-process.
- **External scanner adapters** subclass `ExternalScannerPlugin` with
  `metadata.execution="external"`. Their `run` method is never called; the
  pipeline checks any `requires_tool` pin, then sends a JSON request
  (`protocol`, `adapter`, `artifact`, `tool`, `options`, `timeout_seconds`)
  to `python -m vet.scanners.worker` in a child process.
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

Relative paths in a config file are resolved against the directory containing
that file, so the repository's `config/default.yaml` works from any working
directory. Relative paths from environment variables resolve against the
current directory.

[`config/default.yaml`](config/default.yaml) documents every option:

| Section | Options |
| --- | --- |
| `storage` | `db_path` - SQLite database |
| `quarantine` | `path` - quarantine root |
| `logging` | `level` (`DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL`), `file` (empty/`null` disables) |
| `download` | `max_size_mb`, `max_redirects`, `timeout_seconds`, `user_agent` |
| `archive` | `max_depth`, `max_entries`, `max_entry_size_mb`, `max_total_size_mb`, `max_compression_ratio` |
| `virustotal` | `enabled`, `api_key`, `base_url`, `timeout_seconds`, `cache_ttl_seconds`, `not_found_cache_ttl_seconds`, `min_interval_seconds` |
| `tools` | `lockfile`, `powershell`, `inspect_timeout_seconds` |

Environment overrides (later wins over the file):

| Variable | Effect |
| --- | --- |
| `VET_CONFIG` | Config file path |
| `VET_VIRUSTOTAL_API_KEY` | VirusTotal API key (preferred over the file) |
| `VET_VIRUSTOTAL_ENABLED` | `true`/`false` to enable or disable the lookup |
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

The root is restricted to the current user: on Windows, inherited ACLs are
removed with `icacls` and only the current user is granted full control
(children inherit that single entry); on POSIX directories are `0700` and
files `0444`. The sidecar records SHA-256, SHA-1, MD5, size, original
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
  signature summary, flattened archive members with depth, redirect chain,
  checks run with plugin/tool versions, extended worker fields (sandbox mode,
  exit code, worker version, TIMED OUT), approval status and the PASS
  disclaimer.
- **JSON** - the complete report (`report_schema_version: 2`, including
  `expectation`, `signature`, nested `children` and extended plugin-run
  fields) plus the latest `approval`, suitable for scripting. Reports written
  before schema v2 load with empty/default values for the new fields.
- **HTML** - one self-contained file with inline CSS, no scripts or external
  resources, every dynamic value HTML-escaped; includes escaped expectation,
  signature and archive-member sections. The GUI's **Open HTML report** button
  writes the same document to `<db folder>/reports/<scan_id>.html` and opens
  it with the default browser.

Reports include scan ID, timestamps, vet version, plugin versions, tool name
and verified version where applicable, signature-database version where
reported, worker version/sandbox mode/exit code/timeout for external runs, and
the reason for the verdict. Archive children are embedded in the parent report
rather than stored as separate top-level scans. A valid signature or matching
expectation appears as evidence only; it does not change the PASS disclaimer
that no known problems were found.

## Development

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\ruff.exe check .
```

The current baseline is **749 passed** (Windows 11, CPython 3.12.10). The suite
covers unit tests (models, risk rules, hashing, file type, config, quarantine,
download, VirusTotal, storage and v1 -> v2 migration, lockfile and generalized
trust methods, detached signatures, expectations and manifests, artifact
provenance, safe archive extraction, pipeline TOCTOU/snapshot/archive
recursion, worker protocol and plugin boundary, reporting and
report-schema-v2 roundtrips, GUI presentation helpers) and integration tests
(CLI scan/download/report/history/approve/gui/tools, provenance flags and
manifests, snapshots, archive scans, generalized `tools verify`, GUI scan
service, hidden-window Tk tests for the drop/scan/render/error/action flows,
`python -m vet.gui`, mocked VirusTotal transport, Windows Authenticode and
live Defender pin verification). Windows-only tests are skipped on other
platforms; the Tk tests use a shared hidden root and skip if Tk cannot be
created in the environment.

Layout:

```text
src/vet/
  __main__.py   `python -m vet` entry point
  cli/          Typer app and commands (including `vet gui`)
  core/         models, config, logging, errors, risk engine, scan pipeline
  gui/          Tkinter desktop window, scan service and presentation helpers
  intake/       hashing, file type, local files, download, quarantine, expectations, safe archives
  scanners/     plugin interface, registry, dummy, VirusTotal, artifact provenance, archive, worker
  reporting/    terminal, JSON, HTML
  storage/      SQLite repository (schema v2 migration) and plugin cache
  trust/        Authenticode inspection, detached signatures, tools.lock parser, trust verifier
scripts/setup.ps1  one-command Windows setup (venv, .[dev,gui] install, optional PATH, smoke + GUI checks)
vet.cmd            repo-root launcher for .venv\Scripts\vet.exe
vet-gui.cmd        repo-root desktop GUI launcher (forwards dropped-file/CLI args)
config/default.yaml
tools.lock
docs/           trusted computing base, re-pin runbook, tool verification records and the Chinese guide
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
- **Process isolation is not an OS sandbox.** Built-in plugins are reviewed
  first-party Python and run in-process; third-party in-process plugin loading
  is disabled. External scanner adapters run in a worker child process with an
  allowlisted environment, temporary working directory, timeout, output cap
  and process-tree termination, but as the **same non-admin user**; an
  AppContainer/restricted-token/low-privilege-account sandbox is not
  implemented. Detached-signature verifier binaries (`gpg`, `minisign`,
  `cosign`) are resolved from `PATH` and are not yet pinned in `tools.lock` or
  routed through the worker.
- **Local state is not tamper-evident.** A local user with your rights can edit
  `.vet/vet.db`, `tools.lock`, `.venv` or replace verifier executables on
  `PATH`. See [`docs/trusted-computing-base.md`](docs/trusted-computing-base.md)
  for the full list of assumptions and gaps.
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
- [`docs/系统设计与使用指南.md`](docs/%E7%B3%BB%E7%BB%9F%E8%AE%BE%E8%AE%A1%E4%B8%8E%E4%BD%BF%E7%94%A8%E6%8C%87%E5%8D%97.md) (detailed design and usage guide in Chinese)
- [`vet_build_plan_and_checklist_new.md`](vet_build_plan_and_checklist_new.md) (revised plan)
- [`vet build plan and checklist.md`](vet%20build%20plan%20and%20checklist.md)
