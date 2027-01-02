# vet: build plan and checklist

Plan as of Dec 19, 2026

`vet` is a Windows-first, cross-platform Python CLI that verifies downloaded software in layers by orchestrating existing open-source scanners. It must verify its own scanners first, because a compromised scanner reports compromised software as clean. A “pass” means no known problems were found, never that the software is safe.

## Overview

**Scope** (the recommended defaults; change them if they are wrong)

- Platform: Windows 10/11 first; the core stays cross-platform
- Interface: Python CLI first, GUI later
- Targets: executables and installers (EXE, MSI, DLL, ZIP) and developer tools (JAR, Python, npm, GitHub projects)
- Stack: Python 3.11+, Typer, SQLite, YAML config, pytest, Ruff
- Pace: about 5-8 hours a week

**The pipeline**

1. Tool trust: verify the scanners before they may scan anything
2. Intake and provenance: quarantine, hashes, file type, signatures, download source
3. Reputation and scanning: Defender, ClamAV, YARA, VirusTotal, MalwareBazaar, OSV
4. Advanced static analysis: capa, FLOSS, Semgrep and others
5. Risk engine: normalized findings, scoring, hard rules, PASS / REVIEW / REJECT
6. Optional dynamic analysis in a disposable VM

**What you write yourself** (everything else is an existing tool)

- File intelligence: file type, hashes, metadata, suspicious extensions, signature details
- Reputation aggregation across several services, so no single vendor is relied on
- Plugin framework: every scanner implements one interface
- Risk engine: normalizes results, assigns severity, explains the verdict
- Reporting and history: hashes, scanner and signature-database versions, dates, findings, approvals; JSON and HTML reports
- Custom rules for suspicious PowerShell, unexpected network connections, persistence mechanisms and installer behaviour
- Trust Management Engine, which verifies the scanners themselves (Phase 1)

**How to use this doc:** tick a box when its task is done; the “Done when” line under each phase is the exit test for moving on. The first usable version is complete at the end of Phase 5.

## Design decisions

**Trust principle.** Never trust a tool because it is popular, open source, widely used or recommended by an AI. Trust it only as far as independently verifiable evidence supports, and keep that trust explicit, auditable and revocable.

**Verdict rules.** Hard rules apply in addition to the numeric score. A clean scan and an incomplete scan are different states.

| Condition | Verdict |
| --- | --- |
| Confirmed malware detection | REJECT |
| Invalid signature where a trusted signature is mandatory | REJECT |
| Unknown publisher | REVIEW |
| No reputation result (for example, no VirusTotal record) | REVIEW, marked incomplete |
| One weak heuristic detection | REVIEW |
| A scanner is unavailable, unverified or pending | REVIEW, never PASS |
| No findings and every required check completed | PASS (eligible for human approval) |

**Security rules**

- Quarantine first: never execute a file during inspection
- Least privilege: run `vet` without administrator rights wherever possible
- Fail closed: a missing scanner result never silently becomes PASS
- Scanning and installing are separate operations; `vet` never installs anything automatically
- Approval is tied to the exact SHA-256, never to a filename
- Keep Microsoft Defender’s real-time protection on; `vet` requests on-demand scans and never disables it
- Record scanner versions, signature-database versions and timestamps for every scan
- Test with EICAR and harmless behaviour scripts, never live malware on your own machine

**Target commands**

```text
vet scan "C:\Downloads\tool-setup.exe"
vet package pypi requests
vet repo https://github.com/example/project
vet history
vet report <scan-id> --format html
vet approve <sha256> --note "Verified official release"
```

## Phase 0: Foundations (week 1)

- [x] Create the Git repo, `pyproject.toml`, `ruff` and `pytest`
- [x] Lay out the project: `src/vet/` with `cli/`, `core/`, `intake/`, `scanners/`, `reporting/` and `storage/`, plus `config/default.yaml`, `tests/` (unit, integration, fixtures) and `quarantine/`
- [x] Build the Typer CLI skeleton with `scan`, `history`, `report` and `approve`
- [x] Define the data model: `Artifact` (path, URL, hashes, type), `Finding` (check, severity, evidence, complete or incomplete status), `Report`
- [x] Define the plugin interface `run(artifact) -> list[Finding]`; plugins can never write to the verdict database
- [x] Set up SQLite storage for scans, findings, approvals and tool versions
- [x] Add logging and the YAML config (API keys, thresholds, which external lookups are enabled)
- [x] Create the quarantine directory with strict permissions
- [x] Add a dummy check that produces a report containing a version and timestamp

**Done when:** `vet --help` works and the dummy check produces a report stored in SQLite.

## Phase 1: Trust management for tools (weeks 2-3)

Every external scanner is verified before it may influence a verdict, and updating a scanner triggers re-verification.

- [x] Create two registries: trusted components (verified) and pending components (cannot contribute to a PASS)
- [x] Write `tools.lock`: tool, pinned version, SHA-256, verification evidence, approval date
- [x] Define the per-tool checklist: official organization and repo, maintainers, active maintenance, security policy, known vulnerabilities, permissions required, unexpected network connections
- [x] Verify release authenticity: official release channel, SHA-256 checksum, and signature (GPG, Cosign or Authenticode) against the expected publisher
- [x] Check development security with OpenSSF Scorecard and the tool’s vulnerability history
- [x] Run each scanner without administrator rights, with restricted filesystem and network access where possible
- [x] Document the trusted computing base: OS security mechanisms, cryptographic verification, root certificates, `vet`’s core logic, and a few independently verified tools
- [ ] Block plugins from modifying the verdict database or running with unrestricted privileges
- [x] Add `vet tools list` and `vet tools verify`
- [x] Re-evaluate on update: a new scanner version enters the pending registry until verified

**Done when:** an unpinned or hash-mismatched scanner is excluded from PASS decisions, with a test for each case.

## Phase 2: Intake, provenance and identification (weeks 4-5)

Two files with identical scan results can have different provenance: an installer from the vendor’s site and one from an unknown download site are not treated the same.

- [x] Download over HTTPS only, with size limits, into quarantine
- [ ] Record the original URL, redirect chain, final domain, official release page (if known), expected publisher, and expected checksum and signature
- [x] Compute SHA-256 (plus SHA-1 and MD5 for lookups)
- [ ] Verify supplied checksums and GPG, minisign or `cosign` signatures against the expected signing identity
- [ ] Check Windows Authenticode with `Get-AuthenticodeSignature`: signature valid, certificate trusted, publisher matches the official vendor, file unmodified since signing
- [x] Identify file type by magic bytes, flag extension mismatches and collect metadata
- [ ] Unpack ZIP and other archives safely (zip-bomb and path-traversal guards)
- [x] Write unit tests for tampered, mismatched, unsigned and malformed files

**Done when:** tampered, mismatched or wrongly signed files are flagged, with a test for each case.

## Phase 3: Scanning and reputation (weeks 6-7)

- [ ] Run Microsoft Defender on-demand scans through PowerShell and collect the results (real-time protection stays on)
- [ ] Add the ClamAV wrapper
- [ ] Add the YARA wrapper with the `signature-base` rules and rule management
- [x] Add VirusTotal hash-only lookups, never uploading the file by default; make every external lookup configurable, since queried indicators can enter VirusTotal’s dataset, and skip lookups for confidential files. **Later amendment (opt-in upload):** an explicit per-scan opt-in (`--upload-to-virustotal` / GUI **Upload missing files to VirusTotal** checkbox, default off) may upload a non-confidential missing file after a confirmed 404; confidential scans never upload (see `vet_build_plan_and_checklist_new.md` and `docs/architecture_design.md` §6.6)
- [ ] Add MalwareBazaar hash lookups
- [ ] Add OSV-Scanner and OSV.dev for dependencies
- [ ] Add repo and package provenance: OpenSSF Scorecard, repo age and maintainers, `guarddog` for npm and PyPI, typosquat detection
- [ ] Add the `vet package` and `vet repo` commands
- [x] Add a local result cache that respects API rate limits
- [x] Mark every result complete or incomplete

**Done when:** EICAR is caught by at least two engines, a well-known clean tool scores clean, and an unavailable scanner produces REVIEW.

## Phase 4: Advanced static analysis (weeks 8-9)

- [ ] Add `capa` to list binary capabilities (networking, persistence, keylogging)
- [ ] Add `FLOSS` for suspicious strings and Detect It Easy for file formats and packers
- [ ] Add source scanning: Semgrep, Bandit (Python) and gitleaks
- [ ] Add dependency scanning with `osv-scanner` (or Trivy)
- [ ] Generate an SBOM with Syft and scan it with Grype
- [ ] Write custom YARA and Semgrep rules for suspicious PowerShell, `curl | sh` in install scripts, persistence mechanisms and installer behaviour
- [ ] Add test fixtures for each wrapper

**Done when:** every wrapper has fixtures and its findings map to the common severity scale.

## Phase 5: Risk engine and reports (week 10)

- [x] Normalize all findings to a common severity scale
- [x] Implement the weighted score plus the hard rules from Design decisions
- [x] Report clean scans and incomplete scans as different states
- [x] Add the hash allowlist and blocklist, keyed by SHA-256
- [x] Add `vet approve <sha256> --note` that records your decision with a timestamp
- [x] Add `vet history`
- [x] Produce terminal, JSON and HTML reports with scanner versions, signature-database versions, timestamps and an explanation of the verdict

**Done when:** the same file always gives the same verdict and the report explains why. Implemented on 2027-01-01 with `policy_version`, score breakdown, coverage guard, scoped allow/block lists, report schema v3, deterministic-verdict tests and golden JSON/HTML reports; external tool pins/approvals from earlier phases remain the remaining gate for the first usable version.

## Phase 6: Dynamic analysis (weeks 11-13)

- [ ] Evaluate CAPEv2 first; it may replace most of this phase
- [ ] Build a disposable Windows VM with snapshot and revert, holding no personal credentials or important files
- [ ] Monitor processes, filesystem, registry and network (Sysmon, Procmon, Wireshark)
- [ ] Add a “fake internet” mode with mitmproxy to see which hosts the tool contacts
- [ ] Convert observations into `Finding`s (persistence attempts, unknown hosts, writes outside its folder)
- [ ] Test with a harmless script that writes files and makes network calls

**Done when:** the test script’s behaviour is observed and reported correctly.

## Phase 7: Automation and hardening (week 14)

- [ ] Add a Downloads-folder monitor that scans new files automatically (it never executes or installs them)
- [ ] Schedule scanner and signature-database updates
- [ ] Re-scan approved software on a schedule and whenever a scanner version changes
- [ ] Write a README with an incident-response note for when something slips through
- [ ] Test against known-safe tools and known-bad samples (MalwareBazaar samples handled only inside the VM)
- [ ] Optional: a Windows GUI

**Done when:** a new download is scanned automatically and re-scanning runs on a schedule.

## Risks and safe-handling rules

| Risk | Mitigation |
| --- | --- |
| False sense of security | Treat PASS as “no known problems found”; keep a human approval step |
| A compromised scanner reports malware as clean | Phase 1: verify, pin and re-verify every scanner; pending tools cannot contribute to a PASS |
| A valid signature is not proof of harmlessness | Signed software can still be malicious (for example, a compromised build pipeline); combine signature checks with reputation and analysis |
| Privacy of external lookups | Make lookups configurable; do not send hashes of confidential or proprietary files |
| Handling live malware | Keep samples only in quarantine or the VM, never on a machine holding credentials |
| API limits and costs | Cache aggressively; VirusTotal’s free tier is limited |
| Scope creep | Finish phases 0-5 before starting the sandbox |

**Habits that matter as much as the tooling**

- [ ] Run unvetted tools as a non-admin user, ideally in a VM
- [ ] Prefer package managers and official release pages over search-engine download links
- [ ] Pin versions and hashes, and re-vet on updates
- [ ] Keep Microsoft Defender’s real-time protection enabled

## First sprint (this weekend)

- [x] Create the repo, Typer skeleton, SQLite storage and data model
- [x] Implement download, hashing and quarantine, recording the source URL and redirect chain
- [x] Hand-verify the first scanner you will use and pin it in `tools.lock`
- [x] Add one reputation check (VirusTotal hash lookup)
- [x] Produce a basic report

### Sprint 1 notes (2026-12-20)

- Delivered and verified: 294 pytest tests pass, Ruff is clean, `vet tools verify`
  passes 9/9 checks against the installed Defender build, and `vet download`
  records redirect chains into quarantine. See `README.md`,
  `docs/trusted-computing-base.md` and
  `docs/tool-verification/microsoft-defender.md`.
- **Phase 1, Scorecard:** OpenSSF Scorecard does not apply to Microsoft
  Defender (proprietary Windows component with no public repository). Its
  vulnerability history was checked through MSRC instead and recorded in
  `tools.lock`.
- **Phase 1, non-admin scan:** `MpCmdRun.exe -Scan -ScanType 3 -File` was run
  successfully as a non-admin user against a harmless fixture. Filesystem and
  network restriction of scanners is not sandboxed yet.
- **Phase 1, plugin blocking:** plugins receive no database handle, cannot set
  verdicts, and are gated on tool trust, but they still run in-process with the
  user's privileges. OS-level sandboxing remains open.
- **Phase 2, provenance:** original URL, redirect chain, final URL/domain,
  content type and download time are recorded. Official release page, expected
  publisher, expected checksum/signature inputs are not implemented yet.
- **Phase 2, Authenticode:** `Get-AuthenticodeSignature` is implemented and
  tested for pinned tools (`vet tools verify`), not yet for scanned artifacts.
- **Phase 3, Defender plugin:** the binary is pinned and was smoke-tested
  manually, but no Defender scan plugin exists yet; the EICAR/two-engine exit
  check is still open.
- **Phase 3, VirusTotal privacy:** lookups are configurable and can be skipped
  by disabling VirusTotal or selecting plugins explicitly; there is no
  per-file confidential marker.
- **Phase 5, scoring (historical note):** at the 2026-12-20 sprint checkpoint
  only hard verdict rules existed; the deterministic weighted score was later
  implemented in 2027-01-01 (`policy_version=1.0`, report schema v3).
- **Phase 5, reports:** `PluginRun.signature_db_version` is carried through
  storage and reports, but no current plugin emits a signature-database
  version yet (that arrives with the Defender plugin).
- **Post-review hardening:** findings coerce severity/status values and copy
  details (and the pipeline deep-copies plugin findings) so plugins cannot
  mutate stored results; VirusTotal 200 responses require a matching file
  `data.id`, complete integer stats, honor `Retry-After`, and do not cache
  malformed results; quarantine repairs missing sidecars, rolls back the file
  if metadata publication fails, and fails if `icacls` verification fails;
  lockfiles require an ISO-8601 `approved_at`, non-empty `signature_type`,
  non-blank evidence and fail closed on an empty expected signature type;
  storage sets `busy_timeout` and translates read/parse failures to
  `StorageError`; CLI operational errors go to stderr with clean stdout,
  report options and `--no-scan` conflicts are validated before scanning or
  downloading, `~` is expanded in `--output`, and late storage/trust errors
  are reported as operational errors. Download logs and error messages strip
  URL credentials, query strings and fragments, and duplicate downloads keep
  the first provenance. Private/loopback download targets are documented as an
  accepted limitation (no SSRF boundary for a user-supplied URL).
- **Verification after review fixes:** `pytest -q` (294 passed),
  `ruff check .` clean, `vet tools verify` trusted 9/9, dummy scan PASS, and
  operational errors confirmed on stderr with empty stdout.
