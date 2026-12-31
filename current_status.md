# VET Project Status

Last updated: 2026-12-29 (Phase 4 adapter/rule implementation + documentation sync)

## Repository

- Path: `C:\workspace\VET`
- Branch / HEAD: `main` at `4266f7f` (`Fix bug`, matches `origin/main`)
- Working tree: **not clean** — Phase 4 implementation, tests and documentation synchronization
  are present as uncommitted changes plus untracked files; `current_status.md` remains untracked.
  Modified tracked files: `config/default.yaml`, `rules/yara/manifest.yaml`,
  `src/vet/cli/cmd_scan.py`, `src/vet/core/{config,pipeline}.py`,
  `src/vet/gui/presentation.py`, `src/vet/scanners/{base,engines,external,registry}.py`,
  `tests/integration/{test_cli_scan,test_real_engines}.py`,
  `tests/unit/{test_config,test_pipeline_phase2,test_worker,test_yara_rules}.py`,
  `README.md`, `vet_build_plan_and_checklist_new.md`,
  `docs/{architecture_design,trusted-computing-base,系统设计与使用指南}.md`.
  New untracked files: `src/vet/scanners/semgrep_rules.py`, `rules/semgrep/`,
  `rules/yara/vet/`, `tests/fixtures/rules/`,
  `tests/unit/{test_phase4_adapters,test_phase4_rules,test_semgrep_rules}.py`,
  `current_status.md`. Do not discard these; they are the Phase 4 work product.
- Previous milestone commit: `36ab00d` (`finished phase 4`).
- Note: the host session's nominal working directory (`C:\Users\jefferey\Documents\Default Project`) is empty; the actual project is `C:\workspace\VET`.
- Python environment: `.venv` (CPython 3.12.10)
- Test command: `.\.venv\Scripts\python.exe -m pytest -q`
- Lint command: `.\.venv\Scripts\python.exe -m ruff check src tests`

## Completed milestones

- Phases 0–3 are complete, with explicit unresolved blockers documented rather than silently waived.
- Documentation/state-hardening work was committed in `36ab00d` (whose commit
  message says `finished phase 4`, though its actual contents were Phase 0-3
  documentation, `requirements.lock`, setup/install changes and permission
  hardening; the real Phase 4 advanced static analysis implementation is the
  current uncommitted work described below):
  - README, architecture design, trusted-computing-base, tool re-pin runbook, Chinese design/usage guide, and plan status synchronized.
  - Dependency hash locking (`requirements.lock`) and SQLite/state/quarantine permission hardening added.
  - VirusTotal upload remains strictly opt-in per scan (`--upload-to-virustotal` or GUI checkbox); no config option enables it globally.
- Phase 4 ("Advanced static analysis") implementation, offline tests and docs synchronization
  are **implemented in the working tree (uncommitted at `4266f7f`)**:
  - Nine opt-in external plugins/adapters (`capa`, `floss`, `die`, `semgrep`, `bandit`,
    `gitleaks`, `osv_scanner` -> tool `osv-scanner`, `syft`, `grype`), 23 registered
    plugins total, 13 worker adapters, `extra_tools` verification (`grype` -> `syft`),
    guarded package/repo source extraction, SBOM validation and gitleaks redaction.
  - `src/vet/scanners/semgrep_rules.py`, `rules/yara/manifest.yaml` now 10 files
    (6 `signature-base` + 4 project-local `vet/`), `rules/semgrep/manifest.yaml` 4
    project-local rules, positive/negative fixtures under `tests/fixtures/rules/`.
  - Config expanded to 26 YAML sections (27 dataclass fields incl. `source_path`);
    README, architecture design, TCB, Chinese guide and plan checklist synchronized
    to the 2026-12-29 baseline.
  - All nine Phase 4 external tools remain **unpinned/pending** in `tools.lock`; no
    real Phase 4 engine integration tests exist, and every Phase 4 plugin fails
    closed as `REVIEW (incomplete)` before starting a worker.
- Phase 5 has **not** been started. Do not start it without explicit user instruction.
- Phase 6 has **not** been started.

## Current verification baseline

- Full suite: `1470 passed, 6 skipped, 1 warning` (~62s, 2026-12-29)
- Ruff: clean
- `git diff --check`: clean (line-ending warnings only)
- Skipped tests are expected blockers:
  - ClamAV 1.5.5 and YARA 4.6.0 weak `sha256-pin` entries are pending human approval.
  - Real-engine tests and the two-engine EICAR gate require at least two trusted local engines; only Microsoft Defender is currently trusted.
  - POSIX permission-bit tests are skipped on Windows.

## Latest completed work: archive-limit diagnostic clarification (committed in `4266f7f`)

### Investigation result

The GUI rejection of `C:\Users\jefferey\Downloads\clamav-1.5.5.win.x64.zip`
(sha256 `90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8ae03e22a4a4`,
size `225800047`) is a **genuine limit overflow**, not a comparison/unit bug.

Actual ZIP metadata for `clamav-1.5.5.win.x64/clamav_rust.lib`:

- Declared uncompressed size `ZipInfo.file_size`: `305750088` bytes (nine digits), `0x12396048`
- Compressed size: `59980776` bytes
- `305750088 / 1048576 = 291.586... MiB` -> `291.6 MiB`
- Per-entry limit: `64 * 1024 * 1024 = 67108864` bytes (64.0 MiB)
- `305750088 > 67108864` is true; streaming decompression also read `68157440` bytes before hitting the 64 MiB cutoff.
- Archive total declared uncompressed size: `939127778` bytes (~895.6 MiB), also above the `268435456` byte (256 MiB) total limit.
- Previous screenshot/analysis text dropped a zero and misread the value as `30575088` (29.2 MiB). The stored finding and rendered evidence contain `305750088`.

Defaults were intentionally **not** raised and fail-closed extraction checks were not weakened.

### Changes included in commit `4266f7f`

- `src/vet/intake/archive.py`
  - Size-limit diagnostics now format exact byte counts with thousands separators plus MiB for large values (e.g. `305,750,088 bytes (291.6 MiB)`).
  - Limit messages name the controlling config key (e.g. `archive.max_entry_size_mb=64`).
  - Added debug logging of raw comparison operands (`declared_size`, `limit_bytes`, `exceeds`) when size limits are exceeded.
  - Boundaries remain inclusive: exactly at the limit is allowed; one byte over is rejected.
- `tests/unit/test_archive.py`
  - Added exact-boundary tests and regression tests for the ClamAV-sized per-entry and total-limit messages and debug log.
- `tests/unit/test_config.py`
  - Asserts default limits (`64 MiB` per-entry, `256 MiB` total, ratio `100.0`) and verifies limits can be raised via config for trusted large archives.
- `README.md`, `config/default.yaml`, `docs/architecture_design.md`, `docs/trusted-computing-base.md`, `docs/系统设计与使用指南.md`
  - Documented defaults, fail-closed overflow behavior, grouped byte + MiB diagnostics, debug logging, and how/when to raise limits for trusted archives.

Commit `4266f7f` also includes a separate edit to `vet_build_plan_and_checklist_new.md` (a "The system should detect:" 10-item list near the top) that predates/was not made by the archive work. Preserve it.

### Archive behavior reminder

- Default archive limits: `max_depth: 2`, `max_entries: 1000`, `max_entry_size_mb: 64`, `max_total_size_mb: 256`, `max_compression_ratio: 100.0`.
- Structural dangers and limit violations map to `HIGH COMPLETE` "Unsafe archive rejected" (REJECT) and remove the partial extraction tree.
- Unsupported/encrypted/corrupt archives and depth-limit skips map to `LOW INCOMPLETE` (REVIEW), never PASS.
- To intentionally scan a trusted ClamAV archive, raise `archive.max_entry_size_mb` to at least `292` and `archive.max_total_size_mb` to at least `896` in config, accepting the increased disk/time cost, then re-scan. Do not change defaults solely for this file.

## Blockers / items awaiting human action

1. ClamAV 1.5.5 and YARA 4.6.0 weak `sha256-pin` approvals remain pending; do not fabricate approvals.
2. The two-engine EICAR integration gate remains blocked until at least two local engines are trusted.
3. `guarddog` remains unpinned/pending and outside the recommended package profile until environment-attestation design and human approval.
4. All nine Phase 4 tools (`capa`, `floss`, `die`, `semgrep`, `bandit`, `gitleaks`,
   `osv-scanner`, `syft`, `grype`) have no `tools.lock` entries or human approvals;
   real Phase 4 engine validation is blocked, and real integration tests are absent.
   `grype` additionally requires a separately verified `syft` extra tool.
5. Do not start Phase 5 or Phase 6.

## Next steps for fresh session

1. Inspect `git status` and `git log -3 --oneline` in `C:\workspace\VET`.
2. Archive diagnostic/test/doc changes and the plan-file edit were committed in `4266f7f`;
   the Phase 4 implementation, offline tests and documentation sync are currently
   uncommitted in the working tree (see Repository above) alongside untracked
   `current_status.md`. Review before committing; do not treat the tree as clean.
3. Continue from the blockers above; do not weaken archive defaults/security checks or mark pending tool approvals/pins complete without human approval.
4. Do not start Phase 5 or Phase 6 without explicit user instruction.
5. Never expose or persist VirusTotal API keys in docs, logs, status files, or responses.
