# vet development skill

Working rules for any change to the `vet` repository. Apply them before,
during and after implementation.

## 1. Keep the requirement checklist in sync

- Always refer to
  [`vet_build_plan_and_checklist_new.md`](vet_build_plan_and_checklist_new.md)
  as the requirements checklist.
- When an item is actually implemented, mark that item as done in the
  checklist (tick its checkbox and update the related "Current state" or
  exit-test note).
- Only mark an item done when the behavior exists, is tested, and meets the
  full wording of the item. If only part of it is implemented, leave it open
  and record what remains.

## 2. Keep the CLI and GUI aligned

- The CLI and the desktop GUI are two entry points to the same core. Keep
  user-facing capabilities aligned between them.
- Do not mark an item as done if the capability works only in the CLI and is
  missing or not functioning in the GUI.
- When a command, option, pipeline stage, report field or verdict path is
  added or changed, update the GUI to use the same core behavior and display
  the result, or leave the checklist item open and record the GUI gap.
- The GUI must reuse the core pipeline and verdict/storage code; it must not
  reimplement rules or keep a separate verdict path.

## 3. Log every major workflow operation

- Add a log entry for every major operation in the vet workflow so a user can
  check whether it succeeded or failed.
- Cover at least: intake/artifact creation, scan start and plugin selection,
  tool verification, external worker start/finish/failure, archive detection,
  extraction and child scans, provenance and reputation lookups, verdict
  evaluation, report storage, and report/HTML export.
- Include enough context to follow the operation (artifact name, SHA-256,
  plugin/tool, outcome, error reason). Never log API keys, file contents or
  other secrets.
- Use the existing logging setup (`vet.core.logging.setup_logging` and
  `vet.*` loggers) so CLI and GUI writes go to the rotating log file. Use
  INFO for normal milestones and WARNING/ERROR for failures and fallbacks.
- Important failures shown in the GUI should also be written to the log.

## 4. List file changes at the end of every conversation

- At the end of every conversation between the user and the agent, the
  agent must provide a list of files that have been created, modified, or
  deleted, so the user can review them.
- No need for this step if there are no file changes.

## 5 Must ask permission for download and install any third-party software
- Provide the source of the software / URL
- Why you recommend the file? Is the file safe?
- Are you going to copy / extract/ install, destination of any copy / extraction/ installation
 
