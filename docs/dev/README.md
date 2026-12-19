# Developer documentation

Start with [`setup.md`](./setup.md) for the editable environment and safe local
validation. This index lists every maintained developer document; completed
design diaries, plans, task lists and upstream snapshots remain available
through Git history.

## Current sources of truth

| Document | Owns |
|---|---|
| [`SPEC.md`](./SPEC.md) | Supported behavior, threat model, and product boundaries |
| [`CI.md`](./CI.md) | CI, branching, release, and changelog policy |
| [`PATHS.md`](./PATHS.md) | Every filesystem path Mordred reads or manages |
| [`POLICY.md`](./POLICY.md) | Policy schema, decisions, and audit reason codes |
| [`HOOK_PAYLOADS.md`](./HOOK_PAYLOADS.md) | Consumed Hermes hook fields and drift validation |
| [`STATE_DB_ENCRYPTION.md`](./STATE_DB_ENCRYPTION.md) | Original macOS format and lifecycle notes, with links to the shared database rollout |
| [`UPSTREAM.md`](./UPSTREAM.md) | Hermes compatibility and the zero-PR commitment |

## Operational and design references

| Document | Purpose |
|---|---|
| [`setup.md`](./setup.md) | Development setup, the two venvs, and isolated validation |
| [`WINDOWS_CONFIG_IO.md`](./WINDOWS_CONFIG_IO.md) | Canonical Windows configuration API, ownership and verification |
| [`WINDOWS_AUDIT_IO.md`](./WINDOWS_AUDIT_IO.md) | Opt-in checked audit sessions, bounded rotation, and validation |

When prose and code disagree, the typed implementation, tests, CLI parser, and
machine contracts named by the relevant document take precedence. Correct the
prose in the same change; do not preserve superseded guidance in the working
tree solely as history.

## Reading by task

- Installation and operation: [Quickstart](../user/QUICKSTART.md),
  [Usage](../user/USAGE.md), [Telegram](../user/TELEGRAM.md) and
  [Extension](../user/EXTENSION.md).
- Selecting work: open and deferred work is tracked in GitHub issues.
- Changing behavior: SPEC for the contract, the code and its tests for the
  implementation shape, PATHS for storage ownership, and CI for the required
  validation.
- Assessing readiness: distinguish merged code from dated native/live evidence,
  which is recorded in the PR description of the change that was validated. A
  historical run does not certify a later revision or a different platform.

## Maintenance rules

- Keep all documentation in English.
- Do not rename existing headings; other documents and code comments cite them.
- Use repo-relative links between local documents. README links intended to
  render on PyPI may use absolute GitHub `main` URLs.
- Keep current behavior in the source-of-truth document and change history in
  Git and PR descriptions. This repository has no `CHANGELOG.md` or docs
  archive directory.
- Update package versions only with `python tools/bump_version.py <version>`.
- Run the documentation link test and the standard repository checks after
  editing these files.
