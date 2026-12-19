---
name: release
description: Release hermes-mordred to TestPyPI/PyPI by following docs/dev/CI.md "Normal release (runbook)", adding the agent guardrails — explicit user go-ahead before any production publish, isolated HERMES_HOME for verification, no manual tagging. Use when the user asks to release, publish, or bump the package version.
---

# hermes-mordred release

Follow `docs/dev/CI.md` §"Normal release (runbook)" step by step; read it now,
in full, before doing anything. It is the only source of the steps and
commands, and it wins over anything you remember from earlier releases. This
skill adds only the rules an agent must keep on top of it.

## Rules

- **Stop before any `target=pypi` dispatch.** Get one explicit go-ahead from
  the user in this session that covers both the canonical (`mode=release`) and
  the compatibility (`mode=compat`) production publish. The `pypi` environment
  has no required reviewers: a dispatch publishes at once, and a PyPI version
  can never be uploaded again.
- **Keep `main` frozen on the release SHA.** Every dispatch builds the current
  `main`; check each run's head SHA against the release merge SHA, and merge
  nothing into `main` until the `github-release` job is green (CI.md step 7).
- **Isolate every verification probe.** Run entry-point discovery and any
  `hermes-mordred` command from a fresh install with a physical-path scratch
  home, `HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)"` (a home reached through
  a symlink, such as macOS `/var` or `/tmp`, is refused at startup), never
  against the real `~/.hermes` (CI.md step 5 explains why).
- **Never create the tag or GitHub Release by hand.** `release.yml`'s
  `github-release` job does it after the production compat publish. If it
  fails, fix the cause and use **re-run failed jobs** on that run; never
  dispatch a new publish or re-run all jobs.
- Release work happens in its own worktree (AGENTS.md); re-check `git status`
  and open PRs before each branch, commit or PR step.

## Report

When done, report the version, the PyPI URLs of both `hermes-mordred` and
`mordred-hermes`, the tag and GitHub Release URL, and any deviation from the
runbook.
