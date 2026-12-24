---
name: release
description: Release hermes-mordred to TestPyPI/PyPI — version bump, dev PR, dev→main release PR, TestPyPI then PyPI verification, automatic tag — with the agent guardrails (explicit user go-ahead before any production publish, isolated HERMES_HOME for verification, no manual tagging). Use when the user asks to release, publish, or bump the package version.
---

# hermes-mordred release

This skill is the single home of the release procedure. Follow the runbook
below step by step; it wins over anything you remember from earlier releases.

## `release.yml`

Publishing is `workflow_dispatch` only and uses PyPI Trusted Publishing (OIDC),
not stored API tokens. The TestPyPI/PyPI trusted publishers and GitHub
environments are in place for `mordredagent/hermes-mordred`. The `pypi`
environment has no required reviewers; manual dispatch plus the production
branch and CI gates are the controls.

- `target`: `testpypi` or `pypi`.
- `mode=release`: the real package. `mode=reserve-rename` is the permanent
  `0.0.0.dev0` name-reservation stub; it is published, never dispatch it.
- `expected-version`: exact PEP 440 version required in source, wheel metadata,
  and sdist metadata.
- Production publishing accepts only `main` and never permits a CI-gate bypass.
- **CI gate:** for the dispatched branch and exact commit, the newest non-PR
  run (push, schedule or manual dispatch) of both `ci.yml` and `windows.yml`
  must have concluded `success`. For production that is the push run on
  `main`. PR runs never count because they skip the full matrix. The
  `skip-ci-gate` input is TestPyPI-only.
- The build must produce exactly one wheel and one sdist with matching name and
  version.

## Runbook

1. Run `python tools/bump_version.py <version>`; it rewrites the single version
   source `src/hermes_mordred/__about__.py`. Never reuse a published PyPI
   version.
2. Run the full local checks and merge the version bump to `dev` through a PR.
3. Dispatch `ci.yml` and `windows.yml` on `dev` and wait for both to pass, so a
   full-matrix failure is found before `main` moves. Open the release PR from
   `dev` to `main`, aggregate the included PRs' `### Changes` / `### Fixes`
   entries, and merge. Record the release merge SHA and wait for the `ci.yml`
   and `windows.yml` push runs on that exact `main` SHA to succeed before
   publishing.
4. Dispatch TestPyPI from `main` with `mode=release` and the exact expected
   version, then watch the run to success:

   ```sh
   gh workflow run release.yml --ref main -f target=testpypi -f mode=release \
     -f expected-version=<version>
   gh run watch
   ```

5. In a fresh venv, install `hermes-mordred` from TestPyPI (using PyPI as the
   dependency index) and verify the single `mordred` plugin entry point plus
   `hermes-mordred --version`:

   ```sh
   pip install --index-url https://test.pypi.org/simple/ \
     --extra-index-url https://pypi.org/simple/ "hermes-mordred==<version>"
   ```

   Check discovery with the fresh venv's own interpreter, not the repository
   `.venv`, and with an isolated home given by its physical path (the database
   guard refuses a home reached through a symlink, such as macOS `/var` and
   `/tmp`):

   ```sh
   HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" <fresh-venv>/bin/python -c "import hermes_mordred; print(hermes_mordred.__file__); from hermes_cli.plugins import PluginManager; m=PluginManager(); m.discover_and_load(force=True); print(sorted(k for k,p in m._plugins.items() if p.manifest.source=='entrypoint'))"
   # → <fresh-venv>/.../site-packages/hermes_mordred/__init__.py, then ['mordred']
   ```

   A plain install lacks the keyvault extras, so against the real profile the
   audit writer cannot load the keyvault crypto stack, rotates the encrypted
   audit log aside and falls back to plaintext (`privacy_check/audit.py`).
6. Repeat steps 4–5 against production PyPI (`-f target=pypi`, plain
   `pip install` from PyPI). The dispatch publishes immediately and
   irreversibly. Every dispatch builds whatever `main` points to: merge nothing
   into `main` until step 7 has finished, and confirm each run's head SHA
   (`gh run view <id> --json headSha`) matches the release merge SHA.
7. After the production release upload succeeds, `release.yml` creates
   annotated tag `v<version>` on that run's exact release commit and publishes
   the GitHub Release. Its notes and tag annotation come from the matching
   merged `dev` → `main` PR; include nonempty `### Changes` and/or `### Fixes`
   entries before publishing. Alpha, beta, RC, and development versions are
   automatically marked as prereleases. Confirm the `github-release` job is
   green and inspect the resulting Release.
8. From a clean checkout of the release SHA, build, sign and notarize
   Mordred.pkg, then upload it to the `v<version>` Release and, with
   `--clobber`, to the permanent `mac-latest` Release behind the fixed download link.
   Commands: `packaging/macos/README.md`, sections "Signing and notarization"
   and "Publishing". Never delete the `mac-latest` Release or its tag, and never
   rename the asset: README and USAGE link to it.

The finalizer (the only job with `contents: write`) runs only after a
successful production `release` publish. It requires an unyanked wheel and
sdist for `hermes-mordred` with PyPI-reported provenance for this repository's
`release.yml` on `main` at the exact release SHA, so a `main` that moved
between publishes stops tag creation. Existing tags are never moved; existing
Releases are preserved.

If finalization fails after upload, fix the cause and **re-run failed jobs**
on the same run; never dispatch a new publish or re-run all jobs, because PyPI
versions cannot be uploaded twice. For read-only diagnosis, run
`uv run python tools/finalize_release.py --repo mordredagent/hermes-mordred
--sha <release-merge-sha> --version <version> --dry-run` with `GH_TOKEN` set.

## Rules

- **Stop before any `target=pypi` dispatch.** Get one explicit go-ahead from
  the user in this session for the production (`mode=release`) publish. The
  `pypi` environment has no required reviewers: a dispatch publishes at once,
  and a PyPI version can never be uploaded again.
- **Keep `main` frozen on the release SHA.** Every dispatch builds the current
  `main`; check each run's head SHA against the release merge SHA, and merge
  nothing into `main` until the `github-release` job is green (step 7).
- **Isolate every verification probe.** Run entry-point discovery and any
  `hermes-mordred` command from a fresh install with a physical-path scratch
  home, `HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)"` (a home reached through
  a symlink, such as macOS `/var` or `/tmp`, is refused at startup), never
  against the real `~/.hermes` (step 5 explains why).
- **Never create the `v<version>` tag or GitHub Release by hand.** `release.yml`'s
  `github-release` job does it after the production release publish. If it
  fails, fix the cause and use **re-run failed jobs** on that run; never
  dispatch a new publish or re-run all jobs.
- Release work happens in its own worktree (AGENTS.md); re-check `git status`
  and open PRs before each branch, commit or PR step.

## Report

When done, report the version, the PyPI URL of `hermes-mordred`, the tag and
GitHub Release URL, whether the fixed Mordred.pkg link serves the new package,
and any deviation from the runbook.
