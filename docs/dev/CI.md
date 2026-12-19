# Mordred — CI Policy (Hermes-base)

> **Status**: current operational policy for this standalone repository. Workflow
> YAML is authoritative for mechanics; this document owns intent, release order,
> branching, and manual validation requirements.

## Why it got simpler

Mordred is a plugin package, not a Hermes fork. CI is responsible for Mordred's
source, package, native helpers, compatibility floor, and declared integration
boundaries. Hermes tests and releases remain upstream responsibilities.

CI is deliberately small: one cheap blocking job on every pull request, the
full platform matrix only on `main`, weekly, and on demand. Local git hooks
(lefthook) catch the common failures before a push, so a red PR should be rare.

## Active workflows

| Workflow | Purpose | Trigger |
|---|---|---|
| `ci.yml` | `check` job; full Linux/macOS matrix, extras, package smoke, Tor/TPM, native helper builds | PRs except documentation-only (`check` only); push to `main`, weekly on `dev`, manual dispatch (full) |
| `windows.yml` | Native Windows test modules, winkey helper, Windows wheel smoke | PRs touching Windows-relevant paths; push to `main`, weekly on `dev`, manual dispatch |
| `upstream-check.yml` | Hermes hook-name and consumed-payload drift | Weekly and manual |
| `integration-vpn.yml` | Live Mullvad validation | Manual only |
| `release.yml` | TestPyPI/PyPI build and publish | Manual only |

Superseded PR runs are cancelled. Every other run (push to `main`, schedule,
dispatch) has its own concurrency group per commit, so no `main` commit loses
its run; the release gate reads them. GitHub Actions are pinned to immutable commit SHAs and
Cargo runs with `--locked`.

## Branching model (dev / main, introduced 2026-07-07)

- `dev` is the default integration branch. Feature PRs target `dev`.
- `main` is release-only and changes through `dev` → `main` PRs.
- A PR runs `check` (and `windows.yml` when Windows paths change). Pushes to
  `dev` run no CI: the PR already ran `check`, and the weekly schedule runs the
  full matrix on `dev`.
- Pushes to `main` run the full matrix; the release gate reads those runs.
- Scheduled workflows use the definition on the default `dev` branch.
- Release dispatches use the `main` ref.

## `ci.yml` details

### What runs when

| Event | Jobs |
|---|---|
| Pull request (any base, draft or ready) | `check` |
| Documentation-only pull request | none |
| Push to `dev` | none |
| Push to `main`, weekly schedule on `dev`, manual dispatch | `check`, Linux 3.11/3.13/3.14, `linux-extras`, `macos` |

A pull request is documentation-only when every changed path matches
`paths-ignore` in `ci.yml`: `docs/**/*.md`, `README.md`, `AGENTS.md`,
`CLAUDE.md` or `notes.md`. Version files, executable examples, runtime Markdown
under `src/` or `skills/`, and mixed code/doc changes still run `check`. For a
documentation-only edit, `uv run pytest -q tests/test_docs_links.py` (also run
by the pre-push hook) is the check.

**`check`** (ubuntu-24.04, Python 3.12) installs `.[dev,keyvault,extension]`
and runs, in order: `ruff check`, `ruff format --check`, `lint-imports`,
`shellcheck`, the `SKILL.md` drift guard (`hermes-mordred policy dry-run
skills/mordred-status`), and `mypy --strict` with those reduced extras. It then
installs the `dbcrypt` extra and runs the default suite with pytest-xdist and
the 80% coverage floor. This is the only job a PR needs to merge.

**Full matrix** (non-PR events only):

- **Linux 3.11 / 3.13 / 3.14**: the complete default suite and strict typing.
  3.14 takes Hermes from the installer's pinned commit (below).
- **`linux-extras`** (Python 3.11): the Hermes floor install and version
  guard (below); feature-extra imports and suites (`ethereum`, `tor-control`, `telegram`), so
  `importorskip` cannot hide missing coverage; canonical and compatibility
  package build plus fresh-install smoke; Docker Tor + SOCKS5h integration;
  the `tpmkey-helper` Rust checks (fmt, clippy, tests, MSRV) and the swtpm
  Linux memory/Telegram suite.
- **`macos`** (`macos-26` ARM64, Python 3.11): reduced-extras strict typing
  (plus the `macos` extra), the `SKILL.md` drift guard, the default suite, the
  Swift Secure Enclave helper build and the `tpmkey-helper` cargo checks. The
  Mac installer's progress window
  (`packaging/macos/progress/MordredProgress.swift`) has no lint of its own;
  only the macOS-gated typecheck in `tests/test_install_progress_window.py`
  checks it.

Default pytest excludes the `integration` marker. Live LLM and Secure Enclave
suites stay explicitly gated and VPN stays manual-only.

**Reduced extras.** Typing uses `.[dev,keyvault,extension]`, not
`--all-extras`. Code that leans on `eth_hash` / `eth_account` / `stem` passes
in the all-extras `.venv` and fails CI; the lefthook `mypy-reduced-extras`
command reproduces CI's profile locally.

### Python 3.14 and the pinned Hermes commit

PyPI hermes-agent 0.16.0 and later declare `requires_python <3.14`, so pip on
3.14 falls back to 0.15.2, a release no 3.14 install runs. The 3.14 job instead
calls `tools/ci_pinned_hermes.py`, which reads `HERMES_AGENT_REPO` and
`HERMES_AGENT_COMMIT` from `scripts/install-standalone.sh` (the only place the
commit is written) and repeats the order `scripts/install.sh` uses: fetch that
commit and install it editable, install this checkout with `--no-deps` (a
source Hermes reports version 0.0.0, which cannot satisfy
`hermes-agent>=0.13.0`), then install Mordred's other requirements with every
package Hermes installed held as a constraint. The other jobs keep the PyPI
resolution.

Tests that fail only against the pinned source are deselected on this job
alone. They are listed with a reason in `KNOWN_FAILURES` in
`tools/ci_pinned_hermes.py` and read with `--print-deselect`. Each entry is a
tracked defect, not an accepted gap, and leaves the list with its fix. A change
to the installer's pin is risky: dispatch the full matrix on the branch before
merging (see [Running the full matrix on demand](#running-the-full-matrix-on-demand)).

### Hermes floor

`linux-extras` installs `hermes-agent==0.13.0` (the floor declared in
`pyproject.toml`) in a clean venv, then fails if the resolver moved
hermes-agent off that version, because the floor run would otherwise be void.
It then runs the default suite against the floor, minus two tests that
compare Mordred with current Hermes source.

### Running the full matrix on demand

There is no label that upgrades a PR to the full matrix. Before merging a risky
change (installer, Hermes pin, dependencies, native helpers, CI, shared
storage/crypto/authentication), dispatch the workflows on the branch:

```sh
gh workflow run ci.yml --ref <branch>
gh workflow run windows.yml --ref <branch>
gh run list --branch <branch> --limit 4
```

A failure on `main` or in the weekly run is fixed by an ordinary PR to `dev`.

## `windows.yml` details

One `windows-2022` runner (Python 3.11, `.[dev,keyvault,extension,dbcrypt]`)
runs the native Windows test module list with pytest-xdist (real Win32 ACLs,
junctions, hard links, process locks, publication, PowerShell installer and
helper discovery), and the
`winkey-helper` Rust checks (fmt, clippy, tests, MSRV). The wheel-from-sdist
smoke outside the checkout runs only on non-PR events.

On pull requests the workflow starts only when Windows-relevant paths change:
`*windows*` sources and tests, `_private_fs`, `_core`, `dbcrypt`,
`tests/conftest.py`, the private-fs/config-io/audit/dbcrypt test families,
`native/winkey-helper`, `native/dbcrypt-vfs`, `scripts/install.ps1`,
`pyproject.toml`, `uv.lock` and the workflow itself (the authoritative list is
the `paths` filter in `windows.yml`). A Windows-affecting change outside that
list should dispatch `windows.yml` manually. Push to `main`, the weekly
schedule and manual dispatch always run it. The Windows job prepares a fresh checked
`HERMES_HOME` under `USERPROFILE` before test collection, because
`RUNNER_TEMP` is broadly writable and is not admitted as a checked profile.

Hosted Windows CI exercises real Win32 filesystem calls with an injected CNG
boundary. It does not establish TPM availability, Windows 11 client
acceptance, or product readiness; see the
[Windows completion acceptance matrix](#windows-completion-acceptance-matrix).

## Local checks

### Git hooks (lefthook)

`lefthook.yml` mirrors `check` locally; setup is in
[`setup.md`](./setup.md) §"Git hooks (lefthook)". pre-commit fixes and
re-stages Ruff findings on staged files and shellchecks staged scripts.
pre-push runs, in parallel: Ruff and format check, `lint-imports`,
`shellcheck`, `mypy --strict` in the all-extras `.venv`, `mypy --strict
--platform linux` in a `.venv-ci` with only CI's reduced extras, the critical
preset, a security-core test set, the test files the branch changes relative
to `dev`, the docs link test when Markdown changed, and the `SKILL.md` drift
guard when skills changed. Skip once with `LEFTHOOK=0 git push`.

The hooks do not replace CI's other Python versions, Windows, macOS, or the
Linux-only floor/Tor/TPM packs.

### Critical feedback and full regression

For ordinary edits, run the critical preset plus the modules you changed:

```sh
uv run python tools/run_critical_tests.py
uv run pytest -q tests/test_<affected>.py
uv run python tools/run_critical_tests.py --list     # show the preset
uv run python tools/run_critical_tests.py --dry-run  # validate collection
```

The preset uses exact node IDs (missing nodes fail collection), selects real
filesystem tests for the current platform, and excludes integration/live gates.
It covers unsafe storage and stuck locks, configuration uncertainty, custody
loss, memory transitions, authentication and credential exposure, destructive
logout ordering, gateway availability, and plugin/policy admission.

Passing the preset is feedback only. Security-sensitive changes still require
the complete containing test modules and the relevant explicit live-gated
paths. Run one full regression (`uv run pytest`) at final integration rather
than repeatedly for reports or documentation.

## `upstream-check.yml` details

- Runs Monday at 03:00 UTC and by manual dispatch, under Python 3.12, against
  the latest PyPI `hermes-agent` and a shallow clone of upstream `main`.
- `tools/check_hook_payload_drift.py` statically verifies `VALID_HOOKS` and the
  fields of literal `invoke_hook(...)` / `ainvoke_hook(...)` dispatches against
  `tools/hook_payload_contract.json`; `tests/test_hook_payload_drift.py` runs
  the same contract against the installed package in the normal suite. The
  workflow also runs the real memory hook and Journey mutation guard against
  latest `main` in a disposable venv. Failures report `drift`; preparation,
  dependency or incomplete execution reports `unavailable`.
- Upstream source executes only in `drift-check` (`contents: read`, no
  secrets). A separate `report` job with only `issues: write` performs no
  checkout and normalizes status strings in JavaScript before Issue API calls.
- PyPI drift/unavailability opens or updates an `actionable` + `upstream-drift`
  bot report; main-only problems are advisory and do not block releases. Bot
  reports are updated in place, human issues are untouched, and an all-ok run
  closes them. The workflow never patches Hermes or opens an upstream PR.

## `integration-vpn.yml` details

This workflow requires the `MORDRED_MULLVAD_ACCOUNT` repository secret and a
manual `mullvad_version` input. It installs the official daemon, runs
`tests/integration/test_vpn.py` with `MORDRED_LIVE_VPN_TEST=1`, then always
disconnects and logs out in teardown. It never runs automatically because it
uses a paid account and mutates runner network state.

## `dependabot.yml` details

`.github/dependabot.yml` keeps the SHA-pinned GitHub Actions current: weekly,
with all action bumps grouped into one `ci`-labelled PR against `dev`. Scope is
deliberately actions-only — Python dependencies are governed by
`pyproject.toml` floors plus `uv.lock` and the Hermes-floor run, so pip/uv
update PRs would add review noise without a matching safety gain. It is not a
workflow, so the expected-path list in [Auditing](#auditing) is unchanged.

## `release.yml` details

Publishing is `workflow_dispatch` only and uses PyPI Trusted Publishing (OIDC),
not stored API tokens.

- `target`: `testpypi` or `pypi`.
- `mode=reserve` / `mode=reserve-rename`: the historical permanent
  `0.0.0.dev0` name-reservation stubs for `mordred-hermes` and
  `hermes-mordred`. Both are published; never dispatch them again.
- `mode=release`: the real package.
- `mode=compat`: the metadata-only legacy-name shim. The workflow refuses this
  mode unless the matching `hermes-mordred` version already exists on the
  selected index.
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

### Initial setup (one-time, manual by the operator)

Completed 2026-07-07: TestPyPI/PyPI trusted publishers, GitHub environments,
and the `0.0.0.dev0` reservation are in place. The current billing plan does
not permit required reviewers on the `pypi` environment; manual dispatch plus
the production branch/CI gates are the compensating controls until that
setting becomes available.

Completed 2026-08-12: the `hermes-mordred` rename reservation, the repository
rename to `mordredagent/hermes-mordred`, and replacement of all four publisher
claims with the new repository (same `release.yml` and environments).

### Normal release (runbook)

1. Run `python tools/bump_version.py <version>`; never reuse a published PyPI
   version or edit version surfaces separately.
2. Run the full local checks and merge the version bump to `dev` through a PR.
3. Dispatch `ci.yml` and `windows.yml` on `dev` and wait for both to pass, so a
   full-matrix failure is found before `main` moves. Open the release PR from
   `dev` to `main`, aggregate the included PRs' Changes/Fixes entries, and
   merge. Record the release merge SHA and wait for the `ci.yml` and
   `windows.yml` push runs on that exact `main` SHA to succeed before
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
   `.venv` that the `docs/dev/setup.md` snippet uses, and with an isolated home
   given by its physical path (the database guard refuses a home reached through
   a symlink, such as macOS `/var` and `/tmp`):

   ```sh
   HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" <fresh-venv>/bin/python -c "import mordred_hermes; print(mordred_hermes.__file__); from hermes_cli.plugins import PluginManager; m=PluginManager(); m.discover_and_load(force=True); print(sorted(k for k,p in m._plugins.items() if p.manifest.source=='entrypoint'))"
   # → <fresh-venv>/.../site-packages/mordred_hermes/__init__.py, then ['mordred']
   ```

   A plain install lacks the keyvault extras, so against the real profile the
   audit writer cannot load the keyvault crypto stack, rotates the encrypted
   audit log aside and falls back to plaintext (`privacy_check/audit.py`).
6. Dispatch TestPyPI with `mode=compat` (same command, `-f mode=compat`);
   install `mordred-hermes` in another fresh venv, verify that it resolves the
   matching canonical package, then uninstall only the shim and confirm the
   runtime package and CLI remain.
7. Repeat steps 4–6 against production PyPI (`-f target=pypi`, plain
   `pip install` from PyPI), preserving the same canonical-first order. The
   `pypi` environment has no required reviewers, so each dispatch publishes
   immediately and irreversibly. Every dispatch builds whatever `main` points
   to: merge nothing into `main` until step 8 has finished, and confirm each
   run's head SHA (`gh run view <id> --json headSha`) matches the release
   merge SHA.
8. After the production compatibility upload succeeds, `release.yml` creates
   annotated tag `v<version>` on that run's exact release commit and publishes
   the GitHub Release. Its notes and tag annotation come from the matching
   merged `dev` → `main` PR; include nonempty `### Changes` and/or `### Fixes`
   entries before publishing. Alpha, beta, RC, and development versions are
   automatically marked as prereleases. Confirm the `github-release` job is
   green and inspect the resulting Release.

The finalizer (the only job with `contents: write`) runs only after a
successful production `compat` publish. It requires an unyanked wheel and sdist
for both distributions with PyPI-reported provenance for this repository's
`release.yml` on `main` at the exact release SHA, so a `main` that moved
between publishes stops tag creation. Existing tags are never moved; existing
Releases are preserved.

If finalization fails after upload, fix the cause and **re-run failed jobs**
on the same run; never dispatch a new publish or re-run all jobs, because PyPI
versions cannot be uploaded twice. For read-only diagnosis, run
`uv run python tools/finalize_release.py --repo mordredagent/hermes-mordred
--sha <release-merge-sha> --version <version> --dry-run` with `GH_TOKEN` set.

## Changelog convention

There is no `CHANGELOG.md`. Every PR description carries one entry per line
under `### Changes` and/or `### Fixes`; external contributions append
`Thanks @<author>`. A release PR aggregates those lines into its description,
tag annotation, and GitHub Release notes.

There is currently no PR template, so authors add the headings manually.

## Branch protection (one-time setup)

The current billing plan does not expose branch protection or rulesets. When
available, protect both `dev` and `main`, require the `check` status, require
branches to be current, and keep direct pushes to `main` disabled. A required
`check` would stay pending on documentation-only PRs, which `paths-ignore`
skips; resolve that (for example with a no-op job) before making it mandatory.
Until then, merge a PR only with a green `check` (and green `windows.yml` when
it ran).

## Auditing

List active workflows with:

```sh
gh api -X GET /repos/mordredagent/hermes-mordred/actions/workflows \
  --paginate --jq '.workflows[] | select(.state=="active") | .path' | sort
```

Expected paths are the five workflows in [Active workflows](#active-workflows).
Any additional workflow requires an explicit policy update and review, and must
run without production credentials or state.

## Manual live-device validation log

Live-device, native and model validation results are recorded in the
description of the PR that was validated: date, host/OS and architecture,
Python and Hermes versions, the exact revision (source checkout or installed
wheel, confirmed via `mordred_hermes.__file__`), the command, and the outcome
(pass, fail or not run). Record counts and codes only, never personal data. A
result certifies only the recorded revision and platform. Earlier dated
results remain available through Git history. The heading remains as a stable
citation target for documents and code that refer to this section.

General rules for every live gate below:

- Use a disposable `HERMES_HOME` (or the gate's own fresh UUID profile), never a
  production home, and an ordinary non-administrator account unless a case says
  otherwise.
- Run against the source checkout and again with a wheel built from the sdist
  and installed outside the checkout; verify `mordred_hermes.__file__` in each
  environment and record the results separately.
- A failure keeps its profile and journals for explicit reconciliation; never
  delete that fixture first or regenerate missing native keys.
- A skipped hardware or account-dependent test is not a pass; a missing gate
  stays not run.

## Live-gated test recipes

Run with `-o addopts= -m integration` (and `-s` where noted) using the
environment's own interpreter.

| Test | Gate and inputs | Notes |
|---|---|---|
| `tests/integration/test_linux_memory_orchestration_tpm.py` | `MORDRED_LINUX_ORCHESTRATION_TEST=1`, `MORDRED_ACCEPTANCE_COMMIT=<commit>`, `MORDRED_LINUX_TPM_PROVIDER` | Real TPM device (emulator refused); see below |
| `tests/integration/test_linux_telegram_tpm.py` | `MORDRED_LINUX_TELEGRAM_TEST=1` | Recipe in `setup.md` §"Linux Private Telegram validation" |
| `tests/integration/test_vpn.py` | `MORDRED_LIVE_VPN_TEST=1` | Through `integration-vpn.yml` |
| `tests/integration/test_provenance_eval.py` | `MORDRED_PROVENANCE_EVAL=1` | See [Provenance evaluation runs](#provenance-evaluation-runs) |
| `tests/test_windows_custody_live.py` | `MORDRED_TEST_WINDOWS_CUSTODY_LIVE=1`, `MORDRED_WINDOWS_CUSTODY_TEST_ROOT` | Real CNG; known-stopped gateway gate first |
| `tests/test_windows_encrypted_audit_live.py` | `MORDRED_TEST_WINDOWS_AUDIT_LIVE=1`, `MORDRED_WINDOWS_AUDIT_TEST_ROOT` | Audit-only UUID profile |
| `tests/test_windows_memory_live.py` | `MORDRED_TEST_WINDOWS_MEMORY_LIVE=1`, `MORDRED_WINDOWS_CUSTODY_TEST_ROOT` | Installed-Hermes sticky seal smoke |
| `tests/test_windows_memory_proof_live.py` (`-s`) | `MORDRED_TEST_WINDOWS_PROOF_LIVE=1`, custody root, `MORDRED_HERMES_PYTHON`, `MORDRED_WINKEY_HELPER` | Run with the installed Hermes venv holding the sdist wheel; all gateways stopped |
| `tests/test_wizard_windows_memory_live.py` (`-s`) | `MORDRED_TEST_WINDOWS_WIZARD_LIVE=1`, same inputs as the proof test | Real CLI enable/disable/purge |
| `tests/test_windows_telegram_live.py` | `MORDRED_TEST_WINDOWS_TELEGRAM_LIVE=1`, custody root | Synthetic credentials; no account |
| `tests/test_wizard_windows_telegram_live.py` (`-s`) | `MORDRED_TEST_WINDOWS_TELEGRAM_WIZARD_LIVE=1`, custody root, `MORDRED_WINKEY_HELPER` | Login, doctor, logout, forget |
| `tests/test_desktop_windows_live.py` (`-s`) | `MORDRED_TEST_WINDOWS_DESKTOP_LIVE=1`, custody root, `MORDRED_WINKEY_HELPER`; `MORDRED_HERMES_PYTHON` unset | Run with the packaged Desktop runtime's Python, then a wheel venv; manual part below |
| `tests/test_network_windows_routes_native.py -k real_tor` (`-s`) | `MORDRED_TEST_REAL_TOR=<tor.exe>`; optional `MORDRED_TEST_REAL_TOR_POLICY=lenient` | Real Tor Expert Bundle and outbound network |
| `tests/test_private_fs_managed_images_windows.py` | `MORDRED_MANAGED_IMAGE_TEST_ROOT` (newly provisioned) | Ordinary token; elevated CI creates its own root |

**Desktop manual part.** After the live test, record separately: run
`hermes-mordred desktop install` and launch the packaged Hermes Desktop; open
the Mordred page and screenshot the capability list and helper state; enable
memory with all gateways stopped, restart Desktop and confirm memory reads
`on`; stop `extension serve` with Ctrl-C and with Ctrl-Break and restart it on
the same port. On a ja-JP (cp932) install, also confirm `hermes-mordred audit
decrypt --date <date> > out.txt` writes complete UTF-8 for characters outside
cp932.

### Linux memory orchestration device acceptance

Use only an authorized Linux test device with the candidate wheel installed in
the Hermes runtime and a test-owned parent exported before startup:

```sh
env HERMES_HOME=/tmp/owned-mordred-acceptance \
  MORDRED_LINUX_ORCHESTRATION_TEST=1 \
  MORDRED_ACCEPTANCE_COMMIT=<installed-candidate-commit> \
  MORDRED_LINUX_TPM_PROVIDER='EC2 NitroTPM' \
  <installed-hermes-runtime>/bin/python -m pytest -m integration -s \
  tests/integration/test_linux_memory_orchestration_tpm.py
```

The harness covers the setup-memory resolver and the installed `encryption
enable all` command: synthetic read/write/reuse, paused setup versus explicit
re-enable, armed external-plaintext backup protection, and refusal on corrupt
or missing wrappers without backup publication or native-store changes. It
records the supplied provider identity; verify the actual provider separately
before claiming NitroTPM acceptance.

## Windows private filesystem validation gates

Actual-host Windows validation uses the retained Windows Server 2025 instance
`i-00f4db5c3a204906b` in `ap-southeast-1` through the existing SSM path, a fresh
synthetic test root and a credentialed ordinary-user process. Before starting
compute, verify the host identity/state and install a bounded auto-stop
deadline; after validation, stop compute and verify the stopped state. Keep
credentials and private harness files out of the repository and tool output.
Record token/elevation, Python/package location, commit and wheel hashes, the
NTFS volume, commands and counts. Report native ACL and second-user exclusion,
ancestor/reparse/hardlink refusal, locking and crash release, publication
refusal, out-of-checkout wheel use and reboot persistence as separate outcomes;
an elevated or mocked pass cannot replace a missing ordinary-user gate.

## Windows completion acceptance matrix

Windows completion is specified by SPEC.md §Windows product completion contract.
This matrix is a release gate, not a claim that hosted CI tests the product.

| Evidence layer | Environment | Required evidence |
| --- | --- | --- |
| Regression | local Python and POSIX CI | component tests, formatting, reduced-extras strict typing, packaging and coverage |
| Native portable behavior | `windows.yml` | real Win32 filesystem calls, PowerShell installer, process locks, unsafe object refusal and non-hardware flows |
| TPM and persistence | ordinary-user Windows Server 2025 on the retained AWS host | compiled production CNG helper, source and fresh wheel, separate-user denial, restart/reboot/stop-start retention |
| Client product workflow | Windows 11 x64 VM/Cloud PC or physical PC | native install through normal use, Desktop and gateway, lifecycle/backup/upgrade/uninstall, actual runtime paths and provider |
| External integrations | explicitly available route/account/model services | real VPN/Tor transport and authenticated flows; synthetic fixtures recorded separately |

Physical hardware is not required; a virtual TPM must name its provider and
limits, and ARM virtualization does not replace x64 helper acceptance. Report
implementation, unit tests, native Server checks, Windows 11 checks and
live-service checks separately. No Windows-ready release claim follows from
green hosted jobs alone.

## Cross-platform database encryption acceptance (proposed)

The shared SQLCipher lifecycle for Hermes databases and `mordred.db` (merged in
#270) requires actual Linux and Windows validation on AWS. This section defines
the acceptance matrix; it is not an execution result. Reuse the retained
NitroTPM hosts in `ap-southeast-1` (Linux `i-095cbe655c196c749`, Windows
`i-00f4db5c3a204906b`) under the host rules above; use the pinned SSH route for
Linux and SSM for Windows.

Require separate source and out-of-checkout wheel evidence, actual TPM/CNG
access under the intended user token, SQLCipher/FTS capability, Hermes database
and imported-history round trips, concurrency/crash recovery, key-lifecycle
refusal, encrypted backup/restore, and reboot/stop-start retention. Injected
tests do not replace native storage or device evidence. Native Windows SQLite
filesystem mediation is admitted in source (Windows Server x64 only;
workstation editions are refused at runtime); its acceptance half has not been
run. Server acceptance does not establish Windows 11 or packaged Desktop
acceptance.

## Provenance evaluation runs

Specification: [Imported-message provenance evaluation](SPEC.md#imported-message-provenance-2026-10-22).
CI runs only the model-free tests (`tests/test_provenance_eval_generator.py`,
`_score.py`, `_conformance.py`) and the provenance, mail, IMAP (scripted
`tests/_fake_imap.py` server) and Telegram history modules, which need no
network, model, Secure Enclave or real SQLCipher. Live runs are explicit and
never automatic.

Command form: from the repository root, `uv run python tools/provenance_eval
<command>` (`generate`, `conformance`, `plan`, `run`, `compare`).
`python -m tools.provenance_eval` does not work because hermes-agent ships its
own top-level `tools` package; `PYTHONPATH=tools uv run python -m
provenance_eval <command>` is the alternative. `conformance --seed N` is the
no-model check of the mail collector and Telegram records.

- `MORDRED_PROVENANCE_EVAL=1` is required for `tests/integration/test_provenance_eval.py`
  and `run`.
- Privacy-LLM driver: `MORDRED_EVAL_LLM_BASE_URL` (empty means Venice;
  otherwise loopback only), `MORDRED_EVAL_LLM_MODEL`, optional
  `MORDRED_EVAL_LLM_API_KEY`; Venice reads `VENICE_API_KEY`. Hermes driver:
  `MORDRED_EVAL_HERMES_MODEL`, `MORDRED_EVAL_HERMES_BASE_URL`, optional
  `MORDRED_EVAL_HERMES_API_KEY` and `MORDRED_EVAL_HERMES_CONTEXT_LENGTH`. A
  model that is neither Venice-private nor loopback, or has under 64K context,
  reports `unavailable`. Keys come from the environment only.
- Tiers: `--tier smoke`, `standard` or `full`; `plan --tier all` estimates calls
  and tokens; `--max-calls` / `--budget-usd` are hard limits. Output goes to
  `--out` outside the repository; runs use a throwaway `HERMES_HOME`.

IMAP sync live check (manual): on macOS with a throwaway `HERMES_HOME`, run
`hermes-mordred mail setup` against a real account with an app password, then
`mail fetch --dry-run --max 20`, `mail fetch --max 20` and one
`mordred_mail_sync` call on a loopback or Venice-private model. Record counts
and codes only in the PR description, then delete the app password and run
`mail forget --rows --yes`.

Record a live result in the PR description with the source commit, OS/arch,
Python and Hermes versions, driver models, seed, truth version, prompt digest,
header style, repetitions, calls and cost, each threshold cell with Wilson 95%
intervals and its PASS / FAIL / UNAVAILABLE outcome, and what is not claimed.
