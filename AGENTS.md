# AGENTS.md

Guidance for AI coding agents working in this repository. Everything here is a
condensed pointer — the code, tests, CLI parser and machine contracts are the
source of truth.

## What this repo is

Standalone package repository for **hermes-mordred**, a plugin suite for
[hermes-agent](https://pypi.org/project/hermes-agent/). It ships ONE entry-point
plugin, `mordred` (`src/mordred_hermes/plugin.py`), whose `register()` wires the
components in `src/mordred_hermes/` in a fixed order: `keyvault`, `llm_guard`,
`network`, `privacy_check`, `dbcrypt`, `e2e` (`extension/gateway_plugin.py`),
`activity`, `wizard`.
The pre-0.2.0a0 per-component plugin names (`mordred_network`, ...) survive
only as `plugins.mordred_*` config section names and are migrated out of
`plugins.enabled` / `plugins.disabled` (`_core/_plugin_identity.py`). It is **not** a fork of Hermes upstream — never send
PRs upstream (zero-PR commitment).

## Setup and everyday commands

```sh
uv sync --all-extras                      # one-time: .venv with hermes-agent + editable install
uv run pytest -q                          # unit suite (integration marker excluded by default)
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
uv run mypy --strict src tools scripts/keyvault_offline_digest.py
uv run lint-imports                       # import layering contracts ([tool.importlinter] in pyproject.toml)
shellcheck scripts/*.sh native/*/build.sh # blocking in CI; brew/apt install shellcheck
uv run pytest --cov=src/mordred_hermes    # coverage; CI floor is 80%
```

Run `lefthook install` once per clone: `lefthook.yml` runs ruff on commit and
the static checks, both mypy lanes and the critical tests on push. Skip
once with `LEFTHOOK=0 git push`.

Always go through `uv run` / `.venv/bin/…`; bare `pytest` or
`hermes-mordred` may hit a different environment via PATH.

For ordinary edits, start with `uv run python tools/run_critical_tests.py` and
the changed modules (`uv run pytest -q tests/test_<affected>.py`). Use `--list`
to inspect the critical preset or `--dry-run` to validate collection. This is
fast feedback, not full acceptance. Run one full regression at final
integration/code freeze, rather than repeatedly for reports or documentation.
Security-sensitive changes still require the complete containing test modules
and the relevant explicit live-gated paths. For documentation-only edits, run
`uv run pytest -q tests/test_docs_links.py`.

CI: every PR runs one `check` job (Ubuntu, Python 3.12: lint, layering,
shellcheck, reduced-extras mypy, full default suite with the 80% coverage
floor); `windows.yml` also runs on PRs that touch Windows-relevant paths.
Documentation-only PRs (`docs/**/*.md`, root `README.md`, `AGENTS.md`,
`CLAUDE.md`, `notes.md`) skip CI. Push to `main`, the weekly schedule and
manual dispatch run the full matrix, which the release gate requires on the
exact release commit. Before merging a risky change (installer, Hermes pin,
dependencies, native, CI, shared storage/crypto), run the full matrix on the
branch with `gh workflow run ci.yml --ref <branch>` (and `windows.yml`).
Branch protection is not configured: merge a PR only with a green `check`
(and green `windows.yml` when it ran).

## Critical gotchas

- **Two venvs coexist.** The repo `.venv/` is an editable install (runs
  `src/` directly); `~/.hermes/hermes-agent/venv` runs the released PyPI wheel.
  Version strings cannot tell them apart — check `mordred_hermes.__file__`.
  After editing `pyproject.toml` or bumping the version, run
  `uv sync --all-extras --reinstall-package hermes-mordred` so the installed
  metadata matches.
- **CI type-checks with fewer extras.** CI installs `.[dev,keyvault,extension]`
  (+ `macos` on macOS runners) — not `--all-extras`. Type errors involving
  `eth_hash` / `eth_account` / `stem` (the `ethereum` / `tor-control` extras)
  pass locally but fail CI. The lefthook `mypy-reduced-extras` pre-push
  command reproduces CI's profile in `.venv-ci`.
- **Destructive CLI ceremonies read/write production state.** `configure`,
  `keyvault init`, `network init`, and `setup` (which drives all three) touch
  the real `~/.hermes/` unless isolated:
  `env HERMES_HOME="$(cd /tmp && pwd -P)/mordred-test-home" .venv/bin/hermes-mordred configure`
  (fish needs the `env` prefix; the home must be a physical path — a symlinked
  one such as macOS `/tmp` is refused). Read-only commands (`status`,
  `audit tail`) are safe.
- **Port 47711 is the extension server's default** and may be held by an
  installed gateway. For local runs pass another `--port` to
  `.venv/bin/hermes-mordred extension serve`; check holders with
  `lsof -nP -iTCP:47711 -sTCP:LISTEN`.
- **The activity store never opens without SQLCipher;** tests pass an explicit
  opener — never add a plaintext path.
- **Live-gated tests require explicit execution.** Secure Enclave and live-LLM
  suites have no CI automation. The Mullvad suite has a manual-only GitHub
  Actions workflow (`integration-vpn.yml`); it never runs on pushes or PRs.
  Run the relevant gated path after changing it and record the result
  (date, host/OS, Python/Hermes versions, revision confirmed via
  `mordred_hermes.__file__`, command, outcome) in the description of the PR
  that was validated. Record counts and codes only, never personal data; a
  skipped hardware or account-dependent test is not a pass.

## Git and PR conventions

- **`dev` is the default branch.** Feature PRs target `dev`; `main` is updated
  only via dev→main release PRs.
- **One plugin, one PR.** Don't touch two plugins in the same change; if a
  cross-plugin change is needed, split it into separate PRs.
- **Parallel agent sessions need separate git worktrees.** Branch refs and the
  index are repo-global, so concurrent sessions sharing one checkout stomp each
  other — create one with `git worktree add ../hermes-mordred-<topic> -b <branch>`.
- **No CHANGELOG.md.** Record changes as one-line entries under `### Changes` /
  `### Fixes` headings in each PR description; a release PR aggregates them
  into its description, tag annotation and GitHub Release notes.
- **Releases:** bump with `python tools/bump_version.py <version>`, which
  rewrites the single version source `src/mordred_hermes/__about__.py`; then
  follow the `release` skill (`.claude/skills/release/SKILL.md`), the single
  home of the release procedure.

## Documentation rules

- All documentation is written in **English**.
- Code is the source of truth: behaviour lives in code, tests, `--help` and
  `tools/hook_payload_contract.json`; do not add design or spec documents.
- User documentation is `README.md` plus `docs/USAGE.md`, nothing else; keep
  both short and point to `hermes-mordred <command> --help` instead of
  repeating option lists.
- Don't rename the pinned headings in `docs/USAGE.md` (`## First run`,
  `## Recovery material and backups`, `## Upgrade and uninstall`,
  `### Upgrade the installed package`, `### Uninstall safely`,
  `### Native Windows TPM workflow`, `### Sync new mail over IMAP`,
  `## Direct tool calls`, `## Security boundary and accepted limitations`):
  tests, README links and shipped runtime strings cite them.
