# AGENTS.md

Rules for AI coding agents that the code does not state. Code, tests, `--help`,
`pyproject.toml`, `lefthook.yml` and `.github/workflows/` are the source of
truth for everything else.

**hermes-mordred** is a plugin package for
[hermes-agent](https://pypi.org/project/hermes-agent/) with one entry-point
plugin, `mordred` (`src/hermes_mordred/plugin.py`). It is not a fork of Hermes:
never send PRs upstream.

## Commands

```sh
uv sync --all-extras                       # one-time setup
lefthook install                           # once per clone: checks on commit and push
uv run python tools/run_critical_tests.py  # fast feedback while iterating
uv run pytest                              # full default suite, once before finishing
```

- Always use `uv run` or `.venv/bin/…`; bare `pytest` or `hermes-mordred` may
  resolve to another environment.
- PRs run only ci.yml's `check` job, plus `windows.yml` when they touch
  Windows-relevant paths. For a risky change (installer, Hermes pin,
  dependencies, native, CI, shared storage/crypto) run the full matrix on the
  branch: `gh workflow run ci.yml --ref <branch>`, and the same for
  `windows.yml`.

## Critical gotchas

- **`hermes-mordred` commands read and write the real `~/.hermes/`.** Only
  read-only commands (`status`, `audit tail`, `--help`) may run against it.
  Isolate everything else in the same command line:
  `env HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" .venv/bin/hermes-mordred <command>`.
  The home must be a physical path; a symlinked one such as macOS `/tmp` is
  refused.
- **Two venvs coexist.** The repo `.venv/` runs `src/` (editable);
  `~/.hermes/hermes-agent/venv` runs the released wheel. Version strings cannot
  tell them apart: check `hermes_mordred.__file__`. After editing
  `pyproject.toml` or the version, run
  `uv sync --all-extras --reinstall-package hermes-mordred`.
- **CI type-checks with fewer extras** (`.[dev,keyvault,extension]`). Code using
  the `ethereum`, `tor-control` or `macos` extras passes mypy locally and fails
  in CI; the lefthook `mypy-reduced-extras` pre-push command reproduces CI.
- **Port 47711 may be held by an installed gateway.** Pass another `--port` to
  `hermes-mordred extension serve` for local runs.
- **The activity store never opens without SQLCipher.** Tests pass an explicit
  opener; never add a plaintext path.
- **Live-gated tests (Secure Enclave, live LLM, Mullvad) never run in CI.** After
  changing such a path, run it and record date, host/OS, Python and Hermes
  versions, command and outcome in the PR description. Record counts and codes
  only, never personal data; a skipped test is not a pass.

## Git and PRs

- `dev` is the default branch and the PR target. `main` changes only through
  dev→main release PRs; releases follow `.claude/skills/release/SKILL.md`.
- One component per PR.
- Parallel agent sessions each need their own worktree:
  `git worktree add ../hermes-mordred-<topic> -b <branch>`.
- No `CHANGELOG.md`: list changes under `### Changes` / `### Fixes` in the PR
  description.

## Documentation

- English only. User documentation is `README.md` and `docs/USAGE.md`, nothing
  else; do not add design, spec or planning documents.
- State limitations as present-tense facts; no plans, TODOs or follow-ups.
- Do not rename headings in `docs/USAGE.md`: tests, README links and shipped
  runtime strings cite them.
