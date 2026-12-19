"""Tests for the Claude Code PreToolUse guard ``.claude/hooks/guard_hermes_home.py``."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / ".claude/hooks/guard_hermes_home.py"


def _load_hook() -> ModuleType:
    spec = importlib.util.spec_from_file_location("guard_hermes_home", HOOK)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hook = _load_hook()


def _violation(command: str, inherited: dict[str, str] | None = None) -> str | None:
    result: str | None = hook.find_violation(command, inherited or {})
    return result


def _leaf_paths() -> set[tuple[str, ...]]:
    from hermes_mordred.wizard.cli import _setup_subparser

    parser = argparse.ArgumentParser(prog="hermes-mordred")
    _setup_subparser(parser, required=False)
    leaves: set[tuple[str, ...]] = set()

    def walk(node: argparse.ArgumentParser, path: tuple[str, ...]) -> None:
        groups = [action for action in node._actions if isinstance(action, argparse._SubParsersAction)]
        if not groups:
            leaves.add(path)
            return
        for group in groups:
            for name, child in group.choices.items():
                walk(child, (*path, name))

    walk(parser, ())
    return leaves


def test_every_cli_leaf_is_classified() -> None:
    leaves = _leaf_paths()
    read_only_leaves = {path for path in hook.READ_ONLY if path in leaves}
    # ("extension", "agent", "status") names the agent leaf plus its action.
    read_only_actions = hook.READ_ONLY - read_only_leaves
    unclassified = leaves - read_only_leaves - hook.MUTATING
    assert not unclassified, (
        "classify these new hermes-mordred commands in .claude/hooks/guard_hermes_home.py "
        f"(READ_ONLY only if they never write state): {sorted(unclassified)}"
    )
    assert not read_only_leaves & hook.MUTATING
    assert leaves >= hook.MUTATING, f"stale MUTATING entries: {sorted(hook.MUTATING - leaves)}"
    for path in read_only_actions:
        assert path[:-1] in leaves, f"stale READ_ONLY entry: {path}"


@pytest.mark.parametrize(
    "command",
    [
        "hermes-mordred setup",
        "hermes-mordred configure",
        "hermes-mordred keyvault init",
        "hermes-mordred network init --non-interactive --path tor",
        "hermes-mordred --no-color setup",
        "uv run hermes-mordred uninstall",
        "uv run --python 3.11 hermes-mordred upgrade",
        ".venv/bin/hermes-mordred vault init",
        "/Users/someone/.hermes/hermes-agent/venv/bin/hermes-mordred encryption enable env",
        "cd /tmp && hermes-mordred setup",
        "hermes-mordred status; hermes-mordred setup",
        "true || hermes-mordred databases encrypt",
        "echo start\nhermes-mordred setup",
        "hermes mordred setup",
        "hermes-mordred extension devices --remove abc",
        "hermes-mordred extension devices --remove=abc",
        "hermes-mordred extension agent install",
        "hermes-mordred update",
        "hermes-mordred update --yes",
        "hermes-mordred unknown-new-command",
        "python -m hermes_mordred.extension",
        "uv run python -m hermes_mordred.wizard.cli setup",
        "nohup hermes-mordred extension serve --port 7799",
        "bash -c 'hermes-mordred setup'",
        'echo "$(hermes-mordred keyvault reset)"',
        "echo $(hermes-mordred keyvault reset)",
        "echo `hermes-mordred keyvault reset`",
        # HERMES_HOME that does not isolate.
        "HERMES_HOME=~/.hermes hermes-mordred setup",
        "HERMES_HOME=$HOME/.hermes hermes-mordred setup",
        "HERMES_HOME=${HOME}/.hermes/ hermes-mordred setup",
        "HERMES_HOME= hermes-mordred setup",
        "env -u HERMES_HOME hermes-mordred setup",
        "echo HERMES_HOME; hermes-mordred setup",
        "HERMES_HOME=/tmp/x; hermes-mordred setup",  # not exported
        "export HERMES_HOME=/tmp/x; unset HERMES_HOME; hermes-mordred setup",
        "HERMES_HOME=/tmp/x true && hermes-mordred setup",
        "hermes-mordred configure  # HERMES_HOME",
        "echo $HERMES_HOME && hermes-mordred keyvault init",
        "uv run hermes-mordred keyvault reset -y",
        "~/.hermes/hermes-agent/venv/bin/hermes mordred keyvault init",
    ],
)
def test_blocks_mutating_commands_on_the_real_profile(command: str) -> None:
    assert _violation(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        "hermes-mordred",
        "hermes-mordred --version",
        "hermes-mordred --help",
        "hermes-mordred setup --help",
        "hermes-mordred keyvault init -h",
        "hermes-mordred status",
        "hermes-mordred --no-color status",
        "hermes-mordred status | jq .",
        "uv run hermes-mordred audit tail -n 20",
        "hermes-mordred audit grep keyvault",
        "hermes-mordred policy explain some-skill",
        "hermes-mordred network status",
        "hermes-mordred databases status",
        "hermes-mordred extension devices",
        "hermes-mordred extension agent status",
        "hermes-mordred update --check",
        "hermes mordred status",
        # Isolated homes.
        "env HERMES_HOME=/tmp/mordred-test-home .venv/bin/hermes-mordred configure",
        "HERMES_HOME=/tmp/x hermes-mordred setup",
        "HERMES_HOME=$(mktemp -d) hermes-mordred setup",
        'HERMES_HOME="$(mktemp -d /tmp/mordred-dev.XXXXXX)" hermes-mordred setup',
        "export HERMES_HOME=$(mktemp -d); hermes-mordred setup && hermes-mordred status",
        'export HERMES_HOME="/tmp/a b"\nhermes-mordred keyvault init',
        "HERMES_HOME=/tmp/x bash -c 'hermes-mordred setup'",
        # The physical-path forms the docs and the block message recommend.
        'env HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" .venv/bin/hermes-mordred setup',
        'export HERMES_HOME="$(cd "$(mktemp -d /tmp/mordred-dev.XXXXXX)" && pwd -P)"\nhermes-mordred setup',
        'env HERMES_HOME="$(cd /tmp && pwd -P)/mordred-test-home" .venv/bin/hermes-mordred configure',
        # Mentions of the repository or package that are not invocations.
        "gh pr create --repo mordredagent/hermes-mordred --base dev",
        "cd ../hermes-mordred && git status",
        "git worktree add ../hermes-mordred-topic -b topic",
        "pip install hermes-mordred==0.3.0a9",
        "grep -rn 'hermes-mordred setup' docs",
        "hermes setup",
        "ls ~/.hermes",
    ],
)
def test_allows_read_only_or_isolated_commands(command: str) -> None:
    assert _violation(command) is None


def test_inherited_isolated_home_is_honoured() -> None:
    assert _violation("hermes-mordred setup", {"HERMES_HOME": "/tmp/isolated"}) is None
    assert _violation("unset HERMES_HOME; hermes-mordred setup", {"HERMES_HOME": "/tmp/isolated"}) is not None
    assert _violation("hermes-mordred setup", {"HERMES_HOME": os.path.expanduser("~/.hermes")}) is not None


def test_unbalanced_quotes_do_not_fail_open() -> None:
    assert _violation("hermes-mordred setup 'unterminated") is not None


def _run_hook(stdin: str) -> subprocess.CompletedProcess[str]:
    env = {key: value for key, value in os.environ.items() if key != "HERMES_HOME"}
    return subprocess.run(
        [sys.executable, str(HOOK)], input=stdin, capture_output=True, text=True, env=env, check=False
    )


def test_hook_process_blocks_with_exit_2_and_guidance() -> None:
    result = _run_hook(json.dumps({"tool_input": {"command": "uv run hermes-mordred setup"}}))
    assert result.returncode == 2
    assert "guard_hermes_home" in result.stderr
    assert 'env HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" .venv/bin/hermes-mordred setup' in result.stderr


@pytest.mark.parametrize(
    "stdin",
    [
        "not json",
        json.dumps({"tool_input": {"command": "hermes-mordred status"}}),
        json.dumps({"tool_input": {}}),
        json.dumps([1, 2]),
    ],
)
def test_hook_process_allows_safe_or_malformed_input(stdin: str) -> None:
    assert _run_hook(stdin).returncode == 0
