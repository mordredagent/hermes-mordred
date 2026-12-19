#!/usr/bin/env python3
"""PreToolUse guard: keep AI sessions' hermes-mordred runs off the real profile.

Almost every ``hermes-mordred`` command reads *and writes* the real
``~/.hermes/`` profile unless ``HERMES_HOME`` points elsewhere (see
AGENTS.md, "Critical gotchas"). This hook blocks every
invocation that is not on the read-only allowlist below unless the command
string gives it an isolated ``HERMES_HOME``.

It is an allowlist on purpose: the CLI grows new mutating commands (``setup``
slipped past the old denylist), so an unclassified command is blocked.
``tests/test_claude_guard_hook.py`` walks the real argparse tree and fails when
a leaf command is in neither ``READ_ONLY`` nor ``MUTATING``.

Heuristic only. It tokenizes the single Bash command string, so:

- ``HERMES_HOME`` exported in an *earlier* Bash call is not seen (the inherited
  process environment is). Prefer the one-line form:
      env HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" .venv/bin/hermes-mordred setup
- ``python -c "import hermes_mordred ..."`` and scripts that call the CLI are
  not inspected.

Runs under the system ``python3``: standard library only, Python 3.9+.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from collections.abc import Mapping

# Leaf command paths (positional words after ``hermes-mordred``) that only read
# state. A path matches when it is a prefix of the invocation's positional
# words, so ``audit tail -n 5`` and ``policy explain <skill>`` match.
READ_ONLY: frozenset[tuple[str, ...]] = frozenset(
    {
        ("status",),
        ("network", "status"),
        ("policy", "show"),
        ("policy", "explain"),
        ("policy", "dry-run"),
        ("audit", "tail"),
        ("audit", "grep"),
        ("keyvault", "list"),
        ("keyvault", "verify-digest"),
        ("vault", "status"),
        ("encryption", "status"),
        ("plugins", "list"),
        ("extension", "devices"),  # read-only unless --remove, see below
        ("extension", "agent", "status"),  # "status" is the agent leaf's action
        ("telegram", "doctor"),
        ("telegram", "status"),
        ("egress", "status"),
        ("direct-tools", "status"),
        ("databases", "status"),
        ("activity", "status"),
        ("mail", "status"),
        ("desktop", "status"),
        ("update",),  # read-only only with --check, see below
    }
)

# A read-only path that turns mutating when any of these flags is present.
_MUTATING_FLAGS: dict[tuple[str, ...], tuple[str, ...]] = {
    ("extension", "devices"): ("--remove",),
}

# A path that is read-only only when this flag is present.
_REQUIRED_FLAGS: dict[tuple[str, ...], str] = {
    ("update",): "--check",
}

# Every other leaf command. Not consulted at runtime (anything outside
# READ_ONLY is blocked); it exists so the drift test can tell "classified as
# mutating" from "nobody looked at this new command yet". Some entries only
# print (``vault cat``, ``audit decrypt``) but they reveal secrets or need
# unlock ceremonies, so they stay behind an isolated home too.
MUTATING: frozenset[tuple[str, ...]] = frozenset(
    {
        ("setup",),
        ("configure",),
        ("upgrade",),
        ("install",),
        ("uninstall",),
        ("network", "use"),
        ("network", "init"),
        ("policy", "reload"),
        ("audit", "decrypt"),
        ("audit", "purge"),
        ("keyvault", "init"),
        ("keyvault", "export"),
        ("keyvault", "recover"),
        ("keyvault", "reset"),
        ("keyvault", "enable-se"),
        ("keyvault", "enable-tpm"),
        ("keyvault", "enable-winkey"),
        ("keyvault", "native", "init"),
        ("keyvault", "eth", "new"),
        ("keyvault", "eth", "derive"),
        ("keyvault", "eth", "address"),
        ("vault", "init"),
        ("vault", "change-passphrase"),
        ("vault", "recover"),
        ("vault", "add"),
        ("vault", "cat"),
        ("vault", "migrate"),
        ("vault", "set-memory-key"),
        ("vault", "enable-config-decrypt"),
        ("vault", "disable-config-decrypt"),
        ("encryption", "enable"),
        ("encryption", "disable"),
        ("encryption", "purge"),
        ("encryption", "change-passphrase"),
        ("plugins", "migrate"),
        ("extension", "serve"),
        ("extension", "agent"),
        ("extension", "browsers"),
        ("extension", "native-host"),
        ("telegram", "setup"),
        ("telegram", "login"),
        ("telegram", "sync"),
        ("telegram", "logout"),
        ("telegram", "venice"),
        ("telegram", "local-llm"),
        ("telegram", "migrate-tee"),
        ("telegram", "migrate-store"),
        ("egress", "set"),
        ("egress", "block"),
        ("egress", "unblock"),
        ("egress", "block-tool"),
        ("egress", "unblock-tool"),
        ("egress", "taint"),
        ("direct-tools", "on"),
        ("direct-tools", "off"),
        ("databases", "diagnose"),
        ("databases", "encrypt"),
        ("databases", "decrypt"),
        ("databases", "backup", "export"),
        ("databases", "backup", "recover"),
        ("activity", "use"),
        ("activity", "tools"),
        ("activity", "correct"),
        ("activity", "backup"),
        ("activity", "restore"),
        ("activity", "retention"),
        ("mail", "import"),
        ("mail", "setup"),
        ("mail", "fetch"),
        ("mail", "forget"),
        ("desktop", "install"),
        ("desktop", "uninstall"),
    }
)

_PUNCTUATION = "();<>|&\n"
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
_PYTHON = re.compile(r"^python[0-9.]*$")
_SHELLS = frozenset({"sh", "bash", "zsh", "dash"})
_PLAIN_WRAPPERS = frozenset({"command", "exec", "time", "nohup", "nice"})
# uv / uvx options that take a separate value argument.
_UV_VALUE_OPTIONS = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--directory",
        "--project",
        "--package",
        "--extra",
        "--group",
        "--env-file",
        "--index",
        "--default-index",
        "--from",
    }
)
_ENV_VALUE_OPTIONS = frozenset({"-C", "--chdir", "-S", "--split-string"})
_ENV_UNSET_OPTIONS = frozenset({"-u", "--unset"})
_SUBSTITUTION_MARK = "$(...)"

BLOCK_MESSAGE = (
    "Blocked by guard_hermes_home hook: `{command}` would read and write the "
    "production ~/.hermes/ profile.\n"
    "Only read-only commands (status, `<group> status`, audit tail/grep, policy "
    "show/explain/dry-run, --help, --version, ...) run against the real profile.\n"
    "Re-run with an isolated home in the same command, e.g.:\n"
    '  env HERMES_HOME="$(cd "$(mktemp -d)" && pwd -P)" .venv/bin/hermes-mordred {subcommand}\n'
    "(use the physical path: a home reached through a symlink, e.g. macOS /tmp or /var, is refused)\n"
    "(an export in an earlier Bash call is not seen; see AGENTS.md, "
    "'Critical gotchas')\n"
)


def _is_operator(token: str) -> bool:
    return bool(token) and all(ch in _PUNCTUATION for ch in token)


def _tokenize(command: str) -> list[str]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=_PUNCTUATION)
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        # Unbalanced quotes, heredocs and the like: degrade to a plain split
        # rather than failing open.
        return re.findall(r"[^\s();<>|&]+|[();<>|&\n]+", command)


def _quoted_substitutions(word: str) -> list[str]:
    """Return the bodies of ``$( ... )`` substitutions inside one (quoted) word."""
    bodies: list[str] = []
    start = word.find("$(")
    while start != -1:
        depth = 0
        for index in range(start + 1, len(word)):
            if word[index] == "(":
                depth += 1
            elif word[index] == ")":
                depth -= 1
                if depth == 0:
                    bodies.append(word[start + 2 : index])
                    break
        else:
            bodies.append(word[start + 2 :])
        start = word.find("$(", start + 2)
    return [body for body in bodies if body.strip() and body != "..."]


def _simple_commands(command: str) -> list[list[str]]:
    """Split a shell command string into simple commands (lists of words).

    Commands inside substitutions are returned as simple commands of their own.
    Backtick bodies are taken from the raw string (quoting ignored), since the
    tokenizer splits them across words.
    """
    commands: list[list[str]] = []
    for body in re.findall(r"`([^`]*)`", command):
        if body.strip():
            commands.extend(_simple_commands(body))
    return commands + _split(_tokenize(command))


def _split(tokens: list[str]) -> list[list[str]]:
    commands: list[list[str]] = []
    current: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if not _is_operator(token):
            for body in _quoted_substitutions(token):
                commands.extend(_simple_commands(body))
            current.append(token)
            index += 1
            continue
        if token.startswith("(") and current and current[-1].endswith("$"):
            # Unquoted ``$( ... )`` inside a word (HERMES_HOME=$(mktemp -d)):
            # keep the word whole, check the inner commands on their own.
            inner, index, tail = _take_substitution(tokens, index)
            commands.extend(_split(inner))
            current[-1] = current[-1][:-1] + _SUBSTITUTION_MARK
            if tail.strip(" \t"):
                commands.append(current)
                current = []
            continue
        if current:
            commands.append(current)
            current = []
        index += 1
    if current:
        commands.append(current)
    return commands


def _take_substitution(tokens: list[str], index: int) -> tuple[list[str], int, str]:
    """Consume a ``( ... )`` group starting at ``tokens[index]``.

    Returns the inner tokens, the index after the group and whatever operator
    characters followed the closing parenthesis in the same token.
    """
    depth = 0
    inner: list[str] = []
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if not _is_operator(token):
            inner.append(token)
            continue
        piece: list[str] = []
        for position, char in enumerate(token):
            if char == "(":
                depth += 1
                if depth == 1:
                    continue
            elif char == ")":
                depth -= 1
                if depth == 0:
                    if piece:
                        inner.append("".join(piece))
                    return inner, index, token[position + 1 :]
            piece.append(char)
        if piece:
            inner.append("".join(piece))
    return inner, index, ""


def _skip_options(words: list[str], index: int, value_options: frozenset[str]) -> int:
    while index < len(words) and words[index].startswith("-"):
        index += 2 if words[index] in value_options else 1
    return index


class _Invocation:
    """A located hermes-mordred invocation inside one simple command."""

    def __init__(self, kind: str, args: list[str], env: dict[str, str]) -> None:
        self.kind = kind  # "cli", "module" or "shell"
        self.args = args
        self.env = env


def _consume_env(words: list[str], index: int, env: dict[str, str]) -> int:
    """Skip ``env``'s options and assignments (recording them); return the next index."""
    while index < len(words):
        option = words[index]
        assignment = _ASSIGNMENT.match(option)
        if assignment:
            env[assignment.group(1)] = assignment.group(2)
        elif option in _ENV_UNSET_OPTIONS and index + 1 < len(words):
            env[words[index + 1]] = ""
            index += 1
        elif option in _ENV_VALUE_OPTIONS:
            index += 1
        elif not option.startswith("-"):
            break
        index += 1
    return index


def _skip_wrapper(base: str, words: list[str], index: int) -> int | None:
    """Return the index after a wrapper such as ``uv run`` at ``index``, or None."""
    if base in _PLAIN_WRAPPERS:
        return _skip_options(words, index + 1, frozenset({"-n"}))
    if base == "uv" and words[index + 1 : index + 2] == ["run"]:
        return _skip_options(words, index + 2, _UV_VALUE_OPTIONS)
    if base == "uvx":
        return _skip_options(words, index + 1, _UV_VALUE_OPTIONS)
    return None


def _match_command(base: str, rest: list[str], env: dict[str, str]) -> _Invocation | None:
    """Classify the command word ``base`` followed by its arguments ``rest``."""
    if base == "hermes-mordred":
        return _Invocation("cli", rest, env)
    if base == "hermes":
        position = _skip_options(rest, 0, frozenset())
        if rest[position : position + 1] == ["mordred"]:
            return _Invocation("cli", rest[position + 1 :], env)
        return None
    if _PYTHON.match(base):
        for position, arg in enumerate(rest[:-1]):
            # Releases before the package rename installed it as mordred_hermes;
            # the Hermes venv may still hold one.
            if arg == "-m" and rest[position + 1].startswith(("hermes_mordred", "mordred_hermes")):
                return _Invocation("module", rest[position + 1 :], env)
        return None
    if base in _SHELLS and "-c" in rest:
        position = rest.index("-c")
        if position + 1 < len(rest):
            return _Invocation("shell", [rest[position + 1]], env)
    return None


def _locate(words: list[str]) -> _Invocation | None:
    """Find the command word, past assignments and wrappers such as ``uv run``."""
    env: dict[str, str] = {}
    index = 0
    while index < len(words):
        word = words[index]
        assignment = _ASSIGNMENT.match(word)
        if assignment:
            env[assignment.group(1)] = assignment.group(2)
            index += 1
            continue
        base = os.path.basename(word.strip("`"))
        if base == "env":
            index = _consume_env(words, index + 1, env)
            continue
        after_wrapper = _skip_wrapper(base, words, index)
        if after_wrapper is not None:
            index = after_wrapper
            continue
        return _match_command(base, words[index + 1 :], env)
    return None


def _has_flag(args: list[str], flag: str) -> bool:
    return any(arg == flag or arg.startswith(flag + "=") for arg in args)


def is_read_only(args: list[str]) -> bool:
    """Whether ``hermes-mordred <args>`` is on the read-only allowlist."""
    rest = [arg for arg in args if arg != "--no-color"]
    if not rest:
        return True  # bare invocation prints the quickstart help
    if rest[0] == "--version" or any(arg in ("-h", "--help") for arg in rest):
        return True
    positional = tuple(arg for arg in rest if not arg.startswith("-"))
    for path in READ_ONLY:
        if positional[: len(path)] != path:
            continue
        if any(_has_flag(rest, flag) for flag in _MUTATING_FLAGS.get(path, ())):
            return False
        required = _REQUIRED_FLAGS.get(path)
        return required is None or _has_flag(rest, required)
    return False


def is_isolated_home(value: str) -> bool:
    """Whether a HERMES_HOME value points away from the real ``~/.hermes``."""
    value = value.strip()
    if not value:
        return False  # empty falls back to ~/.hermes (_core/_home.py)
    home = os.path.expanduser("~")
    expanded = re.sub(r"\$\{HOME\}|\$HOME(?![A-Za-z0-9_])", lambda _: home, value)
    expanded = os.path.expanduser(expanded)
    if "$" in expanded or "`" in expanded:
        return True  # opaque, e.g. $(mktemp -d): trust it
    real = os.path.normpath(os.path.join(home, ".hermes"))
    return os.path.normpath(expanded) != real


def _apply_builtin(words: list[str], exported: dict[str, str]) -> bool:
    """Apply ``export`` / ``declare -x`` / ``unset`` to ``exported``; True if handled."""
    head = words[0]
    if head == "export" or (head in ("declare", "typeset") and "-x" in words):
        for word in words[1:]:
            assignment = _ASSIGNMENT.match(word)
            if assignment:
                exported[assignment.group(1)] = assignment.group(2)
        return True
    if head == "unset":
        for word in words[1:]:
            exported.pop(word, None)
        return True
    return False


def find_violation(command: str, inherited: Mapping[str, str]) -> str | None:
    """Return the first offending simple command, or None if the string is safe.

    ``inherited`` is the environment the Bash call inherits; ``export`` and
    ``unset`` earlier in the same string update it.
    """
    exported = dict(inherited)
    for words in _simple_commands(command):
        if _apply_builtin(words, exported):
            continue
        invocation = _locate(words)
        if invocation is None:
            continue
        environment = {**exported, **invocation.env}
        if invocation.kind == "shell":
            nested = find_violation(invocation.args[0], environment)
            if nested is not None:
                return nested
            continue
        if invocation.kind == "cli" and is_read_only(invocation.args):
            continue
        if "HERMES_HOME" in environment and is_isolated_home(environment["HERMES_HOME"]):
            continue
        return " ".join(words)
    return None


def _subcommand_hint(violation: str) -> str:
    words = violation.split()
    for position, word in enumerate(words):
        if os.path.basename(word) == "hermes-mordred" or word == "mordred":
            return " ".join(words[position + 1 :]) or "<command>"
    return "<command>"


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0  # malformed input: never block unrelated calls
    tool_input = payload.get("tool_input") if isinstance(payload, dict) else None
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return 0
    violation = find_violation(command, os.environ)
    if violation is None:
        return 0
    sys.stderr.write(BLOCK_MESSAGE.format(command=violation, subcommand=_subcommand_hint(violation)))
    return 2  # exit 2 = blocking error; stderr is fed back to the model


if __name__ == "__main__":
    sys.exit(main())
