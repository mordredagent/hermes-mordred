"""``hermes-mordred hermes ARGS...``: Hermes itself, run with ARGS unchanged (``wizard/hermes_cli.py``)."""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

import pytest

from mordred_hermes.config.launchers import HERMES_LAUNCHER, PINNED_HERMES_MARKER
from mordred_hermes.wizard import cli, hermes_cli

COMMIT = "620ceb86fc753ef538fac5151c13edc0623ef1f6"


class _Exec(Exception):
    """Stands in for ``os.execv`` replacing the process."""


def _executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An empty Hermes home; no interpreter-side ``hermes`` and nothing on PATH; POSIX unless a test says otherwise."""
    monkeypatch.setattr(sys, "platform", "linux")
    root = tmp_path / "home"
    root.mkdir()
    monkeypatch.setattr(hermes_cli, "hermes_home", lambda: root)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python" / "bin" / "python"))
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    return root


@pytest.fixture
def execv(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, list[str]]]:
    calls: list[tuple[str, list[str]]] = []

    def fake(path: str, argv: list[str]) -> NoReturn:
        calls.append((path, list(argv)))
        raise _Exec

    monkeypatch.setattr(os, "execv", fake)
    return calls


@pytest.mark.parametrize(
    "args",
    [["chat"], ["chat", "--help"], ["setup", "model"], ["--help"], [], ["-q", "two words", "--x=y"]],
)
def test_args_reach_hermes_unchanged(home: Path, execv: list[tuple[str, list[str]]], args: list[str]) -> None:
    hermes = str(_executable(home / HERMES_LAUNCHER))
    with pytest.raises(_Exec):
        hermes_cli.run(list(args))
    assert execv == [(hermes, [hermes, *args])]


def test_hermes_is_looked_up_in_order(home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    on_path = _executable(tmp_path / "path" / "hermes")
    monkeypatch.setattr(shutil, "which", lambda name: str(on_path) if name == "hermes" else None)
    candidates = [
        _executable(home / HERMES_LAUNCHER),
        _executable(home / "hermes-agent" / "venv" / "bin" / "hermes"),
        _executable(tmp_path / "python" / "bin" / "hermes"),
        on_path,
    ]
    for candidate in candidates:
        assert hermes_cli.find_hermes(home) == candidate
        if candidate is not on_path:
            candidate.unlink()
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    assert hermes_cli.find_hermes(home) is None


@pytest.mark.skipif(os.name == "nt", reason="Windows has no execute bit")
def test_a_file_that_is_not_executable_is_skipped(home: Path) -> None:
    launcher = home / HERMES_LAUNCHER
    launcher.parent.mkdir(parents=True)
    launcher.write_text("#!/bin/sh\n")
    launcher.chmod(0o644)
    venv = _executable(home / "hermes-agent" / "venv" / "bin" / "hermes")
    assert hermes_cli.find_hermes(home) == venv


def test_the_interpreter_side_hermes_is_an_exe_on_windows(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    _executable(tmp_path / "python" / "bin" / "hermes")
    exe = _executable(tmp_path / "python" / "bin" / "hermes.exe")
    assert hermes_cli.find_hermes(home) == exe


def test_the_checkout_venv_on_windows_is_looked_up_in_scripts(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    _executable(tmp_path / "python" / "bin" / "hermes.exe")
    venv = _executable(home / "hermes-agent" / "venv" / "Scripts" / "hermes.exe")
    assert hermes_cli.find_hermes(home) == venv


@pytest.mark.parametrize("content", [f"{COMMIT}\n", COMMIT])
def test_update_of_a_pinned_hermes_is_refused(
    home: Path, execv: list[tuple[str, list[str]]], capsys: pytest.CaptureFixture[str], content: str
) -> None:
    _executable(home / HERMES_LAUNCHER)
    (home / PINNED_HERMES_MARKER).parent.mkdir(parents=True)
    (home / PINNED_HERMES_MARKER).write_text(content)

    assert hermes_cli.run(["update", "--yes"]) == 1

    assert execv == []
    assert capsys.readouterr().err == (
        "hermes-mordred: this Hermes is pinned for Mordred (hermes-agent 620ceb86); "
        "update it by running the Mordred installer again.\n"
    )


@pytest.mark.parametrize(
    "args",
    [
        ["-p", "default", "update"],
        ["--profile", "default", "update"],
        ["--profile=default", "update"],
        ["--reasoning", "high", "update", "--yes"],
        ["--yolo", "update"],
        ["--", "update"],
        ["-p", "default", "--", "update"],
        ["-pdefault", "update"],
        ["--prof", "default", "update"],
        ["-c", "update"],
        ["-c", "a", "b", "update"],
        ["--resume", "my", "old", "session", "update", "--yes"],
        ["--yolo", "-c", "a", "b", "update"],
        ["-m", "x", "-r", "a", "b", "update"],
    ],
    ids=[
        "short-profile",
        "long-profile",
        "profile-equals",
        "reasoning",
        "flag",
        "double-dash",
        "profile-double-dash",
        "joined-short",
        "abbreviated-long",
        "session-name-update",
        "multi-word-continue",
        "multi-word-resume",
        "flag-then-continue",
        "value-then-resume",
    ],
)
def test_update_after_hermes_global_options_is_refused(
    home: Path, execv: list[tuple[str, list[str]]], args: list[str]
) -> None:
    """Regression: `hermes-mordred hermes -p default update` updated the pinned Hermes."""
    _executable(home / HERMES_LAUNCHER)
    (home / PINNED_HERMES_MARKER).parent.mkdir(parents=True)
    (home / PINNED_HERMES_MARKER).write_text(COMMIT)

    assert hermes_cli.run(args) == 1

    assert execv == []


@pytest.mark.parametrize(
    "args",
    [
        ["chat", "update"],
        ["chat", "-q", "update"],
        ["-p", "default", "chat", "update"],
        ["--", "chat", "update"],
        ["--profile"],
        ["--"],
        ["-", "update"],
    ],
    ids=["chat-word", "chat-query", "profile-chat", "double-dash-chat", "profile-alone", "double-dash-alone", "dash"],
)
def test_update_that_is_not_the_subcommand_goes_through(
    home: Path, execv: list[tuple[str, list[str]]], args: list[str]
) -> None:
    hermes = str(_executable(home / HERMES_LAUNCHER))
    (home / PINNED_HERMES_MARKER).parent.mkdir(parents=True)
    (home / PINNED_HERMES_MARKER).write_text(COMMIT)
    with pytest.raises(_Exec):
        hermes_cli.run(args)
    assert execv == [(hermes, [hermes, *args])]


def test_update_behind_options_of_an_unpinned_hermes_goes_through(
    home: Path, execv: list[tuple[str, list[str]]]
) -> None:
    hermes = str(_executable(home / HERMES_LAUNCHER))
    with pytest.raises(_Exec):
        hermes_cli.run(["-p", "default", "update"])
    assert execv == [(hermes, [hermes, "-p", "default", "update"])]


def test_only_update_itself_is_refused(home: Path, execv: list[tuple[str, list[str]]]) -> None:
    hermes = str(_executable(home / HERMES_LAUNCHER))
    (home / PINNED_HERMES_MARKER).parent.mkdir(parents=True)
    (home / PINNED_HERMES_MARKER).write_text(COMMIT)
    with pytest.raises(_Exec):
        hermes_cli.run(["chat", "update"])
    assert execv == [(hermes, [hermes, "chat", "update"])]


def test_update_of_an_unpinned_hermes_goes_through(home: Path, execv: list[tuple[str, list[str]]]) -> None:
    hermes = str(_executable(home / HERMES_LAUNCHER))
    with pytest.raises(_Exec):
        hermes_cli.run(["update"])
    assert execv == [(hermes, [hermes, "update"])]


def test_no_hermes_exits_127(
    home: Path, execv: list[tuple[str, list[str]]], capsys: pytest.CaptureFixture[str]
) -> None:
    assert hermes_cli.run(["chat"]) == 127
    assert execv == []
    assert capsys.readouterr().err.startswith("error: Hermes was not found")


def test_a_hermes_that_cannot_start_exits_126(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _executable(home / HERMES_LAUNCHER)

    def fail(_path: str, _argv: list[str]) -> NoReturn:
        raise OSError(8, "Exec format error")

    monkeypatch.setattr(os, "execv", fail)
    assert hermes_cli.run(["chat"]) == 126
    assert "Could not start Hermes" in capsys.readouterr().err


def test_windows_waits_for_hermes_and_returns_its_code(
    home: Path, execv: list[tuple[str, list[str]]], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    hermes = str(_executable(home / HERMES_LAUNCHER))
    calls: list[tuple[list[str], object]] = []

    def call(command: list[str]) -> int:
        calls.append((command, signal.getsignal(signal.SIGINT)))
        return 3

    monkeypatch.setattr(subprocess, "call", call)
    before = signal.getsignal(signal.SIGINT)

    assert hermes_cli.run(["chat", "--help"]) == 3

    assert calls == [([hermes, "chat", "--help"], signal.SIG_IGN)]
    assert signal.getsignal(signal.SIGINT) == before
    assert execv == []


def test_a_hermes_that_cannot_start_on_windows_exits_126(
    home: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    _executable(home / HERMES_LAUNCHER)

    def call(_command: list[str]) -> int:
        raise OSError("not a valid Win32 application")

    monkeypatch.setattr(subprocess, "call", call)
    before = signal.getsignal(signal.SIGINT)

    assert hermes_cli.run(["chat"]) == 126

    assert "Could not start Hermes" in capsys.readouterr().err
    assert signal.getsignal(signal.SIGINT) == before


@pytest.mark.parametrize(
    ("argv", "passed", "no_color"),
    [
        (["hermes", "chat"], ["chat"], False),
        (["hermes", "--help"], ["--help"], False),
        (["hermes"], [], False),
        (["--no-color", "hermes", "x"], ["x"], True),
        (["hermes", "--no-color", "x"], ["--no-color", "x"], False),
    ],
)
def test_main_routes_hermes_before_argparse(
    monkeypatch: pytest.MonkeyPatch, argv: list[str], passed: list[str], no_color: bool
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    calls: list[list[str]] = []

    def run(args: list[str]) -> int:
        calls.append(args)
        return 5

    monkeypatch.setattr(hermes_cli, "run", run)
    assert cli.main(argv) == 5
    assert calls == [passed]
    assert (os.environ.get("NO_COLOR") == "1") is no_color


def test_main_without_argv_reads_sys_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(hermes_cli, "run", lambda args: calls.append(args) or 0)
    monkeypatch.setattr(sys, "argv", ["hermes-mordred", "hermes", "setup", "model"])
    assert cli.main() == 0
    assert calls == [["setup", "model"]]


def test_help_names_the_hermes_passthrough(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    assert "hermes-mordred hermes ARGS..." in capsys.readouterr().out


def test_the_tree_hermes_registers_has_no_hermes_subcommand() -> None:
    """The same tree is ``hermes mordred ...``: ``hermes mordred hermes`` must not exist."""
    parser = argparse.ArgumentParser(prog="hermes mordred")
    cli._setup_subparser(parser)
    actions = [action for action in parser._actions if isinstance(action, argparse._SubParsersAction)]
    assert actions
    assert all("hermes" not in action.choices for action in actions)
