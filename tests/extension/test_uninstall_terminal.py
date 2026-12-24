"""Opening Terminal at the uninstall, with a fake ``open`` (never the real one)."""

from __future__ import annotations

import os
import shlex
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from hermes_mordred.extension import launch_agent, uninstall_terminal
from hermes_mordred.extension.server_control import one_at_a_time

# Taken before the fixtures of conftest.py replace them.
from hermes_mordred.extension.uninstall_terminal import OPEN, TERMINAL, _run_open, offered, open_terminal, script_text

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Terminal.app exists on macOS only")

COMMAND = Path("/Users/u/.local/bin/hermes-mordred")
FAILED = {"ok": False, "error": "terminal_failed"}


@dataclass
class Home:
    """A home whose uninstall can be opened, and what ``open`` was asked to do."""

    path: Path
    result: int | Exception = 0
    opened: list[list[str]] = field(default_factory=list)
    #: Whether the stamp was there each time ``open`` ran.
    stamped: list[bool] = field(default_factory=list)

    @property
    def script(self) -> Path:
        return self.path / "bin" / "mordred-uninstall.command"

    @property
    def stamp(self) -> Path:
        return self.path / "mordred" / ".uninstall-terminal"

    def run(self, argv: object) -> int:
        self.opened.append(list(argv))  # type: ignore[call-overload]
        self.stamped.append(self.stamp.exists())
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def open(self) -> dict[str, object]:
        return open_terminal(self.path, run=self.run)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Home:
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    uninstall_terminal.TERMINAL.mkdir()  # the stand-in of conftest.py
    path = tmp_path / "home"
    (path / "mordred").mkdir(parents=True)
    (path / "bin").mkdir(mode=0o755)
    uninstall_terminal.write_script(path, COMMAND)
    return Home(path)


# --- the script -----------------------------------------------------------------------------


def test_the_script_runs_the_uninstall_of_the_given_command(tmp_path: Path) -> None:
    folder = tmp_path / "it's a $HOME `x` folder"
    folder.mkdir()
    command = folder / "hermes-mordred"
    command.write_text('#!/bin/sh\nprintf "%s|" "$0" "$@"\n')
    command.chmod(0o755)
    text = script_text(command)
    assert text.splitlines()[-1] == f"exec {shlex.quote(str(command))} uninstall"
    done = subprocess.run(["/bin/sh", "-c", text], capture_output=True, text=True, check=False)
    assert (done.returncode, done.stdout) == (0, f"{command}|uninstall|")


def test_the_script_is_private_and_replaces_an_earlier_one(home: Home) -> None:
    home.script.chmod(0o777)
    assert uninstall_terminal.write_script(home.path, Path("/new/hermes-mordred")) == home.script
    assert stat.S_IMODE(home.script.lstat().st_mode) == 0o700
    assert home.script.read_text() == script_text(Path("/new/hermes-mordred"))


def test_a_link_in_the_scripts_place_is_neither_written_nor_removed(home: Home, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    home.script.unlink()
    home.script.symlink_to(victim)
    with pytest.raises(OSError):
        uninstall_terminal.write_script(home.path, COMMAND)
    uninstall_terminal.remove_script(home.path)
    assert home.script.is_symlink() and victim.read_text() == "untouched"


# --- whether it is offered ------------------------------------------------------------------


def _link_the_script(home: Home) -> None:
    real = home.path / "real.command"
    home.script.rename(real)
    home.script.symlink_to(real)


def _link_the_folder(home: Home) -> None:
    folder = home.script.parent
    folder.rename(home.path / "real-bin")
    folder.symlink_to(home.path / "real-bin")


def _replace_with_a_fifo(home: Home) -> None:
    home.script.unlink()
    os.mkfifo(home.script, 0o700)


UNSOUND: dict[str, Callable[[Home], object]] = {
    "missing": lambda home: home.script.unlink(),
    "a link": _link_the_script,
    "a fifo": _replace_with_a_fifo,
    "group-writable": lambda home: home.script.chmod(0o720),
    "other-writable": lambda home: home.script.chmod(0o702),
    "not executable": lambda home: home.script.chmod(0o600),
    "not generated": lambda home: home.script.write_text("#!/bin/sh\nexec true\n"),
    "folder is a link": _link_the_folder,
    "folder is group-writable": lambda home: home.script.parent.chmod(0o775),
}


@pytest.mark.parametrize("change", UNSOUND.values(), ids=UNSOUND.keys())
def test_only_a_sound_script_is_offered_and_opened(home: Home, change: Callable[[Home], object]) -> None:
    assert offered(home.path) == "package"
    change(home)
    assert offered(home.path) is None
    assert home.open() == {"ok": False, "error": "uninstall_unavailable"}
    assert home.opened == [] and not home.stamp.exists()


def test_a_script_of_another_user_is_not_offered(home: Home, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(uninstall_terminal.os, "getuid", lambda: home.script.lstat().st_uid + 1)
    assert offered(home.path) is None


def test_it_is_offered_only_on_a_mac_with_terminal(home: Home, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch_agent, "_platform", lambda: "linux")
    assert offered(home.path) is None
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    monkeypatch.setattr(uninstall_terminal, "TERMINAL", home.path / "missing.app")
    assert offered(home.path) is None


# --- opening it -----------------------------------------------------------------------------


def test_it_opens_the_script_in_terminal(home: Home) -> None:
    assert (OPEN, str(TERMINAL)) == ("/usr/bin/open", "/System/Applications/Utilities/Terminal.app")
    assert home.open() == {"ok": True}
    assert home.opened == [[OPEN, "-a", str(uninstall_terminal.TERMINAL), str(home.script)]]
    assert home.stamped == [True]  # a host that dies meanwhile still counts as a window
    assert stat.S_IMODE(home.stamp.lstat().st_mode) == 0o600


@pytest.mark.parametrize(("age", "opens"), [(0, False), (50, False), (70, True), (-3600, True)])
def test_a_second_window_opens_only_after_a_minute(home: Home, age: int, opens: bool) -> None:
    assert home.open() == {"ok": True}
    then = time.time() - age
    os.utime(home.stamp, (then, then))
    assert home.open() == ({"ok": True} if opens else {"ok": False, "error": "already_open"})
    assert len(home.opened) == (2 if opens else 1)


def test_no_window_opens_while_an_uninstall_or_a_server_action_runs(home: Home) -> None:
    with one_at_a_time(home.path):
        assert home.open() == {"ok": False, "error": "busy"}
    assert home.opened == [] and not home.stamp.exists()
    held: list[dict[str, object]] = []

    def run(_argv: object) -> int:
        held.append(open_terminal(home.path, run=home.run))
        return 0

    assert open_terminal(home.path, run=run) == {"ok": True}
    assert held == [{"ok": False, "error": "busy"}]  # the lock is held while the window opens


@pytest.mark.parametrize(
    "result",
    [1, FileNotFoundError(2, "no open"), subprocess.TimeoutExpired("open", 10), RuntimeError("unexpected")],
    ids=["refused", "missing", "timeout", "unexpected"],
)
def test_a_failed_open_can_be_tried_again_at_once(home: Home, result: int | Exception) -> None:
    home.result = result
    assert home.open() == FAILED
    assert not home.stamp.exists()
    home.result = 0
    assert home.open() == {"ok": True}


def test_no_window_opens_when_the_stamp_or_the_lock_cannot_be_written(home: Home, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    os.utime(victim, (0, 0))
    home.stamp.symlink_to(victim)
    os.utime(home.stamp, (0, 0), follow_symlinks=False)
    assert home.open() == FAILED
    assert victim.read_text() == "untouched"
    for child in (home.path / "mordred").iterdir():
        child.unlink()
    (home.path / "mordred").rmdir()
    assert home.open() == FAILED
    assert home.opened == [] and not (home.path / "mordred").exists()


def test_open_gets_no_input_and_none_of_the_hosts_own_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """A Terminal that ``open`` starts keeps the environment for all its windows."""
    monkeypatch.setenv("HERMES_HOME", "/somewhere")
    monkeypatch.setenv("HOME", "/Users/u")
    seen = tmp_path / "seen"
    script = 'echo noise; echo noise >&2; { cat; printf "%s|" "$HOME" "${HERMES_HOME-unset}" "$PATH"; } > "$0"; exit 3'
    # The host's own input is the browser's messages.
    messages = tmp_path / "messages"
    messages.write_text("a message")
    saved = os.dup(0)
    try:
        with messages.open("rb") as stream:
            os.dup2(stream.fileno(), 0)
        assert _run_open(["/bin/sh", "-c", script, str(seen)]) == 3
    finally:
        os.dup2(saved, 0)
        os.close(saved)
    assert seen.read_text() == "/Users/u|unset|/usr/bin:/bin:/usr/sbin:/sbin|"
    assert capfd.readouterr() == ("", "")


def test_an_open_that_does_not_answer_is_given_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(uninstall_terminal, "OPEN_TIMEOUT_SECONDS", 0.1)
    with pytest.raises(subprocess.TimeoutExpired):
        _run_open(["/bin/sleep", "5"])
