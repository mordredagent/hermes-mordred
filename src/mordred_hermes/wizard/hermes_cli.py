"""``hermes-mordred hermes ARGS...``: run Hermes itself, with ARGS passed on unchanged.

Only the standalone ``hermes-mordred`` entry point routes here (see
:func:`mordred_hermes.wizard.cli.main`); the ``hermes mordred`` tree that Hermes
registers never offers it. ``update`` is refused when the standalone installer
pinned this Hermes (``<home>/mordred/pinned-hermes``): a newer Hermes may lack
what Mordred needs, so it is updated only by running the installer again.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

from .._core._home import hermes_home
from ..config.launchers import HERMES_LAUNCHER, PINNED_HERMES_MARKER
from . import _term

#: The shell's exit status for a command that was not found.
EXIT_NOT_FOUND = 127
#: The shell's exit status for a command that was found but could not run.
EXIT_CANNOT_RUN = 126


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def find_hermes(home: Path) -> Path | None:
    """Return the first Hermes executable for ``home``, or ``None`` when there is none.

    Order: the managed launcher, the checkout's venv, the interpreter running
    this command, then ``hermes`` on PATH.
    """
    windows = sys.platform == "win32"
    name = "hermes.exe" if windows else "hermes"
    candidates = (
        home / HERMES_LAUNCHER,
        home / "hermes-agent" / "venv" / ("Scripts" if windows else "bin") / name,
        Path(sys.executable).parent / name,
    )
    for candidate in candidates:
        if _is_executable(candidate):
            return candidate
    found = shutil.which("hermes")
    return Path(found) if found else None


def _pinned_commit(home: Path) -> str | None:
    """Return the pinned hermes-agent commit (shortened), or ``None`` when Hermes is not pinned."""
    marker = home / PINNED_HERMES_MARKER
    if not marker.exists():
        return None
    try:
        commit = marker.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        commit = ""
    return commit[:8] or "unknown"


def run(args: list[str]) -> int:
    """Run Hermes with ``args``; on POSIX this replaces the process and never returns on success."""
    home = hermes_home()
    if args[:1] == ["update"]:
        commit = _pinned_commit(home)
        if commit is not None:
            print(
                f"hermes-mordred: this Hermes is pinned for Mordred (hermes-agent {commit}); "
                "update it by running the Mordred installer again.",
                file=sys.stderr,
            )
            return 1
    hermes = find_hermes(home)
    if hermes is None:
        _term.emit_error(f"Hermes was not found (looked in {home / HERMES_LAUNCHER}, its venv and PATH).")
        return EXIT_NOT_FOUND
    command = [str(hermes), *args]
    if sys.platform == "win32":
        # Windows has no exec: wait for Hermes, and let it alone handle Ctrl+C.
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            return subprocess.call(command)  # noqa: S603 - list argv, no shell; the user's own Hermes
        except OSError as exc:
            _term.emit_error(f"Could not start Hermes at {hermes}: {exc}")
            return EXIT_CANNOT_RUN
        finally:
            signal.signal(signal.SIGINT, previous)
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        os.execv(command[0], command)  # noqa: S606 - replaces this process with the user's own Hermes
    except OSError as exc:
        _term.emit_error(f"Could not start Hermes at {hermes}: {exc}")
        return EXIT_CANNOT_RUN
