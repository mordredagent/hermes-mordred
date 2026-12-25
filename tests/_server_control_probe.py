"""What the browser extension's server control does while ``hermes-mordred uninstall`` runs (never the real launchd)."""

from __future__ import annotations

import os
import plistlib
import subprocess
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from hermes_mordred.extension import launch_agent
from hermes_mordred.extension.server_control import LOCK_FILE, control

BUSY = {"ok": False, "error": "busy"}
FAILED = {"ok": False, "error": "launchd_failed"}


def lock_path(home: Path) -> Path:
    return home / "mordred" / LOCK_FILE


@contextmanager
def held(path: Path) -> Iterator[None]:
    """Hold the lock as another process does: on a file description of its own; ``BlockingIOError`` when taken."""
    import fcntl

    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


class Browser:
    """Presses **Start** in the extension of ``home``, whose server is a login service in ``agents``."""

    def __init__(self, home: Path, agents: Path) -> None:
        self.home, self.agents = home, agents
        self.launchctl: list[list[str]] = []
        self.replies: list[dict[str, object]] = []
        label = launch_agent.label_for(home)
        self.plist = agents / f"{label}.plist"
        agents.mkdir(parents=True, exist_ok=True)
        self.plist.write_bytes(
            plistlib.dumps(
                {
                    "Label": label,
                    "ProgramArguments": [str(home / "hermes-agent/.hermes/bin/hermes"), "--run-module", "x"],
                    "EnvironmentVariables": {"HERMES_HOME": str(home)},
                    "WorkingDirectory": str(home),
                }
            )
        )

    def start(self) -> None:
        self.replies.append(control(self.home, "start", agents_dir=self.agents, run=self._run))

    def _run(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.launchctl.append(list(args))
        return subprocess.CompletedProcess(list(args), 113, "", "")
