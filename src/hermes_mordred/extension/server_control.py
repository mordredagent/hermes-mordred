"""Start, restart and stop this home's login services for the browser extension (macOS).

The native host (:mod:`.native_host`) runs outside the extension server, so it
answers when the server is down. It controls two kinds of LaunchAgents, and only
those whose plist belongs to this home: the extension server and the small model.

A job is replaced by booting it out, waiting until launchd no longer knows it,
and bootstrapping it again. ``launchctl kickstart`` is never used: launchd holds
it back until the job's ``ThrottleInterval`` has passed. A label the user
disabled stays disabled; this module never enables it.

Replies carry fixed codes only, never launchctl's output.
"""

from __future__ import annotations

import contextlib
import re
import subprocess
import sys
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal, NoReturn

from .._core._file_lock import private_flock
from . import launch_agent
from .launch_agent import INSTALLER_JOB

Action = Literal["start", "restart", "stop"]
ACTIONS: Final[tuple[Action, ...]] = ("start", "restart", "stop")
LAUNCHCTL: Final = "/bin/launchctl"
#: Bounds for one launchctl call and for a whole action.
CALL_TIMEOUT_SECONDS: Final = 10.0
DEADLINE_SECONDS: Final = 40.0
#: In ``<home>/mordred``: one action, or an uninstall, at a time per home.
LOCK_FILE: Final = "server-control.lock"


class ControlError(Exception):
    """A refusal; ``code`` is the error code of the reply."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Agent:
    label: str
    plist: Path


def server_agent(home: Path, agents_dir: Path | None = None) -> Agent | None:
    """The extension server's login service, if its plist belongs to ``home``."""
    label = launch_agent.label_for(home)
    path = launch_agent.plist_path(label, agents_dir)
    return Agent(label, path) if launch_agent.agent_owner(path, home)[0] else None


def model_agents(home: Path, agents_dir: Path | None = None) -> list[Agent]:
    """The small model's login services that run from ``home``."""
    folder = launch_agent.plist_path(launch_agent.BASE_LABEL, agents_dir).parent
    found = sorted(folder.glob(f"{launch_agent.MODEL_PREFIX}*.plist"))
    return [Agent(path.stem, path) for path in found if launch_agent.agent_owner(path, home)[0]]


def bounded_runner(deadline: float) -> launch_agent.Runner:
    """launchctl, with every call ending before ``deadline`` (``time.monotonic``).

    A call that does not answer raises :class:`launch_agent.AgentError`: a
    nonzero result would read as "launchd no longer knows the job".
    """

    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        left = deadline - time.monotonic()
        if left <= 0:
            raise launch_agent.AgentError("launchctl ran out of time.")
        try:
            return subprocess.run(  # noqa: S603 - list argv, no shell; absolute system path
                [LAUNCHCTL, *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=min(CALL_TIMEOUT_SECONDS, left),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise launch_agent.AgentError(f"launchctl did not answer ({type(exc).__name__}).") from exc

    return run


def server_state(
    home: Path, *, agents_dir: Path | None = None, run: launch_agent.Runner | None = None
) -> Literal["running", "stopped"] | None:
    """Whether the server runs; ``None`` where :func:`control` cannot control it or launchd does not say."""
    try:
        if launch_agent._platform() != "darwin":
            return None
        agent = server_agent(home, agents_dir)
        if agent is None:
            return None
        if run is None:
            run = bounded_runner(time.monotonic() + CALL_TIMEOUT_SECONDS)
        shown = _status(agent, run)
    except launch_agent.AgentError:
        return None
    except Exception as exc:  # the server's address is worth more than its state: never fail the lookup
        _print_type(exc)
        return None
    return "running" if shown.pid is not None else "stopped"


def control(
    home: Path, action: object, *, agents_dir: Path | None = None, run: launch_agent.Runner | None = None
) -> dict[str, Any]:
    """Do ``action`` for the model, then the server, and return the reply; never raises."""
    if run is None:
        run = bounded_runner(time.monotonic() + DEADLINE_SECONDS)
    try:
        return _control(home, _action(action), agents_dir, run)
    except ControlError as exc:
        return {"ok": False, "error": exc.code}
    except launch_agent.AgentError:
        return {"ok": False, "error": "launchd_failed"}
    except Exception as exc:  # the browser gets a code, never a traceback
        _print_type(exc)
        return {"ok": False, "error": "launchd_failed"}


def _print_type(exc: Exception) -> None:
    """One line on stderr that names an unexpected failure, without its message."""
    with contextlib.suppress(OSError, ValueError):  # stderr may be closed
        print(f"mordred server control: {type(exc).__name__}", file=sys.stderr)


def _action(value: object) -> Action:
    for action in ACTIONS:
        if value == action:
            return action
    raise ControlError("invalid_request")


def _control(home: Path, action: Action, agents_dir: Path | None, run: launch_agent.Runner) -> dict[str, Any]:
    server = server_agent(home, agents_dir) if launch_agent._platform() == "darwin" else None
    if server is None:
        raise ControlError("control_unavailable")
    with one_at_a_time(home):
        if launch_agent.status(INSTALLER_JOB, agents_dir=agents_dir, run=run).pid is not None:
            raise ControlError("installer_running")
        if action != "stop" and _disabled(server.label, run):
            raise ControlError("service_disabled")
        models = [_model_loaded_after(agent, action, run) for agent in model_agents(home, agents_dir)]
        _apply(server, action, run)
    model = "absent" if not models else "running" if all(models) else "stopped"
    return {"ok": True, "server": "stopped" if action == "stop" else "running", "model": model}


@contextlib.contextmanager
def one_at_a_time(home: Path) -> Iterator[None]:
    """Hold this home's :data:`LOCK_FILE`, without waiting for it.

    ``hermes-mordred uninstall`` holds it too, so no server starts meanwhile.
    Raises ``ControlError``: ``busy`` when it is held, ``launchd_failed`` when
    the file cannot be opened safely. The ``mordred`` folder is never created.
    """

    def failed(_path: Path, exc: OSError | None = None) -> NoReturn:
        raise ControlError("busy" if isinstance(exc, BlockingIOError) else "launchd_failed") from exc

    path = home / "mordred" / LOCK_FILE
    with private_flock(
        path,
        blocking=False,
        on_unsafe=failed,
        on_open_error=failed,
        on_lock_error=failed,
        suppress_unlock_errors=True,  # closing the file releases the lock; the action is done
    ):
        yield


def _status(agent: Agent, run: launch_agent.Runner) -> launch_agent.AgentStatus:
    return launch_agent.status(agent.label, agents_dir=agent.plist.parent, run=run)


def _disabled(label: str, run: launch_agent.Runner) -> bool:
    """Whether the user disabled ``label``; launchctl prints ``disabled`` (``true`` on older macOS)."""
    shown = run(["print-disabled", launch_agent._domain()])
    if shown.returncode != 0:
        raise launch_agent.AgentError(f"launchctl did not list the disabled services (exit {shown.returncode}).")
    return re.search(rf'^\s*"{re.escape(label)}" => (?:disabled|true)\s*$', shown.stdout, re.MULTILINE) is not None


def _apply(agent: Agent, action: Action, run: launch_agent.Runner) -> None:
    """Bring one job to the state ``action`` asks for; raises ``AgentError`` when launchd does not."""
    shown = _status(agent, run)
    if action == "start" and shown.pid is not None:
        return
    if shown.loaded:
        try:
            launch_agent._unload(agent.label, run)
        except launch_agent.StillLoadedError:
            raise
        except launch_agent.AgentError:
            # A bootout can work without an answer in time, and the job then takes a while to end: a
            # restart that gives up there leaves it down.
            launch_agent._wait_unloaded(agent.label, run)
    if action == "stop":
        return
    try:
        launch_agent._load(agent.plist, run)
    except launch_agent.AgentError:
        # A job another program loaded meanwhile is what was asked for.
        if not _status(agent, run).loaded:
            raise


def _model_loaded_after(agent: Agent, action: Action, run: launch_agent.Runner) -> bool:
    """Apply ``action`` to the model; a failure is reported, and never keeps the server from its own.

    A disabled model is only ever stopped: launchd would not load it again after a bootout.
    """
    try:
        if action != "stop" and _disabled(agent.label, run):
            return _status(agent, run).pid is not None
        _apply(agent, action, run)
    except launch_agent.AgentError:
        try:
            return _status(agent, run).loaded
        except launch_agent.AgentError:
            return False
    return action != "stop"
