"""``hermes-mordred extension agent`` — start ``extension serve`` at login (macOS LaunchAgent).

``install`` writes ``~/Library/LaunchAgents/<label>.plist`` and loads it into
the login session (``launchctl bootstrap gui/<uid>``). launchd then starts the
server at every login and starts it again when it exits with an error; a clean
stop (SIGTERM, exit 0) stays stopped. ``uninstall`` unloads and removes it;
``status`` reports what launchd knows.

At start the server opens its vault, which asks for Touch ID. With nobody at the
Mac the server keeps running with the vault locked, and the extension's Unlock
button asks again (:mod:`.vault_gate`).

One agent per Hermes home: the label is ``com.mordred.hermes_mordred.extension``
for ``~/.hermes`` and gets a short hash of the home's path for any other home,
so a development home and the real one never replace each other's agent.

The plist never holds a secret. It uses the managed Hermes launcher or a fixed
interpreter and its ``hermes-mordred`` script, and
copies a few settings from the installing shell: ``HERMES_HOME``, ``PATH``,
``PYTHONPATH``, ``LANG`` and the ``MORDRED_*`` and ``HERMES_MORDRED_*`` settings, except any whose name
says it is a key, secret, token, password or hash. Secrets belong in the vault's
``.env`` (injected when the vault opens). A development home that keeps them in
a shell file can pass ``--env-script``: the agent then sources that file at each
start, so its values stay in the file, not in the plist.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from ..config import launchers

BASE_LABEL: Final = "com.mordred.hermes_mordred.extension"
#: The labels of any other home's server, and of the small model's service (one per Mordred folder).
EXTENSION_PREFIX: Final = "com.mordred.hermes_mordred.extension."
MODEL_PREFIX: Final = "com.mordred.hermes_mordred.model-small."
#: The Mac package's install job. It rewrites and reloads the same services.
INSTALLER_JOB: Final = "com.mordred.installer.run"
#: The console script the agent runs. Hermes's runtime bootstrap (the ``.pth``
#: that installs database encryption into the process) recognises a process by
#: this name; ``python -m hermes_mordred.extension`` would run without it, and
#: the import store refuses such a process (``unprotected_process``).
CLI_NAME: Final = "hermes-mordred"
LOG_NAME: Final = "extension-serve.log"
#: Seconds launchd waits before starting the server again after it exited.
THROTTLE_SECONDS: Final = 30
#: How long to wait for launchd to let go of an agent that was booted out.
UNLOAD_WAIT_SECONDS: Final = 15.0
_UNLOAD_POLL_SECONDS: Final = 0.5
_COPIED: Final = ("HERMES_HOME", "PATH", launchers.PYTHON_PATH, "LANG")
#: ``HERMES_MORDRED_*`` are the renamed ``MORDRED_HERMES_*`` settings, copied as before.
_COPIED_PREFIXES: Final = ("MORDRED_", "HERMES_MORDRED_")
#: A name part (between underscores) that marks a secret: ``*_API_KEY``, ``*_CLIENT_SECRET``, …
_SECRET_NAME: Final = re.compile(
    r"(?:^|_)(?:KEY|SECRET|TOKEN|PASSWORD|PASSPHRASE|HASH|CREDENTIALS?)(?:_|$)", re.IGNORECASE
)

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class AgentError(Exception):
    """A refusal with a one-line, content-free message for the CLI."""


class StillLoadedError(AgentError):
    """launchd still knew a job after the whole wait for it."""


def _platform() -> str:
    """Platform admission seam; never patch process-global ``sys.platform``."""
    return sys.platform


#: Folders macOS privacy protection (TCC) keeps from a LaunchAgent unless the user grants access.
_PROTECTED_FOLDERS: Final = ("Documents", "Desktop", "Downloads", "Library/Mobile Documents")


def protected_folder(path: Path, user_home: Path | None = None) -> str | None:
    """The protected folder ``path`` lies in, else ``None``."""
    base = (user_home or Path.home()).resolve()
    resolved = path.expanduser().resolve()
    for folder in _PROTECTED_FOLDERS:
        if resolved.is_relative_to(base / folder):
            return folder
    return None


def label_for(home: Path) -> str:
    """The launchd label of ``home``'s agent."""
    if home.resolve() == (Path.home() / ".hermes").resolve():
        return BASE_LABEL
    return f"{BASE_LABEL}.{hashlib.sha256(str(home.resolve()).encode()).hexdigest()[:8]}"


def plist_path(label: str, agents_dir: Path | None = None) -> Path:
    return (agents_dir or Path.home() / "Library" / "LaunchAgents") / f"{label}.plist"


def resolved(path: Path) -> Path:
    """``path`` with its links followed, or as written when that fails (a loop, no access)."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


def same_path(text: str, home: Path) -> bool:
    """Whether the absolute path ``text`` names ``home``."""
    if text == str(home):
        return True
    candidate = Path(text)
    try:
        return candidate.is_absolute() and candidate.resolve() == home.resolve()
    except (OSError, RuntimeError):
        return False


def _load_plist(path: Path) -> dict[str, object] | None:
    """The property list in ``path``, or ``None`` when it does not hold one."""
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
    except Exception:  # an untrusted file: plistlib also raises ExpatError, AttributeError, ...
        return None
    return data if isinstance(data, dict) else None


def agent_owner(path: Path, home: Path) -> tuple[bool, str]:
    """Whether the login service ``path`` belongs to ``home``, and why not."""
    if path.is_symlink() or not path.is_file():
        return False, "not a regular file"
    data = _load_plist(path)
    if data is None or data.get("Label") != path.stem:
        return False, "its label does not match its file name"
    label = path.stem
    if label == BASE_LABEL or label.startswith(EXTENSION_PREFIX):
        env = data.get("EnvironmentVariables")
        where = env.get("HERMES_HOME") if isinstance(env, dict) else None
        where = where if isinstance(where, str) else data.get("WorkingDirectory")
        if isinstance(where, str) and same_path(where, home):
            return True, ""
        return False, "the extension server of another Hermes home"
    arguments = data.get("ProgramArguments")
    program = arguments[0] if isinstance(arguments, list) and arguments else None
    if isinstance(program, str) and _runs_from(program, home / "models" / "runtime"):
        return True, ""
    return False, "the model server of another Mordred folder"


def _runs_from(program: str, runtime: Path) -> bool:
    """Whether ``program`` lies in ``runtime`` as written: a venv's interpreter links to a Python outside it."""
    return ".." not in Path(program).parts and program.startswith((f"{runtime}/", f"{resolved(runtime)}/"))


def copied_environment(environ: Mapping[str, str], home: Path) -> dict[str, str]:
    """The settings the agent starts with: never a secret (see the module docstring)."""
    env = {name: environ[name] for name in _COPIED if environ.get(name)}
    for name, value in environ.items():
        if name.startswith(_COPIED_PREFIXES) and value and not _SECRET_NAME.search(name):
            env[name] = value
    env["HERMES_HOME"] = str(home.resolve())
    return env


@dataclass(frozen=True)
class AgentSpec:
    label: str
    home: Path
    command: tuple[str, ...]
    host: str
    port: int
    env: dict[str, str]
    env_script: Path | None = None

    @property
    def log_path(self) -> Path:
        return self.home / "logs" / LOG_NAME

    def program_arguments(self) -> list[str]:
        serve = [*self.command, "--host", self.host, "--port", str(self.port)]
        managed = self.command[1:] == launchers.EXTENSION_MODULE_ARGS
        save_path = managed and (self.env_script is not None or launchers.PYTHON_PATH in self.env)
        if self.env_script is None and not save_path:
            return serve
        source = launchers.SOURCE_SETTINGS if self.env_script else ""
        preserve = launchers.SAVE_AGENT_PATH if save_path else ""
        return [
            *launchers.SHELL_COMMAND,
            source + preserve + launchers.EXEC_SERVER,
            launchers.SERVER_COMMAND_NAME,
            *([str(self.env_script)] if self.env_script else []),
            *serve,
        ]

    def plist(self) -> bytes:
        return plistlib.dumps(
            {
                "Label": self.label,
                "ProgramArguments": self.program_arguments(),
                "EnvironmentVariables": self.env,
                "WorkingDirectory": str(self.home),
                "RunAtLoad": True,
                # Start again after an error exit; a clean stop (exit 0) stays stopped.
                "KeepAlive": {"SuccessfulExit": False},
                "ThrottleInterval": THROTTLE_SECONDS,
                # A login-session service that may show Touch ID prompts.
                "ProcessType": "Interactive",
                "StandardOutPath": str(self.log_path),
                "StandardErrorPath": str(self.log_path),
            }
        )


def select_server_command(home: Path, interpreter: Path) -> tuple[str, ...]:
    """Use Hermes bootstrap for this home's rotating venv, or the fixed environment's console script."""
    location = interpreter.parent.resolve() / interpreter.name
    if location.is_relative_to(home) and location.relative_to(home).match(launchers.MANAGED_INTERPRETER):
        launcher = home / launchers.HERMES_LAUNCHER
        if not launcher.is_file() or not os.access(launcher, os.X_OK):
            raise AgentError(launchers.MISSING_LAUNCHER.format(launcher=launcher))
        return (str(launcher), *launchers.EXTENSION_MODULE_ARGS)
    cli = interpreter.parent / CLI_NAME
    if not cli.is_file():
        raise AgentError(f"{CLI_NAME} is not installed next to {interpreter}; reinstall hermes-mordred.")
    return (str(interpreter), str(cli), "extension", "serve")


def build_spec(
    *,
    home: Path,
    environ: Mapping[str, str],
    host: str,
    port: int,
    env_script: Path | None = None,
    python: str | None = None,
) -> AgentSpec:
    from .api import _is_loopback_host

    if not _is_loopback_host(host):
        raise AgentError(f"refusing non-loopback host {host!r}; the protocol is localhost-only.")
    if not 0 < port <= 65535:
        raise AgentError(f"port must be 1-65535 (got {port}).")
    script = None
    if env_script is not None:
        script = env_script.expanduser().resolve()
        if not script.is_file():
            raise AgentError(f"--env-script {env_script} is not a file.")
    command = select_server_command(home.resolve(), Path(python or sys.executable))
    for what, path in (("the Hermes home", home), ("--env-script", script), ("the server executable", command[0])):
        if path is not None and (folder := protected_folder(Path(path))) is not None:
            raise AgentError(
                f"{what} is inside ~/{folder}, which macOS keeps from login services "
                "(privacy protection): the agent could not start. Use a home and files outside "
                "~/Documents, ~/Desktop, ~/Downloads and iCloud Drive."
            )
    return AgentSpec(
        label=label_for(home),
        home=home.resolve(),
        command=command,
        host=host,
        port=port,
        env=copied_environment(environ, home),
        env_script=script,
    )


def _launchctl(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["launchctl", *args], capture_output=True, text=True, check=False)  # noqa: S603, S607 - list argv, no shell; system tool resolved on PATH


def _domain() -> str:
    return f"gui/{os.getuid()}"


def install(spec: AgentSpec, *, agents_dir: Path | None = None, run: Runner = _launchctl) -> Path:
    """Write the plist and (re)load it; returns its path."""
    path = plist_path(spec.label, agents_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    spec.log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # An agent already loaded under this label is replaced, not doubled.
    _unload(spec.label, run)
    _write_plist(path, spec.plist())
    _load(path, run)
    return path


def _write_plist(path: Path, data: bytes) -> None:
    """Replace ``path`` in one step: launchd never reads a half-written plist."""
    tmp = path.with_suffix(".plist.tmp")
    tmp.write_bytes(data)
    tmp.chmod(0o644)
    tmp.replace(path)


def _load(path: Path, run: Runner) -> None:
    loaded = run(["bootstrap", _domain(), str(path)])
    if loaded.returncode != 0:
        raise AgentError(f"launchctl could not load {path.name} (exit {loaded.returncode}).")


def _unload(label: str, run: Runner) -> None:
    """Boot the agent out and wait until launchd no longer knows it.

    ``bootout`` returns before a running job is gone; bootstrapping the same
    label meanwhile fails (launchctl exit 5).
    """
    run(["bootout", f"{_domain()}/{label}"])
    _wait_unloaded(label, run)


def _wait_unloaded(label: str, run: Runner) -> None:
    waited = 0.0
    while run(["print", f"{_domain()}/{label}"]).returncode == 0:
        if waited >= UNLOAD_WAIT_SECONDS:
            raise StillLoadedError(f"launchd did not stop {label}; try again in a minute.")
        time.sleep(_UNLOAD_POLL_SECONDS)
        waited += _UNLOAD_POLL_SECONDS


def uninstall(label: str, *, agents_dir: Path | None = None, run: Runner = _launchctl) -> bool:
    """Remove and unload the agent; ``False`` when there was none.

    The plist goes first: without it nothing can load the agent again after the bootout.
    Raises ``AgentError`` with the command to run when launchd keeps the agent.
    """
    path = plist_path(label, agents_dir)
    installed = path.exists()
    if installed:
        path.unlink()
    try:
        _unload(label, run)
    except StillLoadedError as exc:
        raise AgentError(
            f"the login service's file {path} {'was removed' if installed else 'is already gone'}, but launchd "
            f"still runs {label}. Stop it with:\n  launchctl bootout {_domain()}/{label}"
        ) from exc
    return installed


@dataclass(frozen=True)
class AgentStatus:
    installed: bool
    loaded: bool
    state: str | None = None
    pid: int | None = None
    last_exit: str | None = None


def status(label: str, *, agents_dir: Path | None = None, run: Runner = _launchctl) -> AgentStatus:
    installed = plist_path(label, agents_dir).exists()
    shown = run(["print", f"{_domain()}/{label}"])
    if shown.returncode != 0:
        return AgentStatus(installed=installed, loaded=False)

    def field(name: str) -> str | None:
        found = re.search(rf"^\s*{re.escape(name)} = (.+)$", shown.stdout, re.MULTILINE)
        return found.group(1).strip() if found else None

    pid = field("pid")
    return AgentStatus(
        installed=installed,
        loaded=True,
        state=field("state"),
        pid=int(pid) if pid and pid.isdigit() else None,
        last_exit=field("last exit code"),
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def cli(action: str, *, host: str, port: int, env_script: str | None) -> int:
    from .._core._home import hermes_home

    if _platform() != "darwin":
        print("error: `extension agent` uses launchd and runs only on macOS.", file=sys.stderr)
        return 2
    home = Path(hermes_home())
    label = label_for(home)
    try:
        if action == "install":
            spec = build_spec(
                home=home,
                environ=os.environ,
                host=host,
                port=port,
                env_script=Path(env_script) if env_script else None,
            )
            path = install(spec)
            from . import native_host

            native_host.write_endpoint(home, spec.host, spec.port)  # the extension finds it here
            print(f"Installed {path}")
            print(f"Starts at login: ws://{spec.host}:{spec.port}/ext for {spec.home}")
            print(f"Settings copied: {', '.join(sorted(spec.env))}")
            if spec.env_script is not None:
                print(f"Sourced at each start: {spec.env_script}")
            print(f"Log: {spec.log_path}")
            print("It is starting now; approve Touch ID on this Mac to open the vault.")
            return 0
        if action == "uninstall":
            removed = uninstall(label)
            print(f"Removed the agent {label}." if removed else f"No agent {label} was installed.")
            return 0
        shown = status(label)
    except AgentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not shown.installed and not shown.loaded:
        print(f"No agent installed for {home} ({label}).")
        return 0
    print(f"Agent {label}: {'loaded' if shown.loaded else 'installed, not loaded'}")
    if shown.loaded:
        print(f"  state: {shown.state or 'unknown'}" + (f" (pid {shown.pid})" if shown.pid else ""))
        if shown.last_exit:
            print(f"  last exit: {shown.last_exit}")
    print(f"  log: {home / 'logs' / LOG_NAME}")
    return 0
