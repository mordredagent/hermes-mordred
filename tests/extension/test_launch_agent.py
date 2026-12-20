"""``hermes-mordred extension agent``: the LaunchAgent that starts ``extension serve`` at login."""

from __future__ import annotations

import contextlib
import plistlib
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NoReturn

import pytest

from hermes_mordred._core._file_lock import private_flock
from hermes_mordred.extension import launch_agent
from hermes_mordred.extension.launch_agent import AgentError, build_spec, install, label_for, status, uninstall


class Launchctl:
    """Records launchctl calls; ``print`` answers with ``printed`` (or fails when it is None)."""

    def __init__(self, printed: str | None = None, bootstrap_rc: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.printed = printed
        self.bootstrap_rc = bootstrap_rc

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(args))
        if args[0] == "print":
            rc = 0 if self.printed is not None else 113
            return subprocess.CompletedProcess(list(args), rc, self.printed or "", "")
        rc = self.bootstrap_rc if args[0] == "bootstrap" else 0
        return subprocess.CompletedProcess(list(args), rc, "", "")


ENV = {
    "PATH": "/usr/bin:/bin",
    "HERMES_HOME": "/ignored",
    "HERMES_MEMORY_KEY": "memory-secret",
    "MORDRED_RECALL_LLM_ENDPOINT": "http://127.0.0.1:8081/v1",
    "MORDRED_GMAIL_CLIENT_SECRET": "gmail-secret",
    "MORDRED_SEKEY_SIGN_HELPER": "/opt/helper",
    "HERMES_MORDRED_RUNTIME_PYTHON": "/opt/runtime/bin/python",
    "HERMES_MORDRED_SIGNING_KEY": "renamed-secret",
    "VENICE_API_KEY": "venice-secret",
}


def _venv(tmp_path: Path) -> Path:
    """A stand-in environment: its interpreter and the ``hermes-mordred`` script beside it."""
    bin_dir = tmp_path / "venv" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    for name in ("python", "hermes-mordred"):
        (bin_dir / name).write_text("#!/bin/sh\n")
    return bin_dir / "python"


def _spec(tmp_path: Path, **kwargs: object) -> launch_agent.AgentSpec:
    return build_spec(
        home=tmp_path / "home", environ=ENV, host="127.0.0.1", port=7788, python=str(_venv(tmp_path)), **kwargs
    )  # type: ignore[arg-type]


def test_the_plist_starts_serve_at_login_and_restarts_it_after_an_error(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    doc = plistlib.loads(spec.plist())
    bin_dir = tmp_path / "venv" / "bin"
    # The console script, not `-m`: Hermes's runtime bootstrap (database encryption) knows a process by that name.
    assert doc["ProgramArguments"] == [
        str(bin_dir / "python"),
        str(bin_dir / "hermes-mordred"),
        "extension",
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        "7788",
    ]
    assert doc["RunAtLoad"] is True and doc["KeepAlive"] == {"SuccessfulExit": False}
    assert doc["StandardErrorPath"] == str((tmp_path / "home").resolve() / "logs" / "extension-serve.log")
    assert doc["EnvironmentVariables"]["HERMES_HOME"] == str((tmp_path / "home").resolve())


def test_the_plist_holds_no_secret(tmp_path: Path) -> None:
    raw = _spec(tmp_path).plist()
    env = plistlib.loads(raw)["EnvironmentVariables"]
    assert set(env) == {
        "PATH",
        "HERMES_HOME",
        "MORDRED_RECALL_LLM_ENDPOINT",
        "MORDRED_SEKEY_SIGN_HELPER",
        # Renamed from MORDRED_HERMES_*, which the MORDRED_ prefix copied.
        "HERMES_MORDRED_RUNTIME_PYTHON",
    }
    for secret in (b"memory-secret", b"gmail-secret", b"venice-secret", b"renamed-secret"):
        assert secret not in raw


def test_an_env_script_is_sourced_at_start_never_copied(tmp_path: Path) -> None:
    script = tmp_path / "env.sh"
    script.write_text("HERMES_MEMORY_KEY=from-file\n")
    spec = _spec(tmp_path, env_script=script)
    args = plistlib.loads(spec.plist())["ProgramArguments"]
    assert args[:2] == ["/bin/sh", "-c"]
    assert args[4:6] == [str(script.resolve()), str(tmp_path / "venv" / "bin" / "python")]
    assert b"from-file" not in spec.plist()
    # The shell line exports what the file assigns and runs the server with its arguments.
    out = subprocess.run(
        [*args[:5], "/bin/sh", "-c", 'printf %s "$HERMES_MEMORY_KEY"'],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout == "from-file"
    with pytest.raises(AgentError):
        _spec(tmp_path, env_script=tmp_path / "missing.sh")


def test_an_environment_without_the_script_is_refused(tmp_path: Path) -> None:
    lone = tmp_path / "lone" / "bin" / "python"
    lone.parent.mkdir(parents=True)
    lone.write_text("#!/bin/sh\n")
    with pytest.raises(AgentError, match="hermes-mordred is not installed"):
        build_spec(home=tmp_path / "home", environ=ENV, host="127.0.0.1", port=7788, python=str(lone))


def test_each_home_gets_its_own_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    assert label_for(tmp_path / ".hermes") == "com.mordred.hermes_mordred.extension"
    dev = label_for(tmp_path / "dev" / "home")
    assert dev.startswith("com.mordred.hermes_mordred.extension.") and dev != label_for(tmp_path / "other")


def test_only_loopback_hosts_and_real_ports(tmp_path: Path) -> None:
    with pytest.raises(AgentError):
        build_spec(home=tmp_path, environ={}, host="0.0.0.0", port=7788)
    with pytest.raises(AgentError):
        build_spec(home=tmp_path, environ={}, host="127.0.0.1", port=0)


def test_install_replaces_a_loaded_agent_and_uninstall_removes_it(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    agents = tmp_path / "LaunchAgents"
    run = Launchctl()
    path = install(spec, agents_dir=agents, run=run)
    assert path == agents / f"{spec.label}.plist" and path.exists()
    assert [c[0] for c in run.calls] == ["bootout", "print", "bootstrap"]
    assert run.calls[2][2] == str(path)
    assert (spec.home / "logs").is_dir()

    assert uninstall(spec.label, agents_dir=agents, run=run) is True
    assert not path.exists()
    assert uninstall(spec.label, agents_dir=agents, run=run) is False


class StillThere(Launchctl):
    """``print`` keeps succeeding ``lingers`` times after the bootout, as a stopping job does."""

    def __init__(self, lingers: int) -> None:
        super().__init__(printed="state = running")
        self.lingers = lingers

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if args[0] == "print":
            if self.lingers == 0:
                self.printed = None
            self.lingers -= 1
        return super().__call__(args)


def test_install_waits_for_the_replaced_agent_to_go(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    naps: list[float] = []
    monkeypatch.setattr(launch_agent.time, "sleep", naps.append)
    run = StillThere(lingers=2)
    install(_spec(tmp_path), agents_dir=tmp_path / "LaunchAgents", run=run)
    assert [c[0] for c in run.calls] == ["bootout", "print", "print", "print", "bootstrap"]
    assert len(naps) == 2


def test_install_gives_up_when_launchd_keeps_the_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch_agent.time, "sleep", lambda _s: None)
    run = StillThere(lingers=10_000)
    with pytest.raises(AgentError, match="did not stop"):
        install(_spec(tmp_path), agents_dir=tmp_path / "LaunchAgents", run=run)
    assert "bootstrap" not in [c[0] for c in run.calls]


def test_a_failed_load_is_reported(tmp_path: Path) -> None:
    with pytest.raises(AgentError, match="could not load"):
        install(_spec(tmp_path), agents_dir=tmp_path / "LaunchAgents", run=Launchctl(bootstrap_rc=5))


def test_status_reads_what_launchd_reports(tmp_path: Path) -> None:
    agents = tmp_path / "LaunchAgents"
    printed = "gui/501/x = {\n\tstate = running\n\tpid = 4242\n\tlast exit code = (never exited)\n}\n"
    shown = status("x", agents_dir=agents, run=Launchctl(printed))
    assert (shown.loaded, shown.state, shown.pid, shown.last_exit) == (True, "running", 4242, "(never exited)")
    assert status("x", agents_dir=agents, run=Launchctl()).loaded is False


def test_files_under_protected_folders_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # A login service cannot read ~/Documents & co. without a privacy grant: the agent would only fail.
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "Documents" / "dev").mkdir(parents=True)
    script = tmp_path / "Documents" / "dev" / "env.sh"
    script.write_text("")
    with pytest.raises(AgentError, match="Documents"):
        build_spec(home=tmp_path / "Documents" / "dev" / "home", environ={}, host="127.0.0.1", port=7788)
    with pytest.raises(AgentError, match="Documents"):
        build_spec(home=tmp_path / "home", environ={}, host="127.0.0.1", port=7788, env_script=script)
    assert launch_agent.protected_folder(tmp_path / "Library" / "Mobile Documents" / "x") == "Library/Mobile Documents"
    assert launch_agent.protected_folder(tmp_path / ".hermes") is None


def test_start_up_window_only_for_a_home_set_up_with_attended_keys(tmp_path, monkeypatch):
    import sys

    from hermes_mordred.extension import __main__ as serve_main
    from hermes_mordred.keyvault import _presence

    if sys.platform != "darwin":
        pytest.skip("macOS presence")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    (tmp_path / "mordred").mkdir()
    opened = []
    monkeypatch.setattr(_presence, "open_window", lambda home, purpose: opened.append(purpose) or (lambda: None))
    serve_main._startup_window()()
    assert opened == []  # no marker: unattended or older homes keep their behaviour
    _presence.enable_operation_presence(tmp_path)
    serve_main._startup_window()()
    assert opened == ["startup"]


def test_start_up_opens_the_database_key_inside_its_window(monkeypatch, caplog):
    from hermes_mordred import dbcrypt
    from hermes_mordred.extension import __main__ as main

    calls = []

    class Provider:
        runtime_native = True

        def __call__(self):
            calls.append("unwrap")

    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", Provider())
    main._open_database_key()
    assert calls == ["unwrap"]

    class Failing(Provider):
        def __call__(self):
            raise RuntimeError("no Touch ID")

    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", Failing())
    main._open_database_key()  # logged, never raised: the first use asks instead
    assert "database key not opened at start (RuntimeError)" in caplog.text

    class Legacy(Provider):
        runtime_native = False

    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", Legacy())
    main._open_database_key()
    assert calls == ["unwrap"]
    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", None)
    main._open_database_key()


def test_managed_agent_runs_after_the_install_environment_is_removed(tmp_path: Path) -> None:
    """A login after rotation must use this home's Hermes launcher and retain the server options."""
    home = tmp_path / "managed home"
    python = _venv(home / "installs/abc/environments/first")
    launcher = home / "hermes-agent/.hermes/bin/hermes"
    launcher.parent.mkdir(parents=True)
    launcher.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    launcher.chmod(0o755)
    alias = tmp_path / "alias"
    alias.symlink_to(home, target_is_directory=True)
    spec = build_spec(
        home=alias, environ=ENV, host="127.0.0.1", port=47711, python=str(alias / python.relative_to(home))
    )
    doc = plistlib.loads(spec.plist())
    python.parent.rename(python.parent.with_name("removed"))
    run = subprocess.run(
        doc["ProgramArguments"], env=doc["EnvironmentVariables"], capture_output=True, text=True, check=True
    )
    assert run.stdout.splitlines() == [
        "--run-module",
        "hermes_mordred.extension",
        "--host",
        "127.0.0.1",
        "--port",
        "47711",
    ]


def test_managed_agent_refuses_a_missing_launcher_without_falling_back_to_the_venv(tmp_path: Path) -> None:
    """A missing launcher must not leave a plist pinned to a temporary interpreter."""
    python = _venv(tmp_path / "installs/abc/environments/first")
    with pytest.raises(AgentError, match="managed Hermes launcher"):
        launch_agent.select_server_command(tmp_path, python)
    assert launch_agent.select_server_command(tmp_path / "other", python)[0] == str(python)


@pytest.mark.parametrize("use_script", [False, True])
def test_managed_gateway_can_import_from_the_configured_pythonpath(tmp_path: Path, use_script: bool) -> None:
    """Probe an application import after Hermes replaces the path with its own dependencies."""
    home = tmp_path / "home"
    python = _venv(home / "installs/abc/environments/first")
    launcher = home / "hermes-agent/.hermes/bin/hermes"
    launcher.parent.mkdir(parents=True)
    modules = tmp_path / "local modules"
    modules.mkdir()
    (modules / "gateway_probe.py").write_text("VALUE = 'loaded'")
    script = tmp_path / "settings.sh"
    script.write_text(f"PYTHONPATH='{modules}'\n")
    launcher.write_text(f"""#!/bin/sh
export PYTHONPATH=/hermes/runtime
exec "{sys.executable}" -I -c '
import os
from hermes_mordred.extension import __main__ as gateway
def probe(**kwargs):
    import gateway_probe
    print(gateway_probe.VALUE, os.environ["PYTHONPATH"])
    return 0
gateway.serve = probe
gateway.main([])
'
""")
    launcher.chmod(0o755)
    spec = build_spec(
        home=home,
        environ={**ENV, "PYTHONPATH": "/unused" if use_script else str(modules)},
        host="127.0.0.1",
        port=47711,
        python=str(python),
        env_script=script if use_script else None,
    )
    run = subprocess.run(spec.program_arguments(), env=spec.env, capture_output=True, text=True)
    assert run.stdout.strip() == f"loaded /hermes/runtime:{modules}", run.stderr


LEGACY_MODULE = "mordred_hermes.extension"


def _agent_plist(home: Path, agents: Path, module: str, *, wrapped: bool) -> Path:
    """A managed agent's plist as an earlier release wrote it, running ``module``."""
    serve = [str(home / "hermes-agent/.hermes/bin/hermes"), "--run-module", module, "--host", "127.0.0.1"]
    arguments = [*launch_agent.launchers.SHELL_COMMAND, 'exec "$@"', "mordred-extension-serve", *serve]
    path = launch_agent.plist_path(label_for(home), agents)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        plistlib.dumps(
            {
                "Label": label_for(home),
                "ProgramArguments": arguments if wrapped else serve,
                "EnvironmentVariables": {"HERMES_HOME": str(home)},
                "KeepAlive": {"SuccessfulExit": False},
            }
        )
    )
    return path


@pytest.fixture
def on_macos(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")


@pytest.mark.usefixtures("on_macos")
@pytest.mark.parametrize("wrapped", [False, True])
def test_a_pre_rename_managed_agent_is_healed_and_reloaded(tmp_path: Path, wrapped: bool) -> None:
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    path = _agent_plist(home, agents, LEGACY_MODULE, wrapped=wrapped)
    before = plistlib.loads(path.read_bytes())
    run = Launchctl()

    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is True

    after = plistlib.loads(path.read_bytes())
    assert LEGACY_MODULE not in after["ProgramArguments"]
    assert after["ProgramArguments"] == [
        "hermes_mordred.extension" if arg == LEGACY_MODULE else arg for arg in before["ProgramArguments"]
    ]
    assert {k: v for k, v in after.items() if k != "ProgramArguments"} == {
        k: v for k, v in before.items() if k != "ProgramArguments"
    }
    assert [c[0] for c in run.calls] == ["bootout", "print", "bootstrap"]
    assert run.calls[0][1].endswith(f"/{label_for(home)}") and run.calls[2][2] == str(path)
    assert not path.with_suffix(".plist.tmp").exists()
    # Healed: a second pass has nothing to do.
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert len(run.calls) == 3


@pytest.mark.usefixtures("on_macos")
def test_a_current_agent_is_left_alone(tmp_path: Path) -> None:
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    path = _agent_plist(home, agents, "hermes_mordred.extension", wrapped=True)
    data = path.read_bytes()
    run = Launchctl()
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert path.read_bytes() == data and run.calls == []


@pytest.mark.usefixtures("on_macos")
def test_healing_without_an_agent_or_with_an_unreadable_plist_does_nothing(tmp_path: Path) -> None:
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    run = Launchctl()
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    path = launch_agent.plist_path(label_for(home), agents)
    path.parent.mkdir(parents=True)
    path.write_bytes(b"not a plist")
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert path.read_bytes() == b"not a plist" and run.calls == []


@pytest.mark.usefixtures("on_macos")
def test_a_healed_agent_that_does_not_load_is_reported(tmp_path: Path) -> None:
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    _agent_plist(home, agents, LEGACY_MODULE, wrapped=False)
    with pytest.raises(AgentError, match="could not load"):
        launch_agent.heal_legacy_module(home, agents_dir=agents, run=Launchctl(bootstrap_rc=5))


def test_healing_is_macos_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch_agent, "_platform", lambda: "linux")
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    path = _agent_plist(home, agents, LEGACY_MODULE, wrapped=False)
    data = path.read_bytes()
    run = Launchctl()
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert path.read_bytes() == data and run.calls == []


@pytest.mark.usefixtures("on_macos")
def test_a_legacy_module_inside_the_shell_command_string_is_healed(tmp_path: Path) -> None:
    """An agent that saved an env script or PYTHONPATH may carry the module inside its ``sh -c`` string."""
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    launcher = str(home / "hermes-agent/.hermes/bin/hermes")
    script = f'. "$1"; shift; exec {launcher} --run-module {LEGACY_MODULE} "$@"'
    path = launch_agent.plist_path(label_for(home), agents)
    path.parent.mkdir(parents=True)
    path.write_bytes(
        plistlib.dumps(
            {
                "Label": label_for(home),
                "ProgramArguments": ["/bin/sh", "-c", script, "mordred-extension-serve", "/env.sh", "--port", "1"],
            }
        )
    )
    run = Launchctl()

    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is True

    arguments = plistlib.loads(path.read_bytes())["ProgramArguments"]
    assert arguments[2] == f'. "$1"; shift; exec {launcher} --run-module hermes_mordred.extension "$@"'
    assert arguments[3:] == ["mordred-extension-serve", "/env.sh", "--port", "1"]
    assert [c[0] for c in run.calls] == ["bootout", "print", "bootstrap"]


def _unsafe(path: Path) -> NoReturn:
    raise AssertionError(f"unsafe lock {path}")


@pytest.mark.usefixtures("on_macos")
def test_a_second_process_does_not_heal_while_another_holds_the_lock(tmp_path: Path) -> None:
    """Two Hermes processes start after an update; only the lock holder touches launchd."""
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    path = _agent_plist(home, agents, LEGACY_MODULE, wrapped=False)
    data = path.read_bytes()
    (home / "mordred").mkdir(mode=0o700, parents=True)
    run = Launchctl()
    with private_flock(home / "mordred" / ".launch-agent.lock", on_unsafe=_unsafe):
        assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert path.read_bytes() == data and run.calls == []
    assert not path.with_suffix(".plist.tmp").exists()


@pytest.mark.usefixtures("on_macos")
def test_the_plist_is_read_again_under_the_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The legacy plist this process saw was healed by the lock holder before the lock came free."""
    home, agents = tmp_path / "home", tmp_path / "LaunchAgents"
    path = _agent_plist(home, agents, LEGACY_MODULE, wrapped=True)
    real_lock = launch_agent._heal_lock

    @contextlib.contextmanager
    def healed_meanwhile(lock_home: Path) -> Iterator[None]:
        _agent_plist(home, agents, "hermes_mordred.extension", wrapped=True)
        with real_lock(lock_home):
            yield

    monkeypatch.setattr(launch_agent, "_heal_lock", healed_meanwhile)
    run = Launchctl()
    assert launch_agent.heal_legacy_module(home, agents_dir=agents, run=run) is False
    assert LEGACY_MODULE not in str(plistlib.loads(path.read_bytes())["ProgramArguments"])
    assert run.calls == []
