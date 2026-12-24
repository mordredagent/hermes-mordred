"""Start, restart and stop of this home's login services, against a fake launchd (never the real one)."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from hermes_mordred.extension import launch_agent, server_control
from hermes_mordred.extension.launch_agent import EXTENSION_PREFIX, MODEL_PREFIX, AgentError
from hermes_mordred.extension.server_control import Agent, control, model_agents, server_agent, server_state

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="launchd services exist on macOS only")

MODEL = f"{MODEL_PREFIX}0123456789"
WRITES = ("bootstrap", "bootout", "kickstart", "kill", "enable", "disable")


@dataclass
class FakeLaunchd:
    """launchctl with the exit codes measured on macOS: the loaded jobs, their pids and the disabled labels."""

    #: Loaded labels, each with its pid (``None``: loaded, not running).
    jobs: dict[str, int | None] = field(default_factory=dict)
    disabled: set[str] = field(default_factory=set)
    #: The exit code of ``print-disabled``.
    disabled_code: int = 0
    #: How many ``print`` calls still find a job after its ``bootout``.
    linger: int = 0
    #: Labels ``bootout`` never removes.
    sticky: set[str] = field(default_factory=set)
    #: Labels ``bootstrap`` refuses.
    refuse: set[str] = field(default_factory=set)
    #: Labels another program loads just before our ``bootstrap``, which then fails.
    raced: set[str] = field(default_factory=set)
    #: Verbs that do not answer in time.
    silent: set[str] = field(default_factory=set)
    calls: list[list[str]] = field(default_factory=list)
    leaving: dict[str, int] = field(default_factory=dict)

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        self.calls.append(argv)
        if argv[0] in self.silent:
            raise AgentError("launchctl did not answer in time.")
        code, out = getattr(self, "_" + argv[0].replace("-", "_"))(argv)
        return subprocess.CompletedProcess(argv, code, out, "")

    def _print(self, argv: list[str]) -> tuple[int, str]:
        label = argv[1].rsplit("/", 1)[1]
        if label in self.leaving:
            self.leaving[label] -= 1
            if self.leaving[label] < 0:
                del self.leaving[label], self.jobs[label]
        if label not in self.jobs:
            return 113, ""
        pid = self.jobs[label]
        running = "" if pid is None else f"\tpid = {pid}\n"
        return 0, f"{argv[1]} = {{\n\tstate = {'running' if pid else 'not running'}\n{running}\tstate = active\n}}\n"

    def _print_disabled(self, argv: list[str]) -> tuple[int, str]:
        rows = "".join(f'\t\t"{label}" => disabled\n' for label in sorted(self.disabled))
        return self.disabled_code, f'\tdisabled services = {{\n\t\t"com.example.other" => enabled\n{rows}\t}}\n'

    def _bootout(self, argv: list[str]) -> tuple[int, str]:
        label = argv[1].rsplit("/", 1)[1]
        if label not in self.jobs:
            return 3, ""
        if label not in self.sticky:
            self.leaving[label] = self.linger
        return 0, ""

    def _bootstrap(self, argv: list[str]) -> tuple[int, str]:
        label = Path(argv[2]).stem
        if label in self.raced:
            self.jobs[label] = 77
        if label in self.jobs or label in self.disabled or label in self.refuse:
            return 5, ""
        self.jobs[label] = 99
        return 0, ""

    @property
    def writes(self) -> list[tuple[str, str]]:
        """What was changed, in order: ``(verb, label)``."""
        return [
            (argv[0], Path(argv[2]).stem if argv[0] == "bootstrap" else argv[1].rsplit("/", 1)[1])
            for argv in self.calls
            if argv[0] in WRITES
        ]


def write_server_plist(agents: Path, home: Path, *, label: str | None = None, name: str | None = None) -> str:
    label = label or launch_agent.label_for(home)
    agents.mkdir(parents=True, exist_ok=True)
    data = {
        "Label": label,
        "ProgramArguments": ["/bin/hermes-mordred", "extension", "serve"],
        "EnvironmentVariables": {"HERMES_HOME": str(home)},
        "WorkingDirectory": str(home),
    }
    (agents / f"{name or label}.plist").write_bytes(plistlib.dumps(data))
    return label


def write_model_plist(agents: Path, home: Path, label: str = MODEL) -> str:
    agents.mkdir(parents=True, exist_ok=True)
    program = home / "models" / "runtime" / "bin" / "python"
    (agents / f"{label}.plist").write_bytes(
        plistlib.dumps({"Label": label, "ProgramArguments": [str(program), "-m", "mlx_vlm.server"]})
    )
    return label


@dataclass
class Mac:
    home: Path
    agents: Path
    launchd: FakeLaunchd
    server: str

    def control(self, action: object) -> dict[str, object]:
        return control(self.home, action, agents_dir=self.agents, run=self.launchd)

    def state(self) -> str | None:
        return server_state(self.home, agents_dir=self.agents, run=self.launchd)


@pytest.fixture
def bare(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mac:
    """A home with the extension server's login service and no model service, as on macOS."""
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    monkeypatch.setattr(launch_agent.time, "sleep", lambda _seconds: None)
    home = tmp_path / "home"
    (home / "mordred").mkdir(parents=True)
    agents = tmp_path / "agents"
    return Mac(home, agents, FakeLaunchd(), write_server_plist(agents, home))


@pytest.fixture
def mac(bare: Mac) -> Mac:
    """The same home with the small model's login service."""
    write_model_plist(bare.agents, bare.home)
    return bare


def _running(mac: Mac) -> None:
    mac.launchd.jobs = {mac.server: 11, MODEL: 12}


# --- which services are this home's --------------------------------------------------------


def test_the_server_service_of_this_home_is_found(mac: Mac) -> None:
    assert mac.server.startswith(EXTENSION_PREFIX)
    assert server_agent(mac.home, mac.agents) == Agent(mac.server, mac.agents / f"{mac.server}.plist")


def test_the_bare_label_serves_the_default_hermes_home(bare: Mac, tmp_path: Path) -> None:
    home = tmp_path / "user" / ".hermes"
    home.mkdir(parents=True)
    assert write_server_plist(bare.agents, home) == launch_agent.BASE_LABEL
    found = server_agent(home, bare.agents)
    assert found is not None and found.label == launch_agent.BASE_LABEL
    write_server_plist(bare.agents, tmp_path / "other", label=launch_agent.BASE_LABEL)
    assert server_agent(home, bare.agents) is None


def test_a_server_service_that_is_not_provably_this_homes_is_refused(mac: Mac, tmp_path: Path) -> None:
    path = mac.agents / f"{mac.server}.plist"
    real = tmp_path / "elsewhere.plist"
    path.rename(real)
    assert server_agent(mac.home, mac.agents) is None  # missing
    path.symlink_to(real)
    assert server_agent(mac.home, mac.agents) is None  # a link
    path.unlink()
    write_server_plist(mac.agents, tmp_path / "other", label=mac.server)
    assert server_agent(mac.home, mac.agents) is None  # names another home
    write_server_plist(mac.agents, mac.home, label=f"{EXTENSION_PREFIX}ffffffff", name=mac.server)
    assert server_agent(mac.home, mac.agents) is None  # Label is not the file's name
    path.write_bytes(b"not a plist")
    assert server_agent(mac.home, mac.agents) is None
    assert mac.control("start") == {"ok": False, "error": "control_unavailable"}
    assert mac.launchd.calls == []


def test_only_the_model_services_that_run_from_this_home_are_found(mac: Mac, tmp_path: Path) -> None:
    write_model_plist(mac.agents, tmp_path / "other", f"{MODEL_PREFIX}aaaaaaaaaa")
    linked = mac.agents / f"{MODEL_PREFIX}bbbbbbbbbb.plist"
    linked.symlink_to(mac.agents / f"{MODEL}.plist")
    assert model_agents(mac.home, mac.agents) == [Agent(MODEL, mac.agents / f"{MODEL}.plist")]
    assert model_agents(mac.home, tmp_path / "missing") == []


def test_a_model_service_runs_from_this_home_by_the_path_as_written(mac: Mac, tmp_path: Path) -> None:
    """A venv's interpreter is a link to a Python outside it; a path that climbs out is not this home's."""
    program = mac.home / "models" / "runtime" / "bin" / "python"
    program.parent.mkdir(parents=True)
    program.symlink_to(tmp_path / "python3.11")
    assert [agent.label for agent in model_agents(mac.home, mac.agents)] == [MODEL]
    outside = f"{mac.home}/models/runtime/../../../other/bin/python"
    (mac.agents / f"{MODEL}.plist").write_bytes(plistlib.dumps({"Label": MODEL, "ProgramArguments": [outside]}))
    assert model_agents(mac.home, mac.agents) == []


# --- the state in ``discover`` ---------------------------------------------------------------


def test_the_server_state_is_running_only_with_a_pid(mac: Mac) -> None:
    assert mac.state() == "stopped"  # not loaded
    mac.launchd.jobs[mac.server] = None
    assert mac.state() == "stopped"  # loaded, not running
    mac.launchd.jobs[mac.server] = 11
    assert mac.state() == "running"
    assert mac.launchd.writes == []


def test_there_is_no_server_state_where_the_server_cannot_be_controlled(
    mac: Mac, monkeypatch: pytest.MonkeyPatch
) -> None:
    mac.launchd.silent = {"print"}
    assert mac.state() is None
    mac.launchd.silent = set()
    monkeypatch.setattr(launch_agent, "_platform", lambda: "linux")
    assert mac.state() is None
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    (mac.agents / f"{mac.server}.plist").unlink()
    assert mac.state() is None


def test_an_unexpected_failure_of_the_state_is_named_without_its_message(
    mac: Mac, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(_args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        raise TypeError("private detail")

    assert server_state(mac.home, agents_dir=mac.agents, run=broken) is None
    assert capsys.readouterr() == ("", "mordred server control: TypeError\n")


# --- start -------------------------------------------------------------------------------------


def test_start_loads_what_is_not_loaded_the_server_last(mac: Mac) -> None:
    assert mac.control("start") == {"ok": True, "server": "running", "model": "running"}
    assert mac.launchd.writes == [("bootstrap", MODEL), ("bootstrap", mac.server)]


def test_start_replaces_a_loaded_job_that_does_not_run(mac: Mac) -> None:
    """Never ``kickstart``: launchd holds that back until ThrottleInterval has passed."""
    mac.launchd.jobs = {mac.server: None, MODEL: None}
    mac.launchd.linger = 2
    assert mac.control("start") == {"ok": True, "server": "running", "model": "running"}
    assert mac.launchd.writes == [
        ("bootout", MODEL),
        ("bootstrap", MODEL),
        ("bootout", mac.server),
        ("bootstrap", mac.server),
    ]


def test_start_leaves_running_services_alone(mac: Mac) -> None:
    _running(mac)
    assert mac.control("start") == {"ok": True, "server": "running", "model": "running"}
    assert mac.launchd.writes == []
    assert mac.launchd.jobs == {mac.server: 11, MODEL: 12}


# --- restart -------------------------------------------------------------------------------------


def test_restart_waits_until_each_job_is_gone_and_loads_it_again(mac: Mac) -> None:
    _running(mac)
    mac.launchd.linger = 3
    assert mac.control("restart") == {"ok": True, "server": "running", "model": "running"}
    assert mac.launchd.writes == [
        ("bootout", MODEL),
        ("bootstrap", MODEL),
        ("bootout", mac.server),
        ("bootstrap", mac.server),
    ]
    assert mac.launchd.jobs == {mac.server: 99, MODEL: 99}


def test_restart_of_stopped_services_loads_them(mac: Mac) -> None:
    assert mac.control("restart") == {"ok": True, "server": "running", "model": "running"}
    assert [write for write in mac.launchd.writes if write[0] == "bootstrap"] == [
        ("bootstrap", MODEL),
        ("bootstrap", mac.server),
    ]


# --- stop ----------------------------------------------------------------------------------------


def test_stop_unloads_both_and_waits_for_them(mac: Mac) -> None:
    _running(mac)
    mac.launchd.linger = 2
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "stopped"}
    assert mac.launchd.writes == [("bootout", MODEL), ("bootout", mac.server)]
    assert mac.launchd.jobs == {}


def test_stop_unloads_a_job_that_is_loaded_but_does_not_run(mac: Mac) -> None:
    mac.launchd.jobs = {mac.server: None}
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "stopped"}
    assert mac.launchd.writes == [("bootout", mac.server)]


def test_stop_when_stopped_changes_nothing(mac: Mac) -> None:
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "stopped"}
    assert mac.launchd.writes == []


# --- the model is informational --------------------------------------------------------------------


@pytest.mark.parametrize(("action", "server"), [("start", "running"), ("restart", "running"), ("stop", "stopped")])
def test_a_home_without_a_model_service_controls_the_server_only(bare: Mac, action: str, server: str) -> None:
    assert bare.control(action) == {"ok": True, "server": server, "model": "absent"}
    assert all(label == bare.server for _verb, label in bare.launchd.writes)


@pytest.mark.parametrize("action", ["start", "restart"])
def test_a_model_that_does_not_start_does_not_stop_the_server_from_starting(mac: Mac, action: str) -> None:
    mac.launchd.refuse = {MODEL}
    assert mac.control(action) == {"ok": True, "server": "running", "model": "stopped"}
    assert mac.launchd.jobs == {mac.server: 99}


def test_a_disabled_model_is_reported_not_refused(mac: Mac) -> None:
    mac.launchd.disabled = {MODEL}
    assert mac.control("start") == {"ok": True, "server": "running", "model": "stopped"}


@pytest.mark.parametrize(("pid", "model"), [(12, "running"), (None, "stopped")])
@pytest.mark.parametrize("action", ["start", "restart"])
def test_a_disabled_model_that_is_loaded_is_left_alone(mac: Mac, action: str, pid: int | None, model: str) -> None:
    """launchd would refuse to load it again after the bootout."""
    mac.launchd.jobs = {mac.server: 11, MODEL: pid}
    mac.launchd.disabled = {MODEL}
    assert mac.control(action) == {"ok": True, "server": "running", "model": model}
    assert mac.launchd.jobs[MODEL] == pid
    assert all(label == mac.server for _verb, label in mac.launchd.writes)


def test_a_disabled_model_can_still_be_stopped(mac: Mac) -> None:
    _running(mac)
    mac.launchd.disabled = {MODEL}
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "stopped"}
    assert mac.launchd.jobs == {}


def test_a_model_that_does_not_stop_is_reported(mac: Mac) -> None:
    _running(mac)
    mac.launchd.sticky = {MODEL}
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "running"}


# --- refusals ----------------------------------------------------------------------------------------


def test_a_server_that_launchd_does_not_load_is_a_failure(mac: Mac) -> None:
    mac.launchd.refuse = {mac.server}
    assert mac.control("start") == {"ok": False, "error": "launchd_failed"}


def test_a_server_someone_else_loaded_meanwhile_counts_as_started(mac: Mac) -> None:
    mac.launchd.raced = {mac.server}
    assert mac.control("start") == {"ok": True, "server": "running", "model": "running"}


@pytest.mark.parametrize("action", ["start", "restart"])
def test_a_disabled_server_is_refused_before_anything_stops(mac: Mac, action: str) -> None:
    _running(mac)
    mac.launchd.disabled = {mac.server}
    assert mac.control(action) == {"ok": False, "error": "service_disabled"}
    assert mac.launchd.writes == []


def test_a_disabled_server_can_still_be_stopped(mac: Mac) -> None:
    _running(mac)
    mac.launchd.disabled = {mac.server}
    assert mac.control("stop") == {"ok": True, "server": "stopped", "model": "stopped"}


@pytest.mark.parametrize(("value", "disabled"), [("disabled", True), ("true", True), ("enabled", False)])
def test_both_forms_of_launchctls_disabled_list_are_read(mac: Mac, value: str, disabled: bool) -> None:
    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if args[0] == "print-disabled":
            return subprocess.CompletedProcess(list(args), 0, f'\t"{mac.server}" => {value}\n', "")
        return mac.launchd(args)

    reply = control(mac.home, "start", agents_dir=mac.agents, run=run)
    assert reply.get("error") == ("service_disabled" if disabled else None)


@pytest.mark.parametrize("action", ["start", "restart"])
def test_nothing_changes_when_launchd_does_not_say_what_is_disabled(mac: Mac, action: str) -> None:
    _running(mac)
    mac.launchd.disabled_code = 1
    assert mac.control(action) == {"ok": False, "error": "launchd_failed"}
    assert mac.launchd.writes == []


@pytest.mark.parametrize("action", ["start", "restart", "stop"])
def test_nothing_changes_while_the_installer_runs(mac: Mac, action: str) -> None:
    _running(mac)
    mac.launchd.jobs[server_control.INSTALLER_JOB] = 500
    assert mac.control(action) == {"ok": False, "error": "installer_running"}
    assert mac.launchd.writes == []


def test_a_finished_installer_job_does_not_block(mac: Mac) -> None:
    mac.launchd.jobs[server_control.INSTALLER_JOB] = None  # stays registered without a pid
    assert mac.control("start")["ok"] is True


def test_one_action_at_a_time_per_home(mac: Mac) -> None:
    import fcntl

    lock = mac.home / "mordred" / server_control.LOCK_FILE
    fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert mac.control("restart") == {"ok": False, "error": "busy"}
        assert mac.launchd.calls == []
    finally:
        os.close(fd)
    assert mac.control("start")["ok"] is True
    assert mac.control("stop")["ok"] is True  # released after each action


def test_the_lock_is_held_while_launchctl_runs(mac: Mac) -> None:
    import fcntl

    refused: list[str] = []

    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if args[0] == "bootstrap":
            fd = os.open(mac.home / "mordred" / server_control.LOCK_FILE, os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            refused.append(Path(args[2]).stem)
        return mac.launchd(args)

    assert control(mac.home, "start", agents_dir=mac.agents, run=run)["ok"] is True
    assert refused == [MODEL, mac.server]


def test_a_failing_unlock_does_not_hide_what_was_done(mac: Mac, monkeypatch: pytest.MonkeyPatch) -> None:
    import fcntl

    real = fcntl.flock

    def flock(fd: int, operation: int) -> None:
        if operation == fcntl.LOCK_UN:
            raise OSError(5, "Input/output error")
        real(fd, operation)

    monkeypatch.setattr(fcntl, "flock", flock)
    assert mac.control("start")["ok"] is True


def test_a_lock_file_others_can_read_is_refused(mac: Mac) -> None:
    lock = mac.home / "mordred" / server_control.LOCK_FILE
    lock.touch()
    lock.chmod(0o644)
    assert mac.control("start") == {"ok": False, "error": "launchd_failed"}
    assert mac.launchd.calls == []


def test_a_planted_lock_file_is_not_followed(mac: Mac, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    (mac.home / "mordred" / server_control.LOCK_FILE).symlink_to(victim)
    assert mac.control("start") == {"ok": False, "error": "launchd_failed"}
    assert not victim.exists() and mac.launchd.calls == []


@pytest.mark.parametrize("action", ["restart", "stop"])
def test_a_server_launchd_never_lets_go_of_is_a_failure(mac: Mac, action: str) -> None:
    _running(mac)
    mac.launchd.sticky = {mac.server}
    assert mac.control(action) == {"ok": False, "error": "launchd_failed"}
    assert ("bootstrap", mac.server) not in mac.launchd.writes


def test_a_job_that_stays_is_waited_for_once(bare: Mac) -> None:
    """A second wait would use up the time of the action."""
    bare.launchd.jobs = {bare.server: 11}
    bare.launchd.sticky = {bare.server}
    assert bare.control("stop") == {"ok": False, "error": "launchd_failed"}
    looks = sum(argv[0] == "print" and argv[1].endswith(bare.server) for argv in bare.launchd.calls)
    assert looks <= launch_agent.UNLOAD_WAIT_SECONDS / launch_agent._UNLOAD_POLL_SECONDS + 3


def test_after_a_bootout_without_an_answer_a_launchctl_that_stays_silent_is_asked_once(bare: Mac) -> None:
    """Each call may take ten seconds."""
    bare.launchd.jobs = {bare.server: 11}

    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if args[0] == "bootout":
            bare.launchd.silent = {"print", "bootout", "bootstrap"}
        return bare.launchd(args)

    assert control(bare.home, "restart", agents_dir=bare.agents, run=run) == {"ok": False, "error": "launchd_failed"}
    verbs = [argv[0] for argv in bare.launchd.calls]
    assert verbs[verbs.index("bootout") :] == ["bootout", "print"]


@pytest.mark.parametrize("verb", ["bootout", "print"])
def test_a_job_that_does_not_go_after_a_call_without_an_answer_is_a_failure(bare: Mac, verb: str) -> None:
    bare.launchd.jobs = {bare.server: 11}
    bare.launchd.sticky = {bare.server}
    failed: list[str] = []

    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        done = bare.launchd(args)
        if args[0] == verb and bare.launchd.writes and not failed:
            failed.append(verb)
            raise AgentError("launchctl did not answer in time.")
        return done

    assert control(bare.home, "restart", agents_dir=bare.agents, run=run) == {"ok": False, "error": "launchd_failed"}
    assert failed == [verb] and bare.launchd.writes == [("bootout", bare.server)]


@pytest.mark.parametrize("linger", [0, 5])  # polls that still find the job as it shuts down
@pytest.mark.parametrize(("action", "jobs"), [("restart", {"server": 99, "model": 99}), ("stop", {})])
def test_a_bootout_that_worked_without_an_answer_does_not_end_the_action(
    mac: Mac, action: str, jobs: dict[str, int], linger: int
) -> None:
    """Ending a restart there would leave the server down."""
    mac.launchd.linger = linger

    def run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        done = mac.launchd(args)
        if args[0] == "bootout":
            raise AgentError("launchctl did not answer in time.")
        return done

    _running(mac)
    state = "stopped" if action == "stop" else "running"
    reply = control(mac.home, action, agents_dir=mac.agents, run=run)
    assert reply == {"ok": True, "server": state, "model": state}
    assert mac.launchd.jobs == {{"server": mac.server, "model": MODEL}[name]: pid for name, pid in jobs.items()}


@pytest.mark.parametrize("verb", ["print", "print-disabled", "bootout", "bootstrap"])
def test_a_launchctl_that_does_not_answer_is_a_failure_not_an_exception(mac: Mac, verb: str) -> None:
    mac.launchd.jobs = {mac.server: None}
    mac.launchd.silent = {verb}
    assert mac.control("restart") == {"ok": False, "error": "launchd_failed"}


def test_an_unexpected_failure_is_a_code_and_one_line_without_details(
    mac: Mac, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(_args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        raise TypeError("private detail")

    reply = control(mac.home, "start", agents_dir=mac.agents, run=broken)
    assert reply == {"ok": False, "error": "launchd_failed"}
    assert capsys.readouterr() == ("", "mordred server control: TypeError\n")
    assert mac.control("start")["ok"] is True  # the lock is free again
    mac.launchd.silent = {"print"}
    assert mac.control("stop") == {"ok": False, "error": "launchd_failed"}
    assert capsys.readouterr() == ("", "")  # an expected refusal prints nothing


@pytest.mark.parametrize("action", [None, "", "START", "kickstart", 1, True, ["start"], {"start": 1}])
def test_only_the_three_actions_are_accepted(mac: Mac, action: object) -> None:
    assert mac.control(action) == {"ok": False, "error": "invalid_request"}
    assert mac.launchd.calls == []


def test_there_is_no_control_off_macos(mac: Mac, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launch_agent, "_platform", lambda: "linux")
    assert mac.control("start") == {"ok": False, "error": "control_unavailable"}
    assert mac.launchd.calls == []


# --- the real runner, on a stand-in for launchctl ----------------------------------------------------


def _stand_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Path:
    script = tmp_path / "launchctl"
    script.write_text(f"#!/bin/sh\n{body}\n")
    script.chmod(0o755)
    monkeypatch.setattr(server_control, "LAUNCHCTL", str(script))
    return script


def test_the_runner_captures_what_launchctl_prints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    _stand_in(tmp_path, monkeypatch, "printf 'pid = 1 \\377\\n'; echo problem >&2; exit 7")
    result = server_control.bounded_runner(time.monotonic() + 30)(["print", "x"])
    assert result.returncode == 7 and result.stdout.startswith("pid = 1 ")
    assert capfd.readouterr() == ("", "")


def test_the_runner_raises_when_a_call_takes_too_long(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stand_in(tmp_path, monkeypatch, "exec sleep 30")
    monkeypatch.setattr(server_control, "CALL_TIMEOUT_SECONDS", 0.2)
    with pytest.raises(AgentError):
        server_control.bounded_runner(time.monotonic() + 30)(["print", "x"])


def test_the_runner_starts_nothing_after_the_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ran = tmp_path / "ran"
    _stand_in(tmp_path, monkeypatch, f"touch '{ran}'")
    with pytest.raises(AgentError):
        server_control.bounded_runner(time.monotonic() - 1)(["print", "x"])
    assert not ran.exists()


def test_the_runner_raises_when_launchctl_cannot_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_control, "LAUNCHCTL", str(tmp_path / "missing"))
    with pytest.raises(AgentError):
        server_control.bounded_runner(time.monotonic() + 30)(["print", "x"])


def test_a_whole_action_is_bounded(mac: Mac, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stand_in(tmp_path, monkeypatch, "exit 0")
    monkeypatch.setattr(server_control, "DEADLINE_SECONDS", 0.0)
    assert control(mac.home, "start", agents_dir=mac.agents) == {"ok": False, "error": "launchd_failed"}
