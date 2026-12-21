"""The headline model's server, started on demand and stopped once idle (no real process is started)."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.recall import model_server
from hermes_mordred.recall.headlines import HeadlineTarget, HeadlineWriter
from hermes_mordred.recall.model_server import OnDemandServer

BASE = "http://127.0.0.1:8081/v1"
ARGV = ["/bin/sh", "-c", "serve the model"]


class _Proc:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.code: int | None = None

    def poll(self) -> int | None:
        return self.code


class _World:
    """A fake clock, endpoint and process table."""

    def __init__(self, *, loads_in: float = 3.0, answering: bool = False) -> None:
        self.now = 0.0
        self.loads_in = loads_in
        self.answering = answering
        self.started_at: float | None = None
        self.procs: list[_Proc] = []
        self.signals: list[tuple[int, int, bool]] = []
        self.live: set[int] = set()
        self.popen_kwargs: list[dict[str, Any]] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    def probe(self, _base: str) -> bool:
        if self.answering:
            return True
        proc = self.procs[-1] if self.procs else None
        if proc is None or proc.code is not None or self.started_at is None:
            return False
        return self.now - self.started_at >= self.loads_in

    def popen(self, argv: list[str], **kwargs: Any) -> _Proc:
        assert argv == ARGV and kwargs["start_new_session"] is True
        self.popen_kwargs.append(kwargs)
        proc = _Proc(4_000_000 + len(self.procs))
        self.procs.append(proc)
        self.started_at = self.now
        return proc

    def send_signal(self, pid: int, sig: int, group: bool) -> None:
        self.signals.append((pid, sig, group))
        for proc in self.procs:
            if proc.pid == pid:
                proc.code = -sig
        self.live.discard(pid)

    def server(self, home: Path, **kwargs: Any) -> OnDemandServer:
        options: dict[str, Any] = {
            "idle_s": 300.0,
            "probe": self.probe,
            "popen": self.popen,
            "clock": self.clock,
            "sleep": self.sleep,
            "send_signal": self.send_signal,
            "alive": lambda pid: pid in self.live,
            "command_of": lambda _pid: None,
            "stop_at_exit": False,
            **kwargs,
        }
        return OnDemandServer(ARGV, BASE, home=home, **options)


def test_starts_on_first_use_and_stops_once_idle(tmp_path: Path) -> None:
    world = _World()
    server = world.server(tmp_path)
    assert server.ensure() is True
    assert len(world.procs) == 1 and server.owned
    assert (tmp_path / "run" / "recall-model.pid").read_text().strip() == str(world.procs[0].pid)
    # Used again while up: no second process.
    world.now += 100
    assert server.ensure() is True and len(world.procs) == 1
    world.now += 299
    assert server.release_if_idle() is False
    world.now += 1
    assert server.release_if_idle() is True
    assert world.signals[0][1:] == (15, True)  # SIGTERM to the server's process group
    assert not server.owned and not (tmp_path / "run" / "recall-model.pid").exists()
    # The next piece of work starts it again.
    assert server.ensure() is True and len(world.procs) == 2


def test_the_server_does_not_inherit_hermes_python_paths_or_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Hermes's bootstrap puts its own (newer) Python's site-packages on PYTHONPATH; a model
    # server on another Python then imports compiled packages it cannot load and exits.
    # The vault puts the decrypted .env in os.environ, under any name.
    leaked = {
        "PYTHONPATH": "/hermes-agent:/venv/lib/python3.14/site-packages",
        "PYTHONHOME": "/venv",
        "VIRTUAL_ENV": "/venv",
        "_MORDRED_AGENT_PYTHONPATH": "/agent",
        "__HERMES_ACTIVATED": "1",
        "HERMES_MEMORY_KEY": "memory-key",
        "OPENAI_API_KEY": "sk-secret",
        "MORDRED_MULLVAD_ACCOUNT": "1234567890123456",
        "GOOGLE_CHAT_SERVICE_ACCOUNT_JSON": "{}",
        "OPENAI_BASE_URL": "https://user:pass@example.invalid/v1",
        "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib",
    }
    for name, value in {**leaked, "HF_HOME": "/hf", "HOME": "/home/me"}.items():
        monkeypatch.setenv(name, value)
    world = _World()
    server = world.server(tmp_path)
    assert server.ensure() is True
    env = world.popen_kwargs[0]["env"]
    assert isinstance(env, dict)
    assert not set(leaked) & set(env)
    assert env["HF_HOME"] == "/hf" and env["HOME"] == "/home/me"


def test_child_environment_keeps_only_what_a_model_server_needs() -> None:
    kept = {
        "PATH": "/usr/bin",
        "HOME": "/home",
        "USER": "me",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "TMPDIR": "/tmp/x",
        "XDG_CACHE_HOME": "/home/.cache",
        "HF_HOME": "/hf",
        "HF_HUB_OFFLINE": "1",
        "TOKENIZERS_PARALLELISM": "false",
        "MLX_METAL_DEBUG": "0",
    }
    dropped = {
        "PYTHONPATH": "/x",
        "PYTHONSAFEPATH": "1",
        "VIRTUAL_ENV": "/venv",
        "__HERMES_ACTIVATED": "1",
        "_MORDRED_AGENT_PYTHONPATH": "/agent",
        "HERMES_HOME": "/home/.hermes-mordred",
        "HERMES_MEMORY_KEY": "k",
        "MORDRED_RECALL_LLM_MODEL": "/models/gemma",
        "MORDRED_MULLVAD_ACCOUNT": "1234",
        "OPENAI_API_KEY": "sk",
        "OPENAI_BASE_URL": "https://example.invalid",
        "TELEGRAM_BOT_TOKEN": "t",
        "HF_TOKEN": "hf_x",
        "HUGGINGFACE_HUB_TOKEN": "hf_y",
        "DATABASE_URL": "postgres://u:p@h/db",
        "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib",
    }
    environ = {**kept, **dropped}
    before = dict(environ)
    assert model_server.child_environment(environ) == kept
    assert environ == before


def test_the_secret_name_pattern_matches_the_launch_agents() -> None:
    from hermes_mordred.extension import launch_agent

    assert model_server._SECRET_NAME.pattern == launch_agent._SECRET_NAME.pattern
    assert model_server._SECRET_NAME.flags == launch_agent._SECRET_NAME.flags


def test_a_request_in_flight_is_never_cut(tmp_path: Path) -> None:
    world = _World()
    server = world.server(tmp_path)
    with server.using() as up:
        assert up
        world.now += 1000
        assert server.release_if_idle() is False
    assert server.release_if_idle() is False  # just used
    world.now += 300
    assert server.release_if_idle() is True


def test_a_server_hermes_did_not_start_is_used_but_never_stopped(tmp_path: Path) -> None:
    world = _World(answering=True)
    server = world.server(tmp_path)
    assert server.ensure() is True
    world.now += 10_000
    assert server.release_if_idle() is False
    server.stop()
    assert world.procs == [] and world.signals == []


def test_a_server_left_by_a_killed_hermes_is_taken_back(tmp_path: Path) -> None:
    world = _World(answering=True)
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "recall-model.pid").write_text("4242\n")
    world.live.add(4242)
    server = world.server(tmp_path, command_of=lambda pid: shlex.join(ARGV) if pid == 4242 else None)
    assert server.ensure() is True and server.owned
    world.now += 300
    assert server.release_if_idle() is True
    assert world.signals[0] == (4242, 15, False)


def test_a_pid_file_naming_another_program_is_not_taken(tmp_path: Path) -> None:
    world = _World(answering=True)
    (tmp_path / "run").mkdir()
    (tmp_path / "run" / "recall-model.pid").write_text("4242\n")
    world.live.add(4242)
    server = world.server(tmp_path, command_of=lambda _pid: "/usr/bin/something-else")
    assert server.ensure() is True and not server.owned


def test_a_server_that_exits_or_never_loads_is_reported(tmp_path: Path) -> None:
    world = _World(loads_in=10_000)
    server = world.server(tmp_path, start_timeout_s=60)
    assert server.ensure() is False
    assert world.signals and not server.owned  # stopped after the start timeout

    exits = _World(loads_in=5)
    crashing = exits.server(tmp_path)

    def exit_now(seconds: float) -> None:
        exits.procs[-1].code = 1
        exits.now += seconds

    crashing._sleep = exit_now
    assert crashing.ensure() is False and not crashing.owned


def test_an_unknown_command_starts_nothing(tmp_path: Path) -> None:
    world = _World()
    server = OnDemandServer(
        ["/nonexistent/serve"],
        BASE,
        home=tmp_path,
        probe=world.probe,
        popen=world.popen,
        clock=world.clock,
        sleep=world.sleep,
        stop_at_exit=False,
    )
    assert server.ensure() is False and world.procs == []


def test_settings_from_the_environment() -> None:
    assert model_server.command_from_env({}) is None
    assert model_server.command_from_env({"MORDRED_RECALL_LLM_COMMAND": "  "}) is None
    assert model_server.command_from_env({"MORDRED_RECALL_LLM_COMMAND": "/a/py -m srv --model 'x y'"}) == [
        "/a/py",
        "-m",
        "srv",
        "--model",
        "x y",
    ]
    assert model_server.idle_from_env({}) == 300.0
    assert model_server.idle_from_env({"MORDRED_RECALL_LLM_IDLE_SECONDS": "60"}) == 60.0
    assert model_server.idle_from_env({"MORDRED_RECALL_LLM_IDLE_SECONDS": "soon"}) == 300.0


class _Down:
    def using(self) -> Any:
        import contextlib

        return contextlib.nullcontext(False)


def test_the_writer_asks_nothing_while_the_server_is_down() -> None:
    asked: list[str] = []

    def post(url: str, _body: dict[str, Any], _timeout: float) -> dict[str, Any]:
        asked.append(url)
        return {"choices": [{"message": {"content": "見出し"}}]}

    writer = HeadlineWriter(HeadlineTarget(BASE, "bonsai"), post=post, server=_Down())
    assert writer.lines([("event", {"a": 1})]) == [None]
    assert asked == [] and writer.reachable is False


@pytest.mark.parametrize("answer", ["", "   "])
def test_an_unusable_answer_from_a_reachable_model_is_not_a_reachability_failure(answer: str) -> None:
    writer = HeadlineWriter(
        HeadlineTarget(BASE, "bonsai"), post=lambda *_a: {"choices": [{"message": {"content": answer}}]}
    )
    assert writer.lines([("event", {"a": 1})]) == [None]
    assert writer.reachable is True


def test_loading_is_reported_only_when_the_caller_waits_for_a_load(tmp_path: Path) -> None:
    world = _World()
    server = world.server(tmp_path)
    loads: list[str] = []
    assert server.ensure(lambda: loads.append("start")) is True
    assert loads == ["start"]
    assert server.ensure(lambda: loads.append("again")) is True  # already up
    assert world.server(tmp_path / "other", probe=lambda _b: True).ensure(lambda: loads.append("answering"))
    unknown = OnDemandServer(["/nonexistent/serve"], BASE, home=tmp_path, probe=lambda _b: False, stop_at_exit=False)
    assert unknown.ensure(lambda: loads.append("unknown")) is False
    assert loads == ["start"]


class _Timers:
    def __init__(self) -> None:
        self.started: list[tuple[float, Any]] = []
        self.cancelled: list[int] = []

    def start(self, delay_s: float, run: Any) -> Any:
        index = len(self.started)
        self.started.append((delay_s, run))
        timers = self

        class _Timer:
            def cancel(self) -> None:
                timers.cancelled.append(index)

        return _Timer()


def test_a_scheduled_idle_check_stops_the_server_once_the_idle_time_has_passed(tmp_path: Path) -> None:
    world = _World()
    timers = _Timers()
    server = world.server(tmp_path, start_timer=timers.start)
    with server.using() as up:
        assert up
    server.schedule_idle_release()
    world.now += 100
    server.schedule_idle_release()  # a later translation replaces the earlier check
    assert timers.cancelled == [0]
    delay, check = timers.started[-1]
    assert delay > 300
    world.now += delay
    check()
    assert not server.owned and world.signals


def test_a_caller_cancelled_while_the_model_loads_returns_at_once_and_leaves_the_load_to_the_next(
    tmp_path: Path,
) -> None:
    world = _World(loads_in=100)
    server = world.server(tmp_path)
    assert server.ensure(cancelled=lambda: world.now >= 5) is False
    assert world.now < 10  # not the start timeout
    assert len(world.procs) == 1 and world.signals == [] and server.owned  # still loading, not stopped
    assert server._loading is False and server._busy == 0
    loads: list[str] = []
    assert server.ensure(lambda: loads.append("waits")) is True
    assert len(world.procs) == 1 and loads == ["waits"]  # the same load, not a second one


def test_a_caller_cancelled_before_it_gets_the_lock_never_starts_the_server(tmp_path: Path) -> None:
    world = _World()
    server = world.server(tmp_path)
    answers = iter([False, True])  # cancelled once it holds the lock
    assert server.ensure(cancelled=lambda: next(answers)) is False
    assert world.procs == [] and not server._lock.locked()
    assert server.ensure(cancelled=lambda: True) is False and world.procs == []


def test_a_caller_cancelled_while_another_holds_the_lock_stops_waiting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model_server, "_LOCK_POLL_SECONDS", 0.001)
    world = _World()
    server = world.server(tmp_path)
    answers = iter([False, True])
    with server._lock:  # another caller loading the model
        with server.using(cancelled=lambda: next(answers)) as up:
            assert up is False
        assert server._busy == 0
    assert world.procs == []


def test_the_start_timeout_runs_from_the_start_however_many_callers_give_up_while_it_loads(tmp_path: Path) -> None:
    world = _World(loads_in=10_000)  # alive, never answers
    server = world.server(tmp_path, idle_s=10_000)  # only the start timeout can stop it here
    assert server.ensure(cancelled=lambda: world.now >= 5) is False  # starts it at 0, gives up at 5
    stopped_at: float | None = None
    while world.now < 400:
        world.now += 5
        joined = world.now
        server.ensure(cancelled=lambda joined=joined: world.now >= joined + 5)
        if not server.owned:
            stopped_at = world.now
            break
    assert stopped_at is not None and stopped_at <= model_server.START_TIMEOUT_SECONDS + 1
    assert world.signals and len(world.procs) == 1


def test_a_caller_joining_a_load_past_the_start_timeout_stops_it_at_once(tmp_path: Path) -> None:
    world = _World(loads_in=10_000)
    server = world.server(tmp_path, idle_s=10_000, start_timeout_s=60)
    assert server.ensure(cancelled=lambda: world.now >= 5) is False
    world.now = 61
    assert server.ensure() is False
    assert world.now == 61  # did not wait another 60 s
    assert world.signals and not server.owned
    # The next load gets the whole timeout again.
    world.loads_in = 30
    assert server.ensure() is True and len(world.procs) == 2


def test_callers_that_give_up_while_it_loads_do_not_keep_it_from_the_idle_stop(tmp_path: Path) -> None:
    world = _World(loads_in=10_000)
    server = world.server(tmp_path, start_timeout_s=10_000)  # only the idle check can stop it here
    assert server.ensure(cancelled=lambda: world.now >= 5) is False  # started at 0
    world.now = 290
    assert server.ensure(cancelled=lambda: world.now >= 295) is False
    world.now = 300
    assert server.release_if_idle() is True
    assert world.signals and not server.owned


def test_a_load_slower_than_the_idle_time_is_not_stopped_before_its_caller_uses_it(tmp_path: Path) -> None:
    world = _World(loads_in=400)
    server = world.server(tmp_path, idle_s=300, start_timeout_s=1000)
    assert server.ensure() is True
    assert server.release_if_idle() is False


def test_the_ready_log_counts_from_the_start_of_the_load(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    world = _World(loads_in=100)
    server = world.server(tmp_path)
    assert server.ensure(cancelled=lambda: world.now >= 5) is False
    world.now = 50
    with caplog.at_level("INFO", logger=model_server.__name__):
        assert server.ensure() is True
    assert "ready after 100s" in caplog.text
