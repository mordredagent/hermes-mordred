"""The native host: only the Mordred extension finds the server and gets approval tickets."""

from __future__ import annotations

import io
import json
import os
import plistlib
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from hermes_mordred.extension import api as extension_api
from hermes_mordred.extension import launch_agent, native_host, uninstall_terminal

STORE = native_host.STORE_EXTENSION_ID
DEV = "bglmcglbgfdookbdidoopgcpghdclpki"
OTHER = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    return tmp_path


def test_the_allowed_ids_start_empty_and_only_take_extension_ids(home):
    assert native_host.allowed_extension_ids(home) is None  # not set up: any extension, as before
    assert native_host.allow_extension_ids(home, [STORE, DEV]) == {STORE, DEV}
    assert native_host.allow_extension_ids(home, [STORE]) == {STORE, DEV}  # added, never dropped
    with pytest.raises(ValueError):
        native_host.allow_extension_ids(home, ["not-an-id"])
    assert stat.S_IMODE((home / "mordred" / "extension-ids").stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("origin", "expected"),
    [
        (f"chrome-extension://{STORE}/", STORE),
        (f"chrome-extension://{STORE}", STORE),
        (f"moz-extension://{STORE}", None),
        ("chrome-extension://short/", None),
        (None, None),
    ],
)
def test_an_origin_names_its_extension(origin, expected):
    assert native_host.extension_id_of(origin) == expected


def test_the_host_answers_only_the_allowed_extension_from_a_verified_browser(home):
    native_host.allow_extension_ids(home, [STORE])
    native_host.ensure_secret(home)
    native_host.write_endpoint(home, "127.0.0.1", 47711)
    discover = {"type": "discover"}
    assert native_host.answer(discover, home=home, extension_id=STORE, parent_ok=True) == {
        "ok": True,
        "url": "ws://127.0.0.1:47711/ext",
    }
    assert native_host.answer(discover, home=home, extension_id=OTHER, parent_ok=True)["error"] == (
        "extension_not_allowed"
    )
    assert native_host.answer(discover, home=home, extension_id=None, parent_ok=True)["ok"] is False
    assert native_host.answer(discover, home=home, extension_id=STORE, parent_ok=False)["error"] == (
        "browser_not_verified"
    )
    attested = native_host.answer({"type": "attest", "code": "ABCDE"}, home=home, extension_id=STORE, parent_ok=True)
    secret = native_host.read_secret(home)
    assert secret is not None
    assert native_host.ticket_valid(secret, STORE, "ABCDE", attested["ticket"])
    assert not native_host.ticket_valid(secret, STORE, "ABCDF", attested["ticket"])  # another code
    assert not native_host.ticket_valid(secret, OTHER, "ABCDE", attested["ticket"])  # another extension
    bad = native_host.answer({"type": "attest", "code": ""}, home=home, extension_id=STORE, parent_ok=True)
    assert bad["error"] == "invalid_request"


class _Launchd:
    """launchctl for one server job: loaded with a pid after ``bootstrap``, unknown after ``bootout``."""

    def __init__(self) -> None:
        self.loaded = False
        self.calls: list[list[str]] = []

    def __call__(self, args):
        self.calls.append(list(args))
        known = self.loaded and args[-1].rsplit("/", 1)[-1].startswith(launch_agent.EXTENSION_PREFIX)
        if args[0] in ("bootstrap", "bootout"):
            self.loaded = args[0] == "bootstrap"
        code = 113 if args[0] == "print" and not known else 0
        return subprocess.CompletedProcess(list(args), code, "\tpid = 11\n" if known else "", "")


@pytest.fixture
def served(home, tmp_path, monkeypatch):
    """This home with the server's login service, on macOS: ``ask(message, **gates)`` and the fake launchctl."""
    if sys.platform == "win32":
        pytest.skip("launchd services exist on macOS only")
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    native_host.allow_extension_ids(home, [STORE])
    native_host.write_endpoint(home, "127.0.0.1", 47711)
    agents, launchd = tmp_path / "agents", _Launchd()
    agents.mkdir()
    label = launch_agent.label_for(home)
    (agents / f"{label}.plist").write_bytes(
        plistlib.dumps({"Label": label, "EnvironmentVariables": {"HERMES_HOME": str(home)}})
    )

    def ask(message, *, extension_id=STORE, parent_ok=True):
        return native_host.answer(
            message, home=home, extension_id=extension_id, parent_ok=parent_ok, agents_dir=agents, run=launchd
        )

    return ask, launchd


def test_discover_says_whether_the_server_this_host_can_control_runs(served, tmp_path):
    ask, launchd = served
    url = "ws://127.0.0.1:47711/ext"
    assert ask({"type": "discover"}) == {"ok": True, "url": url, "control": {"server": "stopped"}}
    launchd.loaded = True
    assert ask({"type": "discover"}) == {"ok": True, "url": url, "control": {"server": "running"}}
    for plist in (tmp_path / "agents").iterdir():
        plist.unlink()
    assert ask({"type": "discover"}) == {"ok": True, "url": url}  # a server run by hand: no control


def test_discover_answers_when_the_control_lookup_fails(served, monkeypatch):
    ask, _launchd = served

    def refuse(*_args, **_kwargs):
        raise RuntimeError("no home")

    monkeypatch.setattr(launch_agent, "label_for", refuse)
    assert ask({"type": "discover"}) == {"ok": True, "url": "ws://127.0.0.1:47711/ext"}


def test_control_starts_and_stops_the_server_and_its_reply_fits_the_frames(served):
    ask, _launchd = served
    stream = io.BytesIO()
    for action in ("start", "stop", "reboot"):
        native_host._write_message(stream, ask({"type": "control", "action": action}))
    native_host._write_message(stream, ask({"type": "control"}))
    stream.seek(0)
    assert native_host._read_message(stream) == {"ok": True, "server": "running", "model": "absent"}
    assert native_host._read_message(stream) == {"ok": True, "server": "stopped", "model": "absent"}
    assert native_host._read_message(stream) == {"ok": False, "error": "invalid_request"}
    assert native_host._read_message(stream) == {"ok": False, "error": "invalid_request"}


def test_control_is_behind_the_extension_and_browser_checks(served):
    ask, launchd = served
    message = {"type": "control", "action": "stop"}
    assert ask(message, extension_id=OTHER) == {"ok": False, "error": "extension_not_allowed"}
    assert ask(message, extension_id=None) == {"ok": False, "error": "extension_not_allowed"}
    assert ask(message, parent_ok=False) == {"ok": False, "error": "browser_not_verified"}
    assert launchd.calls == []


def test_without_an_id_list_the_server_is_not_controlled_or_offered(served, home):
    ask, launchd = served
    native_host.ensure_secret(home)
    (home / "mordred" / "extension-ids").unlink()
    assert ask({"type": "control", "action": "stop"}) == {"ok": False, "error": "extension_not_allowed"}
    assert ask({"type": "discover"}) == {"ok": True, "url": "ws://127.0.0.1:47711/ext"}
    assert ask({"type": "attest", "code": "ABCDE"})["ok"] is True
    assert launchd.calls == []


@pytest.fixture
def uninstallable(served, home, monkeypatch):
    """``served`` for a Mac package install: ``ask`` and the commands the host gave to a fake ``open``."""
    ask, _launchd = served
    opened: list[list[str]] = []

    def fake_open(argv):
        opened.append(list(argv))
        return 0

    monkeypatch.setattr(uninstall_terminal, "_run_open", fake_open)
    uninstall_terminal.TERMINAL.mkdir()  # the stand-in of conftest.py
    uninstall_terminal.write_script(home, Path("/u/.local/bin/hermes-mordred"))
    return ask, opened


def _open_argv(home: Path) -> list[str]:
    return ["/usr/bin/open", "-a", str(uninstall_terminal.TERMINAL), str(home / "bin" / "mordred-uninstall.command")]


def test_discover_offers_the_uninstall_of_a_package_install(uninstallable, home, tmp_path):
    ask, opened = uninstallable
    base = {"ok": True, "url": "ws://127.0.0.1:47711/ext"}
    offer = {"uninstall": {"kind": "package"}}
    assert ask({"type": "discover"}) == base | {"control": {"server": "stopped"}} | offer
    for plist in (tmp_path / "agents").iterdir():
        plist.unlink()
    assert ask({"type": "discover"}) == base | offer  # it does not depend on the login service
    uninstall_terminal.remove_script(home)
    assert ask({"type": "discover"}) == base
    assert opened == []  # asking opens nothing


def test_open_uninstall_opens_the_same_command_whatever_the_message_carries(uninstallable, home):
    ask, opened = uninstallable
    message = {"type": "open_uninstall", "command": "/bin/evil", "args": ["--yes"], "home": "/", "kind": "x"}
    stream = io.BytesIO()
    native_host._write_message(stream, ask(message))
    native_host._write_message(stream, ask(message))
    stream.seek(0)
    assert native_host._read_message(stream) == {"ok": True}
    assert native_host._read_message(stream) == {"ok": False, "error": "already_open"}
    assert opened == [_open_argv(home)]


def test_answer_hands_open_uninstall_the_given_runner(uninstallable, home):
    _ask, opened = uninstallable
    given: list[list[str]] = []
    reply = native_host.answer(
        {"type": "open_uninstall"},
        home=home,
        extension_id=STORE,
        parent_ok=True,
        open_run=lambda argv: given.append(list(argv)) or 0,
    )
    assert reply == {"ok": True}
    assert given == [_open_argv(home)] and opened == []


def test_open_uninstall_is_behind_the_extension_and_browser_checks(uninstallable, home):
    ask, opened = uninstallable
    message = {"type": "open_uninstall"}
    assert ask(message, extension_id=OTHER) == {"ok": False, "error": "extension_not_allowed"}
    assert ask(message, extension_id=None) == {"ok": False, "error": "extension_not_allowed"}
    assert ask(message, parent_ok=False) == {"ok": False, "error": "browser_not_verified"}
    (home / "mordred" / "extension-ids").unlink()
    assert ask(message) == {"ok": False, "error": "extension_not_allowed"}
    assert ask({"type": "discover"}) == {"ok": True, "url": "ws://127.0.0.1:47711/ext"}
    assert opened == []


def test_server_control_imports_without_fcntl():
    """Windows has none, and the host and the uninstaller import this module there."""
    code = "import sys; sys.modules['fcntl'] = None; from hermes_mordred.extension import server_control"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_messages_use_the_browsers_length_prefixed_frames():
    stream = io.BytesIO()
    native_host._write_message(stream, {"type": "discover"})
    stream.seek(0)
    assert native_host._read_message(stream) == {"type": "discover"}
    assert native_host._read_message(stream) is None  # the browser closed the pipe
    huge = io.BytesIO((10**7).to_bytes(4, "little") + b"{}")
    with pytest.raises(ValueError):
        native_host._read_message(huge)


def test_install_registers_with_each_installed_browser(home, tmp_path):
    support = tmp_path / "support"
    (support / "BraveSoftware" / "Brave-Browser").mkdir(parents=True)
    launcher = tmp_path / "hermes-mordred"
    native_host.allow_extension_ids(home, [STORE, DEV])
    written = native_host.install(home, launcher, support=support)
    assert written == [support / "BraveSoftware/Brave-Browser/NativeMessagingHosts/com.mordred.hermes_mordred.json"]
    data = json.loads(written[0].read_text())
    assert data["name"] == "com.mordred.hermes_mordred" and data["type"] == "stdio"
    assert data["allowed_origins"] == [f"chrome-extension://{DEV}/", f"chrome-extension://{STORE}/"]
    script = Path(data["path"])
    assert script.read_text() == (
        f'#!/bin/sh\nHERMES_HOME="{home}"\nexport HERMES_HOME\nexec "{launcher}" extension native-host "$@"\n'
    )
    assert script.stat().st_mode & 0o111
    assert native_host.read_secret(home) is not None
    assert not (support / "Google").exists()  # no Chrome here: nothing written for it


def _browsers(support: Path) -> tuple[Path, Path]:
    brave = support / "BraveSoftware/Brave-Browser"
    chrome = support / "Google/Chrome"
    brave.mkdir(parents=True)
    chrome.mkdir(parents=True)
    return (
        brave / "NativeMessagingHosts/com.mordred.hermes_mordred.json",
        chrome / "NativeMessagingHosts/com.mordred.hermes_mordred.json",
    )


def test_uninstall_removes_this_homes_registration_and_start_script(home, tmp_path):
    support = tmp_path / "support"
    brave, chrome = _browsers(support)
    native_host.install(home, tmp_path / "hermes-mordred", support=support)
    removed, kept = native_host.uninstall(home, support=support)
    assert sorted(removed) == sorted([brave, chrome]) and kept == []
    assert not brave.exists() and not chrome.exists()
    assert brave.parent.is_dir()  # the browser's folder stays
    assert not (home / "bin" / "mordred-native-host").exists()
    assert native_host.uninstall(home, support=support) == ([], [])  # a second run changes nothing


def test_uninstall_keeps_a_registration_of_another_home(home, tmp_path):
    support = tmp_path / "support"
    brave, chrome = _browsers(support)
    other = tmp_path / "other-home"
    native_host.install(other, tmp_path / "hermes-mordred", support=support)
    removed, kept = native_host.uninstall(home, support=support)
    assert removed == []
    assert sorted(path for path, _ in kept) == sorted([brave, chrome])
    assert all("another Mordred home" in reason for _, reason in kept)
    assert brave.exists() and chrome.exists()
    assert (other / "bin" / "mordred-native-host").exists()


def test_uninstall_keeps_symlinks_and_foreign_manifests(home, tmp_path):
    support = tmp_path / "support"
    brave, chrome = _browsers(support)
    native_host.install(home, tmp_path / "hermes-mordred", support=support)
    real = tmp_path / "elsewhere.json"
    real.write_text(brave.read_text())
    brave.unlink()
    brave.symlink_to(real)
    chrome.write_text(json.dumps({"name": "com.example.other", "path": str(home / "bin/mordred-native-host")}))
    removed, kept = native_host.uninstall(home, support=support)
    assert removed == []
    assert dict(kept) == {brave: "not a regular file", chrome: "not a Mordred native host manifest"}
    assert brave.is_symlink() and real.exists() and chrome.exists()


@pytest.mark.parametrize(
    "content",
    [b"not json at all", b'{"name": "com.mordred.hermes_mordred", "path": "/x', b"[" * 100000],
    ids=["not-json", "truncated", "deeply-nested"],
)
def test_uninstall_keeps_a_manifest_it_cannot_read(home, tmp_path, content):
    support = tmp_path / "support"
    brave, _chrome = _browsers(support)
    brave.parent.mkdir()
    brave.write_bytes(content)
    removed, kept = native_host.uninstall(home, support=support)
    assert removed == []
    assert kept == [(brave, "not a Mordred native host manifest")]
    assert brave.read_bytes() == content


def test_uninstall_removes_a_manifest_naming_the_script_through_a_linked_folder(home, tmp_path):
    support = tmp_path / "support"
    brave, _chrome = _browsers(support)
    native_host.install(home, tmp_path / "hermes-mordred", support=support)
    alias = tmp_path / "alias"
    alias.symlink_to(home)
    data = json.loads(brave.read_text())
    data["path"] = str(alias / "bin" / "mordred-native-host")
    brave.write_text(json.dumps(data))
    removed, kept = native_host.uninstall(home, support=support)
    assert brave in removed and kept == []
    assert not brave.exists()


def test_plan_uninstall_changes_nothing_and_matches_uninstall(home, tmp_path):
    support = tmp_path / "support"
    brave, chrome = _browsers(support)
    native_host.install(home, tmp_path / "hermes-mordred", support=support)
    chrome.write_text(json.dumps({"name": "com.mordred.hermes_mordred", "path": "/elsewhere/bin/mordred-native-host"}))
    before = {path: path.read_bytes() for path in (brave, chrome)}
    owned, kept = native_host.plan_uninstall(home, support=support)
    assert owned == [brave]
    assert kept == [(chrome, "belongs to another Mordred home (/elsewhere/bin/mordred-native-host)")]
    assert {path: path.read_bytes() for path in (brave, chrome)} == before
    assert (home / "bin" / "mordred-native-host").exists()
    assert native_host.uninstall(home, support=support) == (owned, kept)


def test_install_writes_the_uninstall_script_only_for_a_given_command(home, tmp_path):
    support, launcher = tmp_path / "support", tmp_path / "hermes-mordred"
    script = home / "bin" / "mordred-uninstall.command"
    native_host.install(home, launcher, support=support, uninstall_command=tmp_path / "wrapper")
    assert script.read_text() == uninstall_terminal.script_text(tmp_path / "wrapper")
    native_host.install(home, launcher, support=support)
    assert not script.exists()  # no longer a package install
    native_host.install(home, launcher, support=support, uninstall_command=tmp_path / "wrapper")
    native_host.uninstall(home, support=support)
    assert list((home / "bin").iterdir()) == []


def test_install_registers_the_browsers_when_the_uninstall_script_cannot_be_written(home, tmp_path, capsys):
    support = tmp_path / "support"
    brave, chrome = _browsers(support)
    (home / "bin" / "mordred-uninstall.command").mkdir(parents=True)
    written = native_host.install(home, tmp_path / "hermes-mordred", support=support, uninstall_command=tmp_path / "w")
    assert sorted(written) == sorted([brave, chrome])
    script = home / "bin" / "mordred-uninstall.command"
    assert capsys.readouterr().err == f"warning: the extension cannot offer the uninstall: {script}: File exists\n"


@pytest.mark.skipif(sys.platform == "win32", reason="the Mac package installs on macOS only")
@pytest.mark.parametrize("mode", [0o775, 0o757, 0o755])
def test_install_warns_when_others_can_write_to_the_uninstall_scripts_folder(tmp_path, capsys, mode):
    """The host refuses such a script, so the button would be missing without a word."""
    home = tmp_path / "it's a home"
    (home / "mordred").mkdir(parents=True)
    folder = home / "bin"
    folder.mkdir()
    folder.chmod(mode)
    native_host.install(home, tmp_path / "hermes-mordred", support=tmp_path / "s", uninstall_command=tmp_path / "w")
    assert (folder / "mordred-uninstall.command").exists()
    assert folder.stat().st_mode & 0o777 == mode
    # Nothing for 0755, although Terminal.app is absent here.
    err = capsys.readouterr().err
    if mode == 0o755:
        assert err == ""
        return
    fix = f"chmod go-w {shlex.quote(str(folder))}"
    assert err == (
        f"warning: the extension cannot offer the uninstall: others can write to {folder}; "
        f"run `{fix}`, then `hermes-mordred extension browsers install` again\n"
    )
    subprocess.run(["/bin/sh", "-c", fix], check=True)
    native_host.install(home, tmp_path / "hermes-mordred", support=tmp_path / "s", uninstall_command=tmp_path / "w")
    assert capsys.readouterr().err == ""


def test_install_does_not_judge_the_uninstall_script_without_user_ids(home, tmp_path, monkeypatch, capsys):
    """Windows has no ``os.getuid``."""
    monkeypatch.delattr(os, "getuid", raising=False)
    monkeypatch.setattr(launch_agent, "_platform", lambda: "darwin")
    uninstall_terminal.TERMINAL.mkdir()  # the stand-in of conftest.py
    native_host.install(home, tmp_path / "hermes-mordred", support=tmp_path / "s", uninstall_command=tmp_path / "w")
    assert (home / "bin" / "mordred-uninstall.command").exists()
    assert capsys.readouterr().err == ""
    assert uninstall_terminal.offered(home) is None  # nor offers it


@pytest.mark.skipif(sys.platform == "win32", reason="the Mac package installs on macOS only")
def test_install_warns_when_the_uninstall_scripts_folder_is_a_link(home, tmp_path, capsys):
    (tmp_path / "real-bin").mkdir(mode=0o755)
    previous = os.umask(0)  # a link's own mode is no reason to say that others can write to the folder
    try:
        (home / "bin").symlink_to(tmp_path / "real-bin")
    finally:
        os.umask(previous)
    native_host.install(home, tmp_path / "hermes-mordred", support=tmp_path / "s", uninstall_command=tmp_path / "w")
    script = home / "bin" / "mordred-uninstall.command"
    problem = f"{script} is not a private file in a folder of yours"
    assert capsys.readouterr().err == f"warning: the extension cannot offer the uninstall: {problem}\n"


@pytest.mark.skipif(sys.platform == "win32", reason="the Mac package installs on macOS only")
@pytest.mark.parametrize("install", ["package", "no-command", "other", "unreadable"])
def test_browsers_install_command_offers_the_uninstall_of_a_package_install(home, tmp_path, monkeypatch, install):
    from hermes_mordred.wizard import _cli_parsers, _uninstall_standalone

    commands = tmp_path / "commands"
    commands.mkdir()
    (commands / "hermes-mordred").write_text("#!/bin/sh\n")
    (commands / "hermes-mordred").chmod(0o755)
    monkeypatch.setenv("PATH", str(commands))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "user"))
    wrapper = tmp_path / "user" / ".local" / "bin" / "hermes-mordred"

    def detect(ctx):
        assert ctx.home == home and ctx.mac_package
        if install == "unreadable":
            raise RuntimeError("no answer")
        if install == "other":
            return None
        wrappers = (wrapper,) if install == "package" else ()
        return _uninstall_standalone.StandaloneInstall(home, True, wrappers, ())

    monkeypatch.setattr(_uninstall_standalone, "detect", detect)
    args = _cli_parsers.argparse.Namespace(action="install", extension_id=[])
    assert _cli_parsers._handle_extension_browsers(args) == 0
    script = home / "bin" / "mordred-uninstall.command"
    if install == "package":
        assert script.read_text() == uninstall_terminal.script_text(wrapper)
    else:
        assert not script.exists()
    assert (home / "bin" / "mordred-native-host").exists()


def test_browsers_uninstall_command_reports_an_error(home, monkeypatch, capsys):
    from hermes_mordred.wizard import _cli_parsers

    def refuse(_home, **_kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(native_host, "uninstall", refuse)
    args = _cli_parsers.argparse.Namespace(action="uninstall", extension_id=[])
    assert _cli_parsers._handle_extension_browsers(args) == 1
    assert "error: could not unregister: Permission denied" in capsys.readouterr().err


def test_browsers_uninstall_command(home, tmp_path, monkeypatch, capsys):
    from hermes_mordred.wizard import _cli_parsers

    support = tmp_path / "support"
    brave, _chrome = _browsers(support)
    native_host.install(home, tmp_path / "hermes-mordred", support=support)
    monkeypatch.setattr(native_host.Path, "home", classmethod(lambda cls: tmp_path))
    (tmp_path / "Library").mkdir()
    (tmp_path / "Library" / "Application Support").symlink_to(support)

    args = _cli_parsers.argparse.Namespace(action="uninstall", extension_id=[])
    assert _cli_parsers._handle_extension_browsers(args) == 0
    assert "Unregistered from Brave-Browser" in capsys.readouterr().out
    assert not brave.exists()
    assert _cli_parsers._handle_extension_browsers(args) == 0
    assert "No browser has the Mordred native host registered." in capsys.readouterr().out
    bad = _cli_parsers.argparse.Namespace(action="uninstall", extension_id=[DEV])
    assert _cli_parsers._handle_extension_browsers(bad) == 2


def test_install_without_ids_accepts_the_store_extension(home, tmp_path):
    native_host.install(home, tmp_path / "hermes-mordred", support=tmp_path / "none")
    assert native_host.allowed_extension_ids(home) == {STORE}


def test_the_server_accepts_only_the_named_extensions_once_they_are_set(home):
    assert extension_api._is_extension_origin(f"chrome-extension://{OTHER}")  # not set up: any extension
    native_host.allow_extension_ids(home, [STORE])
    assert extension_api._is_extension_origin(f"chrome-extension://{STORE}")
    assert not extension_api._is_extension_origin(f"chrome-extension://{OTHER}")
    assert not extension_api._is_extension_origin(f"moz-extension://{STORE}")


def test_a_new_browser_needs_the_hosts_ticket_once_the_host_is_installed(home):
    origin = f"chrome-extension://{STORE}"
    assert extension_api._enrollment_attested(origin, "ABCDE", None)  # no host: as before
    native_host.ensure_secret(home)
    secret = native_host.read_secret(home)
    assert secret is not None
    assert not extension_api._enrollment_attested(origin, "ABCDE", None)
    assert not extension_api._enrollment_attested(origin, "ABCDE", "forged")
    good = native_host.ticket(secret, STORE, "ABCDE")
    assert extension_api._enrollment_attested(origin, "ABCDE", good)
    assert not extension_api._enrollment_attested(f"chrome-extension://{OTHER}", "ABCDE", good)


def test_enrollment_works_where_the_os_has_no_o_nofollow(home, monkeypatch):
    """Windows has no ``os.O_NOFOLLOW``; reading the secret must not raise ``AttributeError`` there."""
    monkeypatch.delattr(native_host.os, "O_NOFOLLOW", raising=False)
    origin = f"chrome-extension://{STORE}"
    assert native_host.read_secret(home) is None
    assert extension_api._enrollment_attested(origin, "ABCDE", None)


def test_state_writes_ignore_a_planted_tmp_file(home, tmp_path):
    """A ``<name>.tmp`` link planted by another program is neither followed nor used."""
    state = home / "mordred"
    state.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_bytes(b"untouched")
    (state / "extension-endpoint.json.tmp").symlink_to(victim)
    native_host.write_endpoint(home, "127.0.0.1", 47712)
    assert native_host.read_endpoint(home) == "ws://127.0.0.1:47712/ext"
    assert victim.read_bytes() == b"untouched"
    assert stat.S_IMODE((state / "extension-endpoint.json").stat().st_mode) == 0o600
    assert sorted(p.name for p in state.iterdir()) == ["extension-endpoint.json", "extension-endpoint.json.tmp"]


def test_state_writes_refuse_a_linked_or_loose_file(home, tmp_path):
    state = home / "mordred"
    state.mkdir(mode=0o700)
    victim = tmp_path / "victim"
    victim.write_bytes(b"untouched")
    (state / "extension-ids").symlink_to(victim)
    with pytest.raises(OSError, match="symbolic link"):
        native_host.allow_extension_ids(home, [STORE])
    assert (state / "extension-ids").is_symlink()
    assert victim.read_bytes() == b"untouched"
    loose = state / "extension-endpoint.json"
    loose.write_text("{}", encoding="utf-8")
    loose.chmod(0o644)
    with pytest.raises(OSError):
        native_host.write_endpoint(home, "127.0.0.1", 47712)
    assert loose.read_text(encoding="utf-8") == "{}"


def test_a_failed_state_write_keeps_the_old_file_and_leaves_no_tmp(home, monkeypatch):
    from hermes_mordred.keyvault import _storage

    native_host.write_endpoint(home, "127.0.0.1", 47711)

    def fail(fd: int) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(_storage, "_fsync_durable", fail)
    with pytest.raises(OSError, match="disk full"):
        native_host.write_endpoint(home, "127.0.0.1", 47712)
    assert native_host.read_endpoint(home) == "ws://127.0.0.1:47711/ext"
    assert [p.name for p in (home / "mordred").iterdir()] == ["extension-endpoint.json"]
