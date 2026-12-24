"""The native host: only the Mordred extension finds the server and gets approval tickets."""

from __future__ import annotations

import io
import json
import stat
from pathlib import Path

import pytest

from hermes_mordred.extension import api as extension_api
from hermes_mordred.extension import native_host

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
