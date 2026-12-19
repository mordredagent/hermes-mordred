"""Hermes Desktop page placement and removal on Windows (C11), portable.

The Windows branch of ``desktop.install`` runs on any host: ``install._platform``
says ``win32`` and the real descriptor-relative ``_private_fs`` backend stands
beneath the same calls. Only the two Windows-only openers are host stand-ins:
the optional private opener (absence only for a missing final directory below an
existing parent) and the Hermes-owned shared-parent admission (created only when
missing). A frame-filtered spy proves that no ``mordred_hermes.desktop`` frame
performs raw profile I/O (no ``mkdir``/``write``/``replace``/``unlink``/``rmtree``).
Paths contain spaces and non-ASCII characters.

The ``test_native_*`` tests run real confidential/private admission on a
profile-style shared home named ``共有 home`` and the real ``win32`` platform
decision (nothing patches ``install._platform`` or the openers); they skip off
Windows and run in the scoped Windows CI job. The live, real-CNG Desktop memory
flow is the gated recipe in ``tests/test_desktop_windows_live.py``.
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mordred_hermes._private_fs import PrivateDirectory, PrivateFSError, open_private_directory
from mordred_hermes.desktop import install
from tests.test_private_fs_confidential_windows import descriptor, powershell
from tests.test_private_fs_confidential_windows import shared_home as shared_home

#: The portable tests are a POSIX stand-in for the private DACL; the ``native``
#: tests at the end run the real Windows openers and skip everywhere else.
posix_standin = pytest.mark.skipif(os.name == "nt", reason="POSIX stand-in for the private DACL; see the native tests")
native = pytest.mark.skipif(os.name != "nt", reason="actual NTFS Desktop placement")

ASSETS = resources.files("mordred_hermes.desktop").joinpath("assets")


def asset(rel: str) -> bytes:
    return ASSETS.joinpath(rel).read_bytes()


def windows_assets():
    from mordred_hermes.desktop import _windows_assets

    return _windows_assets


@contextlib.contextmanager
def host_optional_private(path: str | Path) -> Iterator[PrivateDirectory | None]:
    raw = os.fspath(path)
    if not os.path.lexists(raw) and os.path.isdir(os.path.dirname(raw)):
        yield None
        return
    with open_private_directory(raw) as directory:
        yield directory


def host_admit_shared(path: Path) -> None:
    if not os.path.lexists(path):
        os.mkdir(path, 0o700)


class RawIOSpy:
    """Record raw filesystem calls made directly by a ``mordred_hermes.desktop`` frame under ``home``."""

    _PATH_METHODS = ("mkdir", "write_bytes", "write_text", "replace", "rename", "unlink", "rmdir", "touch", "open")
    _PATH_READS = ("read_bytes", "read_text", "is_file", "is_dir", "exists", "is_symlink", "iterdir", "stat")
    _OS = ("mkdir", "makedirs", "replace", "rename", "remove", "unlink", "rmdir", "open")

    def __init__(self, monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
        self.home = os.fspath(home)
        self.calls: list[tuple[str, str]] = []
        for name in self._PATH_METHODS + self._PATH_READS:
            monkeypatch.setattr(Path, name, self._wrap(f"Path.{name}", getattr(Path, name)))
        for name in self._OS:
            monkeypatch.setattr(os, name, self._wrap(f"os.{name}", getattr(os, name)))
        monkeypatch.setattr(shutil, "rmtree", self._wrap("shutil.rmtree", shutil.rmtree))
        monkeypatch.setattr(builtins, "open", self._wrap("open", builtins.open))
        monkeypatch.setattr(io, "open", self._wrap("io.open", io.open))

    def _wrap(self, label: str, original: Any) -> Any:
        spy = self

        def wrapper(*args: Any, **kwargs: Any) -> Any:
            module = sys._getframe(1).f_globals.get("__name__", "")
            target = os.fspath(args[0]) if args and isinstance(args[0], (str, os.PathLike)) else ""
            if module.startswith("mordred_hermes.desktop") and target.startswith(spy.home):
                spy.calls.append((label, module))
            return original(*args, **kwargs)

        return wrapper


@pytest.fixture
def windows_install(monkeypatch, tmp_path):
    home = tmp_path / "Hermes Hömé dir"
    home.mkdir()
    monkeypatch.setattr(install, "_platform", lambda: "win32", raising=False)
    monkeypatch.setattr(install, "_home", lambda: home)
    try:
        module = windows_assets()
    except ImportError:
        module = None
    if module is not None:
        monkeypatch.setattr(module, "_optional_private", host_optional_private)
        monkeypatch.setattr(module, "_admit_shared", host_admit_shared)
    return SimpleNamespace(home=home, spy=RawIOSpy(monkeypatch, home))


def page(home: Path) -> Path:
    return home / "desktop-plugins" / "mordred" / "plugin.js"


def dashboard(home: Path) -> Path:
    return home / "plugins" / "mordred" / "dashboard"


def put(directory: Path, name: str, data: bytes) -> None:
    with open_private_directory(directory, create=True) as checked, checked.transaction() as tx:
        tx.create_bytes(name, data)


@posix_standin
def test_windows_install_places_assets_through_checked_primitives(windows_install, capsys):
    home = windows_install.home
    assert install.install(home) == 0
    out = capsys.readouterr().out

    assert page(home).read_bytes() == asset("desktop/plugin.js")
    assert (dashboard(home) / "manifest.json").read_bytes() == asset("dashboard/manifest.json")
    assert (dashboard(home) / "plugin_api.py").read_bytes() == asset("dashboard/plugin_api.py")
    assert not (home / "plugins" / "mordred" / "plugin.yaml").exists()
    for written in (page(home), dashboard(home) / "manifest.json", dashboard(home) / "plugin_api.py"):
        assert f'"{written}"' in out, "every written path is reported exactly, quoted"
    for directory in (page(home).parent, home / "plugins" / "mordred", dashboard(home)):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700, "Mordred folders are checked private directories"
    assert "- mordred\n" in (home / "config.yaml").read_text()
    assert windows_install.spy.calls == []

    assert install.ensure_page(home) is False, "nothing changed, nothing rewritten"
    assert install.status(home) == 0
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_install_migrates_only_the_explicit_home(windows_install, monkeypatch):
    from ruamel.yaml import YAML

    from mordred_hermes._core import _config_io, _config_text_io
    from mordred_hermes.wizard import policy_writer

    home = windows_install.home
    ambient = policy_writer.PolicyWriter().mordred_dir.parent
    assert ambient != home

    def ambient_state():
        return {
            path.relative_to(ambient).as_posix(): path.read_bytes() if path.is_file() else None
            for path in ambient.rglob("*")
        }

    before = ambient_state()
    home.chmod(0o700)  # Private POSIX stand-in for the canonical Windows profile.
    put(
        home,
        "config.yaml",
        b"plugins:\n  enabled: [other, mordred_network]\n"
        b"  disabled: [unrelated, mordred_wizard]\n  mordred_network:\n    keep: true\n",
    )
    monkeypatch.setattr(policy_writer, "_windows", lambda: True)
    monkeypatch.setattr(_config_text_io, "_windows", lambda: True)
    monkeypatch.setattr(_config_io, "open_confidential_directory", open_private_directory)
    monkeypatch.setattr(_config_io, "open_optional_confidential_directory", host_optional_private)

    assert install.install(home) == 0
    config = YAML(typ="safe").load((home / "config.yaml").read_bytes())
    assert config["plugins"]["enabled"] == ["other", "mordred"]
    assert config["plugins"]["disabled"] == ["unrelated"]
    assert config["plugins"]["mordred_network"] == {"keep": True}
    assert page(home).read_bytes() == asset("desktop/plugin.js")
    assert ambient_state() == before, "the ambient profile is untouched"
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_ensure_page_rewrites_only_a_changed_file(windows_install):
    home = windows_install.home
    assert install.ensure_page(home) is True
    manifest = dashboard(home) / "manifest.json"
    identity = manifest.stat().st_ino
    with open_private_directory(page(home).parent) as checked, checked.transaction() as tx:
        tx.replace_bytes("plugin.js", b"// stale page")
    assert install.ensure_page(home) is True
    assert page(home).read_bytes() == asset("desktop/plugin.js")
    assert manifest.stat().st_ino == identity, "an unchanged file is not republished"
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_removal_deletes_only_the_enumerated_files(windows_install, capsys):
    home = windows_install.home
    assert install.install(home) == 0
    put(page(home).parent, "notes.txt", b"user file")
    capsys.readouterr()

    assert install.uninstall(home) == 0
    out = capsys.readouterr().out

    removed = [page(home), dashboard(home) / "manifest.json", dashboard(home) / "plugin_api.py"]
    for path in removed:
        assert not path.exists()
        assert f'Removed "{path}"' in out
    assert (page(home).parent / "notes.txt").read_bytes() == b"user file", "unknown files are kept"
    assert f'Kept "{page(home).parent / "notes.txt"}"' in out
    for directory in (page(home).parent, dashboard(home), home / "plugins" / "mordred"):
        assert directory.is_dir(), "no directory is removed (no recursive removal)"
        assert f'Kept "{directory}"' in out
    assert "- mordred\n" in (home / "config.yaml").read_text(), "the plugin stays enabled"
    assert windows_install.spy.calls == []

    assert install.uninstall(home) == 0, "a second removal finds nothing and changes nothing"
    assert "Removed" not in capsys.readouterr().out
    assert install.status(home) == 1


@posix_standin
def test_windows_install_refuses_unsafe_state_without_repair(windows_install, capsys):
    home = windows_install.home
    unsafe = page(home).parent
    unsafe.mkdir(parents=True)
    os.chmod(unsafe, 0o755)  # broad: the POSIX stand-in for an inherited/broadened Windows DACL

    assert install.install(home) == 1
    err = capsys.readouterr().err
    assert f'"{unsafe}"' in err and "(unsafe)" in err and "never repaired" in err
    assert stat.S_IMODE(unsafe.stat().st_mode) == 0o755, "no permission repair"
    assert not page(home).exists()
    assert not (home / "config.yaml").exists(), "a refused placement does not enable the plugin"
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_removal_reports_a_refused_directory_and_keeps_going(windows_install, capsys):
    home = windows_install.home
    assert install.install(home) == 0
    os.chmod(page(home).parent, 0o755)
    capsys.readouterr()

    assert install.uninstall(home) == 1
    captured = capsys.readouterr()
    assert f'"{page(home).parent}"' in captured.err and "(unsafe)" in captured.err
    assert page(home).exists(), "a refused directory keeps its files"
    assert not (dashboard(home) / "manifest.json").exists(), "other directories are still cleaned"
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_legacy_page_drops_only_the_known_file(windows_install):
    home = windows_install.home
    legacy = home / "plugins" / "mordred" / "desktop"
    for directory in (home / "plugins", home / "plugins" / "mordred"):
        with open_private_directory(directory, create=True):
            pass
    put(legacy, "plugin.js", b"old page")
    put(legacy, "README.txt", b"keep me")

    assert install.ensure_page(home) is True
    assert not (legacy / "plugin.js").exists()
    assert (legacy / "README.txt").read_bytes() == b"keep me" and legacy.is_dir()
    assert windows_install.spy.calls == []


@posix_standin
def test_wizard_uninstall_step_never_raises_on_a_refused_page(windows_install, capsys):
    home = windows_install.home
    assert install.install(home) == 0
    os.chmod(dashboard(home), 0o755)
    assert install.remove_page(home) is True, "the page file in the safe directory was removed"
    assert "(unsafe)" in capsys.readouterr().err


@posix_standin
def test_posix_branch_is_unchanged(tmp_path):
    assert install.install(tmp_path) == 0
    assert (tmp_path / "desktop-plugins" / "mordred" / "plugin.js").is_file()
    assert install.uninstall(tmp_path) == 0
    assert not (tmp_path / "plugins" / "mordred").exists(), "POSIX keeps its folder removal"


@posix_standin
def test_windows_status_and_removal_on_a_home_without_desktop_folders(windows_install, capsys):
    home = windows_install.home
    assert install.status(home) == 1
    err = capsys.readouterr().err
    assert "not installed" in err and "could not be checked" not in err
    assert install.uninstall(home) == 0, "nothing to remove is not a refusal"
    captured = capsys.readouterr()
    assert "could not be checked" not in captured.err and "Removed" not in captured.out
    assert not (home / "desktop-plugins").exists() and not (home / "plugins").exists(), "reads create nothing"
    assert windows_install.spy.calls == []


@posix_standin
def test_windows_refused_placement_logs_the_exact_path(windows_install, caplog):
    import logging

    home = windows_install.home
    unsafe = page(home).parent
    unsafe.mkdir(parents=True)
    os.chmod(unsafe, 0o755)
    with caplog.at_level(logging.WARNING, logger="mordred_hermes.desktop.install"), pytest.raises(OSError):
        install.ensure_page(home)
    logged = " ".join(record.getMessage() for record in caplog.records)
    assert f'"{unsafe}"' in logged and "(unsafe)" in logged
    assert "desktop install" in logged, "the log names the manual remedy"


# -- native NTFS placement (Windows runner only) ----------------------------------------------


def page_dir(home):
    return home / "desktop-plugins" / "mordred"


@pytest.fixture
def desktop_home(shared_home):
    """The shared home with a mapping ``config.yaml`` (the fixture seeds a scalar) for the plugin-enable step."""
    (shared_home / "config.yaml").write_bytes(b"plugins:\n  enabled: []\n")
    return shared_home


@native
def test_native_install_and_removal_in_a_unicode_home(desktop_home, capsys):
    home = desktop_home
    home_before = descriptor(home)
    assert install.install(home) == 0
    out = capsys.readouterr().out
    assert f'"{page_dir(home) / "plugin.js"}"' in out
    for directory in (page_dir(home), home / "plugins" / "mordred", home / "plugins" / "mordred" / "dashboard"):
        with open_private_directory(directory):  # the exact private DACL validates
            pass
    assert descriptor(home) == home_before, "no ACL repair on the inherited home"
    assert install.ensure_page(home) is False

    assert install.uninstall(home) == 0
    assert not (page_dir(home) / "plugin.js").exists()
    assert page_dir(home).is_dir() and (page_dir(home) / ".mordred-fs.lock").exists(), "directories and locks stay"
    assert install.status(home) == 1


@native
def test_native_inherited_mordred_folder_refuses_without_acl_repair(desktop_home, capsys):
    home = desktop_home
    os.makedirs(page_dir(home))  # inherited, not the exact private DACL
    before = descriptor(page_dir(home))
    assert install.install(home) == 1
    err = capsys.readouterr().err
    assert "(unsafe)" in err and f'"{page_dir(home)}"' in err
    assert descriptor(page_dir(home)) == before
    assert not (page_dir(home) / "plugin.js").exists()


@native
def test_native_broadened_shared_parent_refuses_before_any_mordred_write(desktop_home, capsys):
    home = desktop_home
    shared = home / "plugins"
    shared.mkdir()
    powershell(
        shared,
        """
    $a=Get-Acl -LiteralPath $env:MORDRED_ACL_FIXTURE;
    $f='ContainerInherit,ObjectInherit';
    $r=New-Object Security.AccessControl.FileSystemAccessRule('Everyone','Modify',$f,'None','Allow');
    $a.AddAccessRule($r); Set-Acl -LiteralPath $env:MORDRED_ACL_FIXTURE -AclObject $a
    """,
    )
    before = descriptor(shared)
    assert install.install(home) == 1
    assert "(unsafe)" in capsys.readouterr().err
    assert descriptor(shared) == before
    assert list(shared.iterdir()) == []
    assert not page_dir(home).exists(), "no Mordred folder or asset is created after a refused parent"


@native
def test_native_desktop_status_reads_real_predicates_without_a_subprocess(shared_home, monkeypatch):
    pytest.importorskip("fastapi")
    from mordred_hermes.desktop import api

    monkeypatch.setattr(api, "_home", lambda: shared_home)

    async def model() -> dict[str, object]:
        return {"ok": False, "kind": "other", "model": None, "private": None}

    monkeypatch.setattr(api, "hermes_model_check", model)
    monkeypatch.setattr(api, "_hermes_venice_key", lambda: None)

    def spawn(*args, **kwargs):
        pytest.fail("status must not launch a subprocess")

    monkeypatch.setattr(subprocess, "Popen", spawn)
    result = asyncio.run(api.status(client_version=3))
    assert result["hardware_kind"] == "cng" and result["user_presence_supported"] is False
    names = [row["name"] for row in result["capabilities"]]
    assert names[:3] == ["memory_custody", "native_audit", "telegram_hardware"]
    assert result["memory"]["state"] in ("off", "unavailable")
    old = asyncio.run(api.status(client_version=2))
    assert old["telegram_supported"] is False and old["checks"] == {}


@native
def test_native_status_and_removal_on_a_home_without_desktop_folders(desktop_home, capsys):
    """The real Windows opener reports a missing ``plugins``/``desktop-plugins`` as ``missing``/``open``: absence."""
    home = desktop_home
    assert install.status(home) == 1
    err = capsys.readouterr().err
    assert "not installed" in err and "could not be checked" not in err
    assert install.uninstall(home) == 0
    captured = capsys.readouterr()
    assert "Removed" not in captured.out and "could not be checked" not in captured.err
    assert not (home / "desktop-plugins").exists() and not (home / "plugins").exists(), "reads create nothing"
    with pytest.raises(PrivateFSError), open_private_directory(home / "absent" / "mordred", create=True):
        pass
    assert not (home / "absent").exists()
