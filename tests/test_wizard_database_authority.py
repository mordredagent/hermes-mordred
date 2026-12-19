"""Wizard authority boundaries: metadata observation and guarded key lifecycle."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from mordred_hermes import dbcrypt
from mordred_hermes._core._database_lifecycle import acquire_exclusive
from mordred_hermes.dbcrypt import _migrate
from mordred_hermes.dbcrypt._capability import DatabaseStatus
from mordred_hermes.dbcrypt._cli import maintenance_process
from mordred_hermes.keyvault import _config_bootstrap, _runtime_env
from mordred_hermes.keyvault import _database_authority as custody
from mordred_hermes.wizard import databases_cli, mail_cli, memory_cli
from tests.test_dbcrypt_authority import native_root as native_root


def snapshot(root: Path):
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode) for p in root.rglob("*") if p.is_file()}


def test_cli_status_no_native_auth(native_root, monkeypatch, capsys):
    root, backend, _, _ = native_root
    before = snapshot(root)
    monkeypatch.setattr(_migrate, "discover", lambda *a, **k: pytest.fail("status opened SQL"))
    monkeypatch.setattr(dbcrypt, "diagnose_database", lambda *a: pytest.fail("status authenticated"))
    assert databases_cli.databases_status(root) == 0
    out = capsys.readouterr().out
    assert "configured: yes" in out and "authenticated: not checked" in out
    assert backend.calls == [] and snapshot(root) == before


def test_diagnose_auth_failure_is_not_ready(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        dbcrypt,
        "diagnose_database",
        lambda home: DatabaseStatus(True, 1, "unavailable", False, "authentication refused"),
    )
    monkeypatch.setattr(databases_cli, "_home", lambda: tmp_path)
    assert databases_cli.cli_databases(argparse.Namespace(databases_command="diagnose")) == 1
    out = capsys.readouterr().out
    assert "authenticated: no" in out and "ready" not in out.lower()


@pytest.mark.parametrize(
    "dependency",
    ["state.db", "mordred/db-encryption.pending", "mordred/db-encryption.journal.json", "backups/state.db.bak"],
)
@pytest.mark.parametrize("operation", ["disable", "purge", "reset", "uninstall"])
def test_disable_purge_reset_uninstall_dependencies_refuse(native_root, dependency, monkeypatch, operation):
    root, backend, _, _ = native_root
    path = root / dependency
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(b"retained dependency")
    before = snapshot(root)
    if operation == "disable":
        monkeypatch.setattr(memory_cli, "_disable", lambda **k: pytest.fail("entered memory custody before DB guard"))
        code = memory_cli.disable(home=root, root=root / "mordred/vault")
    elif operation == "purge":
        code = memory_cli.purge(home=root, root=root / "mordred/vault")
    elif operation == "reset":
        from mordred_hermes.wizard.keyvault_cli import reset_keyvault

        code = reset_keyvault(home=root, backend=backend, assume_yes=True)
    else:
        from mordred_hermes.wizard import uninstall_cli
        from tests.test_uninstall_cli import FakeRunner, _hermes_env

        _hermes_env(root)
        runner = FakeRunner()
        ctx = uninstall_cli.UninstallContext(
            home=root,
            vault_root=root / "mordred/vault",
            user_home=root / "user",
            platform="linux",
            backend=backend,
            runner=runner,
            which=lambda name: None,
            gateways=lambda home: [],
        )
        code = uninstall_cli.run_uninstall(ctx, uninstall_cli.UninstallOptions(yes=True))
        assert runner.uninstalls == []
    assert code == (0 if operation == "reset" else 1)
    # Restoration can complete before the final teardown guard refuses. Native
    # source/key material must remain exact even after that partial success.
    for name in ("mordred/memory-key.wrapped", "mordred/db-key-source.json"):
        assert snapshot(root)[name] == before[name]
    assert not any(op == "delete" for op, _ in backend.calls)
    if operation != "uninstall":
        assert snapshot(root) == before and backend.calls == []


def test_child_memory_disable_does_not_disable_root_database(native_root, monkeypatch):
    root, backend, _, _ = native_root
    (root / "state.db").write_bytes(b"root database")
    before = snapshot(root)
    child = root / "profiles/work"
    monkeypatch.setattr(memory_cli, "_warn_gateways", lambda *a, **k: None)
    assert memory_cli.disable(home=child, root=child / "mordred/vault") == 0
    after = snapshot(root)
    assert all(after[name] == value for name, value in before.items())
    assert (child / "mordred/memory-vault.optout").exists()
    assert not (root / "mordred/memory-vault.optout").exists()
    assert backend.calls == []


def test_mail_status_does_not_open_store(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(mail_cli, "_home", lambda: tmp_path)
    monkeypatch.setattr(mail_cli, "_open_store", lambda *a: pytest.fail("status opens SQL"))
    assert mail_cli.cmd_status(argparse.Namespace(json=True)) == 0
    assert "null" in capsys.readouterr().out


_MORDRED = "hermes-mordred"
_ADMITTED = [
    # Passive status commands.
    [_MORDRED, "encryption", "status"],
    [_MORDRED, "mail", "status", "--json"],
    [_MORDRED, "status"],
    ["hermes", "--profile", "work", "mordred", "encryption", "status"],
    # Offline activity restore.
    [_MORDRED, "activity", "restore", "--input", "/tmp/b", "--yes"],
    [_MORDRED, "activity", "restore", "--input", "/tmp/b"],
    ["hermes", "mordred", "activity", "restore", "--input", "/tmp/b", "--yes"],
    # Explicit source ceremonies never install the ambient runtime.
    [_MORDRED, "encryption", "disable", "memory"],
    [_MORDRED, "encryption", "enable", "--non-interactive", "all"],
    [_MORDRED, "encryption", "purge", "memory", "--yes"],
    [_MORDRED, "vault", "set-memory-key", "--root", "/isolated/vault", "--rotate"],
    [_MORDRED, "vault", "init"],
    [_MORDRED, "vault", "recover", "--root=/isolated/vault"],
    [_MORDRED, "keyvault", "init", "--paper-only"],
    [_MORDRED, "keyvault", "reset", "-y"],
    [_MORDRED, "keyvault", "recover", "--blob", "/isolated/backup"],
    [_MORDRED, "keyvault", "native", "init", "--role", "memory"],
    # Profiles and option values are parsed before admission.
    ["hermes", "mordred", "encryption", "--profile", "work", "disable", "memory"],
    ["hermes", "--model", "mordred encryption disable memory", "mordred", "databases", "status"],
    [_MORDRED, "encryption", "status", "--help"],
]
_REFUSED = [
    [_MORDRED, "activity", "restore", "--bogus"],
    [_MORDRED, "activity", "restore"],
    [_MORDRED, "activity", "backup", "--output", "/tmp/b"],
    # Status words inside option values are not passive commands.
    ["hermes", "--oneshot", "mordred encryption status"],
    ["hermes", "--model", "mordred", "encryption", "status"],
    [_MORDRED, "mail", "fetch"],
    # Malformed commands must not disable runtime protection.
    [_MORDRED, "encryption", "enable"],
    [_MORDRED, "encryption", "disable", "memory", "--bogus"],
    [_MORDRED, "vault", "recover", "--root"],
    [_MORDRED, "keyvault", "recover"],
    [_MORDRED, "keyvault", "native", "init", "--role", "mail"],
    [_MORDRED, "mail", "status", "--password", "prompt"],
    [_MORDRED, "databases", "unknown"],
    [_MORDRED, "encryption", "status", "unexpected"],
    [_MORDRED, "uninstall", "--unknown"],
    # Only actual Hermes command boundaries admit maintenance.
    ["python", "mordred", "encryption", "disable", "memory"],
    ["hermes", "--model", "mordred", "encryption", "disable", "memory"],
    ["hermes", "mordred", "vault", "set-memory-key", "--root", "encryption", "disable", "memory"],
    # Malformed root option values.
    ["hermes", "--profile", "--oneshot", "mordred", "encryption", "status"],
    ["hermes", "--profile=", "mordred", "encryption", "status"],
    ["hermes", "--model", "--oneshot", "mordred", "encryption", "status"],
]


@pytest.mark.parametrize(
    ("argv", "admitted"),
    [(argv, True) for argv in _ADMITTED] + [(argv, False) for argv in _REFUSED],
    ids=[" ".join(argv) for argv in _ADMITTED + _REFUSED],
)
def test_maintenance_admission(argv, admitted, monkeypatch):
    # An earlier test may have imported the Hermes bootstrap, which would make
    # any process name a Hermes command boundary.
    monkeypatch.delitem(sys.modules, "hermes_bootstrap", raising=False)
    monkeypatch.setattr("sys.argv", argv)
    assert maintenance_process() is admitted


def test_explicit_encrypt_requires_enabled_root_even_when_bound(native_root, monkeypatch):
    root, backend, _, _ = native_root
    (root / "mordred/memory-vault.marker").unlink(missing_ok=True)
    before = snapshot(root)
    unknown = DatabaseStatus(True, 1, "unknown", False, None)
    monkeypatch.setattr(dbcrypt, "database_status", lambda home: unknown)
    monkeypatch.setattr(dbcrypt._runtime, "database_status", lambda home: unknown)
    monkeypatch.setattr(_migrate, "migrate", lambda *a, **k: pytest.fail("disabled root entered conversion"))
    assert databases_cli.databases_encrypt(home=root) == 1
    assert snapshot(root) == before and backend.calls == []


def test_fresh_source_requires_enabled_root_before_auth(tmp_path, monkeypatch):
    from mordred_hermes._core import _database_locking_posix as locking
    from mordred_hermes._core._database_contracts import DatabaseRefused
    from mordred_hermes.keyvault import _memory_key as memory
    from tests._keyvault_fakes import FakeBackend

    monkeypatch.setattr(custody, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(locking, "sys", SimpleNamespace(platform="linux"))
    backend = FakeBackend()
    memory.ensure_linux_memory_key(home=tmp_path, backend=backend)
    monkeypatch.setattr(memory, "linux_memory_backend", lambda home: backend)
    backend.calls.clear()
    with acquire_exclusive(tmp_path) as lease:
        before = snapshot(tmp_path)
        with pytest.raises(DatabaseRefused, match="enabled"):
            custody.enroll_database_source(root=tmp_path, lease=lease)
        assert snapshot(tmp_path) == before and backend.calls == []


def test_bound_disabled_source_observation_does_not_repair(native_root):
    root, backend, _, expected = native_root
    (root / "mordred/memory-vault.marker").unlink()
    with acquire_exclusive(root) as lease:
        before = snapshot(root)
        assert custody.enroll_database_source(root=root, lease=lease) == expected
        assert snapshot(root) == before
    assert sum(op == "ecdh" for op, _ in backend.calls) == 1


@pytest.mark.parametrize("operation", ["purge", "rotate"])
def test_explicit_source_mutations_refuse_before_vault_open(native_root, monkeypatch, operation):
    from mordred_hermes.wizard import vault_memory_key

    root, backend, _, _ = native_root
    (root / "state.db").write_bytes(b"retained")
    before = snapshot(root)
    monkeypatch.setattr(
        vault_memory_key,
        "_open_hot_path_or_report",
        lambda *a, **k: pytest.fail("opened native vault before preceding broker"),
    )
    if operation == "rotate":
        assert vault_memory_key.set_memory_key(root=root / "mordred/vault", rotate=True) == 1
    else:
        assert memory_cli.purge(home=root, root=root / "mordred/vault") == 1
    assert snapshot(root) == before and backend.calls == []


# Real-startup subprocess scripts: silence the audit sink and make every
# implicit custody path (runtime key provider, config materialization, env-vault
# unwrap) raise before the real bootstraps run.
_STARTUP_PRELUDE = r"""
import json, os, sys, types
from pathlib import Path
sys.dont_write_bytecode = True
sys.argv = ['hermes-mordred', *json.loads(sys.argv[1])]
audit = types.ModuleType('mordred_hermes._core._audit_support')
audit.safe_audit_append = lambda *args, **kwargs: None
sys.modules[audit.__name__] = audit
from mordred_hermes.dbcrypt import _key
_key.KeyProvider = lambda *a, **k: (_ for _ in ()).throw(AssertionError('startup constructed provider'))
"""
_NO_VAULT_CUSTODY = r"""
from mordred_hermes.keyvault import _config_bootstrap, _runtime_env
_config_bootstrap.materialize_config = lambda **k: (_ for _ in ()).throw(AssertionError('startup materialized config'))
_runtime_env.inject_vault_env = lambda **k: (_ for _ in ()).throw(AssertionError('startup unwrapped env vault'))
"""


def _run_startup(root: Path, command: list[str], body: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", _STARTUP_PRELUDE + body, json.dumps(command)],
        env={**os.environ, "HERMES_HOME": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("command", [["databases", "status"], ["encryption", "status"], ["mail", "status", "--json"]])
def test_real_dispatch_and_database_bootstrap_are_passive(tmp_path, command):
    root = tmp_path / "home"
    (root / "mordred").mkdir(parents=True, mode=0o700)
    (root / "mordred/db-encryption.marker").write_bytes(b"retained unknown marker\n")
    (root / "state.db").write_bytes(b"retained opaque database")
    before = snapshot(root)
    audit_hook = r"""
root = str(Path(os.environ['HERMES_HOME']))
def observe(event, args):
    if event == 'sqlite3.connect':
        raise AssertionError('status opened SQL')
    if event == 'open' and str(args[0]).startswith(root):
        if args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            raise AssertionError('status wrote a file')
    mutation = event in {'os.mkdir', 'os.remove', 'os.rename', 'os.chmod', 'os.rmdir'}
    if mutation and any(str(a).startswith(root) for a in args):
        raise AssertionError('status changed filesystem')
sys.addaudithook(observe)
"""
    dispatch = r"""
from mordred_hermes import _pth_bootstrap, _runtime_bootstrap
assert _pth_bootstrap.run() is True
assert _runtime_env.install_vault_env_decrypt() == 0
_runtime_bootstrap._install_database_encryption()
from mordred_hermes.wizard.cli import main
assert main(sys.argv[1:]) == 0
"""
    _run_startup(root, command, audit_hook + _NO_VAULT_CUSTODY + dispatch)
    assert snapshot(root) == before


@pytest.mark.parametrize(
    "command",
    [["encryption", "disable", "memory"], ["vault", "set-memory-key", "--rotate"], ["keyvault", "reset", "--yes"]],
)
def test_real_source_ceremony_startup_has_no_implicit_custody(tmp_path, command):
    root = tmp_path / "home"
    root.mkdir(mode=0o700)
    # Exercise the public parser while leaving the explicit ceremony to its
    # separately tested owning engine: startup must neither authorize nor run it.
    parse = r"""
from mordred_hermes import _runtime_bootstrap, _pth_bootstrap
_runtime_bootstrap._install_database_encryption()
assert _pth_bootstrap.run() is True
assert _runtime_env.install_vault_env_decrypt() == 0
import argparse
from mordred_hermes.wizard._cli_parsers import _setup_subparser
parser = argparse.ArgumentParser()
_setup_subparser(parser)
assert parser.parse_args(sys.argv[1:]).func is not None
"""
    _run_startup(root, command, _NO_VAULT_CUSTODY + parse)
    assert list(root.iterdir()) == []


def test_dependency_appearing_after_windows_proof_refuses_final_guard(native_root, monkeypatch):
    from mordred_hermes.keyvault import _memory_storage
    from mordred_hermes.wizard import _windows_memory

    root, backend, _, _ = native_root
    # Only the independent source exists before proof; remove database marker
    # so the first complete mutation scan can admit the load-only proof phase.
    (root / "mordred/db-encryption.marker").unlink()
    report = SimpleNamespace(managed=True, sealed=("MEMORY.md",), broken=(), pending=(), opted_out=False, armed=True)
    monkeypatch.setattr(_windows_memory, "observe", lambda *a, **k: SimpleNamespace(report=report))
    monkeypatch.setattr(_windows_memory, "_preflight", lambda *a: None)
    monkeypatch.setattr(_windows_memory, "_helper_refusal", lambda *a: None)
    monkeypatch.setattr(_windows_memory, "_gate", lambda *a, **k: 0)

    def prove(*a, **k):
        from mordred_hermes._core._database_lifecycle import acquire_runtime

        # A real SH lease proves the parent has released its early EX guard.
        with acquire_runtime(root, timeout=0):
            (root / "state.db").write_bytes(b"appeared during proof")
        return object()

    monkeypatch.setattr(_windows_memory, "_prove", prove)
    monkeypatch.setattr(
        _memory_storage, "disable_memory_encryption", lambda *a, **k: pytest.fail("final scan admitted new dependency")
    )
    assert _windows_memory.disable(home=root) == 1
    assert backend.calls == [] and (root / "mordred/memory-key.wrapped").exists()


def test_native_offline_conversion_none_key_authenticates_once_per_ex_operation(native_root):
    import sqlite3

    from mordred_hermes.dbcrypt._marker import Marker, read_marker

    root, backend, _, source = native_root
    path = root / "state.db"
    with sqlite3.connect(path) as conn:
        conn.execute("CREATE TABLE sample (value TEXT)")
        conn.execute("INSERT INTO sample VALUES ('preserved')")
    report = _migrate.migrate(root, None, arm=dbcrypt.arm, holders_of=lambda paths: [])
    assert report.converted == ["state.db"] and read_marker(root) == Marker(source)
    assert sum(op == "ecdh" for op, _ in backend.calls) == 1
    backend.calls.clear()
    report = _migrate.decrypt_all(root, None, holders_of=lambda paths: [])
    assert report.converted == ["state.db"]
    assert sum(op == "ecdh" for op, _ in backend.calls) == 1
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT value FROM sample").fetchall() == [("preserved",)]
    assert (root / "mordred/db-key-source.json").exists()


@pytest.mark.parametrize(
    "args",
    [
        ["encryption", "status"],
        ["mail", "status"],
        ["databases", "diagnose"],
        ["vault", "set-memory-key", "--rotate"],
        ["keyvault", "reset", "--yes"],
    ],
)
def test_startup_vault_installers_do_not_unwrap_or_cache_ceremonies(tmp_path, monkeypatch, args):
    monkeypatch.setattr("sys.argv", ["hermes-mordred", *args])
    monkeypatch.setattr(_config_bootstrap, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(_runtime_env, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(_config_bootstrap, "materialize_config", lambda **k: pytest.fail("startup materialized config"))
    monkeypatch.setattr(_runtime_env, "inject_vault_env", lambda **k: pytest.fail("startup unwrapped env vault"))
    monkeypatch.setattr(_runtime_env, "_INJECTED_INTO_OS_ENVIRON", False)
    assert _config_bootstrap.install_config_decrypt(home=tmp_path) == 0
    assert _runtime_env.install_vault_env_decrypt() == 0
    assert _runtime_env._INJECTED_INTO_OS_ENVIRON is False
