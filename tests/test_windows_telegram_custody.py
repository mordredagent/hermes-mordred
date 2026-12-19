"""Windows Telegram credentials sealed under the independent custody ``telegram`` role (C10b).

Real checked transactions, real MRKW wrap/unwrap and real MTC1 AES-GCM; only the
native P-256 boundary, the token SID and platform admission are injected (the
same seams as the C5a/C5e suites). Nothing here contacts Telegram.

The ``test_native_*`` tests at the end run real NTFS admission (binary SID,
physical home identity, ACLs, hardlinks, junctions, a competing process lock)
with only the CNG backend injected; they skip off Windows and run in the scoped
Windows CI job.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
from contextlib import ExitStack

import pytest

from mordred_hermes._core import _config_io
from mordred_hermes._private_fs import open_private_directory
from mordred_hermes.extension.telegram import secrets, store, tee
from mordred_hermes.keyvault import wrap
from mordred_hermes.keyvault._database_mutation import database_key_mutation
from tests import test_windows_custody
from tests._windows_custody_fakes import windows_test_backend
from tests.test_private_fs_confidential_windows import descriptor
from tests.test_private_fs_confidential_windows import shared_home as shared_home
from tests.test_private_fs_processes import _child, _line
from tests.test_windows_custody_profile import SID

custody_fixture = test_windows_custody.fs

SESSION = "1BVtsOK8Bu-TELETHON-SESSION-SECRET"
#: POSIX mode bits, chmod-broadened state, symlinks and copied trees stand in
#: for Windows ACL/reparse/identity cases, which the ``native`` tests cover.
posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX stand-in for a native Windows case")
native = pytest.mark.skipif(os.name != "nt", reason="actual NTFS Telegram custody and archive")
VENICE = "VENICE-API-KEY-SECRET"


def _value(**overrides):
    base = {
        "api_id": 12345,
        "api_hash": "ab" * 16,
        "store_key": b"\x07" * 32,
        "session": SESSION,
        "venice_api_key": VENICE,
    }
    base.update(overrides)
    return secrets.TelegramSecrets(**base)


@pytest.fixture(name="tg")
def telegram_fs(custody_fixture, monkeypatch):
    from mordred_hermes.extension.telegram import _windows_archive

    # Same POSIX stand-in for the Windows-only optional opener that C5a uses.
    monkeypatch.setattr(_windows_archive, "open_optional_private_directory", _config_io.open_optional_private_directory)
    monkeypatch.setattr(store, "_platform", lambda: "win32")
    c, _storage, home, backend = custody_fixture
    return c, home, backend


def windows_store(home, backend, audit=None):
    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    return WindowsCustodySecretStore(home, backend=backend, audit_sink=(audit.append if audit is not None else None))


def enroll(c, home, backend, *roles):
    leases = {}
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        c.windows_custody_session(home, create=True, backend=backend) as session,
    ):
        for role in roles:
            if role == "memory":
                session.enroll_memory(database_lease=database_lease)
                leases[role] = session.lease("memory")
            else:
                leases[role] = session.enroll_role(role)
    return leases


def ops(backend, name):
    return [op for op, _ in backend.calls].count(name)


def sealed_path(home):
    return home / "mordred" / "telegram" / "credentials.sealed"


def code(excinfo):
    return excinfo.value.code


# -- roundtrip through the telegram role ----------------------------------------------


def test_roundtrip_seals_mtc1_under_the_telegram_role_lease(tg):
    c, home, backend = tg
    lease = enroll(c, home, backend, "telegram")["telegram"]
    vault = windows_store(home, backend, audit=[])
    assert vault.load() is None
    vault.store(_value())
    raw = sealed_path(home).read_bytes()
    assert raw.startswith(b"MTC1")
    (blob_len,) = struct.unpack(">H", raw[4:6])
    assert blob_len == wrap.HEADER_LEN
    blob = raw[6 : 6 + blob_len]
    # The MRKW header names the existing logical Telegram key id; the native
    # selector is the profile-scoped generation, never the global tag.
    assert blob[:4] == b"MRKW"
    assert blob[6:22] == hashlib.sha256(tee.KEY_ID.encode("utf-8")).digest()[:16]
    for secret in (SESSION.encode(), VENICE.encode(), b"abab", b"\x07" * 32):
        assert secret not in raw
    assert vault.load() == _value()
    natives = {key_id for op, key_id in backend.calls if op in ("ecdh", "get_pub")}
    assert natives == {lease.native_key_id}
    assert ops(backend, "generate") == 1  # only the explicit enrollment
    if os.name != "nt":
        assert stat_mode(sealed_path(home)) == 0o600
        assert stat_mode(home / "mordred" / "telegram") == 0o700


def stat_mode(path):
    return os.stat(path).st_mode & 0o777


def test_update_snapshot_flags_and_scope_keep_the_existing_contract(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    audit = []
    vault = windows_store(home, backend, audit=audit)
    vault.update(lambda old: _value() if old is None else old)
    vault.save_sync_scope({"include_channels": False, "since_days": 30})
    assert vault.sync_scope()["include_channels"] is False
    ecdh = ops(backend, "ecdh")
    flags = vault.flags()
    assert ops(backend, "ecdh") == ecdh  # status never unseals
    assert flags["logged_in"] is True and flags["llm_backend"] == "venice"
    assert flags["sync_scope"]["since_days"] == 30
    assert SESSION not in json.dumps(flags)

    snapshot = vault.load_snapshot()
    assert snapshot[0] == _value()
    assert snapshot[1] == hashlib.sha256(sealed_path(home).read_bytes()).digest()
    ecdh = ops(backend, "ecdh")
    vault.update_from_snapshot(snapshot, lambda old: secrets.with_session(old, None))
    assert ops(backend, "ecdh") == ecdh  # unchanged file: no second unwrap
    assert vault.load().session is None
    assert vault.flags()["logged_in"] is False
    # The sync scope survives credential rewrites (same as the Enclave store).
    assert vault.sync_scope()["include_channels"] is False

    # A changed file since the snapshot falls back to one fresh unwrap.
    stale = vault.load_snapshot()
    vault.update(lambda old: secrets.with_session(old, "OTHER"))
    ecdh = ops(backend, "ecdh")
    vault.update_from_snapshot(stale, lambda old: old)
    assert ops(backend, "ecdh") == ecdh + 1
    assert vault.load().session == "OTHER"

    vault.update(lambda _old: None)
    assert not sealed_path(home).exists()
    assert not (home / "mordred" / "telegram" / "credentials.meta.json").exists()
    assert vault.load() is None and vault.flags() is None
    assert audit and all(entry["event"] == "keyvault.unwrap_dek" for entry in audit)
    assert all(SESSION not in json.dumps(entry) for entry in audit)
    assert ops(backend, "generate") == 1


@pytest.mark.parametrize("holder", ["thread", "process"])
def test_desktop_telegram_checks_report_busy_while_data_lock_is_held(tg, holder):
    from mordred_hermes.desktop import _windows

    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    sealed = sealed_path(home).read_bytes()
    calls = list(backend.calls)
    finished = threading.Event()
    result = []

    def read_status():
        try:
            # Exercise the real Desktop flags reader; full status also scans
            # unrelated custody/memory state before reaching this boundary.
            result.append(_windows._telegram_checks(vault))
        finally:
            finished.set()

    with ExitStack() as locks:
        if holder == "thread":
            directory = locks.enter_context(open_private_directory(vault.root))
            locks.enter_context(directory.transaction())
        else:
            process = locks.enter_context(_child(vault.root, "hold"))
            assert _line(process).startswith("locked ")
        worker = threading.Thread(target=read_status, daemon=True)
        worker.start()
        returned_while_locked = finished.wait(1.0)
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert returned_while_locked, "Desktop Telegram checks must return before the data lock is released"
    checks, flags = result[0]
    assert checks["login"] == {"ok": False, "detail": "store_busy"}
    assert checks["privacy_llm"] == {"ok": False, "detail": "store_busy"}
    assert flags is None
    assert sealed_path(home).read_bytes() == sealed
    assert backend.calls == calls, "status must not unseal, generate or delete a key"
    assert vault.flags()["logged_in"] is True


def test_sync_scope_write_still_waits_for_telegram_data_lock(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    started = threading.Event()
    finished = threading.Event()
    failures = []

    def save_scope():
        started.set()
        try:
            vault.save_sync_scope({"since_days": 7})
        except Exception as exc:
            failures.append(exc)
        finally:
            finished.set()

    with open_private_directory(vault.root) as directory, directory.transaction():
        worker = threading.Thread(target=save_scope, daemon=True)
        worker.start()
        assert started.wait(1.0)
        returned_while_locked = finished.wait(0.1)
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert not returned_while_locked, "sync-scope mutation must stay serialized by the data lock"
    assert failures == []
    assert vault.sync_scope()["since_days"] == 7


def test_audit_entries_are_emitted_after_the_custody_scope(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    seen = []

    def sink(entry):
        # A synchronous sink must never run inside the custody/canonical scope.
        seen.append(getattr(_config_io._local, "state", None))

    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    WindowsCustodySecretStore(home, backend=backend, audit_sink=sink).load()
    assert seen == [None]


# -- load-only custody: no key creation ----------------------------------------------


def test_absent_role_refuses_without_key_creation(tg):
    _c, home, backend = tg
    with open_private_directory(home / "mordred", create=True):
        pass
    vault = windows_store(home, backend)
    assert vault.load() is None  # nothing sealed: nothing to unwrap
    for call in (
        lambda: vault.store(_value()),
        lambda: vault.update(lambda _old: _value()),
        lambda: vault.ensure_key(require_presence=False),
    ):
        with pytest.raises(secrets.TelegramSecretsError) as excinfo:
            call()
        assert code(excinfo) == "telegram_not_enrolled"
    assert backend.calls == []
    assert not (home / "mordred" / "telegram").exists()
    assert not (home / "mordred" / "windows-telegram.pending.json").exists()


def test_sealed_credentials_without_a_role_refuse_and_never_generate(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    with c.windows_custody_session(home, backend=backend) as session:
        session.reset_role("telegram", erase_authorized=True)
    vault = windows_store(home, backend)
    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        vault.load()
    assert code(excinfo) == "telegram_not_enrolled"
    assert ops(backend, "generate") == 1


def test_missing_native_key_refuses_without_regeneration(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    before = sealed_path(home).read_bytes()
    backend._keys.clear()
    for call in (vault.load, lambda: vault.store(_value()), lambda: vault.ensure_key(require_presence=False)):
        with pytest.raises(secrets.TelegramSecretsError) as excinfo:
            call()
        assert code(excinfo) == "tee_unavailable"
    assert ops(backend, "generate") == 1
    assert sealed_path(home).read_bytes() == before


def test_missing_helper_is_tee_unavailable_before_any_file_change(tg, monkeypatch):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")

    def no_helper():
        raise c.CustodyError("Windows TPM helper unavailable; install the package-bound helper")

    monkeypatch.setattr(c, "windows_backend", no_helper)
    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        WindowsCustodySecretStore(home).store(_value())
    assert code(excinfo) == "tee_unavailable"
    assert not sealed_path(home).exists()


def test_unresolved_role_journal_refuses_as_uncertain(tg, monkeypatch):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    lease = enroll_retained(c, home, backend)

    def lost(key_id, **kwargs):
        raise RuntimeError("native deletion outcome lost")

    monkeypatch.setattr(backend, "delete_enclave_key", lost)
    with pytest.raises(RuntimeError), c.windows_custody_session(home, backend=backend) as session:
        session.delete_role(lease, erase_authorized=True)
    assert (home / "mordred" / "windows-telegram.pending.json").exists()
    vault = windows_store(home, backend)
    for call in (vault.load, lambda: vault.store(_value()), lambda: vault.ensure_key(require_presence=False)):
        with pytest.raises(secrets.TelegramSecretsError) as excinfo:
            call()
        assert code(excinfo) == "custody_uncertain"
    assert ops(backend, "generate") == 2


def enroll_retained(c, home, backend):
    with c.windows_custody_session(home, backend=backend) as session:
        old = session.lease("telegram")
        session.enroll_role("telegram", retain_current=True)
    return old


# -- presence ------------------------------------------------------------------------------


def test_per_use_presence_refuses_before_any_native_operation(tg):
    c, home, backend = tg
    vault = windows_store(home, backend)
    for call in (vault.ensure_key, lambda: vault.ensure_key(require_presence=True)):
        with pytest.raises(secrets.TelegramSecretsError) as excinfo:
            call()
        assert code(excinfo) == "presence_unsupported"
        from mordred_hermes.keyvault._windows_capability import KeyvaultUnsupportedOnWindows

        cause = excinfo.value.__cause__
        assert isinstance(cause, KeyvaultUnsupportedOnWindows) and cause.capability == "presence"
    assert backend.calls == []
    enroll(c, home, backend, "telegram")
    calls = list(backend.calls)
    with pytest.raises(secrets.TelegramSecretsError, match="presence_unsupported"):
        vault.ensure_key()
    assert backend.calls == calls  # never silently unattended, never generated
    vault.ensure_key(require_presence=False)
    assert ops(backend, "generate") == 1


def test_windows_store_has_no_native_delete_outside_the_forget_ceremony():
    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    # The wizard calls ``delete_key`` only when present; Windows role deletion
    # is ``wipe_archive(forget=True)`` -> C5e ``reset_role`` with erasure.
    assert not hasattr(WindowsCustodySecretStore, "delete_key")


# -- profile, role and copy binding ----------------------------------------------------------


@posix_only
def test_copied_home_refuses_as_broken_without_generation(tg, tmp_path):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    copy = tmp_path / "copied"
    shutil.copytree(home, copy, symlinks=True)
    vault = windows_store(copy, backend)
    before = sealed_path(copy).read_bytes()
    for call in (vault.load, lambda: vault.store(_value()), lambda: vault.ensure_key(require_presence=False)):
        with pytest.raises(secrets.TelegramSecretsError) as excinfo:
            call()
        assert code(excinfo) == "custody_broken"
    assert sealed_path(copy).read_bytes() == before
    assert ops(backend, "generate") == 1


def test_other_token_sid_refuses_as_broken(tg, monkeypatch):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    other = bytearray(SID)
    other[-1] ^= 1
    monkeypatch.setattr(c, "current_principal_id", lambda: bytes(other))
    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        windows_store(home, backend).load()
    assert code(excinfo) == "custody_broken"


def test_other_profile_and_other_role_wraps_never_unseal(tg, tmp_path):
    c, home, backend = tg
    leases = enroll(c, home, backend, "telegram", "audit")
    vault = windows_store(home, backend)
    vault.store(_value())
    good = sealed_path(home).read_bytes()

    # Another physical profile with its own telegram role cannot open it.
    other = tmp_path / "other"
    with open_private_directory(other, create=True):
        pass
    enroll(c, other, backend, "telegram")
    windows_store(other, backend).store(_value(session="OTHER"))
    sealed_path(other).write_bytes(good)
    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        windows_store(other, backend).load()
    assert code(excinfo) == "secrets_corrupt"

    # Same logical id and layout, but wrapped to the audit role's native key.
    dek = b"\x11" * 32
    blob = wrap.wrap_dek(dek, tee.KEY_ID, backend=backend, native_key_id=leases["audit"].native_key_id)
    forged = tee._pack(blob, dek, secrets.encode(_value(session="FORGED")))
    sealed_path(home).write_bytes(forged)
    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        vault.load()
    assert code(excinfo) == "secrets_corrupt"
    assert ops(backend, "generate") == 3


def test_non_telegram_lease_is_refused_by_the_role_guard(tg):
    c, home, backend = tg
    from mordred_hermes.extension.telegram import windows_secrets

    leases = enroll(c, home, backend, "telegram", "audit")
    with c.windows_custody_session(home, backend=backend) as session:
        with pytest.raises(c.CustodyError):
            windows_secrets._require_telegram_lease(leases["audit"])
        windows_secrets._require_telegram_lease(session.lease("telegram"))


# -- independent roles ---------------------------------------------------------------------


def test_memory_purge_leaves_telegram_credentials_decryptable(tg, monkeypatch):
    c, home, backend = tg
    leases = enroll(c, home, backend, "memory", "audit", "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    monkeypatch.setattr(c, "require_stopped_windows_gateways", lambda path: None)
    with open_private_directory(home / "mordred") as directory, directory.transaction() as tx:
        tx.create_bytes("memory-vault.optout", b"1\n")
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        c.windows_custody_session(home, backend=backend) as session,
    ):
        session.reset_role("memory", database_lease=database_lease)
        session.validate_lease(leases["audit"])
        session.validate_lease(leases["telegram"])
    assert vault.load() == _value()


# -- unsafe filesystem state ---------------------------------------------------------------


@posix_only
def test_unsafe_telegram_directory_refuses_without_repair(tg):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    directory = home / "mordred" / "telegram"
    os.chmod(directory, 0o755)
    try:
        for call in (vault.load, lambda: vault.store(_value()), vault.flags):
            with pytest.raises(secrets.TelegramSecretsError) as excinfo:
                call()
            assert code(excinfo) == "custody_unsafe"
        assert stat_mode(directory) == 0o755  # never repaired
    finally:
        os.chmod(directory, 0o700)


@posix_only
def test_hardlinked_or_symlinked_seal_refuses_unchanged(tg, tmp_path):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    vault.store(_value())
    path = sealed_path(home)
    before = path.read_bytes()
    alias = tmp_path / "alias"
    os.link(path, alias)
    with pytest.raises(secrets.TelegramSecretsError, match="custody_unsafe"):
        vault.load()
    with pytest.raises(secrets.TelegramSecretsError, match="custody_unsafe"):
        vault.store(_value(session="NEW"))
    assert path.read_bytes() == before
    alias.unlink()
    path.unlink()
    path.symlink_to(alias)
    with pytest.raises(secrets.TelegramSecretsError, match="custody_unsafe"):
        vault.load()


# -- selection seam and POSIX stores ---------------------------------------------------------


def test_factory_selects_the_custody_store_only_on_windows(tg, monkeypatch):
    from mordred_hermes.extension.telegram import hardening, service
    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    assert isinstance(tee.default_secret_store(), WindowsCustodySecretStore)
    monkeypatch.setattr(hardening, "harden_process", lambda: None)
    assert isinstance(service.TelegramService()._secrets, WindowsCustodySecretStore)
    monkeypatch.setattr(store, "_platform", lambda: "darwin")
    assert isinstance(tee.default_secret_store(), tee.TeeSecretStore)
    assert isinstance(service.TelegramService()._secrets, tee.TeeSecretStore)


def test_hermes_tool_status_reads_flags_through_the_factory(tg, monkeypatch):
    c, home, backend = tg
    from mordred_hermes.extension.telegram import hermes_tools, windows_secrets

    enroll(c, home, backend, "telegram")
    windows_store(home, backend).store(_value())
    monkeypatch.setattr(windows_secrets.WindowsCustodySecretStore, "_resolved_home", lambda self: home)
    calls = list(backend.calls)
    assert hermes_tools._telegram_logged_in() is True
    assert backend.calls == calls  # status flags never touch the native key


def test_posix_raw_stores_refuse_on_windows_before_any_filesystem_change(tg, tmp_path):
    _c, _home, _backend = tg
    root = tmp_path / "raw-tee"
    raw = tee.TeeSecretStore(root, backend_factory=lambda: pytest.fail("native backend reached"))
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        raw.flags()
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        raw.store(_value())
    assert not root.exists()
    vault_root = tmp_path / "file-vault"
    vault_root.mkdir()
    (vault_root / "manifest.1.mvmf").write_bytes(b"retained")
    with pytest.raises(secrets.TelegramSecretsError) as excinfo:
        secrets.VaultSecretStore(vault_root).load()
    assert code(excinfo) == "vault_unavailable"
    from mordred_hermes.keyvault._windows_capability import KeyvaultUnsupportedOnWindows

    assert isinstance(excinfo.value.__cause__, KeyvaultUnsupportedOnWindows)


# -- secret hygiene -----------------------------------------------------------------------------


def test_tampered_or_truncated_seal_is_corrupt_and_secrets_never_leak(tg, caplog):
    c, home, backend = tg
    enroll(c, home, backend, "telegram")
    vault = windows_store(home, backend)
    caplog.set_level(logging.DEBUG)
    vault.store(_value())
    loaded = vault.load()
    assert SESSION not in repr(loaded)
    raw = sealed_path(home).read_bytes()
    raw = raw[:-1] + bytes([raw[-1] ^ 1])
    sealed_path(home).write_bytes(raw)
    with pytest.raises(secrets.TelegramSecretsError, match="secrets_corrupt") as excinfo:
        vault.load()
    assert SESSION not in str(excinfo.value) and SESSION not in repr(excinfo.value)
    meta = (home / "mordred" / "telegram" / "credentials.meta.json").read_text("utf-8")
    for text in (caplog.text, meta):
        assert SESSION not in text and VENICE not in text
    sealed_path(home).write_bytes(b"MTC1\x00")  # truncated
    with pytest.raises(secrets.TelegramSecretsError, match="secrets_corrupt"):
        vault.load()


# -- native NTFS admission (Windows runner only) --------------------------------------------

NATIVE_KEY = b"\x42" * 32


def _native_value():
    return secrets.TelegramSecrets(
        api_id=12345, api_hash="ab" * 16, store_key=NATIVE_KEY, session="SYNTHETIC-SESSION", venice_api_key="SYNTHETIC"
    )


@pytest.fixture
def native_telegram(shared_home):
    from mordred_hermes.keyvault import _windows_custody as custody

    home = shared_home
    backend = windows_test_backend()
    with (
        database_key_mutation(root=home, generation=None) as database_lease,
        custody.windows_custody_session(home, create=True, backend=backend) as session,
    ):
        session.enroll_memory(database_lease=database_lease)
        session.enroll_role("audit")
        leases = {"telegram": session.enroll_role("telegram")}
    return home, backend, leases


def _native_store(home, backend):
    from mordred_hermes.extension.telegram.windows_secrets import WindowsCustodySecretStore

    return WindowsCustodySecretStore(home, backend=backend, audit_sink=lambda entry: None)


def _native_archive(home):
    root = home / "mordred" / "telegram"
    archive = store.ArchiveStore(NATIVE_KEY, root)
    archive.save_index(store.ArchiveIndex(account_label="synthetic"))
    archive.append_messages(1, [store.StoredMessage(id=1, date=1, sender="A", text="synthetic")])
    return root, archive


@native
def test_native_inherited_safe_home_roundtrip_and_forget_keep_shared_parent(native_telegram):
    from mordred_hermes.keyvault import _windows_custody as custody

    home, backend, leases = native_telegram
    parent = descriptor(home)
    vault = _native_store(home, backend)
    vault.store(_native_value())
    assert vault.load() == _native_value()
    root, archive = _native_archive(home)
    assert archive.load_messages(1)[0].text == "synthetic"
    alias = home.with_name(home.name.upper())
    assert _native_store(alias, backend).load() == _native_value()  # case alias, same physical role
    store.wipe_archive(root, forget=True, backend=backend)
    assert not (root / "credentials.sealed").exists()
    assert not (root / "index.enc").exists()
    assert leases["telegram"].native_key_id not in backend._keys
    with custody.windows_custody_session(home, backend=backend) as session:
        session.lease("memory")
        session.lease("audit")
    assert descriptor(home) == parent


@native
def test_native_inherited_telegram_directory_refuses_unchanged(native_telegram):
    home, backend, _ = native_telegram
    root = home / "mordred" / "telegram"
    os.mkdir(root)  # inherits Mordred's ACEs instead of an exact protected private DACL
    before = descriptor(root)
    with pytest.raises(secrets.TelegramSecretsError, match="custody_unsafe"):
        _native_store(home, backend).store(_native_value())
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        store.ArchiveStore(NATIVE_KEY, root).save_index(store.ArchiveIndex())
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        store.archive_busy(root)
    assert descriptor(root) == before
    assert not list(root.iterdir())


@native
def test_native_broadened_sealed_file_acl_refuses_without_repair(native_telegram):
    home, backend, _ = native_telegram
    vault = _native_store(home, backend)
    vault.store(_native_value())
    path = home / "mordred" / "telegram" / "credentials.sealed"
    subprocess.run(["icacls.exe", str(path), "/grant", "*S-1-1-0:(R)"], check=True, capture_output=True)
    before = (descriptor(path), path.read_bytes())
    for call in (vault.load, lambda: vault.store(_native_value()), vault.flags):
        with pytest.raises(secrets.TelegramSecretsError, match="custody_unsafe"):
            call()
    assert (descriptor(path), path.read_bytes()) == before


@native
def test_native_hardlinked_archive_file_refuses_and_wipe_deletes_nothing(native_telegram):
    home, _backend, _ = native_telegram
    root, archive = _native_archive(home)
    os.link(root / "index.enc", home.parent / "index-alias")
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        archive.load_index()
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        store.wipe_archive(root)
    assert (root / "index.enc").exists()
    assert [p for p in (root / "dialogs").iterdir() if p.suffix == ".enc"]


@native
def test_native_dialogs_junction_refuses_without_following(native_telegram, tmp_path):
    home, _backend, _ = native_telegram
    root, archive = _native_archive(home)
    target = tmp_path / "junction-target"
    with open_private_directory(target, create=True) as directory, directory.transaction() as tx:
        tx.create_bytes(f"{archive.segment_name(1, 0)}.enc", b"not an archive segment")
    for child in (root / "dialogs").iterdir():
        if child.suffix == ".enc":
            child.unlink()
    os.unlink(root / "dialogs" / ".gitignore")
    os.unlink(root / "dialogs" / ".mordred-fs.lock")
    os.rmdir(root / "dialogs")
    junction = ["cmd.exe", "/c", "mklink", "/J", str(root / "dialogs"), str(target)]
    subprocess.run(junction, check=True, capture_output=True)
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        archive.load_messages(1)
    with pytest.raises(store.StoreError, match="store_path_unsafe"):
        store.wipe_archive(root)
    assert sorted(p.name for p in target.iterdir() if p.suffix == ".enc") == [f"{archive.segment_name(1, 0)}.enc"]


@native
def test_native_sync_lock_held_by_another_process_refuses_promptly(native_telegram):
    home, backend, _ = native_telegram
    vault = _native_store(home, backend)
    vault.store(_native_value())
    root, archive = _native_archive(home)
    script = """
import sys
from pathlib import Path
from mordred_hermes.extension.telegram import store
with store.ArchiveStore(b"\\x42" * 32, Path(sys.argv[1])).locked():
    print("locked", flush=True)
    sys.stdin.readline()
"""
    process = subprocess.Popen(
        [sys.executable, "-u", "-c", script, str(root)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    try:
        from tests.test_config_io_windows import line

        assert line(process) == "locked"
        started = time.monotonic()
        assert store.archive_busy(root) is True
        with pytest.raises(store.StoreError, match="sync_in_progress"), archive.locked():
            pass
        with pytest.raises(store.StoreError, match="sync_in_progress"):
            store.wipe_archive(root, forget=True, backend=backend)
        assert time.monotonic() - started < 10
        assert (root / "credentials.sealed").exists() and (root / "index.enc").exists()
        assert vault.flags()["logged_in"] is True  # status never waits for a sync
    finally:
        process.communicate("done\n", timeout=20)
    assert process.returncode == 0
    assert store.archive_busy(root) is False
