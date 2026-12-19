"""Independent mail custody; real guards with synthetic native operations only."""

import json
import os
import shutil
import threading
from dataclasses import replace

import pytest

from hermes_mordred._core._database_contracts import DatabaseRefused
from hermes_mordred.imports.mail import imap_sync
from hermes_mordred.imports.mail.forget import MailForgetError, forget
from hermes_mordred.imports.mail.secrets import (
    KEY_ID,
    MailSecretsError,
    MailSecretStore,
    new_setup_generation,
    setup_generation,
)
from hermes_mordred.imports.mail.setup_flow import MailSetupError, MailSetupFlows
from hermes_mordred.keyvault import _mail_custody, wrap
from hermes_mordred.keyvault._exceptions import WrapError
from tests._activity_protection import native_root as native_root
from tests._activity_protection import protected_runtime as protected_runtime
from tests._mail_sync_helpers import (
    PASSWORD,
    generic_creds,
    generic_server,
    gmail_server,
    make_env,
    make_store,
    secrets_in_traceback,
)
from tests.test_posix_telegram_custody import NativeTelegram
from tests.test_windows_custody import fs as fs

MISSING = object()  # `edit_json` removes a field given this value


def native_store(home):
    native = NativeTelegram(home)
    store = MailSecretStore(home / "mordred/mail", backend_factory=lambda: native.backend, audit_sink=lambda _e: None)
    return store, native


def sealed_store(home, platform=None):
    """A native store holding the generic credentials (optionally under a synthetic platform policy)."""
    store, native = native_store(home)
    if platform is not None:
        store._platform = lambda: platform
    store.ensure_key(require_presence=False)
    store.store(generic_creds(), require_presence=False)
    return store, native


def windows_store(home, backend, **kwargs):
    return MailSecretStore(home / "mordred/mail", backend_factory=lambda: backend, platform=lambda: "win32", **kwargs)


def start_setup(flows, *, presence):
    return flows.start(
        address="owner@example.com", imap_host="imap.example.com", app_password=PASSWORD, presence=presence
    )


def edit_json(path, **changes):
    value = json.loads(path.read_bytes())
    for key, change in changes.items():
        if change is MISSING:
            value.pop(key)
        else:
            value[key] = change
    path.write_text(json.dumps(value))


def legacy(policy):
    return MISSING if policy == "missing" else policy


def journal_phase(home):
    return json.loads((home / "mordred/mail/mail-forget.json").read_bytes())["phase"]


def interrupt_after_deleted_journal(monkeypatch):
    """Fail right after the acknowledged ``deleted`` journal publishes; returns the undo."""
    original = _mail_custody.publish

    def interrupted(tx, name, data):
        original(tx, name, data)
        if name == _mail_custody.JOURNAL and json.loads(data)["phase"] == "deleted":
            raise OSError("injected after acknowledged publication")

    monkeypatch.setattr(_mail_custody, "publish", interrupted)
    return lambda: monkeypatch.setattr(_mail_custody, "publish", original)


class RetiredFirstRows:
    """Rows that require the native key and sealed source to be gone before any SQL deletion."""

    def __init__(self, store, native):
        self.store, self.native, self.events = store, native, []

    def delete_source(self, source, account):
        assert self.native.calls.count("delete") == 1
        assert not self.store.sealed_path.exists()
        self.events.append((source, account))
        return 3

    def meta_items(self, prefix):
        return {}


@pytest.mark.parametrize("entry", ["prepare", "ensure", "store", "setup"])
def test_linux_presence_admission_precedes_writer_discovery_and_probe(tmp_path, monkeypatch, entry):
    """Synthetic platform policy test; no native helper or account is used."""

    def forbidden(*args, **kwargs):
        pytest.fail("unsupported presence reached writer/native/credential probe")

    monkeypatch.setattr(imap_sync, "mail_writer_scope", forbidden)
    store = MailSecretStore(
        tmp_path / "mordred/mail", platform=lambda: "linux", backend_factory=forbidden, audit_sink=forbidden
    )
    error = MailSetupError if entry == "setup" else MailSecretsError
    with pytest.raises(error, match=r"^presence_unsupported$") as caught:
        if entry == "prepare":
            store._prepare_setup(require_presence=True)
        elif entry == "ensure":
            store.ensure_key(require_presence=True)
        elif entry == "store":
            store.store(generic_creds(), require_presence=True)
        else:
            start_setup(MailSetupFlows(store, home=lambda: tmp_path, lock=forbidden, connect=forbidden), presence=True)
    assert caught.value.code == "presence_unsupported"
    if entry == "setup":
        assert secrets_in_traceback(caught.value, PASSWORD) == []
        assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert list(tmp_path.iterdir()) == []


def test_linux_explicit_no_presence_setup_uses_machine_bound_policy(tmp_path):
    """The synthetic helper ignores unattended, just like the TPM capability; NOT native acceptance."""
    store, native = native_store(tmp_path)
    store._platform = lambda: "linux"
    server = gmail_server()
    flow = MailSetupFlows(store, home=lambda: tmp_path, connect=lambda _host, _port: server.session())
    done = start_setup(flow, presence=False)
    assert done.presence is False
    assert store.flags()["touch_id"] is False
    assert json.loads(store.key_record_path.read_bytes())["touch_id"] is False
    assert store.load().app_password == PASSWORD
    assert native.calls.count("generate") == 1


@pytest.mark.parametrize("entry", ["prepare", "ensure", "store", "setup"])
def test_linux_presence_refusal_preserves_existing_credential_state(tmp_path, entry):
    store, native = sealed_store(tmp_path, "linux")
    new_setup_generation(tmp_path)
    paths = [store.sealed_path, store.meta_path, store.key_record_path, tmp_path / "mordred/mail/generation"]
    before = [p.read_bytes() for p in paths]
    calls, keys = list(native.calls), dict(native.keys)
    error = MailSetupError if entry == "setup" else MailSecretsError
    with pytest.raises(error, match=r"^presence_unsupported$"):
        if entry == "prepare":
            store._prepare_setup(require_presence=True)
        elif entry == "ensure":
            store.ensure_key(require_presence=True, replace=True)
        elif entry == "store":
            store.store(replace(generic_creds(), app_password="replacement"), require_presence=True)
        else:
            start_setup(MailSetupFlows(store, home=lambda: tmp_path), presence=True)
    assert [p.read_bytes() for p in paths] == before
    assert native.calls == calls and native.keys == keys


@pytest.mark.parametrize("policy", [True, None, "missing", "unverified"])
def test_linux_legacy_flags_are_unknown_and_block_read_reuse_without_mutation(tmp_path, policy):
    store, native = sealed_store(tmp_path, "linux")
    new_setup_generation(tmp_path)
    edit_json(store.meta_path, touch_id=legacy(policy))
    paths = [store.sealed_path, store.meta_path, store.key_record_path, tmp_path / "mordred/mail/generation"]
    before, calls, keys = [p.read_bytes() for p in paths], list(native.calls), dict(native.keys)
    assert store.flags()["touch_id"] is None
    assert native.calls == calls  # status is passive
    for operation in (
        store.load,
        lambda: store.ensure_key(require_presence=False),
        lambda: store.store(replace(generic_creds(), app_password="replacement"), require_presence=False),
    ):
        with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
            operation()
    assert native.ecdh_calls == 0 and "delete" not in native.calls
    assert [p.read_bytes() for p in paths] == before and native.keys == keys


@pytest.mark.parametrize("policy", [True, None, "missing", "wrong_public", "absent", "invalid_json"])
def test_linux_unknown_key_policy_cannot_become_explicit_false(tmp_path, policy):
    store, native = sealed_store(tmp_path, "linux")
    if policy == "wrong_public":
        edit_json(store.key_record_path, public_sha256="0" * 64)
    elif policy == "absent":
        store.key_record_path.unlink()
    elif policy == "invalid_json":
        store.key_record_path.write_text("{")
    else:
        edit_json(store.key_record_path, touch_id=legacy(policy))
    paths = [p for p in (store.sealed_path, store.meta_path, store.key_record_path) if p.exists()]
    before, keys = [p.read_bytes() for p in paths], dict(native.keys)
    assert store._recorded_policy(wrap.get_wrapping_key_public(KEY_ID, backend=native.backend)) is None
    for operation in (
        store.load,
        lambda: store.ensure_key(require_presence=False),
        lambda: store.ensure_key(require_presence=False, replace=True),
        lambda: store.store(generic_creds(), require_presence=False),
    ):
        with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
            operation()
    assert native.ecdh_calls == 0 and "delete" not in native.calls
    assert [p.read_bytes() for p in paths] == before and native.keys == keys


@pytest.mark.parametrize("change", ["flags", "key_policy", "key_rewritten", "after_authentication"])
def test_linux_read_rechecks_policy_after_authentication_without_secret_traceback(tmp_path, monkeypatch, change):
    store, native = sealed_store(tmp_path, "linux")

    def changed():
        path = store.meta_path if change in {"flags", "after_authentication"} else store.key_record_path
        edit_json(path, touch_id=change != "key_rewritten")

    if change == "after_authentication":
        original = _mail_custody.authenticate_mail_source

        def changed_after_authentication(**kwargs):
            result = original(**kwargs)
            changed()
            return result

        monkeypatch.setattr(_mail_custody, "authenticate_mail_source", changed_after_authentication)
    else:
        native.on_unwrap = changed
    with pytest.raises(MailSecretsError) as caught:
        store.load()
    assert caught.value.code == ("presence_unsupported" if change == "key_policy" else "tee_unavailable")
    assert secrets_in_traceback(caught.value, PASSWORD) == []
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    assert native.ecdh_calls == 1 and "delete" not in native.calls


@pytest.mark.parametrize("policy", ["host", True, None, "missing"])
def test_foreground_forget_authenticates_label_and_retires_before_rows(tmp_path, policy):
    """Flags cannot redirect deletion to another account, and a Linux legacy policy neither
    authorizes nor strands the native-first retirement."""
    store, native = sealed_store(tmp_path, None if policy == "host" else "linux")
    if policy == "host":
        edit_json(store.meta_path, account="other")
    else:
        edit_json(store.meta_path, account="forged", touch_id=legacy(policy))
        edit_json(store.key_record_path, touch_id=None)
    rows = RetiredFirstRows(store, native)
    done = forget(store, tmp_path, rows=True, open_store=lambda _home: rows)
    assert done.key_gone and done.deleted_messages == 3
    assert rows.events == [("mail", generic_creds().account)]
    assert native.ecdh_calls == 1
    assert store.ensure_key(require_presence=False) is False
    store.store(generic_creds(), require_presence=False)
    assert store.load() == generic_creds() and store.flags()["touch_id"] is False


def test_linux_legacy_policy_sync_refuses_before_login_with_policy_code(tmp_path):
    store, native = sealed_store(tmp_path, "linux")
    edit_json(store.meta_path, touch_id=True)
    env = make_env(tmp_path, make_store(tmp_path, tmp_path), generic_server(), store, platform="linux")
    env.connect = lambda *args: pytest.fail("legacy policy reached IMAP connection")
    result = imap_sync.run_fetch(imap_sync.FetchOptions(), env)
    assert result.error == "presence_unsupported"
    assert native.ecdh_calls == 0 and store.sealed_path.exists()


def test_linux_unknown_unsealed_key_policy_setup_refuses_without_replacement_or_probe(tmp_path):
    store, native = native_store(tmp_path)
    store._platform = lambda: "linux"
    store.ensure_key(require_presence=False)
    edit_json(store.key_record_path, touch_id=None)
    before, keys = store.key_record_path.read_bytes(), dict(native.keys)
    flow = MailSetupFlows(
        store, home=lambda: tmp_path, connect=lambda *args: pytest.fail("unknown key policy reached probe")
    )
    with pytest.raises(MailSetupError, match=r"^presence_unsupported$") as caught:
        start_setup(flow, presence=False)
    assert secrets_in_traceback(caught.value, PASSWORD) == []
    assert store.key_record_path.read_bytes() == before and native.keys == keys
    assert native.calls.count("generate") == 1 and "delete" not in native.calls
    assert not store.sealed_path.exists()


def test_linux_legacy_policy_uncertain_retirement_retains_source_and_rows(tmp_path):
    store, native = sealed_store(tmp_path, "linux")
    edit_json(store.meta_path, touch_id=True)
    before = store.sealed_path.read_bytes()
    native.fail_delete = True

    class Rows:
        def delete_source(self, source, account):
            pytest.fail("rows deleted before native acknowledgement")

        def meta_items(self, prefix):
            return {}

    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, rows=True, open_store=lambda _home: Rows())
    assert store.sealed_path.read_bytes() == before and native.keys
    assert journal_phase(tmp_path) == "intent"


def test_native_mail_credential_roundtrip_distinct_roles(tmp_path):
    store, native = native_store(tmp_path)
    other = "hermes-mordred.telegram.credentials.v1"
    wrap.generate_wrapping_key(other, backend=native.backend)
    public = wrap.get_wrapping_key_public(other, backend=native.backend)
    store.ensure_key(require_presence=False)
    store.store(generic_creds(), require_presence=False)
    (tmp_path / "state.db").write_bytes(b"unrelated encrypted root database")
    loaded = store.load()
    assert loaded.app_password == generic_creds().app_password
    generation = setup_generation(tmp_path)
    assert store.forget() is True
    assert setup_generation(tmp_path) != generation  # forget advances the setup generation
    assert not store.residue()
    assert wrap.get_wrapping_key_public(other, backend=native.backend) == public
    assert (tmp_path / "state.db").read_bytes() == b"unrelated encrypted root database"


@pytest.mark.parametrize("failure", ["native_delete", "corrupt_source"])
def test_forget_failure_preserves_authenticated_source(tmp_path, failure):
    """A failed native delete keeps the source and journal; a corrupt source never retires the key."""
    store, native = sealed_store(tmp_path)
    sealed = store.sealed_path.read_bytes()
    if failure == "native_delete":
        native.fail_delete = True
    else:
        store.sealed_path.write_bytes(sealed[:-1] + bytes([sealed[-1] ^ 1]))
    with pytest.raises((WrapError, MailSecretsError)):
        store.forget()
    if failure == "native_delete":
        assert store.sealed_path.read_bytes() == sealed
        assert journal_phase(tmp_path) == "intent"
    else:
        assert "delete" not in native.calls
        assert store.sealed_path.exists()


@pytest.mark.parametrize("change", ["source", "generation", "root", "backend"])
def test_forget_stale_setup_preserves_replacement(tmp_path, change):
    store, native = sealed_store(tmp_path)
    assert hasattr(store, "load_snapshot"), "mail needs an issued authenticated snapshot"
    snapshot = store.load_snapshot()
    if change == "source":
        store.store(replace(generic_creds(), app_password="replacement"), require_presence=False)
    elif change == "generation":
        new_setup_generation(tmp_path)
    elif change == "root":
        store._root = tmp_path / "other/mordred/mail"
    else:
        from hermes_mordred.keyvault._seckey_backend import _SecKeyBackend

        store._native_backend = _SecKeyBackend(ops=native.ops, sw_ops=None, legacy_ops=None)
    with pytest.raises(MailSecretsError, match=r"^tee_unavailable$"):
        store.forget_from_snapshot(snapshot)
    assert "delete" not in native.calls
    assert (tmp_path / "mordred/mail/credentials.sealed").exists()


def test_bare_mail_native_delete_is_refused(tmp_path):
    store, native = native_store(tmp_path)
    store.ensure_key(require_presence=False)
    with pytest.raises(DatabaseRefused):
        wrap.delete_wrapping_key(KEY_ID, backend=native.backend)


def test_windows_mail_uses_genuine_independent_role(fs):
    from hermes_mordred.keyvault._database_mutation import database_key_mutation

    assert hasattr(_mail_custody, "WindowsMailStore"), "genuine mail session mapping is missing"
    c, _, home, backend = fs
    with (
        database_key_mutation(root=home, generation=None) as lease,
        c.windows_custody_session(home, create=True, backend=backend) as session,
    ):
        root_key = session.enroll_memory(database_lease=lease)
        telegram = session.enroll_role("telegram")
    (home / "state.db").write_bytes(b"existing encrypted database")
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    assert store.ensure_key(require_presence=False) is False
    store.store(generic_creds(), require_presence=False)
    assert store.load().app_password == generic_creds().app_password
    with c.windows_custody_session(home, backend=backend) as session:
        assert session.lease("mail").native_key_id != telegram.native_key_id
    assert store.forget() is True
    assert store.forget() is True  # idempotent after the acknowledged retirement
    with c.windows_custody_session(home, backend=backend) as session:
        assert session.load_memory_key() == root_key
        session.validate_lease(telegram)
        assert session.role_status("mail").current is None


@pytest.mark.parametrize("change", ["source", "generation", "role"])
def test_windows_mail_stale_authentication_retains_source(fs, change):
    assert hasattr(_mail_custody, "WindowsMailStore"), "genuine mail session mapping is missing"
    c, _, home, backend = fs
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    store.ensure_key(require_presence=False)
    store.store(generic_creds(), require_presence=False)
    snapshot = store.load_snapshot()
    if change == "source":
        store.store(replace(generic_creds(), app_password="replacement"), require_presence=False)
    elif change == "generation":
        new_setup_generation(home)
    else:
        with c.windows_custody_session(home, backend=backend) as session:
            session.enroll_role("mail", retain_current=True)
    calls = list(backend.calls)
    with pytest.raises(MailSecretsError, match=r"^tee_unavailable$"):
        store.forget_from_snapshot(snapshot)
    assert [call for call in backend.calls[len(calls) :] if call[0] == "delete"] == []
    assert store.sealed_path.exists()


def test_passive_native_mail_flags_reject_hardlinked_metadata(tmp_path):
    store, native = sealed_store(tmp_path)
    os.link(store.meta_path, tmp_path / "metadata-alias")
    calls = list(native.calls)
    with pytest.raises((MailSecretsError, OSError, DatabaseRefused)):
        store.flags()
    assert native.calls == calls


def test_setup_generation_never_reads_a_hardlink(tmp_path):
    new_setup_generation(tmp_path)
    os.link(tmp_path / "mordred/mail/generation", tmp_path / "generation-alias")
    with pytest.raises((OSError, DatabaseRefused, MailSecretsError)):
        setup_generation(tmp_path)


def test_native_policy_record_is_checked_not_followed(tmp_path):
    store, _native = native_store(tmp_path)
    store.ensure_key(require_presence=False)
    os.link(store.key_record_path, tmp_path / "policy-alias")
    with pytest.raises(MailSecretsError, match=r"^store_path_unsafe$"):
        store.ensure_key(require_presence=False)


def test_native_setup_cannot_publish_while_another_writer_is_held(tmp_path):
    store, _native = sealed_store(tmp_path)
    before = store.sealed_path.read_bytes()
    failures = []

    def replace_source():
        try:
            store.store(replace(generic_creds(), app_password="concurrent"), require_presence=False)
        except Exception as exc:
            failures.append(exc)

    with imap_sync.fetch_lock(tmp_path):
        thread = threading.Thread(target=replace_source)
        thread.start()
        thread.join(3)
        assert not thread.is_alive()
        assert failures, "native publication bypassed the shared mail writer lock"
        assert store.sealed_path.read_bytes() == before


def test_mail_mbox_imap_dedup_search_restart(protected_runtime, monkeypatch):
    from hermes_mordred import dbcrypt
    from hermes_mordred.dbcrypt._key import KeyProvider
    from hermes_mordred.imports.mail import MboxSource, plan_import
    from hermes_mordred.imports.store import open_import_store
    from tests._fake_imap import FakeImapServer, FakeMailbox, FakeMessage, mail
    from tests._mail_sync_helpers import FakeSecrets

    home, provider, _backend = protected_runtime
    raw = mail(1, body="日本語の会話を保存します", subject="日本語の件名")
    mbox = home / "export.mbox"
    mbox.write_bytes(b"From a Mon Oct  5 10:00:00 2026\n" + raw + b"\n")
    plan = plan_import([MboxSource(mbox)], account="mail", own_addresses=["owner@example.com"])
    store = open_import_store(home)
    run = store.run_begin("mail")
    store.write_batch(
        run,
        [thread.messages for thread in plan.threads],
        conversations=[thread.conversation for thread in plan.threads],
        meta_updates={},
        refs=plan.refs,
    )
    imported_japanese_ids = [hit.source_uid for hit in store.search("日本語")]
    assert imported_japanese_ids == ["mail:mail:msg1@example.net"]
    server = FakeImapServer({"INBOX": FakeMailbox(7, messages={1: FakeMessage(raw)})})
    env = make_env(home, store, server, FakeSecrets(generic_creds()), platform="linux")
    result = imap_sync.run_fetch(imap_sync.FetchOptions(roles=("inbox",)), env)
    assert result.error is None and result.duplicates == 1 and result.inserted == 0
    with store.connection() as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    provider.close()
    restarted = KeyProvider(home=home)
    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", restarted)
    try:
        restarted_store = open_import_store(home)
        restarted_search_ids = [hit.source_uid for hit in restarted_store.search("日本語")]
        assert restarted_search_ids == imported_japanese_ids
    finally:
        restarted.close()


def test_fabricated_writer_record_cannot_authorize_borrow(tmp_path, monkeypatch):
    root = tmp_path / "mordred/mail"
    root.mkdir(parents=True, mode=0o700)
    path = root / ".lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        forged = imap_sync._HeldMailWriter(
            tmp_path, (os.getpid(), threading.get_ident()), imap_sync._LockRelease(fd), fd, (info.st_dev, info.st_ino)
        )
        monkeypatch.setattr(imap_sync._mail_writers, "held", forged, raising=False)
        with pytest.raises(imap_sync.FetchStop):
            imap_sync.assert_mail_writer_held(tmp_path)
    finally:
        os.close(fd)


@pytest.mark.parametrize("change", ["closed", "replaced"])
def test_closed_or_replaced_writer_cannot_authorize_borrow(tmp_path, monkeypatch, change):
    with imap_sync.fetch_lock(tmp_path):
        held = imap_sync._mail_writers.held
        if change == "replaced":
            path = tmp_path / "mordred/mail/.lock"
            path.rename(path.with_name(".old-lock"))
            path.write_bytes(b"")
            path.chmod(0o600)
            with pytest.raises(imap_sync.FetchStop):
                imap_sync.assert_mail_writer_held(tmp_path)
    if change == "closed":
        monkeypatch.setattr(imap_sync._mail_writers, "held", held)
        with pytest.raises(imap_sync.FetchStop):
            imap_sync.assert_mail_writer_held(tmp_path)


def test_first_native_generation_keeps_checked_store_binding(tmp_path):
    from pathlib import Path

    store, native = native_store(tmp_path)

    def create_like_native_helper(payload):
        if payload["cmd"] == "generate":
            Path(native.ops._env_override[1]).mkdir(mode=0o700, parents=True, exist_ok=True)
        return native.invoke(payload)

    native.ops._invoke = create_like_native_helper
    assert store.ensure_key(require_presence=False) is False
    store.store(generic_creds(), require_presence=False)
    assert store.load() == generic_creds()


@pytest.mark.parametrize("entry", ["store", "public"])
def test_deleted_posix_journal_resumes_without_unwrap_or_native_delete(tmp_path, monkeypatch, entry):
    store, native = sealed_store(tmp_path)
    restore = interrupt_after_deleted_journal(monkeypatch)
    with pytest.raises(MailSecretsError, match=r"^store_path_unsafe$"):
        store.forget()
    restore()
    calls = list(native.calls)
    if entry == "store":
        assert store.forget() is True
    else:

        def unavailable(_home):
            raise RuntimeError("no database required for credential cleanup")

        assert forget(store, tmp_path, open_store=unavailable).key_gone
    assert native.calls == calls
    assert not store.sealed_path.exists() and not store.residue()


def test_windows_native_failure_retains_source_and_journals(fs, monkeypatch):
    _c, _, home, backend = fs
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    store.ensure_key(require_presence=False)
    store.store(generic_creds(), require_presence=False)
    sealed = store.sealed_path.read_bytes()

    def lost(*args, **kwargs):
        raise RuntimeError("injected transport failure")

    monkeypatch.setattr(backend, "delete_enclave_key", lost)
    with pytest.raises(RuntimeError):
        store.forget()
    assert store.sealed_path.read_bytes() == sealed
    assert journal_phase(home) == "intent"
    assert (home / "mordred/windows-mail.pending.json").exists()


def test_mail_forget_rows_preserves_live_root_database_authority(protected_runtime):
    from hermes_mordred.imports.store import open_import_store
    from hermes_mordred.keyvault._database_authority import observe_database_source

    home, provider, _backend = protected_runtime
    store = open_import_store(home)
    authority = provider.authority
    before = observe_database_source(root=home)
    credentials, _native = sealed_store(home)
    done = forget(credentials, home, rows=True)
    assert done.key_gone and done.account == generic_creds().account
    assert observe_database_source(root=home) == before
    assert provider.authority is authority
    assert store.search("日本語") == []


def test_absent_native_key_does_not_hide_orphan_metadata(tmp_path):
    from hermes_mordred._private_fs import open_private_directory

    store, _native = sealed_store(tmp_path)
    store.forget()
    with open_private_directory(store.meta_path.parent) as directory, directory.transaction() as tx:
        _mail_custody.publish(tx, _mail_custody.META, b'{"account":"mail"}')
    with pytest.raises(MailSecretsError, match=r"^tee_unavailable$"):
        store.forget()
    assert store.residue()


@pytest.mark.parametrize("platform", ["posix", "windows"])
@pytest.mark.parametrize("interruption", ["rows", "cursors", "gap"])
def test_native_forget_lost_account_requires_named_retry(fs, tmp_path, monkeypatch, capsys, platform, interruption):
    from hermes_mordred.wizard.mail_sync_cli import _report_forget

    if platform == "windows":
        _c, _, home, backend = fs
        credentials = windows_store(home, backend, audit_sink=lambda _e: None)
    else:
        home = tmp_path / "posix"
        home.mkdir(mode=0o700)
        credentials, _native = native_store(home)
    credentials.ensure_key(require_presence=False)
    credentials.store(generic_creds(), require_presence=False)

    class Rows:
        def __init__(self):
            self.messages = {"mail": 3, "other": 7}
            self.cursors = {"mail_imap.mail.inbox": "cursor"}
            self.broken = True

        def delete_source(self, source, account):
            assert not credentials.residue(), "SQL preceded credential retirement"
            if self.broken and interruption == "rows":
                raise OSError("injected SQL failure")
            return self.messages.pop(account, 0)

        def meta_items(self, prefix):
            return {key: value for key, value in self.cursors.items() if key.startswith(prefix)}

        def delete_meta(self, key):
            if self.broken and interruption == "cursors":
                raise OSError("injected cursor failure")
            self.cursors.pop(key)

    rows = Rows()
    if interruption == "gap":
        credentials.forget()  # Process stopped after acknowledged native cleanup, before SQL.
    else:
        with pytest.raises(MailForgetError):
            forget(credentials, home, rows=True, open_store=lambda _home: rows)
    rows.broken = False
    for _ in range(2):
        done = forget(credentials, home, rows=True, open_store=lambda _home: rows)
        assert done.warnings == ("account_unknown",)
        assert _report_forget(done, True) == 1
        assert "--yes --account LABEL" in capsys.readouterr().err
        assert rows.cursors and rows.messages["other"] == 7
    done = forget(credentials, home, rows=True, account="mail", open_store=lambda _home: rows)
    assert done.warnings == () and done.account == "mail"
    assert rows.messages == {"other": 7} and rows.cursors == {}


@pytest.mark.parametrize("failure", ["native", "custody", "flags", "generation"])
def test_native_setup_refusal_scrubs_password_bearing_inner_frames(tmp_path, monkeypatch, failure):
    from hermes_mordred.keyvault._exceptions import WrapNativeUnavailable

    store, _native = native_store(tmp_path)
    error = WrapNativeUnavailable if failure == "native" else DatabaseRefused

    def refused(*args, **kwargs):
        raise error("synthetic native refusal")

    if failure in {"flags", "generation"}:
        original = _mail_custody.read

        def changed(directory, name):
            if name == (_mail_custody.JOURNAL if failure == "flags" else _mail_custody.GENERATION):
                raise DatabaseRefused("synthetic changed metadata")
            return original(directory, name)

        monkeypatch.setattr(_mail_custody, "read", changed)
    else:
        monkeypatch.setattr(wrap, "generate_wrapping_key", refused)
    with pytest.raises(MailSetupError) as caught:
        start_setup(MailSetupFlows(store, home=lambda: tmp_path), presence=False)
    assert caught.value.code == ("store_path_unsafe" if failure == "generation" else "tee_unavailable")
    assert secrets_in_traceback(caught.value, PASSWORD) == []
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    frames = []
    trace = caught.value.__traceback__
    while trace is not None:
        frames.append(trace.tb_frame.f_code.co_name)
        trace = trace.tb_next
    assert "_start" not in frames and "_fresh_key" not in frames


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        ("WrapAuthCancelled", "tee_auth_cancelled"),
        ("WrapNativeUnavailable", "tee_unavailable"),
        ("WrapParseError", "secrets_corrupt"),
        ("WrapIntegrityError", "secrets_corrupt"),
    ],
)
def test_native_load_and_sync_preserve_refusal_taxonomy(tmp_path, monkeypatch, failure, expected):
    from hermes_mordred.keyvault import _exceptions

    store, _native = sealed_store(tmp_path)
    sealed = store.sealed_path.read_bytes()

    def refused(*args, **kwargs):
        raise getattr(_exceptions, failure)("synthetic private native detail")

    monkeypatch.setattr(wrap, "unwrap_dek", refused)
    with pytest.raises(MailSecretsError) as caught:
        store.load()
    assert caught.value.code == expected and str(caught.value) == expected
    db = make_store(tmp_path, tmp_path)
    result = imap_sync.run_fetch(imap_sync.FetchOptions(), make_env(tmp_path, db, generic_server(), store))
    assert result.error == expected
    with pytest.raises(MailForgetError) as forgotten:
        forget(store, tmp_path, open_store=lambda _home: db)
    assert forgotten.value.code == expected
    assert store.sealed_path.read_bytes() == sealed


def test_windows_store_custody_failure_reaches_sanitized_setup_error(fs, monkeypatch):
    from hermes_mordred.keyvault._windows_profile import CustodyError

    _c, _, home, backend = fs
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    store.ensure_key(require_presence=False)

    def refused(*args, **kwargs):
        raise CustodyError("synthetic custody refusal")

    monkeypatch.setattr(_mail_custody.WindowsMailStore, "store", refused)
    server = gmail_server()
    flow = MailSetupFlows(store, home=lambda: home, connect=lambda _host, _port: server.session())
    with pytest.raises(MailSetupError) as caught:
        start_setup(flow, presence=False)
    assert caught.value.code == "tee_unavailable"
    assert secrets_in_traceback(caught.value, PASSWORD) == []
    assert caught.value.__cause__ is None and caught.value.__context__ is None


@pytest.mark.parametrize("entry", ["public", "internal"])
def test_windows_store_presence_refuses_before_files_or_native_discovery(tmp_path, entry):
    if entry == "public":
        store = MailSecretStore(
            tmp_path / "mordred/mail",
            platform=lambda: "win32",
            backend_factory=lambda: pytest.fail("native discovery preceded presence refusal"),
        )
    else:
        store = _mail_custody.WindowsMailStore(tmp_path, backend=None, audit_sink=lambda _e: None)
    with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
        store.store(generic_creds(), require_presence=True)
    assert not (tmp_path / "mordred").exists()


@pytest.mark.parametrize("entry", ["public", "internal"])
def test_windows_store_presence_refusal_preserves_source_and_native_calls(fs, entry):
    _c, _, home, backend = fs
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    store.ensure_key(require_presence=False)
    store.store(generic_creds(), require_presence=False)
    before = {path.name: path.read_bytes() for path in (store.sealed_path, store.meta_path)}
    calls = list(backend.calls)
    target = store if entry == "public" else store._windows()
    with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
        target.store(replace(generic_creds(), app_password="replacement"), require_presence=True)
    assert backend.calls == calls
    assert {path.name: path.read_bytes() for path in (store.sealed_path, store.meta_path)} == before
    replacement = replace(generic_creds(), app_password="explicit-machine-bound-replacement")
    store.store(replacement, require_presence=False)
    assert store.load() == replacement


# --- the explicit orphan repair (`mail forget --yes --force-orphan`) ----------------------------------


def darwin_store(home):
    store, native = native_store(home)
    store._platform = lambda: "darwin"  # Secure Enclave policy semantics on every host
    return store, native


def orphan_after_refused_login(home, *, presence=True, platform="darwin"):
    """`mail setup` creates the native key before its login probe; a refused login leaves it behind."""
    store, native = darwin_store(home)
    store._platform = lambda: platform
    server = gmail_server(password="not-the-app-password")
    flows = MailSetupFlows(store, home=lambda: home, connect=lambda _host, _port: server.session())
    with pytest.raises(MailSetupError, match=r"^imap_auth_failed$"):
        start_setup(flows, presence=presence)
    assert native.keys and store.key_record_path.exists()
    assert not store.residue() and not (home / "mordred/mail/mail-forget.json").exists()
    return store, native


def assert_orphan_retired(store, native, home, done, calls=()):
    """The repair deleted exactly the orphan key, never unwrapped, and left no record, source or journal."""
    assert done.key_gone and not done.had_credentials and done.warnings == ()
    assert native.keys == {} and native.calls[len(calls) :].count("delete") == 1 and native.ecdh_calls == 0
    assert not store.key_record_path.exists() and not store.residue()
    assert not (home / "mordred/mail/mail-forget.json").exists()


def assert_setup_succeeds(store, native, home):
    server = gmail_server()
    flows = MailSetupFlows(store, home=lambda: home, connect=lambda _host, _port: server.session())
    flow = start_setup(flows, presence=False)
    assert flow.step == "done" and flow.presence is False
    assert store.load().app_password == PASSWORD and native.keys


def no_rows(_home):
    pytest.fail("repair opened rows")


def refuses_orphan_setup_and_plain_forget(store, native, home, *, presence, setup_code="mail_orphan_key", since=None):
    """Neither a setup retry nor a plain forget touches the orphan key (nothing deleted or generated ``since``)."""
    keys, calls = since or (dict(native.keys), list(native.calls))
    with pytest.raises(MailForgetError, match=r"^mail_orphan_key$"):
        forget(store, home, open_store=lambda _home: None)
    flows = MailSetupFlows(store, home=lambda: home, connect=lambda *args: pytest.fail("orphan reached the probe"))
    with pytest.raises(MailSetupError) as caught:
        start_setup(flows, presence=presence)
    assert caught.value.code == setup_code
    assert secrets_in_traceback(caught.value, PASSWORD) == []
    assert native.keys == keys
    assert "delete" not in native.calls[len(calls) :] and "generate" not in native.calls[len(calls) :]


@pytest.mark.parametrize("retry", ["other_policy", "unknown_policy"])
def test_refused_login_orphan_key_refuses_setup_retry_and_plain_forget(tmp_path, retry):
    store, native = orphan_after_refused_login(tmp_path)
    presence = False
    if retry == "unknown_policy":
        store.key_record_path.write_text("{")  # a record that names no key: its policy is unknown
        presence = True
    record, since = store.key_record_path.read_bytes(), (dict(native.keys), list(native.calls))
    with pytest.raises(MailSecretsError, match=r"^mail_orphan_key$"):
        store.ensure_key(require_presence=presence, replace=True)
    refuses_orphan_setup_and_plain_forget(store, native, tmp_path, presence=presence, since=since)
    assert store.key_record_path.read_bytes() == record


def test_force_orphan_retires_the_orphan_key_and_setup_succeeds(tmp_path):
    store, native = orphan_after_refused_login(tmp_path)
    before = setup_generation(tmp_path)
    assert_orphan_retired(store, native, tmp_path, forget(store, tmp_path, force_orphan=True, open_store=no_rows))
    assert setup_generation(tmp_path) != before
    assert_setup_succeeds(store, native, tmp_path)
    assert native.calls.count("generate") == 2


def test_force_orphan_makes_a_pending_setup_flow_stale(tmp_path):
    from tests._fake_imap import FakeImapServer, FakeMailbox

    store, native = darwin_store(tmp_path)
    server = FakeImapServer({"INBOX": FakeMailbox(1), "Archive": FakeMailbox(2)})  # no \Sent: a question
    flows = MailSetupFlows(store, home=lambda: tmp_path, connect=lambda _host, _port: server.session())
    flow = start_setup(flows, presence=False)
    assert flow.step == "folders" and native.keys
    forget(store, tmp_path, force_orphan=True)
    with pytest.raises(MailSetupError, match=r"^mail_setup_stale$"):
        flows.finish(flow.flow_id, selection=None)
    assert native.keys == {} and not store.residue()


@pytest.mark.parametrize("record", ["missing", "wrong_public", "invalid_json"])
def test_force_orphan_requires_the_recorded_public_key(tmp_path, record):
    """A record must name the live key; with no record nothing else is bound to the selector."""
    store, native = orphan_after_refused_login(tmp_path)
    if record == "missing":
        store.key_record_path.unlink()
    elif record == "wrong_public":
        edit_json(store.key_record_path, public_sha256="0" * 64)
    else:
        store.key_record_path.write_text("{")
    keys = dict(native.keys)
    if record == "missing":  # the unrecorded orphan: the live key alone is the proof
        assert_orphan_retired(store, native, tmp_path, forget(store, tmp_path, force_orphan=True, open_store=no_rows))
        assert_setup_succeeds(store, native, tmp_path)
        return
    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, force_orphan=True)
    assert native.keys == keys and "delete" not in native.calls
    assert not (tmp_path / "mordred/mail/mail-forget.json").exists()


@pytest.mark.parametrize("when", ["generation", "intent"])
def test_unrecorded_orphan_repair_refuses_a_record_that_appears_mid_repair(tmp_path, monkeypatch, when):
    """The proof binds the record's absence too: one appearing before the delete refuses and retains the key."""
    store, native = orphan_after_refused_login(tmp_path)
    record = store.key_record_path.read_bytes()
    store.key_record_path.unlink()
    original = _mail_custody.publish
    trigger = _mail_custody.GENERATION if when == "generation" else _mail_custody.JOURNAL

    def racing(tx, name, data):
        original(tx, name, data)
        if name == trigger and _mail_custody.read(tx, _mail_custody.KEY_RECORD) is None:
            tx.create_bytes(_mail_custody.KEY_RECORD, record)

    monkeypatch.setattr(_mail_custody, "publish", racing)
    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, force_orphan=True)
    assert native.keys and "delete" not in native.calls and store.key_record_path.read_bytes() == record
    journal = tmp_path / "mordred/mail/mail-forget.json"
    assert journal.exists() == (when == "intent")  # past the intent, the live proof check refuses
    if when == "intent":
        assert journal_phase(tmp_path) == "intent"


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_pre_pr_key_left_state_is_repaired_by_force_orphan(tmp_path, platform):
    """The pre-PR ``key_left`` state: an old forget removed the record, then the native delete failed."""
    store, native = orphan_after_refused_login(tmp_path, presence=False, platform=platform)
    store.key_record_path.unlink()
    # Linux checks the (absent) no-presence record before the orphan decision; the plain forget names the repair.
    refuses_orphan_setup_and_plain_forget(
        store,
        native,
        tmp_path,
        presence=False,
        setup_code="presence_unsupported" if platform == "linux" else "mail_orphan_key",
    )
    assert not store.key_record_path.exists()
    calls = list(native.calls)
    before = setup_generation(tmp_path)
    done = forget(store, tmp_path, force_orphan=True, open_store=no_rows)
    assert_orphan_retired(store, native, tmp_path, done, calls)
    assert setup_generation(tmp_path) != before
    assert_setup_succeeds(store, native, tmp_path)


def test_force_orphan_native_failure_retains_the_intent(tmp_path):
    store, native = orphan_after_refused_login(tmp_path)
    native.fail_delete = True
    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, force_orphan=True)
    assert native.keys and store.key_record_path.exists()
    assert journal_phase(tmp_path) == "intent"


def test_force_orphan_resumes_an_acknowledged_retirement_like_a_plain_forget(tmp_path, monkeypatch):
    store, native = orphan_after_refused_login(tmp_path)
    restore = interrupt_after_deleted_journal(monkeypatch)
    with pytest.raises(MailSecretsError, match=r"^store_path_unsafe$"):
        store.forget(force_orphan=True)
    restore()
    calls = list(native.calls)
    assert forget(store, tmp_path, force_orphan=True).key_gone
    assert native.calls == calls and not store.key_record_path.exists()
    assert not (tmp_path / "mordred/mail/mail-forget.json").exists()


def test_orphan_proof_is_unforgeable_and_scoped_to_the_repair(tmp_path):
    from hermes_mordred.keyvault._native_deletion import _issue_native_owner

    _store, native = orphan_after_refused_login(tmp_path)
    with pytest.raises(DatabaseRefused):
        _mail_custody.OrphanKeyAuthentication()
    with _mail_custody.mail_credential_transaction(home=tmp_path, backend=native.backend) as custody:
        with pytest.raises(DatabaseRefused):
            _issue_native_owner(custody, native_key_id=KEY_ID, backend=native.backend)
        record = _mail_custody._custodies[custody]
        record.orphan = object.__new__(_mail_custody.OrphanKeyAuthentication)  # never issued
        with pytest.raises(DatabaseRefused):
            _issue_native_owner(custody, native_key_id=KEY_ID, backend=native.backend)
        record.orphan = None
        with pytest.raises(imap_sync.FetchStop):  # the repair joins only an actually held mail writer
            custody.retire_orphan(linux=False)
    assert native.keys and "delete" not in native.calls
    assert not (tmp_path / "mordred/mail/mail-forget.json").exists()


@pytest.mark.parametrize("kwargs", [{"rows": True}, {"account": "mail"}])
def test_force_orphan_never_combines_with_row_erasure(tmp_path, kwargs):
    store, native = orphan_after_refused_login(tmp_path)
    with pytest.raises(MailForgetError, match=r"^force_orphan_exclusive$"):
        forget(store, tmp_path, force_orphan=True, open_store=lambda _home: pytest.fail("rows opened"), **kwargs)
    assert native.keys and "delete" not in native.calls


def test_force_orphan_removes_a_sealed_source_whose_key_is_gone(tmp_path):
    store, native = sealed_store(tmp_path)
    native.keys.clear()  # synthetic: the helper reports the native key as definitively absent
    sealed = store.sealed_path.read_bytes()
    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, open_store=lambda _home: None)
    assert store.sealed_path.read_bytes() == sealed
    before = setup_generation(tmp_path)
    done = forget(store, tmp_path, force_orphan=True, open_store=no_rows)
    assert done.had_credentials and done.key_gone and done.warnings == ("account_unknown",)
    assert not any(p.exists() for p in (store.sealed_path, store.meta_path, store.key_record_path))
    assert "delete" not in native.calls and native.ecdh_calls == 0
    assert setup_generation(tmp_path) != before
    assert store.ensure_key(require_presence=False) is False
    store.store(generic_creds(), require_presence=False)
    assert store.load() == generic_creds()


@pytest.mark.parametrize("failure", ["helper", "already_exists", "authenticatable"])
def test_force_orphan_refuses_unless_the_key_is_definitively_absent(tmp_path, monkeypatch, failure):
    """A lost helper response or an "exists" subclass is not an absence; a live source keeps its authenticated path."""
    from hermes_mordred.keyvault._exceptions import WrapKeyAlreadyExists
    from hermes_mordred.keyvault._seckey_errors import _OpsError

    store, native = sealed_store(tmp_path)
    if failure == "helper":
        invoke = native.invoke

        def unavailable(payload):
            if payload["cmd"] == "public_key":
                raise _OpsError(-1, "helper", "transport response lost")
            return invoke(payload)

        native.ops._invoke = unavailable
    elif failure == "already_exists":

        def exists(*args, **kwargs):
            raise WrapKeyAlreadyExists("synthetic: a subclass is not an absence")

        monkeypatch.setattr(wrap, "get_wrapping_key_public", exists)
    paths = (store.sealed_path, store.meta_path, store.key_record_path)
    before = [p.read_bytes() for p in paths]
    with pytest.raises(MailForgetError, match=r"^tee_unavailable$"):
        forget(store, tmp_path, force_orphan=True)
    assert [p.read_bytes() for p in paths] == before
    assert native.keys and "delete" not in native.calls and native.ecdh_calls == 0


def test_linux_force_orphan_keeps_the_no_presence_policy(tmp_path):
    store, native = native_store(tmp_path)
    store._platform = lambda: "linux"
    store.ensure_key(require_presence=False)  # an unsealed key, as a refused login leaves it
    record = store.key_record_path.read_bytes()
    edit_json(store.key_record_path, touch_id=None)
    with pytest.raises(MailForgetError, match=r"^presence_unsupported$"):
        forget(store, tmp_path, force_orphan=True)
    assert native.keys and "delete" not in native.calls
    store.key_record_path.write_bytes(record)
    assert forget(store, tmp_path, force_orphan=True).key_gone
    assert native.keys == {} and native.calls.count("delete") == 1 and not store.key_record_path.exists()


def test_linux_orphan_policy_record_is_removed_only_by_force_orphan(tmp_path):
    store, native = native_store(tmp_path)
    store._platform = lambda: "linux"
    store.ensure_key(require_presence=False)
    before = store.key_record_path.read_bytes()
    native.keys.clear()  # synthetic missing TPM object; preserve the recorded evidence
    with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
        store.ensure_key(require_presence=False)  # ensure never repairs the orphan record
    assert native.keys == {} and native.calls.count("generate") == 1
    assert store.key_record_path.read_bytes() == before
    forget(store, tmp_path, open_store=lambda _home: None)
    with pytest.raises(MailSecretsError, match=r"^presence_unsupported$"):
        store.ensure_key(require_presence=False)  # the plain forget keeps the recorded evidence
    forget(store, tmp_path, force_orphan=True)
    assert not store.key_record_path.exists() and "delete" not in native.calls
    assert store.ensure_key(require_presence=False) is False


def test_windows_force_orphan_retires_a_sourceless_mail_role(fs):
    from hermes_mordred._private_fs import open_private_directory

    c, _, home, backend = fs
    store = windows_store(home, backend, audit_sink=lambda _e: None)
    assert store.ensure_key(require_presence=False) is False  # a refused login leaves the enrolled role
    with open_private_directory(home / "mordred/mail", create=True):
        pass
    with pytest.raises(MailSecretsError, match=r"^mail_orphan_key$"):
        store.forget()
    with c.windows_custody_session(home, backend=backend) as session:
        assert session.role_status("mail").current is not None
    assert store.forget(force_orphan=True) is True
    with c.windows_custody_session(home, backend=backend) as session:
        assert session.role_status("mail").current is None
    assert store.ensure_key(require_presence=False) is False
    store.store(generic_creds(), require_presence=False)
    sealed = store.sealed_path.read_bytes()
    with pytest.raises(MailSecretsError, match=r"^tee_unavailable$"):
        store.forget(force_orphan=True)  # a source with its role keeps the authenticated retirement
    assert store.sealed_path.read_bytes() == sealed and store.load() == generic_creds()


def test_force_orphan_with_a_live_key_and_no_directory_retires_it_like_windows(tmp_path):
    """POSIX matches Windows: ``force_orphan`` runs the repair even when the credential directory is gone."""
    store, native = orphan_after_refused_login(tmp_path)
    shutil.rmtree(tmp_path / "mordred/mail")
    keys = dict(native.keys)
    with pytest.raises(MailSecretsError, match=r"^mail_orphan_key$"):
        store.forget()  # a plain forget never deletes a key without a source
    assert native.keys == keys and "delete" not in native.calls
    assert store.forget(force_orphan=True) is True  # no source, metadata, journal or record: an unrecorded orphan
    assert native.keys == {} and native.calls.count("delete") == 1
    assert not store.residue() and not store.key_record_path.exists()
    assert not (tmp_path / "mordred/mail/mail-forget.json").exists()
