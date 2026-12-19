"""Caller integration uses genuine database exclusion and authenticated vaults."""

# ruff: noqa: F811 - imported pytest fixtures are resolved by parameter name

import base64
import sys

import pytest

from mordred_hermes._core._database_contracts import DatabaseRefused
from mordred_hermes.keyvault._database_mutation import database_key_mutation
from mordred_hermes.wizard import _vault_entries, _vault_lifecycle, env_decrypt_cli, uninstall_cli, vault_memory_key
from mordred_hermes.wizard._flow_session import FlowSession
from tests._keyvault_fakes import FakeAnchorStore, FakeBackend, FixedPassphrasePromptIO
from tests.test_keyvault_vault_database_guard import ENV, durable, enrolled_source, source  # noqa: F401


def _count(calls, kind):
    return len([c for c in calls if c[0] == kind])


def _seal_env(home, opened):
    with database_key_mutation(root=home, generation=None) as lease:
        opened.enroll_file(".env", ENV, database_lease=lease)


def _enroll(opened, backend, store, flow, plaintext=ENV):
    return _vault_entries._enroll_one(
        root=opened._root,
        name=".env",
        plaintext=plaintext,
        backend=backend,
        store=store,
        read_back=True,
        flow_session=flow,
    )


def _ensure_memory_key(opened, backend, store, flow):
    return vault_memory_key.ensure_memory_key(root=opened._root, backend=backend, store=store, flow_session=flow)[0]


def _teardown(home, opened, store, backend=None, *, keep_vault=True):
    ctx = uninstall_cli.UninstallContext(
        home=home, user_home=home, vault_root=opened._root, backend=backend, store=store
    )
    with FlowSession() as flow:
        if keep_vault:
            flow.keep_vault(opened._root, opened)
        with database_key_mutation(root=home, generation=None) as lease:
            uninstall_cli._delete_vault_keys(ctx, flow, lease)


def test_memory_key_caller_brokers_once_and_reuses_flow(source):
    _home, opened, backend, store, ops = source
    with FlowSession() as flow:
        flow.keep_vault(opened._root, opened)
        before = _count(ops.calls, "ecdh")
        assert _ensure_memory_key(opened, backend, store, flow) == 0
        assert _ensure_memory_key(opened, backend, store, flow) == 0
        assert _count(ops.calls, "ecdh") == before


def test_enroll_key_caller_passes_preceding_lease(source):
    _, opened, backend, store, _ = source
    with FlowSession() as flow:
        flow.keep_vault(opened._root, opened)
        rc, _, result = _enroll(opened, backend, store, flow)
        assert (rc, result) == (0, ENV)


@pytest.mark.parametrize("case", ["state-db-dependency", "canonical-orphan-blob", "custom-orphan-blob"])
def test_init_caller_refuses_before_native_generation(tmp_path, case):
    if case == "state-db-dependency":
        (tmp_path / "mordred").mkdir(mode=0o700)
        (tmp_path / "state.db").write_bytes(b"retained")
        root = tmp_path / "mordred/vault"
    else:
        root = tmp_path / "mordred/vault" if case.startswith("canonical") else tmp_path / "custom"
        (root / "blobs").mkdir(parents=True, mode=0o700)
        (root / "blobs/orphan.blob").write_bytes(b"retained ciphertext")
    backend, store = FakeBackend(), FakeAnchorStore()
    prompt_io = FixedPassphrasePromptIO("synthetic")
    assert _vault_lifecycle.init(root=root, backend=backend, store=store, prompt_io=prompt_io) == 1
    assert not backend.calls
    if case == "state-db-dependency":
        assert not root.exists()
    else:
        assert (root / "blobs/orphan.blob").read_bytes() == b"retained ciphertext"


def test_native_teardown_uses_real_owner_and_retains_files_on_refusal(source, monkeypatch):
    home, opened, backend, store, _ops = source
    before = durable(home)

    def refuse(*args, **kwargs):
        raise DatabaseRefused("native refused")

    monkeypatch.setattr(backend, "delete_enclave_key", refuse)
    with pytest.raises(DatabaseRefused):
        _teardown(home, opened, store, backend)
    assert durable(home) == before
    assert _count(store.calls, "delete") == 0


def test_native_teardown_reuses_authenticated_handle(source):
    home, opened, backend, store, ops = source
    _teardown(home, opened, store, backend)
    assert _count(ops.calls, "delete") == 1
    assert _count(store.calls, "delete") >= 1


def test_source_only_binding_retires_under_authenticated_native_teardown(enrolled_source):
    home, opened, backend, store, ops, _, _ = enrolled_source
    binding = home / "mordred/db-key-source.json"
    assert binding.exists()
    _teardown(home, opened, store, backend)
    assert not binding.exists()
    assert not opened._root.exists()
    assert _count(ops.calls, "delete") >= 1
    assert _count(store.calls, "delete") >= 1


def test_default_native_teardown_resolves_backend_once_before_open(source, monkeypatch):
    from mordred_hermes.keyvault import _identity
    from mordred_hermes.wizard import _vault_open

    home, opened, backend, store, _ = source
    calls = []

    def resolve(_backend):
        calls.append("resolve")
        return backend if len(calls) == 1 else FakeBackend()

    monkeypatch.setattr(_identity, "resolve_backend", resolve)
    monkeypatch.setattr(_vault_open, "resolve_backend", lambda value: value if value is not None else resolve(value))
    _teardown(home, opened, store, keep_vault=False)
    assert calls == ["resolve"]


@pytest.mark.skipif(
    sys.platform == "linux", reason="Linux purge follows the TPM memory-key route (tests/test_wizard_linux_memory.py)"
)
def test_memory_purge_authenticates_once_before_source_change(source):
    from mordred_hermes.keyvault.memory_crypto import seal
    from mordred_hermes.wizard import memory_cli

    home, opened, backend, store, ops = source
    _seal_env(home, opened)
    (home / "memories").mkdir()
    (home / "memories/MEMORY.md").write_bytes(seal(b"notes", key=b"a" * 32, name="MEMORY.md"))
    before = _count(ops.calls, "ecdh")
    assert memory_cli.purge(home=home, root=opened._root, backend=backend, store=store) == 0
    assert _count(ops.calls, "ecdh") - before == 1


@pytest.mark.parametrize("dependency", ["state.db", "mordred/db-key-source.json.tmp", "backups/state.db.bak"])
def test_env_purge_dependency_refuses_before_plaintext_or_marker_writes(source, dependency):
    home, opened, backend, store, _ = source
    _seal_env(home, opened)
    path = home / dependency
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(b"retained dependency")
    before = durable(home)
    assert env_decrypt_cli.purge(home=home, root=opened._root, backend=backend, store=store) == 1
    assert durable(home) == before


def test_env_purge_unverified_vault_refuses_even_with_existing_plaintext(source):
    home, opened, _, store, _ = source
    (home / ".env").write_bytes(b"EXISTING=1\n")
    before = durable(home)
    assert env_decrypt_cli.purge(home=home, root=opened._root, backend=FakeBackend(), store=store) == 1
    assert durable(home) == before


def test_explicit_reseal_source_change_reports_refusal_and_preserves_plaintext(source):
    home, opened, backend, store, _ = source
    _seal_env(home, opened)
    (home / ".env").write_bytes(b"HERMES_MEMORY_KEY=hex:" + (b"b" * 32).hex().encode() + b"\n")
    before = durable(home)
    assert env_decrypt_cli.reseal(home=home, root=opened._root, backend=backend, store=store) == 1
    assert durable(home) == before
    assert opened.read_file(".env") == ENV


def test_same_decoded_key_update_and_idempotent_memory_caller_need_no_lease(source):
    home, opened, backend, store, _ = source
    _seal_env(home, opened)
    (home / "state.db").write_bytes(b"retained dependency")
    plaintext = b"HERMES_MEMORY_KEY=base64:" + base64.urlsafe_b64encode(b"a" * 32) + b"\nAPI_KEY=new\n"
    with FlowSession() as flow:
        flow.keep_vault(opened._root, opened)
        assert _enroll(opened, backend, store, flow, plaintext)[0] == 0
        assert _ensure_memory_key(opened, backend, store, flow) == 0


def test_enroll_callback_under_held_custody_cannot_broker_reverse_order(source):
    home, opened, backend, store, _ = source
    before = durable(home)
    with FlowSession() as flow:
        flow.keep_vault(opened._root, opened)
        with opened._custody_scope():
            assert _enroll(opened, backend, store, flow)[0] == 1
    assert durable(home) == before


def test_recovery_caller_checks_dependencies_before_native_or_source_writes(source):
    home, opened, backend, store, ops = source
    (home / "state.db").write_bytes(b"retained dependency")
    before, calls = durable(home), list(ops.calls)
    prompt_io = FixedPassphrasePromptIO("synthetic")
    assert _vault_lifecycle.recover(root=opened._root, backend=backend, store=store, prompt_io=prompt_io) == 1
    assert durable(home) == before
    assert ops.calls == calls
