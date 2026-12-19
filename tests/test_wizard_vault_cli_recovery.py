"""Vault CLI passphrase rotation and cross-device recovery tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from hermes_mordred.keyvault import vault
from hermes_mordred.wizard import _vault_open, vault_cli
from hermes_mordred.wizard._prompt_io import _RefusingPromptIO

from ._keyvault_fakes import FakeAnchorStore, FakeBackend
from ._wizard_vault_cli_helpers import (
    _PASSPHRASE,
    _build_vault,
    _flip_manifest_tag,
    _PromptIO,
    _ReadRaisesStore,
    _snapshot,
)

_NEW_PASSPHRASE = "a brand new passphrase 2026"


@pytest.fixture
def built(tmp_path: Path) -> tuple[Path, FakeBackend, FakeAnchorStore]:
    """A vault at the production-shaped root holding one ``.env``, plus its device fakes."""
    root, backend, store = tmp_path / "mordred" / "vault", FakeBackend(), FakeAnchorStore()
    _build_vault(root, files={".env": b"SECRET=1\n"}, backend=backend, store=store)
    return root, backend, store


def _read_env(root: Path, passphrase: str) -> bytes:
    with vault.recover_vault(root, passphrase) as opened:
        return opened.read_file(".env")


def _forbid_device_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args, **kwargs):
        pytest.fail("production device resolution on unsupported host")

    monkeypatch.setattr(_vault_open, "resolve_backend", forbidden)
    monkeypatch.setattr(_vault_open, "resolve_store", forbidden)


def _without_sidecar(root: Path) -> dict[str, bytes]:
    return {name: data for name, data in _snapshot(root).items() if name != "recovery.mrkv"}


@pytest.mark.parametrize("injected_backend", [False, True])
def test_linux_recovery_refuses_before_device_resolution_or_passphrase(
    built, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], injected_backend: bool
) -> None:
    root, backend, _store = built
    before = _snapshot(root)
    monkeypatch.setattr(sys, "platform", "linux")
    _forbid_device_resolution(monkeypatch)
    rc = vault_cli.recover(root=root, backend=backend if injected_backend else None, prompt_io=_RefusingPromptIO())
    assert rc == 1
    assert "Cannot re-key" in capsys.readouterr().err
    assert _snapshot(root) == before
    assert _read_env(root, _PASSPHRASE) == b"SECRET=1\n"


def test_linux_rotation_uses_portable_cold_path_without_production_device_resolution(
    built, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, _backend, _store = built
    before = _without_sidecar(root)
    monkeypatch.setattr(sys, "platform", "linux")
    _forbid_device_resolution(monkeypatch)
    prompt_io = _PromptIO(passwords=[_NEW_PASSPHRASE, _NEW_PASSPHRASE, _PASSPHRASE])
    assert vault_cli.change_passphrase(root=root, prompt_io=prompt_io) == 0
    assert _read_env(root, _NEW_PASSPHRASE) == b"SECRET=1\n"
    with pytest.raises(InvalidTag):
        vault.recover_vault(root, _PASSPHRASE)
    assert _without_sidecar(root) == before


class TestChangePassphrase:
    """`vault change-passphrase` — rotate the recovery passphrase, master unchanged."""

    @pytest.mark.parametrize("drop_lock", [False, True], ids=["lock-present", "lock-missing"])
    def test_device_path_rotates_keeps_files_and_invalidates_old(self, built, drop_lock: bool) -> None:
        """The lock-missing case is a regression: `keyvault_lock` opens .lock without
        O_CREAT, so a vault restored without the dotfile must still rotate."""
        root, backend, store = built
        ident = vault_cli._vault_identity(root)
        with vault.open_vault(root, key_id=ident, backend=backend, store=store, anchor_label=ident) as before:
            generation = before.generation
        if drop_lock:
            (root / ".lock").unlink()

        prompt_io = _PromptIO(passwords=[_NEW_PASSPHRASE, _NEW_PASSPHRASE])
        assert vault_cli.change_passphrase(root=root, prompt_io=prompt_io, backend=backend, store=store) == 0

        # Only the sidecar changed: the blobs and the device-key hot path are intact.
        assert _read_env(root, _NEW_PASSPHRASE) == b"SECRET=1\n"
        with vault.open_vault(root, key_id=ident, backend=backend, store=store, anchor_label=ident) as after:
            assert after.generation == generation
            assert after.read_file(".env") == b"SECRET=1\n"
        with pytest.raises(InvalidTag):
            vault.recover_vault(root, _PASSPHRASE)

    def test_falls_back_to_current_passphrase_when_device_unavailable(self, built) -> None:
        root, backend, _store = built
        # A failing anchor read forces the cold path: new passphrase twice, then the current one.
        prompt_io = _PromptIO(passwords=[_NEW_PASSPHRASE, _NEW_PASSPHRASE, _PASSPHRASE])
        assert (
            vault_cli.change_passphrase(root=root, prompt_io=prompt_io, backend=backend, store=_ReadRaisesStore()) == 0
        )
        assert _read_env(root, _NEW_PASSPHRASE) == b"SECRET=1\n"

    @pytest.mark.parametrize(
        ("passwords", "message"),
        [
            (["", ""], "empty"),
            (["alpha", "beta"], "match"),
            ([_NEW_PASSPHRASE, _NEW_PASSPHRASE, "the wrong current passphrase"], "could not change"),
        ],
        ids=["empty", "mismatch", "wrong-current-on-cold-path"],
    )
    def test_refusal_keeps_original_passphrase(
        self, built, capsys: pytest.CaptureFixture[str], passwords: list[str], message: str
    ) -> None:
        root, backend, _store = built
        before = _snapshot(root)
        rc = vault_cli.change_passphrase(
            root=root, prompt_io=_PromptIO(passwords=passwords), backend=backend, store=_ReadRaisesStore()
        )
        assert rc == 1
        assert message in capsys.readouterr().err.lower()
        assert _snapshot(root) == before
        assert _read_env(root, _PASSPHRASE) == b"SECRET=1\n"


class TestRecover:
    """`vault recover` — cold-open via passphrase AND re-key onto THIS device.

    The vault is built with one backend+store (the 'old machine'); ``recover``
    runs with a FRESH pair (the 'new machine' — no wrapping key, no anchor).
    """

    def test_happy_path_restores_hot_path(
        self, built, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        root, _old_backend, _old_store = built
        new_backend, new_store = FakeBackend(), FakeAnchorStore()
        rc = vault_cli.recover(
            root=root, prompt_io=_PromptIO(password=_PASSPHRASE), backend=new_backend, store=new_store
        )
        assert rc == 0
        assert "re-keyed" in capsys.readouterr().out.lower()
        # The writable hot path works on the new device: read, then commit a new file.
        ident = vault_cli._vault_identity(root)
        with vault.open_vault(root, key_id=ident, backend=new_backend, store=new_store, anchor_label=ident) as opened:
            assert opened.read_file(".env") == b"SECRET=1\n"
            opened.enroll_file("config.yaml", b"a: 1\n")
            assert opened.read_file("config.yaml") == b"a: 1\n"

    @pytest.mark.parametrize("fault", ["wrong-passphrase", "tampered-manifest"])
    def test_refusal_commits_nothing_on_new_device(self, built, capsys: pytest.CaptureFixture[str], fault: str) -> None:
        root, _old_backend, _old_store = built
        password = _PASSPHRASE
        if fault == "wrong-passphrase":
            password = "not the passphrase"
        else:  # a manifest edit fails the MAC under the recovered master
            _flip_manifest_tag(root / "manifest.1.mvmf")
        new_store = FakeAnchorStore()
        rc = vault_cli.recover(
            root=root, prompt_io=_PromptIO(password=password), backend=FakeBackend(), store=new_store
        )
        assert rc == 1
        err = capsys.readouterr().err.lower()
        assert err.strip() != ""
        if fault == "wrong-passphrase":
            assert "passphrase" in err
        assert new_store.read(vault_cli._vault_identity(root)) is None  # no anchor flipped
