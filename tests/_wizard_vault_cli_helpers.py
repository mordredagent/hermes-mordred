"""Shared fakes and builders for the vault CLI test modules."""

from __future__ import annotations

import base64
from pathlib import Path

from mordred_hermes.keyvault import vault
from mordred_hermes.keyvault._anchor_keychain import KeychainAnchorError
from mordred_hermes.keyvault._exceptions import WrapError
from mordred_hermes.keyvault._storage import KeyvaultPermissionError

from ._keyvault_fakes import FakeAnchorStore, FakeBackend


class _ReadRaisesStore(FakeAnchorStore):
    """AnchorStore whose ``read`` raises a Keychain I/O error (not item-not-found).

    Models a transient real-Keychain failure (e.g. errSecInteractionNotAllowed)
    so the CLI's fail-closed handling can be exercised cross-platform.
    """

    def __init__(self, error: Exception | None = None) -> None:
        super().__init__()
        self.error = error if error is not None else KeychainAnchorError(-25308, "keychain locked")

    def read(self, label: str) -> bytes | None:
        self.calls.append(("read", label))
        raise self.error


class _GenerateRaisesBackend(FakeBackend):
    """Backend whose wrapping-key generation fails with a non-duplicate WrapError."""

    def generate_enclave_key(self, key_id: str, *, unattended: bool | None = None) -> bytes:
        raise WrapError("simulated device key store failure")


class _FailOnNthEnrollStore(FakeAnchorStore):
    """AnchorStore that fails its ``arm``-th write after :meth:`arm` is called.

    The anchor write is ``enroll_file``'s commit point, so failing the Nth
    write simulates a device-anchor failure partway through a multi-file
    ``migrate`` (after earlier files have already committed).
    """

    def __init__(self, *, fail_on: int) -> None:
        super().__init__()
        self._armed = False
        self._writes = 0
        self._fail_on = fail_on

    def arm(self) -> None:
        self._armed = True
        self._writes = 0

    def write(self, label: str, value: bytes) -> None:
        if self._armed:
            self._writes += 1
            if self._writes == self._fail_on:
                raise KeychainAnchorError(-25308, "simulated anchor-commit failure mid-migrate")
        super().write(label, value)


class _ReadOSErrorVault:
    """Stub :class:`OpenVault` whose ``.env`` read raises an ``OSError``.

    Models ``_storage.KeyvaultPermissionError`` (an ``OSError`` subclass) from a
    bad-mode / symlink / I/O failure during ``read_file`` so ``set_memory_key``'s
    fail-closed handling of that path can be exercised cross-platform.
    """

    def list_files(self) -> list[str]:
        return [".env"]

    def read_file(self, name: str) -> bytes:
        raise KeyvaultPermissionError(13, "permission denied")

    def close(self) -> None:
        pass

    def __enter__(self) -> _ReadOSErrorVault:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


_KEY_ID = "vault-cli-test-key"
_LABEL = "mordred.vault.cli.test"
_PASSPHRASE = "correct horse battery staple"


class _PromptIO:
    """Minimal scripted :class:`~mordred_hermes.wizard.configure.PromptIO`.

    ``password`` gives a single fixed answer to every ``ask_password`` call;
    ``passwords`` gives a queue popped in order (``init`` asks for the
    passphrase twice). ``ask_text`` is unused here but present for the protocol.
    """

    def __init__(self, *, password: str = "", passwords: list[str] | None = None) -> None:
        self._password = password
        self._passwords = list(passwords) if passwords is not None else None

    def ask_text(self, label: str, default: str = "") -> str:
        return default

    def ask_password(self, label: str, default: str = "") -> str:
        if self._passwords is not None:
            return self._passwords.pop(0)
        return self._password


def _build_vault(
    root: Path,
    *,
    files: dict[str, bytes] | None = None,
    backend: FakeBackend | None = None,
    store: FakeAnchorStore | None = None,
) -> None:
    """Materialize a real vault at ``root`` sealed under ``_PASSPHRASE``.

    The identity matches what the CLI derives from ``root``. Pass ``backend`` /
    ``store`` to keep the device hot path usable afterwards (the same instances
    must be reused so the wrapping key and anchor persist).
    """
    from mordred_hermes.keyvault._identity import vault_identity
    from mordred_hermes.wizard._vault_lifecycle import _initialization_lease

    ident = vault_identity(root)
    backend = backend if backend is not None else FakeBackend()
    store = store if store is not None else FakeAnchorStore()
    backend.generate_enclave_key(ident)
    with _initialization_lease(root) as lease:
        opened = vault.init_vault(
            root,
            key_id=ident,
            passphrase=_PASSPHRASE,
            backend=backend,
            store=store,
            anchor_label=ident,
            database_lease=lease,
        )
    try:
        for name, plaintext in (files or {}).items():
            opened.enroll_file(name, plaintext)
    finally:
        opened.close()


def _init_vault(root: Path, backend: FakeBackend, store: FakeAnchorStore) -> None:
    """Create an empty vault at ``root`` through the CLI ``init`` command."""
    from mordred_hermes.wizard import vault_cli

    prompt_io = _PromptIO(passwords=[_PASSPHRASE, _PASSPHRASE])
    assert vault_cli.init(root=root, prompt_io=prompt_io, backend=backend, store=store) == 0


def _snapshot(root: Path) -> dict[str, bytes]:
    """Every regular file under ``root`` keyed by relative path."""
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _flip_manifest_tag(path: Path) -> None:
    """Flip one bit of a manifest's MAC tag, leaving the body untouched."""
    body, _, b64tag = path.read_bytes().partition(b"\n")
    raw = bytearray(base64.b64decode(b64tag))
    raw[-1] ^= 0x01
    path.write_bytes(body + b"\n" + base64.b64encode(bytes(raw)))


def _legacy_env(root: Path, backend: FakeBackend, store: FakeAnchorStore, plaintext: bytes) -> None:
    """Manufacture an authenticated legacy source rejected by current writers."""
    import hashlib

    from mordred_hermes.keyvault import anchor, file_container, manifest
    from mordred_hermes.keyvault._identity import vault_identity

    selector = vault_identity(root)
    with vault.open_vault(root, key_id=selector, backend=backend, store=store, anchor_label=selector) as opened:
        blob = file_container.encode(opened._master, plaintext, key_id=selector, wmk=opened._wmk, name=".env")
        digest = hashlib.sha256(blob).hexdigest()
        vault.atomic_write(root / "blobs" / f"{digest}.blob", blob)
        generation = opened.generation + 1
        files = dict(opened._manifest.files)
        files[".env"] = digest
        legacy = manifest.VaultManifest(key_id=selector, wmk=opened._wmk, files=files, generation=generation)
        vault.atomic_write(root / f"manifest.{generation}.mvmf", manifest.encode(legacy, opened._master))
        anchor.write_anchor(store, selector, wmk=opened._wmk, generation=generation)


def _native_backend():
    """Genuine production capability backend with native I/O replaced below it."""
    from mordred_hermes.keyvault._seckey_backend import _SecKeyBackend
    from tests.test_keyvault_seckey_backend import _FakeOps

    class RecordingOps(_FakeOps):
        def __init__(self):
            super().__init__()
            self.unattended = {}

        def create_keypair(self, tag, label, *, unattended=False):
            self.unattended[tag] = unattended
            return super().create_keypair(tag, label, unattended=unattended)

    ops = RecordingOps()
    backend = _SecKeyBackend(ops=ops, sw_ops=None)
    backend.calls = ops.calls
    backend.unattended = ops.unattended
    return backend
