"""Tests for ``hermes-mordred keyvault reset`` — destroy all key material.

``reset`` deletes every Secure-Enclave wrapping key (the live key(s) recorded
in validated ``meta.json`` ownership records) and removes the
on-disk keyvault directory. It is irreversible, so the interactive path
requires the operator to type a confirmation phrase; ``--yes`` skips it for
scripted use.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import threading
from collections.abc import Callable, Sequence
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.keyvault import _native_key_id, _reset_journal, _storage
from hermes_mordred.keyvault._exceptions import WrapError
from hermes_mordred.keyvault.api import _DEFAULT_KEY_ID
from hermes_mordred.keyvault.log_encryption import AUDIT_LOG_KEY_ID, EncryptedWriter
from hermes_mordred.wizard import _keyvault_reset, keyvault_cli
from tests._keyvault_fakes import FakeBackend


@pytest.fixture(autouse=True)
def _legacy_owned_deletion_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests._keyvault_owned_deletion import install_fake_owned_deletion

    install_fake_owned_deletion(monkeypatch)


def _key_id_hash(key_id: str) -> str:
    """On-disk key-id hash — ``SHA-256(key_id)[:16].hex()`` (api._hash_id)."""
    return hashlib.sha256(key_id.encode("utf-8")).digest()[:16].hex()


def _build_keyvault(home: Path, key_ids: Sequence[str]) -> Path:
    """Materialize a keyvault under ``home`` holding ``key_ids``. Returns the root."""
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    meta = _storage.load_meta(root)
    for key_id in key_ids:
        h = _key_id_hash(key_id)
        meta["keys"][h] = {
            "key_id": key_id,
            "created_at": "2026-05-16T00:00:00Z",
            _native_key_id.NATIVE_KEY_ID_FIELD: _native_key_id.scoped_native_key_id(root, key_id),
        }
        _storage.atomic_write(root / "digests" / f"{h}.commit", b"\x11" * 32)
    _storage.save_meta(root, meta)
    return root


def _seed_enclave(backend: FakeBackend, key_ids: Sequence[str]) -> None:
    """Pre-create the Secure-Enclave keys so deletes are observable, not no-ops."""
    for key_id in key_ids:
        backend.generate_enclave_key(key_id)


class _ScriptedPrompt:
    """Minimal :class:`PromptIO` stand-in returning a queued ``ask_text`` answer."""

    def __init__(self, text_answer: str) -> None:
        self._text = text_answer
        self.asked: list[str] = []

    def ask_choice(self, label: str, choices: Sequence[str], default: str) -> str:
        return default

    def ask_text(self, label: str, default: str = "") -> str:
        self.asked.append(label)
        return self._text

    def ask_bool(self, label: str, default: bool) -> bool:
        return default

    def ask_multi(self, label: str, choices: Sequence[str], default: Sequence[str] = ()) -> tuple[str, ...]:
        return tuple(default)

    def ask_password(self, label: str, default: str = "") -> str:
        return default


def _deleted(backend: FakeBackend) -> set[str]:
    """key_ids the backend was asked to delete."""
    return {key_id for op, key_id in backend.calls if op == "delete"}


def _physical(root: Path, key_id: str) -> str:
    return _native_key_id.scoped_native_key_id(root, key_id)


def _write_current_reset_journal(root: Path) -> None:
    """Publish the same durable retry target set as a confirmed reset."""
    key_ids, retained, metadata_incomplete = keyvault_cli._collect_reset_key_ids(root)
    _journal, encoded = _reset_journal._encode_reset_journal(root, key_ids, retained, metadata_incomplete)
    with _storage.keyvault_lifecycle_lock(root):
        _storage.write_reset_journal(root, encoded)


def _reset(home: Path, backend: FakeBackend | None, **kwargs: Any) -> int:
    kwargs.setdefault("assume_yes", True)
    rc: int = keyvault_cli.reset_keyvault(home=home, backend=backend, **kwargs)
    return rc


def _run_parsed(monkeypatch: pytest.MonkeyPatch, argv: list[str], **bound: Any) -> int:
    """Dispatch ``hermes-mordred <argv>`` with ``reset_keyvault`` bound to test seams."""
    from hermes_mordred.wizard.cli import _setup_subparser

    monkeypatch.setattr(keyvault_cli, "reset_keyvault", partial(keyvault_cli.reset_keyvault, **bound))
    parser = argparse.ArgumentParser(prog="hermes-mordred")
    _setup_subparser(parser)
    args = parser.parse_args(argv)
    rc: int = args.func(args)
    return rc


def _assert_untouched(root: Path, backend: FakeBackend) -> None:
    assert root.exists()
    assert _deleted(backend) == set()
    assert not _storage.reset_journal_path(root).exists()


def _corrupt_meta(home: Path) -> Path:
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    (root / "meta.json").write_text("{ this is not valid json", encoding="utf-8")
    return root


def _non_utf8_meta(home: Path) -> Path:
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    (root / "meta.json").write_bytes(b"\xffnot-utf8")
    return root


def _wrong_metadata_hash(home: Path) -> Path:
    root = _build_keyvault(home, ["payments"])
    meta = _storage.load_meta(root)
    [(_key_hash, row)] = meta["keys"].items()
    meta["keys"] = {"../../../victim": row}
    _storage.save_meta(root, meta)
    return root


def _malformed_pending_and_audit_records(home: Path) -> Path:
    root = _build_keyvault(home, ["default"])
    meta = _storage.load_meta(root)
    meta[_native_key_id.PENDING_NATIVE_KEY_FIELD] = {
        "key_id": "payments",
        _native_key_id.NATIVE_KEY_ID_FIELD: "../../foreign-main",
    }
    meta[_native_key_id.AUDIT_KEY_FIELD] = {
        "key_id": AUDIT_LOG_KEY_ID,
        _native_key_id.NATIVE_KEY_ID_FIELD: "../../foreign-audit",
    }
    meta[_native_key_id.PENDING_AUDIT_KEY_FIELD] = ["malformed"]
    _storage.save_meta(root, meta)
    return root


class TestResetYes:
    def test_removes_ondisk_dir_and_deletes_enclave_keys(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = _build_keyvault(tmp_path, ["default", "payments"])
        backend = FakeBackend()
        _seed_enclave(backend, [_DEFAULT_KEY_ID, AUDIT_LOG_KEY_ID])

        assert _run_parsed(monkeypatch, ["keyvault", "reset", "--yes"], home=tmp_path, backend=backend) == 0
        assert not root.exists()
        # Only recorded owned native selectors are submitted for deletion.
        assert _physical(root, _DEFAULT_KEY_ID) in _deleted(backend)
        assert _physical(root, "payments") in _deleted(backend)
        assert _physical(root, AUDIT_LOG_KEY_ID) not in _deleted(backend)

    @pytest.mark.parametrize(
        "make_root",
        [_corrupt_meta, _non_utf8_meta, _wrong_metadata_hash, _malformed_pending_and_audit_records],
        ids=["corrupt-meta", "non-utf8-meta", "wrong-metadata-hash", "malformed-pending-and-audit-records"],
    )
    def test_untrusted_metadata_retains_all_state(self, tmp_path: Path, make_root: Callable[[Path], Path]) -> None:
        root = make_root(tmp_path)
        backend = FakeBackend()
        assert _reset(tmp_path, backend) == 1
        _assert_untouched(root, backend)

    def test_ambiguous_legacy_refusal_escapes_terminal_controls(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_id = "legacy\n\x1b[31mowned"
        root = _build_keyvault(tmp_path, [key_id])
        meta = _storage.load_meta(root)
        del meta["keys"][_key_id_hash(key_id)][_native_key_id.NATIVE_KEY_ID_FIELD]
        _storage.save_meta(root, meta)

        assert _reset(tmp_path, FakeBackend()) == 1
        assert root.exists()
        output = capsys.readouterr()
        assert "\x1b" not in output.out + output.err
        assert key_id not in output.out + output.err


class _DeleteFailsBackend(FakeBackend):
    """Inject a native deletion failure into the reset state machine."""

    def __init__(self, exc_type: type[Exception], failing_key_id: str | None = None) -> None:
        super().__init__()
        self._exc_type = exc_type
        self._failing_key_id = failing_key_id  # None: every delete fails, forever
        self._failed = False

    def delete_enclave_key(self, key_id: str) -> None:
        if self._failing_key_id is None or (key_id == self._failing_key_id and not self._failed):
            self._failed = True
            self.calls.append(("delete", key_id))
            raise self._exc_type(f"backend failure for {key_id!r}")
        super().delete_enclave_key(key_id)


class TestResetDegradedPaths:
    @pytest.mark.parametrize(
        ("exc_type", "expected"),
        [
            # A partial native cleanup must not erase the only durable list of
            # custom ids, nor claim that every kind of key material was destroyed.
            (WrapError, ["could not delete native wrapping key", "incomplete"]),
            # Backend bug/transport failure outside the documented WrapError family.
            (RuntimeError, ["backend failure"]),
        ],
        ids=["wrap-error", "unexpected-exception"],
    )
    def test_native_delete_failure_is_clean_and_retains_disk(
        self,
        exc_type: type[Exception],
        expected: list[str],
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])

        assert _reset(tmp_path, _DeleteFailsBackend(exc_type)) == 1
        assert root.is_dir()
        err = capsys.readouterr().err.lower()
        for text in expected:
            assert text in err

    def test_backend_resolution_failure_is_clean_and_retains_disk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])

        def fail_resolution(backend: object) -> object:
            raise RuntimeError("backend unavailable")

        monkeypatch.setattr(keyvault_cli, "resolve_backend", fail_resolution)
        assert _reset(tmp_path, None) == 1
        assert root.is_dir()
        assert "could not initialize" in capsys.readouterr().err

    def test_journal_write_failure_happens_before_every_native_delete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()

        def _fail_journal(root_arg: Path, data: bytes) -> None:
            raise OSError("simulated journal durability failure")

        monkeypatch.setattr(_storage, "write_reset_journal", _fail_journal)
        assert _reset(tmp_path, backend) == 1
        _assert_untouched(root, backend)
        assert "incomplete" in capsys.readouterr().err

    def test_partial_native_delete_can_be_retried_from_retained_metadata(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, ["default", "payments"])
        backend = _DeleteFailsBackend(RuntimeError, _physical(root, "payments"))

        assert _reset(tmp_path, backend) == 1
        assert root.is_dir()
        assert _storage.load_meta(root)["keys"]

        assert _reset(tmp_path, backend) == 0
        assert not (root / "meta.json").exists()
        assert not _storage.reset_journal_path(root).exists()

    def test_rmtree_failure_reports_cleanly_without_traceback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()
        # A legacy global audit key is intentionally retained by scoped profile
        # reset. The journal, not key absence, must invalidate its cached writer
        # if directory removal fails.
        backend.generate_enclave_key(AUDIT_LOG_KEY_ID)
        log_path = tmp_path / "audit.log"
        writer = EncryptedWriter(log_path, backend=backend, keyvault_root=root)
        writer.append({"event": "before-reset"})
        size_before = log_path.stat().st_size
        delete_saw_journal: list[bool] = []
        real_delete = backend.delete_enclave_key

        def _delete_after_journal(key_id: str) -> None:
            delete_saw_journal.append(_storage.reset_journal_path(root).is_file())
            real_delete(key_id)

        def _boom(*args: object, **kwargs: object) -> None:
            # Model rmtree removing in-root safety state before a later child
            # removal fails. The parent journal must survive this ordering.
            (root / "meta.json").unlink()
            raise OSError("simulated rmtree failure")

        monkeypatch.setattr(backend, "delete_enclave_key", _delete_after_journal)
        monkeypatch.setattr(_keyvault_reset, "remove_known_files", _boom)
        assert _reset(tmp_path, backend) == 1

        # The SE keys were already deleted; a directory-removal failure reports
        # a clean error, never a traceback. The durable reset tombstone is
        # visible before every deletion and prevents an old cached DEK from
        # publishing undecryptable ciphertext afterward.
        assert _physical(root, _DEFAULT_KEY_ID) in _deleted(backend)
        assert root.exists()
        assert delete_saw_journal and all(delete_saw_journal)
        assert _storage.reset_journal_path(root).is_file()
        backend.get_enclave_public_key(AUDIT_LOG_KEY_ID)
        with pytest.raises(_storage.KeyvaultResetInProgressError, match="reset"):
            writer.append({"event": "after-failed-reset"})
        assert log_path.stat().st_size == size_before
        assert "incomplete" in capsys.readouterr().err.lower()

    def test_reset_resumes_from_parent_journal_after_root_was_removed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _build_keyvault(tmp_path, ["default", "payments"])
        backend = FakeBackend()
        real_rmtree = _keyvault_reset.remove_known_files

        def _remove_then_report_failure(path: Path, *args: object) -> None:
            real_rmtree(path, *args)
            raise OSError("simulated crash after directory removal")

        monkeypatch.setattr(_keyvault_reset, "remove_known_files", _remove_then_report_failure)
        assert _reset(tmp_path, backend) == 1
        assert not root.exists()
        assert _storage.reset_journal_path(root).is_file()

        # Metadata is gone, so the exact custom target can only come from the
        # stable journal. Native deletion is idempotently retried, then the
        # journal is unlinked and its parent directory is flushed.
        backend.calls.clear()
        monkeypatch.setattr(_keyvault_reset, "remove_known_files", real_rmtree)
        assert _reset(tmp_path, backend) == 0
        assert _deleted(backend) == set()
        assert not _storage.reset_journal_path(root).exists()

    def test_root_removal_flush_failure_retains_journal_for_retry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()
        real_flush = _storage.fsync_keyvault_parent
        failed = False

        def fail_once(root_arg: Path) -> None:
            nonlocal failed
            if not failed and root_arg == root and not root_arg.exists():
                failed = True
                raise OSError("simulated root-removal flush failure")
            real_flush(root_arg)

        monkeypatch.setattr(_storage, "fsync_keyvault_parent", fail_once)
        assert _reset(tmp_path, backend) == 1
        assert not root.exists()
        assert _storage.reset_journal_path(root).is_file()

        assert _reset(tmp_path, backend) == 0
        assert not _storage.reset_journal_path(root).exists()

    def test_pending_parent_journal_blocks_absent_root_recreation(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        with _storage.keyvault_lifecycle_lock(root):
            _storage.write_reset_journal(root, b"pending reset")
        shutil.rmtree(root)

        with pytest.raises(_storage.KeyvaultResetInProgressError, match="reset"):
            _storage.ensure_layout(root)
        assert not root.exists()

    def test_non_directory_parent_preflight_reports_cleanly(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "mordred").write_text("not a directory", encoding="utf-8")

        assert _reset(tmp_path, FakeBackend()) == 1
        assert "cannot reset keyvault" in capsys.readouterr().err.lower()

    def test_symlinked_root_is_refused_before_any_native_delete(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        external = _build_keyvault(tmp_path / "external", ["external-key"])
        root = _storage.resolve_keyvault_dir(tmp_path)
        root.parent.mkdir(mode=0o700, parents=True)
        root.symlink_to(external, target_is_directory=True)
        backend = FakeBackend()

        assert _reset(tmp_path, backend) == 1
        assert root.is_symlink()
        assert external.is_dir()
        assert _deleted(backend) == set()
        assert "symbolic link" in capsys.readouterr().err.lower()

    def test_symlinked_lifecycle_lock_is_refused_before_native_delete(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        lifecycle = root.parent / ".keyvault.lifecycle.lock"
        victim = tmp_path / "victim"
        victim.write_bytes(b"unchanged")
        lifecycle.unlink()
        lifecycle.symlink_to(victim)
        backend = FakeBackend()

        assert _reset(tmp_path, backend) == 1
        assert root.is_dir()
        assert victim.read_bytes() == b"unchanged"
        assert _deleted(backend) == set()
        assert "symbolic link" in capsys.readouterr().err.lower()

    def test_reset_waits_for_active_keyvault_transaction(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()
        writer_entered = threading.Event()
        release_writer = threading.Event()
        reset_finished = threading.Event()
        result: list[int] = []

        def writer() -> None:
            with _storage.keyvault_lock(root):
                writer_entered.set()
                assert release_writer.wait(timeout=5)

        def resetter() -> None:
            result.append(_reset(tmp_path, backend))
            reset_finished.set()

        writer_thread = threading.Thread(target=writer)
        reset_thread = threading.Thread(target=resetter)
        writer_thread.start()
        assert writer_entered.wait(timeout=5)
        reset_thread.start()
        try:
            assert not reset_finished.wait(timeout=0.1)
        finally:
            release_writer.set()
        writer_thread.join(timeout=5)
        reset_thread.join(timeout=5)

        assert not writer_thread.is_alive()
        assert not reset_thread.is_alive()
        assert result == [0]
        assert not root.exists()

    def test_reset_excludes_concurrent_layout_recreation_until_removal_finishes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()
        removal_entered = threading.Event()
        release_removal = threading.Event()
        reset_finished = threading.Event()
        creator_finished = threading.Event()
        reset_result: list[int] = []
        creator_errors: list[BaseException] = []
        real_rmtree = _keyvault_reset.remove_known_files

        def paused_rmtree(path: Path, *args: object) -> None:
            removal_entered.set()
            assert release_removal.wait(timeout=5)
            real_rmtree(path, *args)

        def resetter() -> None:
            reset_result.append(_reset(tmp_path, backend))
            reset_finished.set()

        def creator() -> None:
            try:
                _storage.ensure_layout(root)
            except BaseException as exc:
                creator_errors.append(exc)
            finally:
                creator_finished.set()

        monkeypatch.setattr(_keyvault_reset, "remove_known_files", paused_rmtree)
        reset_thread = threading.Thread(target=resetter)
        creator_thread = threading.Thread(target=creator)
        reset_thread.start()
        assert removal_entered.wait(timeout=5)
        creator_thread.start()
        try:
            assert not creator_finished.wait(timeout=0.1)
            assert not reset_finished.is_set()
        finally:
            release_removal.set()

        reset_thread.join(timeout=5)
        creator_thread.join(timeout=5)
        assert not reset_thread.is_alive()
        assert not creator_thread.is_alive()
        assert reset_result == [0]
        assert all(isinstance(exc, _storage.KeyvaultResetInProgressError) for exc in creator_errors)
        if creator_errors:
            _storage.ensure_layout(root)
        # The creator runs strictly after reset and therefore produces a
        # complete new layout, never a tree interleaved with rmtree.
        assert _storage.load_meta(root) == {"version": 1, "keys": {}}

    def test_absent_keyvault_is_noop(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        backend = FakeBackend()

        assert _reset(tmp_path, backend) == 0
        # Outcome lines land on stdout (UX review 2026-07-07); stderr stays
        # reserved for diagnostics and the interactive WARNING chrome.
        assert "nothing to reset" in capsys.readouterr().out.lower()
        assert _deleted(backend) == set()


class TestResetConfirmation:
    def test_wrong_phrase_aborts_and_preserves_keyvault(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        backend = FakeBackend()
        _seed_enclave(backend, [_DEFAULT_KEY_ID])
        prompt = _ScriptedPrompt("no")

        rc = _run_parsed(monkeypatch, ["keyvault", "reset"], home=tmp_path, backend=backend, prompt_io=prompt)
        assert rc == 1
        assert prompt.asked
        _assert_untouched(root, backend)
        out = capsys.readouterr().out
        assert "Reset aborted — nothing was deleted." in out
        assert "reset journal" not in out

    @pytest.mark.parametrize("phrase", ["reset", "  reset  "], ids=["exact", "surrounding-whitespace"])
    def test_correct_phrase_proceeds(self, tmp_path: Path, phrase: str) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        prompt = _ScriptedPrompt(phrase)

        assert _reset(tmp_path, FakeBackend(), prompt_io=prompt, assume_yes=False) == 0
        assert not root.exists()
        assert prompt.asked

    @pytest.mark.parametrize("root_present", [True, False], ids=["root-present", "root-absent"])
    def test_existing_journal_requires_confirmation_before_backend_delete(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], root_present: bool
    ) -> None:
        key_id = "payments\n\x1b[2Jowned"
        root = _build_keyvault(tmp_path, [key_id])
        _write_current_reset_journal(root)
        epoch_before = _storage.read_generation_epoch(root)
        if not root_present:
            shutil.rmtree(root)
        backend = FakeBackend()
        prompt = _ScriptedPrompt("no")

        assert _reset(tmp_path, backend, prompt_io=prompt, assume_yes=False) == 1

        assert prompt.asked
        assert _deleted(backend) == set()
        assert root.is_dir() is root_present
        assert _storage.reset_journal_path(root).is_file()
        if not root_present:
            return
        captured = capsys.readouterr()
        assert _storage.read_generation_epoch(root) == epoch_before
        assert "\x1b" not in captured.out + captured.err
        assert (
            "Reset aborted — earlier progress is kept in the reset journal; nothing further was deleted."
            in captured.out
        )
        assert "nothing was deleted" not in captured.out
        assert key_id not in captured.err
        assert "payments\\n\\x1b[2Jowned" in captured.err

    def test_existing_journal_assume_yes_skips_confirmation(self, tmp_path: Path) -> None:
        root = _build_keyvault(tmp_path, ["default"])
        _write_current_reset_journal(root)
        prompt = _ScriptedPrompt("no")

        assert _reset(tmp_path, FakeBackend(), prompt_io=prompt, assume_yes=True) == 0
        assert prompt.asked == []
        assert not root.exists()
