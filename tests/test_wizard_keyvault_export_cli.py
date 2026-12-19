"""Portable Keyvault export CLI and end-to-end recovery tests.

Every test uses a temporary Hermes home and the software P-256 fake backend;
the real home, macOS Keychain, Secure Enclave, and TPM helper are never opened.
"""

from __future__ import annotations

import argparse
import errno
import os
import signal
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag

from hermes_mordred.keyvault import _bip39, _native_key_id, _storage, api, backup, ethereum
from hermes_mordred.keyvault import pow as keyvault_pow
from hermes_mordred.keyvault._exceptions import WrapError
from hermes_mordred.wizard import configure, keyvault_cli, keyvault_export_cli
from hermes_mordred.wizard._prompt_io import NonInteractiveAbort, _RefusingPromptIO
from hermes_mordred.wizard.cli import _setup_subparser, dispatch, main
from tests._keyvault_fakes import FakeBackend

pytestmark = pytest.mark.usefixtures("fake_native_creation_receipts")

SEED = _bip39.entropy_to_mnemonic(bytes(range(32)))
OTHER_VALID_SEED = _bip39.entropy_to_mnemonic(bytes(reversed(range(32))))
PASSPHRASE = "correct horse battery staple"
RANDOM_ETHEREUM_KEY = bytes(range(1, 33))
PASSPHRASE_PROMPT = ("password", "Keyvault init passphrase")
PAPER_SEED_PROMPT = ("password", "24-word Seed Phrase (paper-only Keyvault)")


class RecordingPromptIO:
    """Queue-backed PromptIO test double that records masked vs visible input."""

    def __init__(self, passwords: list[str]) -> None:
        self._passwords = list(passwords)
        self.calls: list[tuple[str, str]] = []

    def ask_choice(self, label: str, choices: object, default: str) -> str:
        self.calls.append(("choice", label))
        return default

    def ask_text(self, label: str, default: str = "") -> str:
        self.calls.append(("text", label))
        return default

    def ask_bool(self, label: str, default: bool) -> bool:
        self.calls.append(("bool", label))
        return default

    def ask_password(self, label: str, default: str = "") -> str:
        self.calls.append(("password", label))
        return self._passwords.pop(0)


class _MissingPromptToolkitIO(RecordingPromptIO):
    """Reproduce ``PromptToolkitIO.ask_password`` without ``prompt_toolkit`` installed."""

    def ask_password(self, label: str, default: str = "") -> str:
        raise RuntimeError(configure._PROMPT_TOOLKIT_REQUIRED)


@pytest.fixture(autouse=True)
def _fast_pow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep real deterministic PoW coverage while making CLI tests fast."""
    monkeypatch.setattr(keyvault_pow, "POW_DIFFICULTY_BITS", 4)


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Make accidental default-home resolution harmless as well as explicit calls."""
    home = tmp_path / "hermes-home"
    monkeypatch.setenv("HERMES_HOME", str(home))
    return home


def _sink(entries: list[dict[str, Any]]) -> Any:
    def append(entry: dict[str, Any]) -> None:
        entries.append(dict(entry))

    return append


@dataclass
class _Source:
    """A source Keyvault home plus a one-call export driver."""

    home: Path
    backend: FakeBackend = field(default_factory=FakeBackend)
    key_id: str = ""
    ethereum_envelope: str | None = None
    entries: list[dict[str, Any]] = field(default_factory=list)

    def export(self, output: Path, prompts: RecordingPromptIO | list[str]) -> int:
        prompt_io = RecordingPromptIO(prompts) if isinstance(prompts, list) else prompts
        rc: int = keyvault_export_cli.export_keyvault_backup(
            output_path=output,
            home=self.home,
            backend=self.backend,
            prompt_io=prompt_io,
            audit_sink=_sink(self.entries),
        )
        return rc


def _initialize_source(home: Path, *, store_seed: bool = True, add_ethereum_key: bool = False) -> _Source:
    """Create the API-equivalent of a completed normal or paper-only init."""
    backend = FakeBackend()
    sink = _sink([])
    pow_bytes = keyvault_pow.compute_pow(
        api._normalize_seed_phrase(SEED), difficulty_bits=keyvault_pow.POW_DIFFICULTY_BITS
    )
    _handle, digest = api.prepare_generate(SEED, PASSPHRASE, pow_bytes)
    generated = api.generate(SEED, PASSPHRASE, pow_bytes, digest, backend=backend, audit_sink=sink, home=home)
    if store_seed:
        ethereum.store_seed_phrase(generated.key_id, SEED, backend=backend, audit_sink=sink, home=home)
    envelope: str | None = None
    if add_ethereum_key:
        envelope = api.encrypt(
            generated.key_id, RANDOM_ETHEREUM_KEY, "ethereum.key.v1", backend=backend, audit_sink=sink, home=home
        )
    return _Source(home, backend, generated.key_id, envelope)


@pytest.fixture
def source(isolated_home: Path) -> _Source:
    return _initialize_source(isolated_home)


def _recover(blob: Path, home: Path, backend: FakeBackend, passwords: list[str]) -> int:
    rc: int = keyvault_cli.recover(
        blob_path=blob,
        home=home,
        backend=backend,
        prompt_io=RecordingPromptIO(passwords),
        audit_sink=_sink([]),
    )
    return rc


def _file_snapshot(root: Path) -> dict[Path, bytes]:
    """Return managed file contents so export's read-only source contract is testable."""
    return {path.relative_to(root): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def _assert_private_mrkv(output: Path) -> None:
    blob = output.read_bytes()
    assert blob.startswith(b"MRKV")
    assert backup.parse_header(blob).version == backup.VERSION
    assert os.stat(output, follow_symlinks=False).st_mode & 0o777 == 0o600


def _absent(path: Path) -> bool:
    return not (path.exists() or path.is_symlink())


def _patch_meta(monkeypatch: pytest.MonkeyPatch, meta: dict[str, Any]) -> None:
    """Make the export command observe a crafted ``meta.json`` layout."""
    monkeypatch.setattr(keyvault_export_cli._storage, "load_meta", lambda root: dict(meta))


def _staging_leftovers(output: Path) -> list[Path]:
    """Return the private staging hard links publication may have left behind."""
    return sorted(output.parent.glob(f".{output.name}.mordred-materialize-*"))


# Unsafe output paths: each returns (output, check-that-nothing-was-touched).
def _existing_file(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    output = tmp / "existing.mrkv"
    output.write_bytes(b"keep-me")
    return output, lambda: output.read_bytes() == b"keep-me"


def _existing_directory(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    output = tmp / "backup.mrkv"
    output.mkdir()
    return output, output.is_dir


def _existing_fifo(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    output = tmp / "fifo.mrkv"
    os.mkfifo(output)
    return output, lambda: stat.S_ISFIFO(os.lstat(output).st_mode)


def _missing_parent(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    output = tmp / "missing-parent" / "backup.mrkv"
    return output, lambda: not output.exists()


def _symlink_parent(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    real_parent = tmp / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp / "linked-parent"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    return linked_parent / "backup.mrkv", lambda: not (real_parent / "backup.mrkv").exists()


def _symlink_output(tmp: Path) -> tuple[Path, Callable[[], bool]]:
    target = tmp / "target"
    target.write_bytes(b"target-stays")
    output = tmp / "backup.mrkv"
    output.symlink_to(target)
    return output, lambda: output.is_symlink() and target.read_bytes() == b"target-stays"


class TestPortableExport:
    def test_initialized_keyvault_exports_parseable_mode_0600_blob(
        self,
        source: _Source,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        output = tmp_path / "keyvault-backup.mrkv"
        prompts = RecordingPromptIO([PASSPHRASE])
        source_before = _file_snapshot(source.home)
        native_keys_before = dict(source.backend._keys)

        monkeypatch.setattr(
            keyvault_export_cli,
            "export_keyvault_backup",
            partial(
                keyvault_export_cli.export_keyvault_backup,
                home=source.home,
                backend=source.backend,
                prompt_io=prompts,
                audit_sink=_sink(source.entries),
            ),
        )
        parser = argparse.ArgumentParser(prog="hermes-mordred")
        _setup_subparser(parser)
        args = parser.parse_args(["keyvault", "export", "--output", str(output)])
        assert args.func(args) == 0

        _assert_private_mrkv(output)
        assert prompts.calls == [PASSPHRASE_PROMPT]
        assert any(entry.get("reason") == "keyvault.backup_exported" for entry in source.entries)
        assert _file_snapshot(source.home) == source_before
        assert source.backend._keys == native_keys_before
        out = capsys.readouterr().out
        assert "snapshot" in out.lower()
        assert "keyvault eth new" in out

    @pytest.mark.parametrize(
        ("make_output", "expected"),
        [
            pytest.param(_existing_file, ("overwrite",), id="existing-file"),
            pytest.param(_existing_directory, ("directory",), id="existing-directory"),
            pytest.param(_existing_fifo, ("filesystem object", "refusing to overwrite"), id="special-file"),
            pytest.param(_missing_parent, ("does not exist",), id="missing-parent"),
            # The refusal is only actionable with the remedy attached.
            pytest.param(
                _symlink_parent, ("real directory", "resolved directory path", "/private/tmp"), id="symlink-parent"
            ),
            pytest.param(_symlink_output, ("symbolic link",), id="symlink-output"),
        ],
    )
    def test_unsafe_output_path_is_refused_before_prompt(
        self,
        source: _Source,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        make_output: Callable[[Path], tuple[Path, Callable[[], bool]]],
        expected: tuple[str, ...],
    ) -> None:
        output, untouched = make_output(tmp_path)
        prompts = RecordingPromptIO([])

        assert source.export(output, prompts) == 1

        assert prompts.calls == []
        assert untouched()
        err = capsys.readouterr().err.lower()
        for text in expected:
            assert text in err

    @pytest.mark.parametrize(
        ("store_seed", "passwords", "expected"),
        [
            pytest.param(True, ["a secret but incorrect passphrase"], "does not match", id="wrong-passphrase"),
            pytest.param(False, [PASSPHRASE, "not a valid seed phrase"], "valid 24-word bip39", id="invalid-seed"),
            pytest.param(True, [""], "must not be empty", id="empty-passphrase"),
        ],
    )
    def test_rejected_recovery_material_leaves_no_output_and_is_not_echoed(
        self,
        isolated_home: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        store_seed: bool,
        passwords: list[str],
        expected: str,
    ) -> None:
        source = _initialize_source(isolated_home, store_seed=store_seed)
        output = tmp_path / "rejected.mrkv"

        assert source.export(output, passwords) == 1

        captured = capsys.readouterr()
        rendered = captured.out + captured.err
        assert expected in rendered.lower()
        for secret in {*passwords, PASSPHRASE} - {""}:
            assert secret not in rendered
        assert _absent(output)

    def test_uninitialized_keyvault_is_actionable_and_does_not_prompt(
        self, isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        prompts = RecordingPromptIO([])
        output = tmp_path / "uninitialized.mrkv"

        assert _Source(isolated_home).export(output, prompts) == 1

        assert prompts.calls == []
        assert "keyvault init" in capsys.readouterr().err.lower()
        assert not output.exists()

    def test_missing_prompt_toolkit_keeps_its_install_hint(
        self, source: _Source, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        output = tmp_path / "no-prompt-toolkit.mrkv"

        assert source.export(output, _MissingPromptToolkitIO([])) != 0

        err = capsys.readouterr().err
        assert "pip install prompt_toolkit" in err
        assert configure._PROMPT_TOOLKIT_REQUIRED in err
        assert "failed safely" not in err
        assert not output.exists()

    def test_non_interactive_abort_is_not_redacted_and_dispatches_as_usage_error(
        self, source: _Source, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        output = tmp_path / "non-interactive.mrkv"

        with pytest.raises(NonInteractiveAbort):
            keyvault_export_cli.export_keyvault_backup(
                output_path=output,
                home=source.home,
                backend=source.backend,
                prompt_io=_RefusingPromptIO(),
                audit_sink=_sink([]),
            )
        assert not output.exists()

        def refuse(*, output_path: Path) -> int:
            raise NonInteractiveAbort("--non-interactive set but prompt required: 'Keyvault init passphrase'")

        monkeypatch.setattr(keyvault_export_cli, "export_keyvault_backup", refuse)
        namespace = argparse.Namespace(func=keyvault_export_cli.cli_export, output=str(output))
        assert dispatch(namespace) == 2


class TestExportRecovery:
    @pytest.mark.parametrize(
        ("store_seed", "export_prompts"),
        [
            pytest.param(True, [PASSPHRASE_PROMPT], id="stored-seed"),
            # Paper-only export masks the seed prompt and recomputes the PoW.
            pytest.param(False, [PASSPHRASE_PROMPT, PAPER_SEED_PROMPT], id="paper-only"),
        ],
    )
    def test_export_then_recover_restores_seed_and_random_ethereum_key(
        self,
        isolated_home: Path,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        store_seed: bool,
        export_prompts: list[tuple[str, str]],
    ) -> None:
        source = _initialize_source(isolated_home, store_seed=store_seed, add_ethereum_key=True)
        assert source.ethereum_envelope is not None
        output = tmp_path / "portable.mrkv"
        prompts = RecordingPromptIO([PASSPHRASE] if store_seed else [PASSPHRASE, SEED])
        assert source.export(output, prompts) == 0
        assert prompts.calls == export_prompts

        destination = tmp_path / "fresh-hermes-home"
        destination_backend = FakeBackend()
        assert _recover(output, destination, destination_backend, [SEED, PASSPHRASE]) == 0

        if store_seed:
            assert ethereum.list_seed_envelope_ids(source.key_id, home=destination)
        restored = api.decrypt(
            source.key_id,
            source.ethereum_envelope,
            "ethereum.key.v1",
            backend=destination_backend,
            audit_sink=_sink([]),
            home=destination,
        )
        assert restored == RANDOM_ETHEREUM_KEY
        assert "recovered" in capsys.readouterr().out.lower()

    @pytest.mark.parametrize(
        ("passwords", "tamper"),
        [
            pytest.param([SEED, "wrong passphrase"], False, id="wrong-passphrase"),
            pytest.param([OTHER_VALID_SEED, PASSPHRASE], False, id="wrong-valid-seed"),
            pytest.param([SEED, PASSPHRASE, ""], True, id="tampered-blob"),
        ],
    )
    def test_bad_recovery_is_fail_closed_without_partial_destination(
        self, isolated_home: Path, tmp_path: Path, passwords: list[str], tamper: bool
    ) -> None:
        source = _initialize_source(isolated_home, add_ethereum_key=True)
        output = tmp_path / "portable.mrkv"
        assert source.export(output, [PASSPHRASE]) == 0
        if tamper:
            tampered = bytearray(output.read_bytes())
            tampered[-1] ^= 1
            output.write_bytes(tampered)
            output.chmod(0o600)

        destination = tmp_path / "destination"
        destination_backend = FakeBackend()
        assert _recover(output, destination, destination_backend, passwords) == 1

        root = _storage.resolve_keyvault_dir(destination)
        if root.exists():
            assert _storage.load_meta(root)["keys"] == {}
        assert destination_backend._keys == {}


class TestExportParserAndSecrecy:
    def test_help_lists_export(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            main(["keyvault", "--help"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "export" in out
        assert "--output" not in out  # option is shown by `keyvault export --help`

        with pytest.raises(SystemExit) as export_exc:
            main(["keyvault", "export", "--help"])
        assert export_exc.value.code == 0
        export_help = capsys.readouterr().out
        assert "--output" in export_help
        assert "0600" in export_help

    def test_standalone_and_host_use_the_same_export_parser_surface(self, tmp_path: Path) -> None:
        standalone = argparse.ArgumentParser(prog="hermes-mordred")
        _setup_subparser(standalone, required=False)
        standalone_ns = standalone.parse_args(["keyvault", "export", "--output", str(tmp_path / "a.mrkv")])

        host = argparse.ArgumentParser(prog="hermes")
        host_sub = host.add_subparsers(dest="command", required=True)
        _setup_subparser(host_sub.add_parser("mordred"))
        host_ns = host.parse_args(["mordred", "keyvault", "export", "--output", str(tmp_path / "a.mrkv")])

        assert standalone_ns.keyvault_command == host_ns.keyvault_command == "export"
        assert standalone_ns.output == host_ns.output
        assert standalone_ns.func is host_ns.func

    def test_secrets_and_blob_never_reach_output_or_audit(
        self, isolated_home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        source = _initialize_source(isolated_home, add_ethereum_key=True)
        output = tmp_path / "redacted.mrkv"

        assert source.export(output, [PASSPHRASE]) == 0

        blob = output.read_bytes()
        captured = capsys.readouterr()
        rendered = captured.out + captured.err + repr(source.entries)
        assert source.entries
        assert PASSPHRASE not in rendered
        assert SEED not in rendered
        assert blob.hex() not in rendered
        assert repr(blob) not in rendered
        assert all("passphrase" not in repr(entry).lower() for entry in source.entries)
        assert all("seed" not in repr(entry).lower() for entry in source.entries)


def _fail_publish(exc: OSError) -> Callable[[pytest.MonkeyPatch, Path], None]:
    def install(monkeypatch: pytest.MonkeyPatch, output: Path) -> None:
        def publish(path: Path, data: bytes) -> bool:
            raise exc

        monkeypatch.setattr(keyvault_export_cli._plaintext_capture, "publish_plaintext_no_replace", publish)

    return install


def _lose_publication_race(monkeypatch: pytest.MonkeyPatch, output: Path) -> None:
    def publish(path: Path, data: bytes) -> bool:
        output.write_bytes(b"other-writer")
        return False

    monkeypatch.setattr(keyvault_export_cli._plaintext_capture, "publish_plaintext_no_replace", publish)


def _refuse_hard_link(monkeypatch: pytest.MonkeyPatch, output: Path) -> None:
    real_link = os.link

    def refuse_link(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst) != output:
            real_link(src, dst, **kwargs)
            return
        # Mirror CPython: two-path syscalls populate both filename attributes.
        raise OSError(errno.EPERM, "hard links are not supported on this filesystem", str(src), None, str(dst))

    monkeypatch.setattr(os, "link", refuse_link)


def _refuse_staging_creation(monkeypatch: pytest.MonkeyPatch, output: Path) -> None:
    # EPERM raised before ``os.link`` (immutable/TCC-protected dir) is not a hard-link limit.
    def refuse_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        raise OSError(errno.EPERM, "Operation not permitted", str(output.parent))

    monkeypatch.setattr(keyvault_export_cli._plaintext_capture.tempfile, "mkstemp", refuse_mkstemp)


class TestPublicationFailureModes:
    """Publication errnos must be reported for what they actually did to disk."""

    @pytest.mark.parametrize(
        ("install_fault", "expected", "forbidden", "left_behind"),
        [
            pytest.param(
                _fail_publish(OSError("simulated full disk")), ("written safely",), (), None, id="write-failure"
            ),
            pytest.param(
                _fail_publish(OSError(errno.ENOENT, "no such file or directory")),
                ("directory disappeared",),
                (),
                None,
                id="vanished-directory",
            ),
            pytest.param(
                _lose_publication_race, ("appeared during export",), (), b"other-writer", id="raced-output-wins"
            ),
            pytest.param(
                _refuse_hard_link,
                ("does not support", "hard links"),
                ("written safely",),
                None,
                id="hard-link-unsupported",
            ),
            pytest.param(
                _refuse_staging_creation,
                ("check directory permissions and free space",),
                ("hard links",),
                None,
                id="eperm-staging-creation",
            ),
        ],
    )
    def test_failed_publication_leaves_no_export_of_ours(
        self,
        source: _Source,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        install_fault: Callable[[pytest.MonkeyPatch, Path], None],
        expected: tuple[str, ...],
        forbidden: tuple[str, ...],
        left_behind: bytes | None,
    ) -> None:
        output = tmp_path / "unpublished.mrkv"
        install_fault(monkeypatch, output)

        assert source.export(output, [PASSPHRASE]) == 1

        if left_behind is None:
            assert _absent(output)
        else:
            assert output.read_bytes() == left_behind
        assert _staging_leftovers(output) == []
        err = capsys.readouterr().err.lower()
        for text in expected:
            assert text in err
        for text in forbidden:
            assert text not in err

    @pytest.mark.parametrize(
        ("failing_call", "staging_left"),
        [
            # publish_plaintext_no_replace syncs the parent AFTER os.link commits,
            # so this raises with a complete final file already on disk.
            pytest.param(None, True, id="directory-sync-fails"),
            # The directory sync succeeded; only the staging cleanup's sync
            # failed, after the staging name was already unlinked.
            pytest.param(2, False, id="staging-cleanup-sync-fails"),
        ],
    )
    def test_post_link_sync_failure_reports_the_complete_published_file(
        self,
        source: _Source,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        failing_call: int | None,
        staging_left: bool,
    ) -> None:
        output = tmp_path / "sync-fail.mrkv"
        real_sync = keyvault_export_cli._plaintext_capture._sync_directory
        calls = {"n": 0}

        def flaky_sync(directory: Path) -> None:
            calls["n"] += 1
            if failing_call is None or calls["n"] == failing_call:
                raise OSError(errno.EIO, "simulated directory-sync failure")
            real_sync(directory)

        monkeypatch.setattr(keyvault_export_cli._plaintext_capture, "_sync_directory", flaky_sync)

        assert source.export(output, [PASSPHRASE]) == 1

        if failing_call is not None:
            assert calls["n"] == failing_call
        _assert_private_mrkv(output)
        assert bool(_staging_leftovers(output)) is staging_left
        err = capsys.readouterr().err
        assert "durability or cleanup step after publication failed" in err
        assert "written safely" not in err
        assert str(output) in err
        assert "mordred-materialize" in err


class TestKeyvaultStateGuards:
    """Every `_single_key_id` refusal must be actionable and output-free."""

    def _refuse(self, home: Path, tmp_path: Path) -> tuple[int, Path, RecordingPromptIO]:
        output = tmp_path / "refused.mrkv"
        prompts = RecordingPromptIO([])
        return _Source(home).export(output, prompts), output, prompts

    @pytest.mark.parametrize(
        ("operation", "error", "guidance"),
        [
            pytest.param(
                "assert_keyvault_active",
                _storage.KeyvaultResetInProgressError("reset journal present"),
                "reset is incomplete",
                id="reset-in-progress",
            ),
            pytest.param(
                "load_meta",
                _storage.KeyvaultCorruptError("meta.json is not valid JSON"),
                "metadata is corrupt",
                id="corrupt-meta",
            ),
            pytest.param(
                "load_meta",
                PermissionError(errno.EACCES, "permission denied"),
                "owner-only permissions",
                id="unreadable-meta",
            ),
        ],
    )
    def test_state_error_is_actionable_before_prompt(
        self,
        isolated_home: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        operation: str,
        error: Exception,
        guidance: str,
    ) -> None:
        _initialize_source(isolated_home)

        def fail(root: Path) -> Any:
            raise error

        monkeypatch.setattr(keyvault_export_cli._storage, operation, fail)
        rc, output, prompts = self._refuse(isolated_home, tmp_path)

        assert (rc, prompts.calls, output.exists()) == (1, [], False)
        assert guidance in capsys.readouterr().err

    @pytest.mark.parametrize(
        ("meta_factory", "guidance", "forbidden"),
        [
            pytest.param(
                lambda key_id: {
                    "version": 1,
                    "keys": {},
                    _native_key_id.PENDING_NATIVE_KEY_FIELD: {"key_id": key_id, "native_key_id": "x"},
                },
                ("provisioning is incomplete",),
                (),
                id="pending-native-key",
            ),
            pytest.param(
                lambda _key_id: {"version": 1, "keys": {}},
                ("keyvault init",),
                ("reset",),
                id="zero-keys",
            ),
            pytest.param(
                lambda _key_id: {
                    "version": 1,
                    "keys": {"aa" * 8: {"key_id": "one"}, "bb" * 8: {"key_id": "two"}},
                },
                ("exactly one initialized Keyvault key", "this Keyvault has 2", "export_backup("),
                ("reset",),
                id="multiple-keys",
            ),
            pytest.param(
                lambda _key_id: {"version": 1, "keys": {"aa" * 8: "not-a-mapping"}},
                ("invalid key row",),
                (),
                id="invalid-row-value",
            ),
            pytest.param(
                lambda _key_id: {"version": 1, "keys": {7: {"key_id": "one"}}},
                ("invalid key row",),
                (),
                id="invalid-row-key",
            ),
            pytest.param(
                lambda _key_id: {"version": 1, "keys": {"aa" * 8: {"key_id": ""}}},
                ("invalid key id",),
                (),
                id="invalid-key-id",
            ),
            pytest.param(
                lambda key_id: {"version": 1, "keys": {"00" * 16: {"key_id": key_id}}},
                ("does not match its key id",),
                (),
                id="key-hash-mismatch",
            ),
        ],
    )
    def test_metadata_rejected_before_prompt(
        self,
        isolated_home: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        meta_factory: Callable[[str], dict[str, Any]],
        guidance: tuple[str, ...],
        forbidden: tuple[str, ...],
    ) -> None:
        _patch_meta(monkeypatch, meta_factory(_initialize_source(isolated_home).key_id))

        rc, output, prompts = self._refuse(isolated_home, tmp_path)

        assert (rc, prompts.calls, output.exists()) == (1, [], False)
        err = capsys.readouterr().err
        for text in guidance:
            assert text in err
        for text in forbidden:
            assert text not in err.lower()


class TestBackupBlobErrorMap:
    """`api.export_backup` failures keep their specific guidance and never echo secrets."""

    @pytest.mark.parametrize(
        ("error", "guidance", "redacted"),
        [
            pytest.param(InvalidTag(), "failed authentication", (), id="invalid-tag"),
            pytest.param(
                backup.BackupCorrupt("truncated envelope"),
                "verify-digest",
                ("truncated envelope",),
                id="backup-corrupt",
            ),
            pytest.param(
                WrapError("enclave declined"),
                "authorize the device key",
                ("enclave declined",),
                id="wrap-error",
            ),
            pytest.param(
                ValueError(PASSPHRASE),
                "could not verify the Keyvault recovery material",
                (PASSPHRASE,),
                id="value-error",
            ),
            pytest.param(
                RuntimeError(f"{PASSPHRASE} {SEED} MRKV-secret-body-marker"),
                "failed safely",
                (PASSPHRASE, SEED, "MRKV-secret-body-marker"),
                id="unexpected-secret-bearing-exception",
            ),
        ],
    )
    def test_backup_error_is_actionable_and_redacted(
        self,
        isolated_home: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        error: Exception,
        guidance: str,
        redacted: tuple[str, ...],
    ) -> None:
        source = _initialize_source(isolated_home)
        output = tmp_path / "backup-error.mrkv"

        def explode(*args: object, **kwargs: object) -> bytes:
            raise error

        monkeypatch.setattr(api, "export_backup", explode)

        assert source.export(output, [PASSPHRASE]) == 1
        assert _absent(output)
        captured = capsys.readouterr()
        assert guidance in captured.err
        for secret in redacted:
            assert secret not in captured.out + captured.err


class TestPublishedOutputProbe:
    """The post-failure probe must recognise only this export's own complete file."""

    def test_exact_private_file_matches_and_different_bytes_do_not(self, tmp_path: Path) -> None:
        path = tmp_path / "probe.mrkv"
        path.write_bytes(b"MRKV-body")
        path.chmod(0o600)

        assert keyvault_export_cli._is_complete_published_output(path, b"MRKV-body")
        assert not keyvault_export_cli._is_complete_published_output(path, b"MRKV-bodX")
        assert not keyvault_export_cli._is_complete_published_output(path, b"MRKV-body-longer")
        assert not keyvault_export_cli._is_complete_published_output(path, b"MRKV-bod")

    def test_absent_loose_moded_and_unreadable_objects_are_not_ours(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert not keyvault_export_cli._is_complete_published_output(tmp_path / "absent.mrkv", b"x")

        loose = tmp_path / "loose.mrkv"
        loose.write_bytes(b"x")
        loose.chmod(0o644)
        assert not keyvault_export_cli._is_complete_published_output(loose, b"x")

        # A symlink to a byte-identical private file is still not our output:
        # the probe opens O_NOFOLLOW so the link itself is what gets rejected.
        target = tmp_path / "target.mrkv"
        target.write_bytes(b"x")
        target.chmod(0o600)
        link = tmp_path / "link.mrkv"
        link.symlink_to(target)
        assert keyvault_export_cli._is_complete_published_output(target, b"x")
        assert not keyvault_export_cli._is_complete_published_output(link, b"x")

        # A FIFO raced into the output pathname must be rejected, not waited on:
        # the probe opens O_NONBLOCK so this returns instead of hanging forever.
        # The alarm turns a regression of that flag into a failure, not a hang.
        fifo = tmp_path / "fifo.mrkv"
        os.mkfifo(fifo, 0o600)

        def _wedged(signum: int, frame: object) -> None:
            raise TimeoutError("probe blocked on a FIFO: O_NONBLOCK regressed")

        previous = signal.signal(signal.SIGALRM, _wedged)
        signal.setitimer(signal.ITIMER_REAL, 5.0)
        try:
            assert not keyvault_export_cli._is_complete_published_output(fifo, b"x")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0.0)
            signal.signal(signal.SIGALRM, previous)

        private = tmp_path / "private.mrkv"
        private.write_bytes(b"x")
        private.chmod(0o600)

        def unreadable(fd: int, size: int) -> bytes:
            raise OSError(errno.EIO, "simulated read failure")

        with monkeypatch.context() as scoped:
            scoped.setattr(os, "read", unreadable)
            assert not keyvault_export_cli._is_complete_published_output(private, b"x")

        # A byte-identical private file owned by someone else is not ours either;
        # the euid seam is what makes the ownership check testable without root.
        with monkeypatch.context() as scoped:
            scoped.setattr(keyvault_export_cli, "_geteuid", lambda: os.geteuid() + 1)
            assert not keyvault_export_cli._is_complete_published_output(private, b"x")
        assert keyvault_export_cli._is_complete_published_output(private, b"x")
