"""Vault CLI initialization, file-enrollment, and plaintext-migration tests."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pytest

from mordred_hermes.keyvault import vault
from mordred_hermes.wizard import _vault_lifecycle, _vault_open, vault_cli

from ._keyvault_fakes import FakeAnchorStore, FakeBackend, FixedPassphrasePromptIO
from ._wizard_vault_cli_helpers import (
    _PASSPHRASE,
    _build_vault,
    _FailOnNthEnrollStore,
    _init_vault,
    _PromptIO,
    _snapshot,
)


@pytest.fixture
def fresh(tmp_path: Path) -> tuple[Path, FakeBackend, FakeAnchorStore]:
    """An initialised, empty vault plus the device fakes that open it."""
    root, backend, store = tmp_path / "v", FakeBackend(), FakeAnchorStore()
    _init_vault(root, backend, store)
    return root, backend, store


def _files(root: Path) -> dict[str, bytes]:
    with vault.recover_vault(root, _PASSPHRASE) as opened:
        return {name: opened.read_file(name) for name in opened.list_files()}


def _generation(root: Path) -> int:
    with vault.recover_vault(root, _PASSPHRASE) as opened:
        return opened.generation


@pytest.mark.parametrize("command", [vault_cli.init, vault_cli.ensure_initialised])
@pytest.mark.parametrize("injected_backend", [False, True])
def test_linux_production_store_refuses_before_resolution_or_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], command, injected_backend: bool
) -> None:
    monkeypatch.setattr(sys, "platform", "linux")

    def forbidden(*args, **kwargs):
        pytest.fail("production resolution or prompting before unsupported-store refusal")

    for name in ("resolve_backend", "resolve_store", "resolve_prompt_io"):
        monkeypatch.setattr(_vault_lifecycle, name, forbidden)
    root = tmp_path / "vault"
    assert command(root=root, backend=FakeBackend() if injected_backend else None) == 1
    assert "Keychain" in capsys.readouterr().err
    assert not root.exists()


@pytest.mark.parametrize("command", ["add", "migrate"])
def test_linux_file_enrollment_refuses_before_production_resolution_and_preserves_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    root = tmp_path / "vault"
    _build_vault(root, files={".env": b"RETAINED=1\n"})
    source = tmp_path / "config.yaml"
    source.write_bytes(b"SECRET=2\n")
    before = _snapshot(tmp_path)
    monkeypatch.setattr(sys, "platform", "linux")

    def forbidden(*args, **kwargs):
        pytest.fail("production resolution/open before unsupported-store refusal")

    monkeypatch.setattr(_vault_open, "resolve_backend", forbidden)
    monkeypatch.setattr(_vault_open, "resolve_store", forbidden)
    monkeypatch.setattr(vault, "open_vault", forbidden)
    if command == "add":
        rc = vault_cli.add(root=root, name="config.yaml", source=source)
    else:
        rc = vault_cli.migrate(root=root, sources=[source])
    assert rc == 1
    assert "Keychain" in capsys.readouterr().err
    assert _snapshot(tmp_path) == before
    assert _files(root) == {".env": b"RETAINED=1\n"}


def test_macos_production_defaults_create_recoverable_vault(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    backend, store = FakeBackend(), FakeAnchorStore()
    monkeypatch.setattr(_vault_lifecycle, "resolve_backend", lambda value: backend)
    monkeypatch.setattr(_vault_lifecycle, "resolve_store", lambda value: store)
    assert vault_cli.init(root=tmp_path, prompt_io=_PromptIO(passwords=[_PASSPHRASE, _PASSPHRASE])) == 0
    vault.recover_vault(tmp_path, _PASSPHRASE).close()


class TestInit:
    def test_creates_a_recoverable_vault(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        _init_vault(tmp_path, FakeBackend(), FakeAnchorStore())
        out = capsys.readouterr().out.lower()
        for phrase in ("vault", "recovery", "two ways", "this device", "day to day", "lost"):
            assert phrase in out
        assert _files(tmp_path) == {}
        assert _generation(tmp_path) == 0

    @pytest.mark.parametrize(
        ("passwords", "message"), [(["alpha", "beta"], "match"), (["", ""], "empty")], ids=["mismatch", "empty"]
    )
    @pytest.mark.parametrize("command", [vault_cli.init, vault_cli.ensure_initialised])
    def test_bad_passphrase_writes_nothing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], command, passwords: list[str], message: str
    ) -> None:
        root = tmp_path / "v"
        rc = command(
            root=root, prompt_io=_PromptIO(passwords=passwords), backend=FakeBackend(), store=FakeAnchorStore()
        )
        assert rc == 1
        assert message in capsys.readouterr().err.lower()
        with pytest.raises(vault.VaultError):
            vault.recover_vault(root, passwords[0])

    def test_reinit_existing_vault_returns_1(self, fresh, capsys: pytest.CaptureFixture[str]) -> None:
        root, backend, store = fresh
        before = _snapshot(root)
        # Same root + same device store: the second init must refuse, not clobber.
        prompt_io = _PromptIO(passwords=[_PASSPHRASE, _PASSPHRASE])
        assert vault_cli.init(root=root, prompt_io=prompt_io, backend=backend, store=store) == 1
        assert "already" in capsys.readouterr().err.lower()
        assert _snapshot(root) == before


def test_ensure_initialised_prompts_only_once_across_repeated_calls(tmp_path: Path) -> None:
    """`encryption enable all` fans out over targets — the vault is created (and
    the passphrase asked) on the first call only; later calls are silent no-ops."""
    root = tmp_path / "v"
    backend, store = FakeBackend(), FakeAnchorStore()
    prompt = FixedPassphrasePromptIO(_PASSPHRASE)
    assert vault_cli.ensure_initialised(root=root, prompt_io=prompt, backend=backend, store=store) == 0
    assert _files(root) == {}
    before = _snapshot(root)
    assert vault_cli.ensure_initialised(root=root, prompt_io=prompt, backend=backend, store=store) == 0
    assert _snapshot(root) == before
    assert prompt.password_calls == 2  # the first call's confirm-twice only


class TestAdd:
    def test_enrolls_file_readable_via_cat_and_cold_path(
        self, fresh, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes], tmp_path: Path
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        root, backend, store = fresh
        src = tmp_path / "secret.env"
        src.write_bytes(b"ANTHROPIC_API_KEY=sk-secret\n")
        assert vault_cli.add(root=root, name=".env", source=src, backend=backend, store=store) == 0
        assert src.read_bytes() == b"ANTHROPIC_API_KEY=sk-secret\n"
        capsysbinary.readouterr()
        assert vault_cli.cat(root=root, name=".env", prompt_io=_PromptIO(password=_PASSPHRASE)) == 0
        assert capsysbinary.readouterr().out == b"ANTHROPIC_API_KEY=sk-secret\n"
        assert _files(root) == {".env": b"ANTHROPIC_API_KEY=sk-secret\n"}

    def test_missing_source_returns_1(self, fresh, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        root, backend, store = fresh
        assert vault_cli.add(root=root, name=".env", source=tmp_path / "nope", backend=backend, store=store) == 1
        assert "nope" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["add", "migrate"])
def test_overwrite_supersedes(fresh, tmp_path: Path, command: str) -> None:
    """M-4: enrolling an existing name supersedes it (new generation)."""
    root, backend, store = fresh
    src = tmp_path / ".env"
    for content in (b"old", b"new"):
        src.write_bytes(content)
        if command == "add":
            rc = vault_cli.add(root=root, name=".env", source=src, backend=backend, store=store)
        else:
            rc = vault_cli.migrate(root=root, sources=[src], backend=backend, store=store)
        assert rc == 0
    assert _files(root) == {".env": b"new"}
    assert _generation(root) == 2  # init=gen0, then one per enroll


class TestMigrate:
    """``vault migrate`` — batch-import plaintext files (design §8.2).

    One hot-path open, each source enrolled under its basename,
    **read-all-then-enroll-all** so a bad path or duplicate basename aborts
    before anything is committed (no half-migrated vault).
    """

    def test_enrolls_each_source_under_basename(self, fresh, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        root, backend, store = fresh
        plain = tmp_path / "plain"
        plain.mkdir()
        (plain / ".env").write_bytes(b"ANTHROPIC_API_KEY=sk-secret\n")
        (plain / "config.yaml").write_bytes(b"a: 1\n")
        sources = [plain / ".env", plain / "config.yaml"]
        assert vault_cli.migrate(root=root, sources=sources, backend=backend, store=store) == 0
        expected = {".env": b"ANTHROPIC_API_KEY=sk-secret\n", "config.yaml": b"a: 1\n"}
        assert {p.name: p.read_bytes() for p in sources} == expected  # plaintext sources left intact
        assert _files(root) == expected
        assert _generation(root) == 2

    @pytest.mark.parametrize("case", ["missing", "directory", "duplicate-basename"])
    def test_unusable_source_aborts_before_any_enroll(
        self, fresh, tmp_path: Path, capsys: pytest.CaptureFixture[str], case: str
    ) -> None:
        root, backend, store = fresh
        good = tmp_path / "a" / ".env"
        good.parent.mkdir()
        good.write_bytes(b"one")
        if case == "missing":
            bad, named = tmp_path / "nope.yaml", "nope.yaml"
        elif case == "directory":
            bad, named = tmp_path / "adir", "adir"
            bad.mkdir()
        else:  # two sources mapping to one enrolled name are ambiguous
            bad, named = tmp_path / "b" / ".env", ".env"
            bad.parent.mkdir()
            bad.write_bytes(b"two")
        assert vault_cli.migrate(root=root, sources=[good, bad], backend=backend, store=store) == 1
        assert named in capsys.readouterr().err
        assert _files(root) == {}
        assert _generation(root) == 0

    def test_empty_sources_is_noop(self, fresh, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        root, _backend, _store = fresh
        assert vault_cli.migrate(root=root, sources=[]) == 0
        assert _generation(root) == 0  # short-circuits before opening

    def test_partial_failure_reports_failed_file_and_count(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A device error on the 2nd enroll fails closed, names the failed file and
        how many committed before it (the only enrolled-index attribution path)."""
        root, backend = tmp_path / "v", FakeBackend()
        store = _FailOnNthEnrollStore(fail_on=2)  # open() only reads; writes are the two enrolls
        _init_vault(root, backend, store)
        first, second = tmp_path / ".env", tmp_path / "config.yaml"
        first.write_bytes(b"first")
        second.write_bytes(b"second")
        store.arm()
        assert vault_cli.migrate(root=root, sources=[first, second], backend=backend, store=store) == 1
        err = capsys.readouterr().err
        assert "config.yaml" in err
        assert "1 of 2 already enrolled" in err
        assert _files(root)[".env"] == b"first"  # each enroll is its own crash-safe generation

    @pytest.mark.parametrize(
        ("present", "expected"),
        [((".env", "config.yaml"), [".env", "config.yaml"]), ((".env",), [".env"]), ((), None)],
        ids=["both", "env-only", "none"],
    )
    def test_cli_migrate_discovers_default_hermes_set(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        present: tuple[str, ...],
        expected: list[str] | None,
    ) -> None:
        """No explicit sources -> the existing ``.env`` + ``config.yaml`` under the
        Hermes home, in that order; nothing found -> rc 1 without migrating."""
        home = tmp_path / "home"
        home.mkdir()
        for name in present:
            (home / name).write_bytes(b"x")
        monkeypatch.setattr(vault_cli, "_hermes_home", lambda: home)
        seen: list[list[Path]] = []
        monkeypatch.setattr(vault_cli, "migrate", lambda *, root, sources: seen.append(sources) or 0)
        rc = vault_cli.cli_migrate(argparse.Namespace(root=str(tmp_path / "v"), source=[]))
        if expected is None:
            assert rc == 1
            assert seen == []
            assert capsys.readouterr().err.strip() != ""
        else:
            assert rc == 0
            assert seen == [[home / name for name in expected]]
