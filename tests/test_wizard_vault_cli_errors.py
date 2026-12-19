"""Vault CLI fail-closed behavior, error rendering, and argparse adapter tests."""

from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from mordred_hermes.keyvault import vault
from mordred_hermes.keyvault._exceptions import WrapError
from mordred_hermes.wizard import vault_cli, vault_memory_key
from mordred_hermes.wizard._prompt_io import _RefusingPromptIO

from ._keyvault_fakes import FakeAnchorStore, FakeBackend
from ._wizard_vault_cli_helpers import (
    _PASSPHRASE,
    _build_vault,
    _GenerateRaisesBackend,
    _init_vault,
    _PromptIO,
    _ReadRaisesStore,
    _snapshot,
)


@pytest.fixture
def _no_ambient_memory_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep ``set_memory_key`` away from the real Hermes home and environment."""
    monkeypatch.delenv("HERMES_MEMORY_KEY", raising=False)
    monkeypatch.setattr(vault_memory_key, "_hermes_home", lambda: tmp_path)


def _fakes() -> dict[str, object]:
    return {"backend": FakeBackend(), "store": FakeAnchorStore()}


# Each command run against a directory holding no vault: (call(root, source), remediation hint).
_NO_VAULT_COMMANDS = {
    # A refusing prompt proves `status` fails closed without ever prompting.
    "status": (lambda root, src: vault_cli.status(root=root, prompt_io=_RefusingPromptIO()), "init"),
    "cat": (
        lambda root, src: vault_cli.cat(root=root, name=".env", prompt_io=_PromptIO(password=_PASSPHRASE)),
        "recover",
    ),
    "add": (lambda root, src: vault_cli.add(root=root, name=".env", source=src, **_fakes()), "init"),
    "migrate": (lambda root, src: vault_cli.migrate(root=root, sources=[src], **_fakes()), "init"),
    "set-memory-key": (lambda root, src: vault_memory_key.set_memory_key(root=root, **_fakes()), "init"),
    "change-passphrase": (
        lambda root, src: vault_cli.change_passphrase(root=root, prompt_io=_PromptIO(password="new"), **_fakes()),
        "nothing to rotate",
    ),
    "recover": (
        lambda root, src: vault_cli.recover(root=root, prompt_io=_PromptIO(password=_PASSPHRASE), **_fakes()),
        "recover",
    ),
}


@pytest.mark.usefixtures("_no_ambient_memory_key")
@pytest.mark.parametrize("command", list(_NO_VAULT_COMMANDS))
def test_command_without_vault_returns_1(tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    call, hint = _NO_VAULT_COMMANDS[command]
    root = tmp_path / "v"
    root.mkdir()
    src = tmp_path / ".env"
    src.write_bytes(b"K=v\n")
    assert call(root, src) == 1
    err = capsys.readouterr().err.lower()
    assert "vault at" in err
    assert hint in err
    assert _snapshot(root) == {}


@pytest.mark.usefixtures("_no_ambient_memory_key")
@pytest.mark.parametrize("command", ["add", "migrate", "set-memory-key"])
def test_keychain_error_opening_returns_1(tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str) -> None:
    root = tmp_path / "v"
    backend = FakeBackend()
    _init_vault(root, backend, FakeAnchorStore())
    src = tmp_path / ".env"
    src.write_bytes(b"K=v\n")
    before = _snapshot(root)
    store = _ReadRaisesStore()
    if command == "add":
        rc = vault_cli.add(root=root, name=".env", source=src, backend=backend, store=store)
    elif command == "migrate":
        rc = vault_cli.migrate(root=root, sources=[src], backend=backend, store=store)
    else:
        rc = vault_memory_key.set_memory_key(root=root, backend=backend, store=store)
    assert rc == 1
    assert capsys.readouterr().err.strip() != ""
    assert _snapshot(root) == before


class TestFailClosed:
    """Review H-1: every failure path returns rc 1, never an uncaught traceback."""

    @pytest.mark.parametrize("command", [vault_cli.init, vault_cli.ensure_initialised])
    @pytest.mark.parametrize("error", [None, WrapError("anchor helper failed"), OSError("anchor I/O failed")])
    def test_anchor_read_failure_preserves_vault_before_prompts_or_writes(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], command, error: Exception | None
    ) -> None:
        root = tmp_path / "vault"
        _build_vault(root, files={".env": b"SECRET=retained\n"})
        before = _snapshot(root)
        backend, store = FakeBackend(), _ReadRaisesStore(error)
        rc = command(root=root, prompt_io=_RefusingPromptIO(), backend=backend, store=store)
        assert rc == 1
        assert "Cannot determine vault state" in capsys.readouterr().err
        assert backend.calls == []
        assert [operation for operation, _ in store.calls] == ["read"]
        assert _snapshot(root) == before
        with vault.recover_vault(root, _PASSPHRASE) as opened:
            assert opened.read_file(".env") == b"SECRET=retained\n"

    def test_init_wraperror_generating_key(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        prompt_io = _PromptIO(passwords=[_PASSPHRASE, _PASSPHRASE])
        rc = vault_cli.init(
            root=tmp_path, prompt_io=prompt_io, backend=_GenerateRaisesBackend(), store=FakeAnchorStore()
        )
        assert rc == 1
        assert capsys.readouterr().err.strip() != ""

    def test_corrupt_recovery_sidecar_fails_cat_but_not_status(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """``cat`` opens the cold path, so a corrupt sidecar fails closed; ``status``
        reads only the manifest and never touches the sidecar."""
        _build_vault(tmp_path, files={".env": b"v"})
        rec = tmp_path / "recovery.mrkv"
        rec.write_bytes(b"XXXX" + rec.read_bytes()[4:])  # corrupt the MRKV magic -> BackupCorrupt
        assert vault_cli.cat(root=tmp_path, name=".env", prompt_io=_PromptIO(password=_PASSPHRASE)) == 1
        assert capsys.readouterr().err.strip() != ""
        assert vault_cli.status(root=tmp_path, prompt_io=_RefusingPromptIO()) == 0


@pytest.mark.parametrize("force_color", [True, False], ids=["forced", "off-tty"])
def test_open_error_colour(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], force_color: bool
) -> None:
    """Vault errors route through ``_term.emit_error``: red ``error:`` on a tty, plain off it (PR #159)."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    if force_color:
        monkeypatch.setenv("FORCE_COLOR", "1")
    else:
        monkeypatch.delenv("FORCE_COLOR", raising=False)
    src = tmp_path / ".env"
    src.write_bytes(b"K=v\n")
    rc = vault_cli.migrate(root=tmp_path / "v", sources=[src], backend=FakeBackend(), store=FakeAnchorStore())
    assert rc == 1
    err = capsys.readouterr().err
    assert "init" in err.lower()
    if force_color:
        assert "\033[31m" in err
    else:
        assert err.startswith("error: no vault at")
        assert "\033" not in err


# adapter -> (module, delegated function, case(tmp_path) -> (extra argparse fields, expected delegated kwargs))
_ADAPTERS = {
    "cli_status": (vault_cli, "status", lambda t: ({}, {"root": t, "as_json": False})),
    "cli_cat": (vault_cli, "cat", lambda t: ({"name": ".env"}, {"root": t, "name": ".env"})),
    "cli_init": (vault_cli, "init", lambda t: ({}, {"root": t})),
    "cli_add": (
        vault_cli,
        "add",
        lambda t: ({"name": ".env", "source": str(t / "s")}, {"root": t, "name": ".env", "source": t / "s"}),
    ),
    "cli_recover": (vault_cli, "recover", lambda t: ({}, {"root": t})),
    "cli_change_passphrase": (vault_cli, "change_passphrase", lambda t: ({}, {"root": t})),
    "cli_migrate": (
        vault_cli,
        "migrate",
        lambda t: (
            {"source": [str(t / ".env"), str(t / "config.yaml")]},
            {"root": t, "sources": [t / ".env", t / "config.yaml"]},
        ),
    ),
    "cli_set_memory_key": (
        vault_memory_key,
        "set_memory_key",
        lambda t: ({"rotate": True}, {"root": t, "rotate": True}),
    ),
}


@pytest.mark.parametrize("adapter", list(_ADAPTERS))
def test_cli_adapter_resolves_root_and_delegates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, adapter: str) -> None:
    module, target, case = _ADAPTERS[adapter]
    fields, expected = case(tmp_path)
    seen: dict[str, object] = {}
    monkeypatch.setattr(module, target, lambda **kwargs: seen.update(kwargs) or 0)
    assert getattr(module, adapter)(argparse.Namespace(root=str(tmp_path), **fields)) == 0
    assert {key: seen[key] for key in expected} == expected


def test_subcommands_are_wired() -> None:
    from mordred_hermes.wizard import cli

    parser = argparse.ArgumentParser(prog="hermes-mordred")
    cli._setup_subparser(parser)
    for argv in (["vault", "change-passphrase"], ["encryption", "change-passphrase"]):
        assert parser.parse_args(argv).func.__name__ == "_handle_vault_change_passphrase"
    assert parser.parse_args(["vault", "status", "--json"]).json is True
