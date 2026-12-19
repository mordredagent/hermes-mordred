"""Vault CLI memory-key enrollment tests (``vault set-memory-key``).

Storing ``HERMES_MEMORY_KEY`` in the vault ``.env`` lets the device key protect
it at rest; the runtime shim injects it at startup for Mordred's memory hook.
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest

from mordred_hermes.keyvault import vault
from mordred_hermes.wizard import vault_cli, vault_memory_key

from ._keyvault_fakes import FakeAnchorStore, FakeBackend
from ._wizard_vault_cli_helpers import _PASSPHRASE, _init_vault, _legacy_env, _ReadOSErrorVault


@pytest.fixture(autouse=True)
def _isolate_ambient_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No ambient key: clear the env var and point the Hermes home at an empty dir."""
    monkeypatch.delenv("HERMES_MEMORY_KEY", raising=False)
    empty_home = tmp_path / "ambient_home"
    empty_home.mkdir()
    monkeypatch.setattr(vault_memory_key, "_hermes_home", lambda: empty_home)


@pytest.fixture
def fresh(tmp_path: Path) -> tuple[Path, FakeBackend, FakeAnchorStore]:
    root, backend, store = tmp_path / "mordred" / "vault", FakeBackend(), FakeAnchorStore()
    _init_vault(root, backend, store)
    return root, backend, store


def _valid_key(fill: int) -> str:
    return base64.urlsafe_b64encode(bytes([fill]) * 32).decode("ascii")


def _env_bytes(root: Path) -> bytes:
    with vault.recover_vault(root, _PASSPHRASE) as opened:
        return opened.read_file(".env")


def _generation(root: Path) -> int:
    with vault.recover_vault(root, _PASSPHRASE) as opened:
        return opened.generation


def _key_value(root: Path) -> str:
    for line in _env_bytes(root).decode("utf-8").splitlines():
        if line.startswith("HERMES_MEMORY_KEY="):
            return line.split("=", 1)[1]
    raise AssertionError("HERMES_MEMORY_KEY not enrolled")


def _add_env(root: Path, backend: FakeBackend, store: FakeAnchorStore, tmp_path: Path, content: bytes) -> None:
    src = tmp_path / "s"
    src.write_bytes(content)
    assert vault_cli.add(root=root, name=".env", source=src, backend=backend, store=store) == 0


def test_first_store_preserves_env_lines_and_never_prints_key(
    fresh, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, backend, store = fresh
    _add_env(root, backend, store, tmp_path, b"ANTHROPIC_API_KEY=sk-secret\nFOO=bar\n")
    assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
    value = _key_value(root)
    text = _env_bytes(root).decode("utf-8")
    assert "ANTHROPIC_API_KEY=sk-secret" in text
    assert "FOO=bar" in text
    assert len(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))) == 32
    captured = capsys.readouterr()
    assert "encryption enable memory" in captured.out.lower()
    assert "warning" not in captured.err.lower()
    assert value not in captured.out + captured.err


def test_second_store_without_rotate_is_a_noop(fresh) -> None:
    root, backend, store = fresh
    assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
    value, generation = _key_value(root), _generation(root)
    assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
    assert _key_value(root) == value
    assert _generation(root) == generation  # no needless re-enroll


@pytest.mark.parametrize("usable_key", ["in-vault", "ambient-env"])
def test_rotate_mints_fresh_key_and_warns_about_orphaned_memories(
    fresh, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], usable_key: str
) -> None:
    """Review P1: rotating away a usable key orphans memories encrypted under it."""
    root, backend, store = fresh
    if usable_key == "in-vault":
        assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
        previous = _key_value(root)
    else:
        previous = _valid_key(0x77)
        monkeypatch.setenv("HERMES_MEMORY_KEY", previous)
    capsys.readouterr()
    assert vault_memory_key.set_memory_key(root=root, rotate=True, backend=backend, store=store) == 0
    assert _key_value(root) != previous
    assert _env_bytes(root).count(b"HERMES_MEMORY_KEY=") == 1  # replaced in place, not duplicated
    err = capsys.readouterr().err.lower()
    assert "warning" in err
    assert "memor" in err


def test_ensure_memory_key_returns_the_value_without_printing_it(fresh, capsys: pytest.CaptureFixture[str]) -> None:
    """``enable memory`` needs the key *value* through the same single vault open
    (one Touch ID), never on stdout — on first store and on a no-op alike."""
    root, backend, store = fresh
    rc, value = vault_memory_key.ensure_memory_key(root=root, rotate=False, backend=backend, store=store)
    assert rc == 0
    assert value is not None
    assert value == _key_value(root)
    captured = capsys.readouterr()
    assert value not in captured.out + captured.err
    assert vault_memory_key.ensure_memory_key(root=root, rotate=False, backend=backend, store=store) == (0, value)


def test_ensure_memory_key_reports_failure_without_a_value(tmp_path: Path) -> None:
    rc, value = vault_memory_key.ensure_memory_key(
        root=tmp_path / "mordred" / "vault", rotate=False, backend=FakeBackend(), store=FakeAnchorStore()
    )
    assert (rc, value) == (1, None)


@pytest.mark.parametrize(
    ("env", "rotate", "message"),
    [
        # A non-UTF-8 .env cannot be merged as text.
        (b"\xff\xfe not utf-8", False, ""),
        # Invalid legacy sources require explicit recovery, not a guessed replacement.
        (b"HERMES_MEMORY_KEY=aaa\nHERMES_MEMORY_KEY=bbb\nFOO=bar\n", True, ""),
        (b"HERMES_MEMORY_KEY=\nFOO=bar\n", False, ""),
        (b"HERMES_MEMORY_KEY=abc\n", False, ""),
        # Re-review P2: a bare entry (dotenv -> None) would shadow a written key.
        (b"HERMES_MEMORY_KEY=bad\nHERMES_MEMORY_KEY\nFOO=bar\n", False, ""),
        (b"HERMES_MEMORY_KEY=bad\nHERMES_MEMORY_KEY # disabled\nFOO=bar\n", False, ""),
        # Re-review P1/P2: dotenv last-wins makes the invalid key effective, yet the
        # earlier valid one may have encrypted memories — refuse, point at --rotate.
        (f"HERMES_MEMORY_KEY={_valid_key(0x22)}\nHERMES_MEMORY_KEY=oops\nFOO=bar\n".encode(), False, "rotate"),
        (f"HERMES_MEMORY_KEY={_valid_key(0x44)} # my key\nHERMES_MEMORY_KEY=bad\n".encode(), False, "rotate"),
    ],
    ids=[
        "non-utf8",
        "duplicate-invalid-on-rotate",
        "empty-value",
        "short-value",
        "bare-line",
        "bare-line-with-comment",
        "valid-shadowed-by-invalid",
        "commented-valid-shadowed-by-invalid",
    ],
)
def test_ambiguous_legacy_env_is_refused_untouched(
    fresh, tmp_path: Path, capsys: pytest.CaptureFixture[str], env: bytes, rotate: bool, message: str
) -> None:
    root, backend, store = fresh
    _legacy_env(root, backend, store, env)
    generation = _generation(root)
    assert vault_memory_key.set_memory_key(root=root, rotate=rotate, backend=backend, store=store) == 1
    err = capsys.readouterr().err.lower()
    assert err.strip() != ""
    assert message in err
    assert _env_bytes(root) == env
    assert _generation(root) == generation


def test_read_oserror_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Review P2: a read I/O error (KeyvaultPermissionError) fails closed, not a traceback."""
    monkeypatch.setattr(vault, "open_vault", lambda *args, **kwargs: _ReadOSErrorVault())
    rc = vault_memory_key.set_memory_key(
        root=tmp_path / "mordred" / "vault", backend=FakeBackend(), store=FakeAnchorStore()
    )
    assert rc == 1
    assert capsys.readouterr().err.strip() != ""


def test_quoted_valid_key_is_recognized(fresh, tmp_path: Path) -> None:
    """Re-review P2: a dotenv-quoted valid key (``"base64:..."``) is already set, not replaced."""
    root, backend, store = fresh
    _add_env(root, backend, store, tmp_path, f'HERMES_MEMORY_KEY="base64:{_valid_key(0x33)}"\n'.encode())
    generation = _generation(root)
    assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
    assert _generation(root) == generation


@pytest.mark.parametrize("source", ["env-var", "plaintext-home-env"])
def test_adopts_existing_ambient_key(fresh, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str) -> None:
    """Re-review P1: a valid existing key is ADOPTED — a fresh one would override it
    at startup and orphan memories already encrypted under it."""
    root, backend, store = fresh
    existing = _valid_key(0x55)
    if source == "env-var":
        monkeypatch.setenv("HERMES_MEMORY_KEY", existing)
    else:
        home = tmp_path / "real_home"
        home.mkdir()
        (home / ".env").write_text(f"HERMES_MEMORY_KEY={existing}\n", encoding="utf-8")
        monkeypatch.setattr(vault_memory_key, "_hermes_home", lambda: home)
    assert vault_memory_key.set_memory_key(root=root, backend=backend, store=store) == 0
    assert _key_value(root) == existing
