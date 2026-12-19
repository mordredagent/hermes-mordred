"""Tests for ``hermes-mordred keyvault {list,verify-digest,recover,init}``.

``list`` and ``verify-digest`` only read the on-disk layout (``meta.json`` +
``digests/<hash>.commit``); ``init`` and ``recover`` get a fake backend.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.keyvault import _bip39, _native_key_id, _storage, api
from hermes_mordred.keyvault import digest as kvdigest
from hermes_mordred.keyvault import pow as kvpow
from hermes_mordred.keyvault.network_fallback import BlackoutNotAsserted
from hermes_mordred.wizard import _keyvault_init, keyvault_cli
from tests._keyvault_fakes import FakeBackend

pytestmark = pytest.mark.usefixtures("fake_native_creation_receipts")


@pytest.fixture(autouse=True)
def _legacy_owned_deletion_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    from tests._keyvault_owned_deletion import install_fake_owned_deletion

    install_fake_owned_deletion(monkeypatch)


def _parse_keyvault(*args: str) -> argparse.Namespace:
    from hermes_mordred.wizard.cli import _setup_subparser

    parser = argparse.ArgumentParser(prog="hermes-mordred")
    _setup_subparser(parser)
    return parser.parse_args(["keyvault", *args])


def _key_id_hash(key_id: str) -> str:
    """On-disk key-id hash — ``SHA-256(key_id)[:16].hex()`` (api._hash_id)."""
    return hashlib.sha256(key_id.encode("utf-8")).digest()[:16].hex()


def _layout(home: Path) -> Path:
    root = _storage.resolve_keyvault_dir(home)
    _storage.ensure_layout(root)
    return root


def _build_keyvault(home: Path, keys: dict[str, bytes]) -> Path:
    """Materialize a keyvault under ``home`` with ``{key_id: verification digest}``.

    Each digest lands in ``digests/<hash>.commit`` exactly as confirm_generate
    writes it; the ``meta.json`` row carries the cleartext ``key_id``.
    """
    root = _layout(home)
    meta = _storage.load_meta(root)
    for key_id, digest in keys.items():
        h = _key_id_hash(key_id)
        meta["keys"][h] = {"key_id": key_id, "created_at": "2026-05-16T00:00:00Z"}
        _storage.atomic_write(root / "digests" / f"{h}.commit", digest)
    _storage.save_meta(root, meta)
    return root


def _set_meta(root: Path, **fields: Any) -> None:
    meta = _storage.load_meta(root)
    meta.update(fields)
    _storage.save_meta(root, meta)


def _has_keys(home: Path) -> bool:
    return bool(_storage.load_meta(_storage.resolve_keyvault_dir(home))["keys"])


def _track_safe_reads(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    read_paths: list[Path] = []
    real_safe_read = _storage.safe_read

    def tracking_safe_read(path: Path) -> bytes:
        read_paths.append(path.resolve(strict=False))
        return real_safe_read(path)

    monkeypatch.setattr(_storage, "safe_read", tracking_safe_read)
    return read_paths


class ScriptedPromptIO:
    """No-TTY :class:`~hermes_mordred.wizard.configure.PromptIO` that records prompts.

    ``text`` / ``password`` answer every call; ``texts`` / ``passwords`` are
    queues popped in order. ``calls`` records ``(kind, label)`` so tests can
    assert which channel a field used and that nothing was prompted at all.
    """

    def __init__(
        self, *, text: str = "", password: str = "", texts: list[str] | None = None, passwords: list[str] | None = None
    ) -> None:
        self._text = text
        self._password = password
        self._texts = list(texts) if texts is not None else None
        self._passwords = list(passwords) if passwords is not None else None
        self.calls: list[tuple[str, str]] = []

    def ask_choice(self, label: str, choices: Any, default: str) -> str:
        self.calls.append(("choice", label))
        return default

    def ask_text(self, label: str, default: str = "") -> str:
        self.calls.append(("text", label))
        return self._texts.pop(0) if self._texts is not None else self._text

    def ask_bool(self, label: str, default: bool) -> bool:
        self.calls.append(("bool", label))
        return default

    def ask_password(self, label: str, default: str = "") -> str:
        self.calls.append(("password", label))
        return self._passwords.pop(0) if self._passwords is not None else self._password


class FakeSurface:
    """No-op :class:`~hermes_mordred.keyvault.seed_display.SeedDisplaySurface`."""

    def banner(self, message: str) -> None:
        return None

    def show(self, seed: str) -> None:
        return None

    def clear(self) -> None:
        return None


def _sink(entry: dict[str, Any]) -> None:
    """A throwaway audit sink."""


# A valid 24-word BIP39 phrase + passphrase used across recover tests.
RECOVER_SEED = _bip39.entropy_to_mnemonic(bytes(range(32)))
RECOVER_PASS = "correct horse battery staple"
BAD_CHECKSUM_SEED = " ".join(["abandon"] * 24)  # 24 words but an invalid BIP39 checksum

INIT_SEED = _bip39.entropy_to_mnemonic(bytes(range(1, 33)))
INIT_PASS = "my secret passphrase"
SEED_PURPOSE_HASH = hashlib.sha256(b"bip39.seed.v1").digest()[:16].hex()


@pytest.fixture
def _fast_pow(monkeypatch: pytest.MonkeyPatch) -> None:
    """PoW is deterministic in the seed at any difficulty, so a lowered one round-trips."""
    monkeypatch.setattr(kvpow, "POW_DIFFICULTY_BITS", 4)


@pytest.fixture
def _offline_init(monkeypatch: pytest.MonkeyPatch, _fast_pow: None) -> None:
    """Pin the mnemonic and report the host offline so init tests exercise their own concern."""
    monkeypatch.setattr(_bip39, "generate_mnemonic", lambda: INIT_SEED)
    monkeypatch.setattr("hermes_mordred.keyvault.network_fallback.resolve_blackout_assert", lambda: lambda **_kw: None)


def _make_backup_blob(home: Path, backend: FakeBackend) -> bytes:
    """Build a real export blob on a 'device A' rooted at ``home``."""
    pow_bytes = kvpow.compute_pow(api._normalize_seed_phrase(RECOVER_SEED), difficulty_bits=kvpow.POW_DIFFICULTY_BITS)
    _handle, digest = api.prepare_generate(RECOVER_SEED, RECOVER_PASS, pow_bytes)
    result = api.generate(RECOVER_SEED, RECOVER_PASS, pow_bytes, digest, backend=backend, audit_sink=_sink, home=home)
    api.encrypt(result.key_id, b"the-secret", "vault", backend=backend, audit_sink=_sink, home=home)
    return api.export_backup(
        result.key_id,
        RECOVER_PASS,
        backend=backend,
        audit_sink=_sink,
        home=home,
        seed_phrase=RECOVER_SEED,
        pow_bytes=pow_bytes,
    )


def _expected_init_digest() -> bytes:
    norm_seed = api._normalize_seed_phrase(INIT_SEED)
    pow_bytes = kvpow.compute_pow(norm_seed, difficulty_bits=4)
    return kvdigest.compute_digest(norm_seed, api._normalize_passphrase(INIT_PASS), pow_bytes)


def _noop_display(handle: object, surface: object) -> None:
    return None


def _init_kwargs(home: Path, prompt_io: ScriptedPromptIO, **overrides: Any) -> dict[str, Any]:
    """``init_keyvault`` arguments; ``display_fn`` is injected so the 60s seed display never runs."""
    kwargs: dict[str, Any] = {
        "home": home,
        "backend": FakeBackend(),
        "prompt_io": prompt_io,
        "surface": FakeSurface(),
        "display_fn": _noop_display,
    }
    kwargs.update(overrides)
    return kwargs


def _valid_init_prompt() -> ScriptedPromptIO:
    return ScriptedPromptIO(texts=[_expected_init_digest().hex()], passwords=[INIT_PASS, INIT_PASS])


# ---------------------------------------------------------------------------
# Shared metadata failure handling (list / verify-digest / init)
# ---------------------------------------------------------------------------

_META_COMMANDS = {
    "list": lambda home: keyvault_cli.list_keys(home=home),
    "verify-digest": lambda home: keyvault_cli.verify_digest(home=home),
    "init": lambda home: keyvault_cli.init_keyvault(
        **_init_kwargs(home, ScriptedPromptIO(passwords=[INIT_PASS, INIT_PASS]))
    ),
}


def _bad_mode_meta(meta: Path) -> None:
    meta.write_text("{}", encoding="utf-8")
    meta.chmod(0o644)  # KeyvaultPermissionError: keyvault files must be 0o600


_UNUSABLE_META = {
    "invalid-json": (lambda meta: meta.write_text("{ not valid json", encoding="utf-8"), ("corrupt", "meta.json")),
    "non-utf8": (lambda meta: meta.write_bytes(b"\xffnot-utf8"), ("corrupt", "utf-8")),
    "bad-mode": (_bad_mode_meta, ("meta.json",)),
}
# `init` handles only undecodable metadata, not a bad-mode meta.json.
_UNUSABLE_META_CASES = [
    (command, damage)
    for command in _META_COMMANDS
    for damage in _UNUSABLE_META
    if not (command == "init" and damage == "bad-mode")
]


@pytest.mark.usefixtures("_offline_init")
@pytest.mark.parametrize(("command", "damage"), _UNUSABLE_META_CASES, ids=["-".join(c) for c in _UNUSABLE_META_CASES])
def test_unusable_meta_returns_1_with_friendly_message(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, damage: str
) -> None:
    corrupt, messages = _UNUSABLE_META[damage]
    corrupt(_layout(tmp_path) / "meta.json")
    assert _META_COMMANDS[command](tmp_path) == 1
    err = capsys.readouterr().err.lower()
    for message in messages:
        assert message in err


def test_corrupt_meta_hint_names_remediation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (_layout(tmp_path) / "meta.json").write_text("{ not valid json", encoding="utf-8")
    assert keyvault_cli.list_keys(home=tmp_path) == 1
    err = capsys.readouterr().err.lower()
    assert "recover" in err or "reset" in err


@pytest.mark.parametrize("row", [None, ["not", "an", "object"], {}, {"key_id": 7}])
@pytest.mark.parametrize("command", ["list", "verify-digest"])
def test_invalid_metadata_row_returns_1_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str, row: object
) -> None:
    root = _layout(tmp_path)
    _set_meta(root, keys={_key_id_hash("default"): row})
    assert _META_COMMANDS[command](tmp_path) == 1
    assert "invalid key row" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------------------
# keyvault list
# ---------------------------------------------------------------------------


class TestList:
    @pytest.mark.parametrize("as_json", [False, True], ids=["plain", "json"])
    @pytest.mark.parametrize("initialised", [True, False], ids=["empty", "absent"])
    def test_no_keys(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], initialised: bool, as_json: bool
    ) -> None:
        if initialised:
            _layout(tmp_path)
        assert keyvault_cli.list_keys(home=tmp_path, as_json=as_json) == 0
        out = capsys.readouterr().out
        if as_json:
            assert json.loads(out) == []
        else:
            assert "no keys" in out.lower()

    def test_lists_each_key_id_and_hash_without_digests(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _build_keyvault(tmp_path, {"default": b"\x11" * 32, "payments": b"\x22" * 32})
        monkeypatch.setattr(keyvault_cli, "_hermes_home", lambda: tmp_path)
        args = _parse_keyvault("list")
        assert args.func(args) == 0
        out = capsys.readouterr().out
        for expected in ("default", "payments", _key_id_hash("default"), "2026-05-16T00:00:00Z"):
            assert expected in out
        assert "11" * 32 not in out
        assert "22" * 32 not in out

    def test_json_carries_ids_and_timestamps(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _build_keyvault(tmp_path, {"default": b"\x11" * 32})
        monkeypatch.setattr(keyvault_cli, "_hermes_home", lambda: tmp_path)
        args = _parse_keyvault("list", "--json")
        assert args.func(args) == 0
        assert json.loads(capsys.readouterr().out) == [
            {"key_id": "default", "key_id_hash": _key_id_hash("default"), "created_at": "2026-05-16T00:00:00Z"}
        ]

    def test_terminal_controls_escaped_in_plain_and_kept_as_data_in_json(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_id = "payments\n\x1b[31mowned"
        created_at = "2026-05-16T00:00:00Z\n\x1b]52;c;Y2xpcGJvYXJk\x07"
        root = _build_keyvault(tmp_path, {key_id: b"\x11" * 32})
        meta = _storage.load_meta(root)
        meta["keys"][_key_id_hash(key_id)]["created_at"] = created_at
        _storage.save_meta(root, meta)

        assert keyvault_cli.list_keys(home=tmp_path) == 0
        out = capsys.readouterr().out
        assert "\x1b" not in out
        assert key_id not in out
        assert created_at not in out
        assert "payments\\n\\x1b[31mowned" in out
        assert "2026-05-16T00:00:00Z\\n\\x1b]52;c;Y2xpcGJvYXJk\\x07" in out

        assert keyvault_cli.list_keys(home=tmp_path, as_json=True) == 0
        [row] = json.loads(capsys.readouterr().out)
        assert (row["key_id"], row["created_at"]) == (key_id, created_at)

    def test_pending_reset_journal_is_not_listed_as_initialized(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x11" * 32})
        with _storage.keyvault_lifecycle_lock(root):
            _storage.write_reset_journal(root, b"pending reset")
        assert keyvault_cli.list_keys(home=tmp_path) == 1
        assert "reset" in capsys.readouterr().err.lower()

    def test_list_waits_for_lifecycle_then_observes_reset_journal(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x11" * 32})
        started = threading.Event()
        finished = threading.Event()
        results: list[int] = []

        def list_from_thread() -> None:
            started.set()
            results.append(keyvault_cli.list_keys(home=tmp_path))
            finished.set()

        with _storage.keyvault_lifecycle_lock(root):
            thread = threading.Thread(target=list_from_thread)
            thread.start()
            assert started.wait(timeout=5)
            assert not finished.wait(timeout=0.1)
            _storage.write_reset_journal(root, b"pending reset")

        thread.join(timeout=5)
        assert not thread.is_alive()
        assert results == [1]
        assert "reset" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------------------
# keyvault verify-digest
# ---------------------------------------------------------------------------


class TestVerifyDigest:
    def test_no_keys_returns_1(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        _layout(tmp_path)
        assert keyvault_cli.verify_digest(home=tmp_path) == 1
        assert "no keys" in capsys.readouterr().err.lower()

    def test_displays_every_key(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _build_keyvault(tmp_path, {"default": bytes(range(32)), "payments": b"\x02" * 32})
        monkeypatch.setattr(keyvault_cli, "_hermes_home", lambda: tmp_path)
        args = _parse_keyvault("verify-digest")
        assert args.func(args) == 0
        out = capsys.readouterr().out
        assert bytes(range(32)).hex() in out
        assert (b"\x02" * 32).hex() in out
        assert "default" in out
        assert "payments" in out

    def test_escapes_metadata_key_id_terminal_controls(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        key_id = "payments\n\x1b[2Jowned"
        digest = b"\x23" * 32
        _build_keyvault(tmp_path, {key_id: digest})
        assert keyvault_cli.verify_digest(home=tmp_path) == 0
        captured = capsys.readouterr()
        assert "\x1b" not in captured.out + captured.err
        assert key_id not in captured.out + captured.err
        assert "payments\\n\\x1b[2Jowned" in captured.out
        assert digest.hex() in captured.out

    def test_holds_lifecycle_through_commit_snapshot(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        reading_commit = threading.Event()
        release_commit = threading.Event()
        reset_acquired = threading.Event()
        results: list[int] = []
        real_safe_read = _storage.safe_read

        def pausing_safe_read(path: Path) -> bytes:
            data = real_safe_read(path)
            if path.suffix == ".commit":
                reading_commit.set()
                assert release_commit.wait(timeout=5)
            return data

        def verify() -> None:
            results.append(keyvault_cli.verify_digest(home=tmp_path))

        def resetter() -> None:
            with _storage.keyvault_lifecycle_lock(root):
                reset_acquired.set()

        monkeypatch.setattr(_storage, "safe_read", pausing_safe_read)
        verify_thread = threading.Thread(target=verify)
        reset_thread = threading.Thread(target=resetter)
        verify_thread.start()
        assert reading_commit.wait(timeout=5)
        reset_thread.start()
        try:
            assert not reset_acquired.wait(timeout=0.1)
        finally:
            release_commit.set()

        verify_thread.join(timeout=5)
        reset_thread.join(timeout=5)
        assert not verify_thread.is_alive()
        assert not reset_thread.is_alive()
        assert results == [0]
        assert reset_acquired.is_set()

    def test_missing_commit_file_returns_1(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        (root / "digests" / f"{_key_id_hash('default')}.commit").unlink()
        assert keyvault_cli.verify_digest(home=tmp_path) == 1
        captured = capsys.readouterr()
        assert "default" in captured.out + captured.err

    @pytest.mark.parametrize("digest", [b"", b"\x01" * 31, b"\x01" * 33])
    def test_wrong_length_commit_returns_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], digest: bytes
    ) -> None:
        _build_keyvault(tmp_path, {"default": digest})
        assert keyvault_cli.verify_digest(home=tmp_path) == 1
        captured = capsys.readouterr()
        assert "exactly 32 bytes" in captured.err.lower()
        if digest:
            assert digest.hex() not in captured.out

    def test_traversal_hash_is_rejected_before_external_digest_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        [row] = _storage.load_meta(root)["keys"].values()
        hostile_hash = "../../../victim"
        _set_meta(root, keys={hostile_hash: row})
        victim = (root / "digests" / f"{hostile_hash}.commit").resolve()
        victim.write_bytes(b"V" * 32)
        os.chmod(victim, 0o600)
        read_paths = _track_safe_reads(monkeypatch)

        assert keyvault_cli.verify_digest(home=tmp_path) == 1
        assert "invalid key row or hash" in capsys.readouterr().err.lower()
        assert victim.resolve() not in read_paths
        assert victim.read_bytes() == b"V" * 32

    def test_symlinked_digests_is_rejected_before_external_digest_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        root = _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        digests = root / "digests"
        digests.rename(root / "original-digests")
        external = tmp_path / "external-digests"
        external.mkdir(mode=0o700)
        os.chmod(external, 0o700)
        victim = external / f"{_key_id_hash('default')}.commit"
        victim.write_bytes(b"V" * 32)
        os.chmod(victim, 0o600)
        digests.symlink_to(external, target_is_directory=True)
        read_paths = _track_safe_reads(monkeypatch)

        assert keyvault_cli.verify_digest(home=tmp_path) == 1
        assert "digest directory" in capsys.readouterr().err.lower()
        assert victim.resolve() not in read_paths
        assert victim.read_bytes() == b"V" * 32


# ---------------------------------------------------------------------------
# keyvault recover
# ---------------------------------------------------------------------------


def _tampered_blob(tmp_path: Path) -> bytes:
    blob = bytearray(_make_backup_blob(tmp_path / "a", FakeBackend()))
    blob[-1] ^= 1
    return bytes(blob)


def _blob_with_occupied_destination(tmp_path: Path) -> bytes:
    _make_backup_blob(tmp_path / "b", FakeBackend())  # the destination already holds a keyvault
    return _make_backup_blob(tmp_path / "a", FakeBackend())


class TestRecover:
    @pytest.mark.usefixtures("_fast_pow")
    @pytest.mark.parametrize(
        ("blob", "passwords", "messages"),
        [
            (lambda t: b"unused", [BAD_CHECKSUM_SEED, RECOVER_PASS], ("seed",)),
            (lambda t: b"not-a-real-MRKV-blob" * 8, [RECOVER_SEED, RECOVER_PASS], ("corrupt",)),
            (
                lambda t: _make_backup_blob(t / "a", FakeBackend()),
                [RECOVER_SEED, "wrong passphrase"],
                ("mis-transcribed",),
            ),
            (_tampered_blob, [RECOVER_SEED, RECOVER_PASS, ""], ("authentication failed",)),
            (_blob_with_occupied_destination, [RECOVER_SEED, RECOVER_PASS], ("not fresh", "reset")),
        ],
        ids=["bad-seed-checksum", "corrupt-blob", "wrong-passphrase", "ciphertext-tamper", "destination-not-fresh"],
    )
    def test_refusal_returns_1_without_traceback(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], blob, passwords: list[str], messages: tuple[str, ...]
    ) -> None:
        blob_file = tmp_path / "backup.mrkv"
        blob_file.write_bytes(blob(tmp_path))
        rc = keyvault_cli.recover(
            blob_path=blob_file,
            home=tmp_path / "b",
            backend=FakeBackend(),
            prompt_io=ScriptedPromptIO(passwords=passwords),
        )
        assert rc == 1
        err = capsys.readouterr().err.lower()
        for message in messages:
            assert message in err

    def test_unreadable_blob_reported_before_any_prompt(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Multi-fault: missing blob AND a bogus seed. ``_read_backup_blob`` must
        report first, before either prompt — swapping it after the seed prompt /
        ``_validated_seed_and_pow`` turns the error into the BIP39 rejection."""
        prompt_io = ScriptedPromptIO(passwords=[BAD_CHECKSUM_SEED, RECOVER_PASS])
        rc = keyvault_cli.recover(
            blob_path=tmp_path / "nope.mrkv", home=tmp_path, backend=FakeBackend(), prompt_io=prompt_io
        )
        assert rc == 1
        assert prompt_io.calls == []
        err = capsys.readouterr().err.lower()
        assert "cannot read backup blob" in err
        assert "seed phrase rejected" not in err

    @pytest.mark.parametrize("force_color", [True, False], ids=["forced", "off-tty"])
    def test_error_colour(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], force_color: bool
    ) -> None:
        """Errors route through ``_term.emit_error``: red ``error:`` on a tty, plain off it (PR #159 / #164)."""
        monkeypatch.delenv("NO_COLOR", raising=False)
        if force_color:
            monkeypatch.setenv("FORCE_COLOR", "1")
        else:
            monkeypatch.delenv("FORCE_COLOR", raising=False)
        rc = keyvault_cli.recover(
            blob_path=tmp_path / "nope.mrkv",
            home=tmp_path,
            backend=FakeBackend(),
            prompt_io=ScriptedPromptIO(passwords=[RECOVER_SEED, RECOVER_PASS]),
        )
        assert rc == 1
        err = capsys.readouterr().err
        assert "nope.mrkv" in err
        if force_color:
            assert "\033[31m" in err
        else:
            assert err.startswith("error: cannot read backup blob")
            assert "\033" not in err

    def test_roundtrip_with_seed_entered_without_echo(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], _fast_pow: None, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Security review H5: the Seed Phrase is the root secret, so it is
        collected through ``ask_password`` (masked), never ``ask_text`` (echoed)."""
        blob_file = tmp_path / "backup.mrkv"
        blob_file.write_bytes(_make_backup_blob(tmp_path / "a", FakeBackend()))
        home_b = tmp_path / "b"
        prompt_io = ScriptedPromptIO(passwords=[RECOVER_SEED, RECOVER_PASS])
        monkeypatch.setattr(
            keyvault_cli,
            "recover",
            partial(keyvault_cli.recover, home=home_b, backend=FakeBackend(), prompt_io=prompt_io),
        )
        args = _parse_keyvault("recover", "--blob", str(blob_file))
        assert args.func(args) == 0
        assert "recovered" in capsys.readouterr().out.lower()
        assert _has_keys(home_b)  # the imported key landed on device B
        assert any(kind == "password" and "Seed" in label for kind, label in prompt_io.calls)
        assert not any(kind == "text" and "Seed" in label for kind, label in prompt_io.calls)

    def test_escapes_imported_key_id_terminal_controls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], _fast_pow: None
    ) -> None:
        hostile_key_id = "restored\n\x1b[31mowned"
        blob_file = tmp_path / "backup.mrkv"
        blob_file.write_bytes(b"authenticated-by-test-double")
        monkeypatch.setattr(api, "import_backup", lambda *args, **kwargs: hostile_key_id)
        monkeypatch.setattr(keyvault_cli, "_provision_audit_log_key", lambda *args, **kwargs: None)
        rc = keyvault_cli.recover(
            blob_path=blob_file,
            home=tmp_path,
            backend=FakeBackend(),
            prompt_io=ScriptedPromptIO(passwords=[RECOVER_SEED, RECOVER_PASS]),
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert "\x1b" not in out
        assert hostile_key_id not in out
        assert "restored\\n\\x1b[31mowned" in out

    def test_recovers_legacy_blob_with_separate_backup_passphrase(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], _fast_pow: None
    ) -> None:
        from hermes_mordred.keyvault import backup

        parsed = backup.parse_header(_make_backup_blob(tmp_path / "a", FakeBackend()))
        legacy_backup_passphrase = "legacy-export-typo"
        legacy_blob = backup.export(
            backup.decrypt_body(parsed, RECOVER_PASS),
            legacy_backup_passphrase,
            verification_digest=parsed.verification_digest,
        )
        blob_file = tmp_path / "legacy.mrkv"
        blob_file.write_bytes(legacy_blob)
        rc = keyvault_cli.recover(
            blob_path=blob_file,
            home=tmp_path / "b",
            backend=FakeBackend(),
            prompt_io=ScriptedPromptIO(passwords=[RECOVER_SEED, RECOVER_PASS, legacy_backup_passphrase]),
        )
        assert rc == 0
        assert "recovered" in capsys.readouterr().out.lower()


# ---------------------------------------------------------------------------
# keyvault init
# ---------------------------------------------------------------------------


def _pending_reset(home: Path) -> None:
    root = _storage.resolve_keyvault_dir(home)
    root.parent.mkdir(mode=0o700, parents=True)
    with _storage.keyvault_lifecycle_lock(root):
        _storage.write_reset_journal(root, b"pending reset")


def _online(**_kw: Any) -> None:
    raise BlackoutNotAsserted("host is still reachable")


def _refuse_display(handle: object, surface: object) -> None:
    raise BlackoutNotAsserted("host is still reachable")


@pytest.mark.usefixtures("_offline_init")
class TestInit:
    @pytest.mark.parametrize(
        ("setup", "overrides", "message"),
        [
            # A redirected stdout (`keyvault init > log.txt`) would persist the 24
            # words printed by the production surface; refuse before any prompt.
            (None, {"surface": None}, "stdout is not a terminal"),
            (
                lambda home: _set_meta(_layout(home), **{_native_key_id.AUDIT_KEY_FIELD: {"residual": True}}),
                {},
                "residual native-key ownership",
            ),
            (
                lambda home: _set_meta(_layout(home), **{_native_key_id.PENDING_AUDIT_KEY_FIELD: {"residual": True}}),
                {},
                "residual native-key ownership",
            ),
            (_pending_reset, {}, "reset is incomplete"),
            # UX review 2026-06-15: tell an online host to go offline before the
            # passphrase is typed; display_seed's late gate stays the real precondition.
            (None, {"blackout_assert": _online}, "go offline"),
        ],
        ids=["stdout-not-tty", "residual-audit-key", "residual-pending-audit-key", "pending-reset", "online"],
    )
    def test_refuses_before_any_prompt_or_write(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str], setup, overrides: dict[str, Any], message: str
    ) -> None:
        if setup is not None:
            setup(tmp_path)
        before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
        prompt_io = ScriptedPromptIO(passwords=[INIT_PASS, INIT_PASS])
        backend = FakeBackend()
        audit_entries: list[dict[str, Any]] = []
        kwargs = _init_kwargs(tmp_path, prompt_io, backend=backend, audit_sink=audit_entries.append, **overrides)
        assert keyvault_cli.init_keyvault(**kwargs) == 1
        assert prompt_io.calls == []
        assert backend.calls == []
        assert audit_entries == []
        assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
        captured = capsys.readouterr()
        assert message in captured.err.lower()
        assert "SEED" not in captured.out

    def test_already_initialised_points_at_recover(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        _build_keyvault(tmp_path, {"default": b"\x01" * 32})
        prompt_io = ScriptedPromptIO(passwords=[INIT_PASS, INIT_PASS])
        assert keyvault_cli.init_keyvault(**_init_kwargs(tmp_path, prompt_io)) == 1
        err = capsys.readouterr().err
        assert "already" in err.lower()
        assert "hermes-mordred keyvault recover" in err

    @pytest.mark.parametrize(
        ("texts", "passwords", "display_fn", "message"),
        [
            (None, ["pass-a", "pass-b"], _noop_display, "match"),
            (None, ["", ""], _noop_display, "empty"),
            (None, [INIT_PASS, INIT_PASS], _refuse_display, "disconnect"),
            # UX review 2026-06-11: a typo re-prompts, but persistent garbage still aborts.
            (["not-hex-zz"] * 5, [INIT_PASS, INIT_PASS], _noop_display, "hex"),
            (["00" * 32], [INIT_PASS, INIT_PASS], _noop_display, "mismatch"),
        ],
        ids=["passphrase-mismatch", "empty-passphrase", "blackout-failure", "bad-digest-hex", "digest-mismatch"],
    )
    def test_ceremony_failure_stores_no_key(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        texts: list[str] | None,
        passwords: list[str],
        display_fn,
        message: str,
    ) -> None:
        prompt_io = ScriptedPromptIO(texts=texts, passwords=passwords)
        assert keyvault_cli.init_keyvault(**_init_kwargs(tmp_path, prompt_io, display_fn=display_fn)) == 1
        assert message in capsys.readouterr().err.lower()
        assert not _has_keys(tmp_path)

    def test_bad_digest_hex_then_valid_succeeds(self, tmp_path: Path) -> None:
        """One mistyped digest must not force a fresh 60-second seed ceremony."""
        prompt_io = ScriptedPromptIO(
            texts=["not-hex-zz", _expected_init_digest().hex()], passwords=[INIT_PASS, INIT_PASS]
        )
        assert keyvault_cli.init_keyvault(**_init_kwargs(tmp_path, prompt_io)) == 0
        assert _has_keys(tmp_path)

    def test_init_explains_before_passphrase_prompt(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        """UX review 2026-06-15: init orients the operator — what the command does
        and what the Passphrase is for — before the prompt."""

        class _ErrSnapshotPromptIO(ScriptedPromptIO):
            err_at_first_password: str | None = None

            def ask_password(self, label: str, default: str = "") -> str:
                if self.err_at_first_password is None:
                    # readouterr() drains the buffer; re-emit to keep the capture intact.
                    captured = capsys.readouterr()
                    self.err_at_first_password = captured.err
                    print(captured.out, end="")
                    print(captured.err, end="", file=sys.stderr)
                return super().ask_password(label, default)

        prompt_io = _ErrSnapshotPromptIO(texts=[_expected_init_digest().hex()], passwords=[INIT_PASS, INIT_PASS])
        assert keyvault_cli.init_keyvault(**_init_kwargs(tmp_path, prompt_io)) == 0
        intro = prompt_io.err_at_first_password or ""
        assert "keyvault init" in intro
        assert "Passphrase" in intro
        assert "never stored" in intro  # names the consequence so no throwaway is picked
        assert "recover" in intro.lower()

    @pytest.mark.parametrize(
        ("argv", "unattended", "seed_stored"),
        [
            ((), None, True),
            # `hermes-mordred setup` threads its unattended-key policy through to
            # api.confirm_generate; the spy keeps the real ceremony running.
            (("--store-seed-for-hd",), True, True),
            (("--paper-only",), None, False),  # explicit paper-only never persists the seed
        ],
        ids=["default", "store-seed-unattended", "paper-only"],
    )
    def test_init_success(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        argv: tuple[str, ...],
        unattended: bool | None,
        seed_stored: bool,
    ) -> None:
        from hermes_mordred.keyvault.log_encryption import AUDIT_LOG_KEY_ID

        backend = FakeBackend()
        captured: dict[str, Any] = {}
        original_confirm_generate = api.confirm_generate

        def spy(*args: Any, **kwargs: Any) -> Any:
            captured["unattended"] = kwargs["unattended"]
            return original_confirm_generate(*args, **kwargs)

        monkeypatch.setattr(api, "confirm_generate", spy)
        extra = {} if unattended is None else {"unattended": unattended}
        run_init = partial(
            keyvault_cli.init_keyvault, **_init_kwargs(tmp_path, _valid_init_prompt(), backend=backend), **extra
        )
        monkeypatch.setattr(keyvault_cli, "init_keyvault", run_init)
        args = _parse_keyvault("init", *argv)
        assert args.func(args) == 0

        assert captured["unattended"] is unattended
        # Seed storage uses public-key wrapping, without a hardware unwrap prompt.
        assert not any(call[0] == "ecdh" for call in backend.calls)
        output = capsys.readouterr()
        assert "initialised" in output.out.lower()
        assert "Next:" in output.out
        assert "[audit] keyvault.init decision=allow (keyvault.init_started)" in output.err.splitlines()
        assert "[audit] keyvault.init decision=allow (keyvault.init_completed)" in output.err.splitlines()
        root = _storage.resolve_keyvault_dir(tmp_path)
        meta = _storage.load_meta(root)
        assert meta["keys"]
        audit_native_key_id = _native_key_id.scoped_native_key_id(root, AUDIT_LOG_KEY_ID)
        assert ("generate", audit_native_key_id) in backend.calls
        assert _native_key_id.PENDING_AUDIT_KEY_FIELD not in meta
        assert _native_key_id.committed_audit_key_from_meta(root, meta, AUDIT_LOG_KEY_ID) == audit_native_key_id
        seed_envelopes = list((root / "ciphertexts").rglob(f"{SEED_PURPOSE_HASH}/*.gcm"))
        assert len(seed_envelopes) == (1 if seed_stored else 0)

    def test_stored_seed_derives_ethereum_accounts(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """The SE-encrypted seed lets the HD wallet derive the same accounts as the mnemonic."""
        pytest.importorskip("eth_keys")  # the optional `ethereum` extra
        from eth_keys import keys

        from hermes_mordred.keyvault import _bip32
        from hermes_mordred.keyvault.ethereum import derive_ethereum_key

        backend = FakeBackend()
        assert keyvault_cli.init_keyvault(**_init_kwargs(tmp_path, _valid_init_prompt(), backend=backend)) == 0
        root = _storage.resolve_keyvault_dir(tmp_path)
        [seed_env] = (root / "ciphertexts").rglob(f"{SEED_PURPOSE_HASH}/*.gcm")

        addr, path = derive_ethereum_key("default", seed_env.stem, 0, backend=backend, audit_sink=_sink, home=tmp_path)
        expected_priv = _bip32.derive_path(_bip39.mnemonic_to_seed(INIT_SEED), "m/44'/60'/0'/0/0")
        assert addr == keys.PrivateKey(expected_priv).public_key.to_checksum_address()
        assert path == "m/44'/60'/0'/0/0"


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------


def test_stderr_audit_sink_omits_suffix_when_reason_absent(capsys: pytest.CaptureFixture[str]) -> None:
    keyvault_cli._stderr_audit_sink({"event": "keyvault.import_backup", "decision": "allow"})
    assert capsys.readouterr().err.strip() == "[audit] keyvault.import_backup decision=allow"


@pytest.mark.parametrize(
    ("platform", "present", "absent"),
    [("darwin", ("Wi-Fi", "route get 1.1.1.1"), "nmcli"), ("linux", ("nmcli", "ip route"), "menu bar")],
)
def test_blackout_guidance_matches_platform(platform: str, present: tuple[str, ...], absent: str) -> None:
    """The go-offline steps used to be macOS-only — wrong guidance on a Linux/TPM host."""
    text = keyvault_cli._blackout_guidance(platform)
    for expected in (*present, "hermes-mordred keyvault init", "Nothing has been written"):
        assert expected in text
    assert absent not in text


@pytest.mark.parametrize("tty", [True, False])
def test_terminal_seed_surface_renders_numbered_list_and_one_line(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tty: bool
) -> None:
    """The numbered paper list PLUS one copyable line for the offline digest script.
    The ENTER hint is TTY-only: early dismiss does not work on a piped run."""
    seed = "swing wasp snack lottery surface rhythm family head aware theme border traffic royal torch truck"
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty)
    keyvault_cli.TerminalSeedSurface().show(seed)
    out = capsys.readouterr().out
    assert ("press ENTER" in out) is tty
    assert ("verification-digest prompt" in out) is tty
    for index, word in enumerate(seed.split(), start=1):
        assert f"{index:2}. {word}" in out
    assert "one line (for the offline verification digest):" in out
    assert any(seed in line for line in out.splitlines())  # the joined form is one physical line


class TestOfflineDigestTool:
    """The init banner points at a real copy of the offline digest tool (a repo
    ``scripts/`` checkout or the wheel's ``_offline/`` copy) with a paste-safe copy
    command (UX reviews 2026-07-07 / 2026-08-20)."""

    def test_locates_an_existing_copy(self) -> None:
        path = _keyvault_init._locate_offline_digest_script()
        assert path is not None
        assert path.is_file()
        assert path.name == "keyvault_offline_digest.py"

    def test_hint_with_located_script_shows_quoted_cp_command(self, tmp_path: Path) -> None:
        script = tmp_path / "keyvault_offline_digest.py"
        script.write_text("#!/usr/bin/env python3\n")
        hint = _keyvault_init._offline_copy_hint(script)
        # Quoted, so the <your-usb> placeholder can never act as shell redirection.
        assert f'cp "{script}" "/Volumes/<your-usb>/"' in hint
        assert "python3 with the blake3 package" in hint

    def test_hint_without_script_still_names_requirements(self) -> None:
        hint = _keyvault_init._offline_copy_hint(None)
        assert "ships with hermes-mordred" in hint
        assert "python3 with the blake3 package" in hint
