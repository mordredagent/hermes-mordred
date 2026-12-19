"""Tests for ``hermes-mordred keyvault eth {new,derive,address}``.

The private key never leaves the keyvault: every command returns only the
checksum address and the opaque ``envelope_id`` handle. ``FakeBackend`` stands
in for the Secure Enclave; the backend-coupled paths need the optional
``eth-keys`` extra, so the module is import-skipped when it is absent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from mordred_hermes.keyvault import _storage
from mordred_hermes.keyvault.ethereum import store_seed_phrase
from mordred_hermes.wizard import keyvault_eth_cli
from tests._keyvault_fakes import FakeBackend

pytest.importorskip("eth_keys")

# Foundry / Hardhat default mnemonic: account 0 (m/44'/60'/0'/0/0) is the
# well-known address below, so the exact derivation is asserted, not just shape.
_TEST_MNEMONIC = "test test test test test test test test test test test junk"
_TEST_ADDRESS_0 = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"  # lower-cased for comparison


@pytest.fixture
def kw(tmp_path: Path) -> dict[str, Any]:
    """Injected ``backend`` / ``audit_sink`` / ``home`` over an initialized vault."""
    backend = FakeBackend()
    backend.generate_enclave_key("default")
    root = _storage.resolve_keyvault_dir(tmp_path)
    _storage.ensure_layout(root)
    key_hash = hashlib.sha256(b"default").digest()[:16].hex()
    _storage.atomic_write(root / "digests" / f"{key_hash}.commit", b"\x00" * 32)
    meta = _storage.load_meta(root)
    meta["keys"][key_hash] = {"key_id": "default", "created_at": "2026-01-01T00:00:00Z"}
    _storage.save_meta(root, meta)
    log: list[dict[str, Any]] = []
    return {"backend": backend, "audit_sink": log.append, "home": tmp_path}


def _mordred_parser() -> argparse.ArgumentParser:
    """Build an isolated ``hermes mordred`` parser the same way Hermes would."""
    from mordred_hermes.wizard.cli import _setup_subparser

    root = argparse.ArgumentParser(prog="hermes")
    sub = root.add_subparsers(dest="command")
    _setup_subparser(sub.add_parser("mordred"))
    return root


def _run_cli(monkeypatch: pytest.MonkeyPatch, kw: dict[str, Any], *args: str) -> int:
    """Exercise parsed adapters with the real Ethereum consumer and a temporary vault."""
    monkeypatch.setenv("HERMES_HOME", str(kw["home"]))
    monkeypatch.setattr(keyvault_eth_cli, "resolve_backend", lambda backend: kw["backend"])
    ns = _mordred_parser().parse_args(["mordred", "keyvault", "eth", *args])
    result: int = ns.func(ns)
    return result


def _json_out(capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(capsys.readouterr().out)
    return payload


def test_eth_new_prints_address_and_stores_one_envelope_per_key(
    tmp_path: Path, kw: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert keyvault_eth_cli.eth_new(as_json=False, **kw) == 0
    assert "0x" in capsys.readouterr().out
    assert len(list(tmp_path.rglob("*.gcm"))) == 1, "expected exactly one ciphertext envelope"

    keyvault_eth_cli.eth_new(as_json=True, **kw)
    first = _json_out(capsys)
    keyvault_eth_cli.eth_new(as_json=True, **kw)
    second = _json_out(capsys)
    assert first["address"] != second["address"]
    assert first["envelope_id"] != second["envelope_id"]


def test_eth_address_matches_new(
    kw: dict[str, Any], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _run_cli(monkeypatch, kw, "new", "--json") == 0
    created = _json_out(capsys)
    assert created["address"].startswith("0x")
    assert len(created["address"]) == 42
    assert created["key_id"] == "default"
    assert isinstance(created["envelope_id"], str)
    assert len(created["envelope_id"]) == 22

    assert _run_cli(monkeypatch, kw, "address", "--envelope-id", created["envelope_id"], "--json") == 0
    read = _json_out(capsys)
    assert (read["address"], read["envelope_id"], read["key_id"]) == (
        created["address"],
        created["envelope_id"],
        "default",
    )
    with pytest.raises(SystemExit) as exc:
        _mordred_parser().parse_args(["mordred", "keyvault", "eth", "address"])
    assert exc.value.code == 2


@pytest.mark.parametrize("envelope_id", ["A" * 22, "../escape"], ids=["unknown", "malformed"])
def test_eth_address_bad_envelope_returns_1(envelope_id: str, kw: dict[str, Any]) -> None:
    assert keyvault_eth_cli.eth_address(envelope_id, as_json=False, **kw) == 1


def test_eth_derive_known_address_path_and_distinct_indexes(
    kw: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    store_seed_phrase("default", _TEST_MNEMONIC, **kw)

    assert keyvault_eth_cli.eth_derive(index=0, as_json=True, **kw) == 0
    payload = _json_out(capsys)
    assert payload["address"].lower() == _TEST_ADDRESS_0
    assert payload["path"] == "m/44'/60'/0'/0/0"
    assert payload["index"] == 0

    keyvault_eth_cli.eth_derive(index=1, as_json=True, **kw)
    assert _json_out(capsys)["address"].lower() != _TEST_ADDRESS_0


def test_eth_derive_no_seed_returns_1_with_actionable_error(
    kw: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert keyvault_eth_cli.eth_derive(index=0, as_json=False, **kw) == 1
    assert "init" in capsys.readouterr().err.lower()


def test_eth_derive_multiple_seeds_requires_explicit_id(kw: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    id1 = store_seed_phrase("default", _TEST_MNEMONIC, **kw)
    store_seed_phrase("default", _TEST_MNEMONIC, **kw)  # second seed -> ambiguous

    assert keyvault_eth_cli.eth_derive(index=0, as_json=False, **kw) == 1
    assert "seed-envelope-id" in capsys.readouterr().err

    assert keyvault_eth_cli.eth_derive(index=0, seed_envelope_id=id1, as_json=True, **kw) == 0
    assert _json_out(capsys)["address"].lower() == _TEST_ADDRESS_0


@pytest.mark.parametrize(
    ("command", "seam", "expected"),
    [("new", "generate_ethereum_key", "Ethereum key"), ("derive", "derive_ethereum_key", "derive")],
)
def test_enclave_failure_returns_1_without_traceback(
    command: str,
    seam: str,
    expected: str,
    kw: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mordred_hermes.keyvault import ethereum
    from mordred_hermes.keyvault._exceptions import WrapError

    def boom(*_a: object, **_k: object) -> tuple[str, str]:
        raise WrapError("enclave unavailable")

    if command == "derive":
        store_seed_phrase("default", _TEST_MNEMONIC, **kw)
    monkeypatch.setattr(ethereum, seam, boom)
    if command == "new":
        rc = keyvault_eth_cli.eth_new(as_json=False, **kw)
    else:
        rc = keyvault_eth_cli.eth_derive(index=0, as_json=False, **kw)
    assert rc == 1
    assert expected.lower() in capsys.readouterr().err.lower()


def test_parser_routes_eth_derive_with_options(
    kw: dict[str, Any], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    store_seed_phrase("default", _TEST_MNEMONIC, **kw)
    assert _run_cli(monkeypatch, kw, "derive", "--index", "2", "--account", "1") == 0
    out = capsys.readouterr().out
    assert "m/44'/60'/1'/0/2" in out
    assert "address: 0x" in out
