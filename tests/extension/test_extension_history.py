"""The old single-conversation store (``history.enc``): read once for its import, then removed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hermes_mordred.extension import extension_crypto as xc
from hermes_mordred.extension import extension_history, extension_pairing


@pytest.fixture(autouse=True)
def _paired_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    # Hermes' master key sealed the store.
    extension_pairing.ensure_master()


def _write(tmp_path: Path, messages: object) -> Path:
    key = extension_pairing.load_pairing().aes_key
    path = tmp_path / "extension" / "history.enc"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(xc.encrypt_message(key, json.dumps(messages)), encoding="utf-8")
    return path


def test_clear_removes_the_store(tmp_path):
    path = _write(tmp_path, [{"role": "user", "content": "x"}])
    extension_history.clear()
    assert not path.exists()
    assert extension_history.load_history().status == "empty"


def test_no_store_is_reported_as_empty_not_undecryptable(monkeypatch):
    monkeypatch.setattr(extension_history, "_undecryptable_warned", False)

    loaded = extension_history.load_history()

    assert loaded.messages == []
    assert loaded.status == "empty"
    assert loaded.undecryptable is False


def test_reading_does_not_create_the_store(tmp_path):
    extension_history.load_history()
    assert not (tmp_path / "extension" / "history.enc").exists()


def test_a_readable_store_is_reported_as_ok(monkeypatch, tmp_path):
    monkeypatch.setattr(extension_history, "_undecryptable_warned", False)
    messages = [
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "hi there"},
    ]
    _write(tmp_path, messages)

    loaded = extension_history.load_history()

    assert loaded.messages == messages
    assert loaded.status == "ok"
    assert loaded.undecryptable is False


def test_an_unpaired_home_is_unavailable(tmp_path):
    _write(tmp_path, [{"role": "user", "content": "x"}])
    extension_pairing.clear_pairing()
    assert extension_history.load_history().status == "unavailable"


def test_an_undecryptable_store_is_distinguishable_and_warned_once(tmp_path, monkeypatch, caplog):
    """After re-pairing the stored blob no longer decrypts. That is a different
    outcome from "no store", and the import leaves such a store alone."""
    monkeypatch.setattr(extension_history, "_undecryptable_warned", False)
    history_file = _write(tmp_path, [{"role": "user", "content": "secret-text"}])
    history_file.write_text(history_file.read_text("utf-8")[:-8] + "AAAAAAAA", encoding="utf-8")

    with caplog.at_level("WARNING", logger="hermes_mordred.extension.history"):
        first = extension_history.load_history()
        second = extension_history.load_history()

    assert first.messages == [] and second.messages == []
    assert first.status == "undecryptable" and second.status == "undecryptable"
    assert first.undecryptable is True
    warnings = [r for r in caplog.records if r.levelname == "WARNING"]
    assert len(warnings) == 1, [r.getMessage() for r in warnings]
    assert "undecryptable" in warnings[0].getMessage()


def test_a_store_that_is_not_a_message_list_is_undecryptable(tmp_path):
    _write(tmp_path, {"role": "user"})
    assert extension_history.load_history().status == "undecryptable"
