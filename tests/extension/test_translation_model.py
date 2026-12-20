"""The translation model choice: its storage and the sealed ``translation_model_call`` on the wire."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.extension import api as extension_api
from hermes_mordred.extension import local_model_choice, translation_model
from hermes_mordred.extension.crypto import decrypt_message, encrypt_message_v2, hkdf_subkey, key_id
from tests.extension._trust_helpers import authenticate

_EK = hkdf_subkey(b"\x02" * 32, "mordred-extchat-v1", "extchat")


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A temporary extension folder."""
    monkeypatch.setattr(local_model_choice, "_dir", lambda: tmp_path / "extension")
    monkeypatch.setattr(
        "hermes_mordred.keyvault._extension_config._validate_extension_dir",
        lambda path, *, create: path.mkdir(parents=True, exist_ok=True) or True,
    )
    return tmp_path / "extension"


def test_the_choice_is_kept_and_the_small_model_is_the_default(folder: Path) -> None:
    assert translation_model.load() == "small"
    translation_model.save("large")
    assert translation_model.load() == "large"
    translation_model.save("small")
    assert translation_model.load() == "small"


@pytest.mark.parametrize(
    "stored",
    [b"not json", b'{"version": 1, "model": "gemma"}', b'{"version": 9, "model": "large"}', b'["large"]', b"\xff"],
)
def test_an_invalid_stored_choice_means_the_small_model(folder: Path, stored: bytes) -> None:
    folder.mkdir(parents=True)
    (folder / "translation_model.json").write_bytes(stored)
    assert translation_model.load() == "small"


def test_an_unknown_choice_is_refused_and_not_stored(folder: Path) -> None:
    with pytest.raises(translation_model.TranslationModelError) as refused:
        translation_model.save("venice")
    assert refused.value.code == "invalid_request"
    assert not (folder / "translation_model.json").exists()


class _FakeWS:
    def __init__(self) -> None:
        self.closed = False
        self.sent: list[dict[str, Any]] = []

    async def send_str(self, data: str) -> None:
        self.sent.append(json.loads(data))


async def _no_chat(_content: str, _context: dict[str, Any]) -> Any:
    if False:
        yield ""


def _call(body: Any, *, sealed: bool = True) -> dict[str, Any]:
    conn = extension_api._Connection(_FakeWS(), _no_chat)
    authenticate(conn, _EK)
    content = encrypt_message_v2(_EK, json.dumps(body), key_id(_EK)) if sealed else json.dumps(body)
    asyncio.run(conn.dispatch(json.dumps({"id": "m", "type": "translation_model_call", "content": content})))
    [frame] = conn.ws.sent
    return frame


def test_set_and_status_cross_the_wire_sealed(folder: Path) -> None:
    frame = _call({"op": "set", "model": "large"})
    assert frame["type"] == "translation_model_result" and frame["ok"] is True
    assert json.loads(decrypt_message(_EK, frame["content"])) == {"model": "large"}
    status = _call({"op": "status"})
    assert json.loads(decrypt_message(_EK, status["content"])) == {"model": "large"}


@pytest.mark.parametrize(
    ("body", "sealed", "error"),
    [
        ({"op": "status"}, False, "invalid_request"),
        ({"op": "set", "model": "huge"}, True, "invalid_request"),
        ({"op": "drop"}, True, "invalid_request"),
    ],
)
def test_refusals_are_content_free_codes(folder: Path, body: Any, sealed: bool, error: str) -> None:
    assert _call(body, sealed=sealed) == {"id": "m", "type": "translation_model_result", "ok": False, "error": error}
