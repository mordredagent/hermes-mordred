"""The model that translates page selections: the small local model (Bonsai) or the large one (Gemma).

The extension's settings let the user choose; recommendations keep the small
model whatever the choice (:meth:`hermes_mordred.recall.service.RecallService.translate`).

Storage
    ``<hermes home>/extension/translation_model.json`` holds the choice, next to
    ``chat_model.json`` and written the same way. A missing, unreadable or
    invalid file means the small model.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Final

from ..config.recall import TRANSLATION_MODEL_LARGE, TRANSLATION_MODEL_SMALL

_log = logging.getLogger(__name__)

TRANSLATION_MODEL_CAPABILITY: Final = "translation_model_v1"
CHOICES: Final = (TRANSLATION_MODEL_SMALL, TRANSLATION_MODEL_LARGE)
_FILE: Final = "translation_model.json"
_VERSION: Final = 1
_MAX_FILE_BYTES: Final = 256


class TranslationModelError(RuntimeError):
    """A stable, content-free failure code for the extension."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _dir() -> Path:
    """The extension folder the choice is kept in."""
    from ..keyvault import extension_sign

    return extension_sign._ext_dir()


def load() -> str:
    """Returns the stored choice, or the small model when the file is missing, unreadable or invalid."""
    path = _dir() / _FILE
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return TRANSLATION_MODEL_SMALL
    except OSError:
        _log.warning("extension translation model: %s unreadable; using the small model", _FILE)
        return TRANSLATION_MODEL_SMALL
    try:
        data = json.loads(raw[: _MAX_FILE_BYTES + 1].decode("utf-8"))
        if len(raw) > _MAX_FILE_BYTES or not isinstance(data, dict) or data.get("version") != _VERSION:
            raise ValueError
        choice = data.get("model")
        if choice not in CHOICES:
            raise ValueError
    except (UnicodeDecodeError, ValueError):
        _log.warning("extension translation model: %s invalid; using the small model", _FILE)
        return TRANSLATION_MODEL_SMALL
    return str(choice)


def save(choice: str) -> None:
    """Stores ``choice``; refuses a value that is not one of :data:`CHOICES`."""
    from ..keyvault._extension_config import _validate_extension_dir
    from ..keyvault._storage import atomic_write

    if choice not in CHOICES:
        raise TranslationModelError("invalid_request")
    payload = json.dumps({"version": _VERSION, "model": choice}, sort_keys=True).encode("utf-8")
    directory = _dir()
    _validate_extension_dir(directory, create=True)
    try:
        atomic_write(directory / _FILE, payload)
    except OSError as exc:
        raise TranslationModelError("translation_model_not_saved") from exc
    _log.info("extension translation model: %s chosen", choice)


def status() -> dict[str, Any]:
    """Returns what the extension shows: the model that translates."""
    return {"model": load()}
