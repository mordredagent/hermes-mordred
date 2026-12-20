"""A stored choice between the small local model (Bonsai) and the large one (Gemma).

The extension lets the user choose it for translation (:mod:`.translation_model`) and
for the chat (:mod:`.chat_model`). Each choice is one small JSON file in
``<hermes home>/extension/``, written atomically. A missing, unreadable or invalid
file means the small model.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Final

from ..config.recall import LOCAL_MODEL_LARGE, LOCAL_MODEL_SMALL

_log = logging.getLogger(__name__)

CHOICES: Final = (LOCAL_MODEL_SMALL, LOCAL_MODEL_LARGE)
_VERSION: Final = 1
_MAX_FILE_BYTES: Final = 256


class LocalModelChoiceError(RuntimeError):
    """A stable, content-free failure code for the extension."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _dir() -> Path:
    """Returns the extension folder the choices are kept in."""
    from ..keyvault import extension_sign

    return extension_sign._ext_dir()


class LocalModelChoice:
    """One stored choice: its file name, the name it is logged under, and the code a failed save raises."""

    def __init__(self, file_name: str, label: str, not_saved_code: str) -> None:
        self.file_name = file_name
        self.label = label
        self.not_saved_code = not_saved_code

    def load(self) -> str:
        """Returns the stored choice, or the small model when the file is missing, unreadable or invalid."""
        path = _dir() / self.file_name
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return LOCAL_MODEL_SMALL
        except OSError:
            _log.warning("extension %s model: %s unreadable; using the small model", self.label, self.file_name)
            return LOCAL_MODEL_SMALL
        try:
            data = json.loads(raw[: _MAX_FILE_BYTES + 1].decode("utf-8"))
            if len(raw) > _MAX_FILE_BYTES or not isinstance(data, dict) or data.get("version") != _VERSION:
                raise ValueError
            choice = data.get("model")
            if choice not in CHOICES:
                raise ValueError
        except (UnicodeDecodeError, ValueError):
            _log.warning("extension %s model: %s invalid; using the small model", self.label, self.file_name)
            return LOCAL_MODEL_SMALL
        return str(choice)

    def save(self, choice: object) -> None:
        """Stores ``choice``; refuses a value that is not one of :data:`CHOICES`."""
        from ..keyvault._extension_config import _validate_extension_dir
        from ..keyvault._storage import atomic_write

        if choice not in CHOICES:
            raise LocalModelChoiceError("invalid_request")
        payload = json.dumps({"version": _VERSION, "model": choice}, sort_keys=True).encode("utf-8")
        directory = _dir()
        _validate_extension_dir(directory, create=True)
        try:
            atomic_write(directory / self.file_name, payload)
        except OSError as exc:
            raise LocalModelChoiceError(self.not_saved_code) from exc
        _log.info("extension %s model: %s chosen", self.label, choice)
