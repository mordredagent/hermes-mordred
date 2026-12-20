"""The model that translates page selections: the small local model (Bonsai) or the large one (Gemma).

The extension's settings let the user choose; recommendations keep the small
model whatever the choice (:meth:`hermes_mordred.recall.service.RecallService.translate`).

Storage
    ``<hermes home>/extension/translation_model.json`` holds the choice
    (:class:`.local_model_choice.LocalModelChoice`). A missing, unreadable or
    invalid file means the small model.
"""

from __future__ import annotations

from typing import Any, Final

from .local_model_choice import CHOICES, LocalModelChoice, LocalModelChoiceError

TRANSLATION_MODEL_CAPABILITY: Final = "translation_model_v1"
TranslationModelError = LocalModelChoiceError
_STORE: Final = LocalModelChoice("translation_model.json", "translation", "translation_model_not_saved")

__all__ = ["CHOICES", "TRANSLATION_MODEL_CAPABILITY", "TranslationModelError", "load", "save", "status"]


def load() -> str:
    """Returns the stored choice, or the small model when the file is missing, unreadable or invalid."""
    return _STORE.load()


def save(choice: object) -> None:
    """Stores ``choice``; refuses a value that is not one of :data:`CHOICES`."""
    _STORE.save(choice)


def status() -> dict[str, Any]:
    """Returns what the extension shows: the model that translates."""
    return {"model": load()}
