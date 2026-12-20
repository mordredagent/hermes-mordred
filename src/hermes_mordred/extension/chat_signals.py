"""What a chat handler yields besides answer text, for the server to turn into frames."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ChatLoading:
    """The chat's local model has to load before the turn runs (sent as ``chat_loading``)."""


@dataclass(frozen=True)
class ChatAnsweredBy:
    """The local model that answered the turn, ``small`` or ``large`` (sent in ``chat_end``); ``None`` for Venice."""

    model: str | None


ChatItem = str | ChatLoading | ChatAnsweredBy
