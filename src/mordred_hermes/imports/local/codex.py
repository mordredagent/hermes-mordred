"""Codex rollouts: ``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl``.

``session_meta`` names the session, the folder it worked in (``cwd``) and how it
started (``source``). Only interactive sessions are read: a ``codex exec`` run
(``"exec"``) or a subagent thread (an object with a ``subagent`` key) yields no
transcript. The owner's turns are what the owner typed: ``event_msg`` rows of
type ``item_completed`` whose item is a ``UserMessage``, by their ``text`` parts.
``response_item`` rows from ``user`` are not read, because they also carry
injected context such as AGENTS.md. The agent's turns are ``response_item``
rows whose payload is a ``message`` from ``assistant``. Reasoning, tool calls,
tool output and token counts are skipped: they dominate the bytes and are not
something the user said or was told. An entry's key is its ordinal among the
kept turns, so an appended rollout keeps the keys it had.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

from ._jsonl import rows
from ._model import Entry, Transcript, clean_text, iso_seconds, safe_key, title_of

GLOB = "rollout-*.jsonl"


def _text(payload: dict[str, Any]) -> str:
    chunks: list[str] = []
    for item in payload.get("content") or []:
        text = item.get("text") if isinstance(item, dict) else item
        if isinstance(text, str):
            chunks.append(text)
    return clean_text("\n".join(chunks))


def _read_typed_text(item: dict[str, Any]) -> str:
    """What the owner typed: the ``text`` parts of a ``UserMessage`` item, joined by newlines and cleaned."""
    parts = item.get("content") or []
    return clean_text(
        "\n".join(
            part["text"]
            for part in parts
            if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str)
        )
    )


def _is_exec_or_subagent(source: object) -> bool:
    """Whether a ``session_meta`` source marks a ``codex exec`` run or a subagent thread."""
    return source == "exec" or (isinstance(source, dict) and "subagent" in source)


def _read_turn(row_type: object, payload: dict[str, Any]) -> tuple[Literal["owner", "agent"], str] | None:
    """The role and text of a typed owner turn or an assistant message; ``None`` for any other row."""
    if row_type == "event_msg" and payload.get("type") == "item_completed":
        item = payload.get("item")
        if isinstance(item, dict) and item.get("type") == "UserMessage":
            return "owner", _read_typed_text(item)
    if row_type == "response_item" and payload.get("type") == "message" and payload.get("role") == "assistant":
        return "agent", _text(payload)
    return None


def files(root: Path) -> Iterator[Path]:
    yield from sorted(root.rglob(GLOB))


def read(path: Path) -> list[Transcript]:
    session: str | None = None
    place = ""
    entries: list[Entry] = []
    for row in rows(path):
        payload = row.get("payload")
        if not isinstance(payload, dict):
            continue
        if row.get("type") == "session_meta" and session is None:
            if _is_exec_or_subagent(payload.get("source")):
                return []
            session = str(payload.get("id") or payload.get("session_id") or "") or None
            place = payload["cwd"] if isinstance(payload.get("cwd"), str) else ""
            continue
        turn = _read_turn(row.get("type"), payload)
        if turn is None or not turn[1]:
            continue
        role, text = turn
        entries.append(
            Entry(key=f"{len(entries) + 1:06d}", role=role, sent_at=iso_seconds(row.get("timestamp")), text=text)
        )
    if not entries:
        return []
    kept = tuple(entries)
    return [Transcript(key=safe_key(session or path.stem, path.stem), title=title_of(kept), entries=kept, place=place)]
