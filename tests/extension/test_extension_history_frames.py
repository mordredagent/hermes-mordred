"""Bounded server frames for projected extension conversation history."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from hermes_mordred.extension import extension_api, extension_pairing, sessions


@pytest.fixture(autouse=True)
def _paired_home(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    # Hermes' master key encrypts the history.
    extension_pairing.ensure_master()


def _frame(payload: dict[str, Any]) -> str:
    return extension_api._serialize_frame(payload)


def test_history_at_exact_frame_limit_is_complete() -> None:
    turns = [
        {"role": "user", "content": "old"},
        {"role": "assistant", "content": "new"},
    ]
    complete = {
        "id": "history-1",
        "type": "history_result",
        "status": "ok",
        "turns": turns,
        "truncated": False,
    }

    result = extension_api._bounded_history_result(
        "history-1",
        turns,
        max_chars=len(_frame(complete)),
    )

    assert result == complete


def test_history_returns_the_longest_complete_newest_suffix() -> None:
    turns = [
        {"role": "user", "content": "old" * 40},
        {"role": "assistant", "content": "middle"},
        {"role": "user", "content": "newest"},
    ]
    expected = {
        "id": "history-2",
        "type": "history_result",
        "status": "ok",
        "turns": turns[-2:],
        "truncated": True,
    }

    result = extension_api._bounded_history_result(
        "history-2",
        turns,
        max_chars=len(_frame(expected)),
    )

    assert result == expected
    assert len(_frame(result)) <= len(_frame(expected))


def test_unicode_uses_the_same_ascii_count_as_the_wire_frame() -> None:
    turns = [{"role": "user", "content": "履歴🙂"}]
    complete = {
        "id": "unicode",
        "type": "history_result",
        "status": "ok",
        "turns": turns,
        "truncated": False,
    }
    encoded = _frame(complete)

    assert encoded.isascii()
    assert len(encoded) == len(encoded.encode("ascii"))
    assert (
        extension_api._bounded_history_result(
            "unicode",
            turns,
            max_chars=len(encoded),
        )
        == complete
    )


def test_single_oversized_newest_turn_yields_an_empty_suffix() -> None:
    turns = [{"role": "assistant", "content": "x" * 1000}]
    empty = {
        "id": "huge",
        "type": "history_result",
        "status": "ok",
        "turns": [],
        "truncated": True,
    }
    limit = len(_frame(empty)) + 10

    result = extension_api._bounded_history_result("huge", turns, max_chars=limit)

    assert result == empty
    assert len(_frame(result)) <= limit


class _FakeWS:
    closed = False

    def __init__(self) -> None:
        self.raw: list[str] = []

    async def send_str(self, data: str) -> None:
        self.raw.append(data)


def test_serving_a_suffix_does_not_modify_the_stored_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    messages = [
        {"role": "user", "content": "old" * 80},
        {"role": "assistant", "content": "newest"},
    ]
    sid = sessions.active_session()
    sessions.append_messages(sid, messages)
    expected_suffix = {
        "id": "persist",
        "type": "history_result",
        "status": "ok",
        "turns": [messages[-1]],
        "truncated": True,
        "session_id": sid,
    }
    monkeypatch.setattr(extension_api, "MAX_WS_FRAME_CHARS", len(_frame(expected_suffix)))
    ws = _FakeWS()
    connection = extension_api._Connection(ws, lambda *_: None)

    asyncio.run(connection._on_history_get({"id": "persist", "type": "history_get"}))

    assert json.loads(ws.raw[-1]) == expected_suffix
    assert len(ws.raw[-1]) <= extension_api.MAX_WS_FRAME_CHARS
    assert [{"role": m["role"], "content": m["content"]} for m in sessions.load_messages(sid)] == messages


def test_undecryptable_history_is_flagged_additively() -> None:
    """``messages``/``turns`` stay a list for older clients; the outcome rides
    alongside it as an additive field."""
    result = extension_api._bounded_history_result("h", [], status="undecryptable")

    assert result == {
        "id": "h",
        "type": "history_result",
        "status": "undecryptable",
        "turns": [],
        "truncated": False,
    }


def test_the_session_id_is_additive_and_counted_in_the_bound() -> None:
    turns = [{"role": "user", "content": "a" * 50}, {"role": "assistant", "content": "b"}]
    complete = extension_api._bounded_history_result("s", turns, session_id="20261221_120000_cafebabe")
    assert complete["session_id"] == "20261221_120000_cafebabe" and complete["truncated"] is False

    limit = len(_frame(complete)) - 1
    bounded = extension_api._bounded_history_result("s", turns, max_chars=limit, session_id="20261221_120000_cafebabe")
    assert bounded["truncated"] is True and bounded["session_id"] == "20261221_120000_cafebabe"
    assert len(_frame(bounded)) <= limit
    assert "session_id" not in extension_api._bounded_history_result("s", turns)
