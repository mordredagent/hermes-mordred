"""The chat-session frames (``chat_sessions_v1``): scope, sealing, page refusal, server-chosen sessions."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.extension import api as extension_api
from hermes_mordred.extension import sessions
from hermes_mordred.extension.crypto import decrypt_message, encrypt_message_v2, key_id
from tests.extension._trust_helpers import authenticate

_EK = b"\x02" * 32
_CLI = "20261221_120000_cafebabe"


class _FakeWS:
    def __init__(self) -> None:
        self.closed = False
        self.sent: list[dict[str, Any]] = []

    async def send_str(self, data: str) -> None:
        self.sent.append(json.loads(data))


def _sealed(text: str, key: bytes = _EK) -> str:
    return encrypt_message_v2(key, text, key_id(key))


def _opened(content: str) -> Any:
    return json.loads(decrypt_message(_EK, content))


def _extension(chat_handler: Any = None) -> extension_api._Connection:
    conn = extension_api._Connection(_FakeWS(), chat_handler or _echo)
    authenticate(conn, _EK)
    return conn


def _page(chat_handler: Any = None) -> extension_api._Connection:
    conn = extension_api._Connection(_FakeWS(), chat_handler or _echo, page_token="page-token")
    asyncio.run(conn.dispatch(json.dumps({"type": "auth", "ext_token": "page-token"})))
    return conn


def _send(conn: extension_api._Connection, frame: dict[str, Any]) -> dict[str, Any]:
    async def run() -> None:
        await conn.dispatch(json.dumps(frame))
        while conn._chats:  # a chat reply streams from its own task
            await asyncio.gather(*list(conn._chats))

    asyncio.run(run())
    sent: list[dict[str, Any]] = conn.ws.sent  # type: ignore[attr-defined]
    return sent[-1]


seen_contexts: list[dict[str, Any]] = []


async def _echo(content: str, context: dict[str, Any]) -> Any:
    seen_contexts.append(dict(context))
    yield f"echo: {content}"


@pytest.fixture(autouse=True)
def _clear_seen() -> None:
    seen_contexts.clear()


@pytest.fixture
def cli_session(tmp_path: Path) -> str:
    """A CLI session in the same state.db: the extension must never reach it."""
    from hermes_state import SessionDB

    sessions.active_session()
    db = SessionDB(db_path=tmp_path / "state.db")
    db.create_session(_CLI, source="cli")
    db.append_message(_CLI, role="user", content="cli secret")
    db.close()
    return _CLI


def _talk(session_id: str, question: str = "q") -> None:
    sessions.append_messages(session_id, [{"role": "user", "content": question}, {"role": "assistant", "content": "a"}])


# --------------------------------------------------------------------------- #
# Capability                                                                  #
# --------------------------------------------------------------------------- #


def test_the_capability_is_advertised() -> None:
    assert "chat_sessions_v1" in extension_api._EXTENSION_CAPABILITIES
    assert extension_api.CHAT_SESSIONS_CAPABILITY == "chat_sessions_v1"


# --------------------------------------------------------------------------- #
# chat                                                                        #
# --------------------------------------------------------------------------- #


def test_chat_runs_in_the_named_session_and_chat_end_names_it() -> None:
    first = sessions.active_session()
    _talk(first)
    second = sessions.new_session()
    conn = _extension()

    end = _send(conn, {"id": "c1", "type": "chat", "content": "hi", "session_id": first})

    assert end == {"id": "c1", "type": "chat_end", "session_id": first}
    assert seen_contexts[-1]["session_id"] == first
    assert second != first


def test_chat_without_a_session_uses_the_active_one() -> None:
    end = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi"})
    assert end["session_id"] == sessions.active_session()


def test_the_client_context_never_chooses_the_session(cli_session: str) -> None:
    own = sessions.active_session()
    end = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi", "context": {"session_id": cli_session}})
    assert seen_contexts[-1]["session_id"] == own
    assert end["session_id"] == own


def test_chat_in_another_clients_session_is_refused(cli_session: str) -> None:
    reply = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi", "session_id": cli_session})
    assert reply == {"id": "c1", "type": "chat_error", "reason": "session_not_found"}
    assert seen_contexts == []


@pytest.mark.parametrize("bad", [42, ["x"], {"id": "x"}, True])
def test_a_session_id_that_is_not_a_string_is_invalid(bad: object) -> None:
    reply = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi", "session_id": bad})
    assert reply == {"id": "c1", "type": "chat_error", "reason": "invalid_request"}


def test_a_context_that_is_not_an_object_is_ignored() -> None:
    """A list ``context`` used to reach ``_augment_with_context``'s ``.get`` and crash the turn."""
    end = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi", "context": ["not", "a", "dict"]})
    assert end["type"] == "chat_end"
    assert seen_contexts[-1] == {"session_id": end["session_id"]}


def test_chat_when_sessions_are_unavailable_fails_visibly(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable() -> Any:
        raise sessions.SessionsUnavailable("sessions_unavailable")

    monkeypatch.setattr(sessions, "_session_db_class", unavailable)
    reply = _send(_extension(), {"id": "c1", "type": "chat", "content": "hi"})
    assert reply == {"id": "c1", "type": "chat_error", "reason": "sessions_unavailable"}


def test_the_page_chats_only_in_the_active_session() -> None:
    page = _page()
    end = _send(page, {"id": "c1", "type": "chat", "content": "hi"})
    assert end["session_id"] == sessions.active_session()
    refused = _send(page, {"id": "c2", "type": "chat", "content": "hi", "session_id": end["session_id"]})
    assert refused == {"id": "c2", "type": "chat_error", "reason": "page_session_forbidden"}


# --------------------------------------------------------------------------- #
# history_get / history_clear                                                 #
# --------------------------------------------------------------------------- #


def test_history_get_reads_the_named_session() -> None:
    first = sessions.active_session()
    _talk(first, "first question")
    second = sessions.new_session()
    _talk(second, "second question")

    reply = _send(_extension(), {"id": "h", "type": "history_get", "session_id": first})

    assert reply["session_id"] == first
    assert reply["turns"][0] == {"role": "user", "content": "first question"}
    assert _send(_extension(), {"id": "h", "type": "history_get"})["session_id"] == second


def test_history_of_another_clients_session_is_refused(cli_session: str) -> None:
    reply = _send(_extension(), {"id": "h", "type": "history_get", "session_id": cli_session})
    assert reply == {"id": "h", "type": "error", "reason": "session_not_found"}


def test_history_clear_deletes_and_answers_with_the_fresh_session() -> None:
    old = sessions.active_session()
    _talk(old)
    reply = _send(_extension(), {"id": "hc", "type": "history_clear"})
    assert reply["type"] == "history_cleared" and reply["ok"] is True
    assert reply["session_id"] != old and reply["session_id"] == sessions.active_session()
    with pytest.raises(sessions.SessionNotFound):
        sessions.load_messages(old)


def test_history_clear_of_another_clients_session_is_refused(cli_session: str) -> None:
    reply = _send(_extension(), {"id": "hc", "type": "history_clear", "session_id": cli_session})
    assert reply == {"id": "hc", "type": "error", "reason": "session_not_found"}


def test_the_page_cannot_name_a_session_for_history() -> None:
    page = _page()
    sid = sessions.active_session()
    for frame in ({"type": "history_get"}, {"type": "history_clear"}):
        reply = _send(page, {"id": "x", **frame, "session_id": sid})
        assert reply == {"id": "x", "type": "error", "reason": "page_session_forbidden"}
    assert _send(page, {"id": "y", "type": "history_get"})["session_id"] == sid


# --------------------------------------------------------------------------- #
# sessions_list / session_new / session_rename / session_delete               #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("mtype", ["sessions_list", "session_new", "session_rename", "session_delete"])
def test_the_page_never_reaches_the_session_frames(mtype: str) -> None:
    assert mtype not in extension_api._PAGE_ALLOWED
    reply = _send(_page(), {"id": "p", "type": mtype, "session_id": "x"})
    assert reply == {"id": "p", "type": "error", "reason": "page_session_forbidden"}


def test_sessions_list_is_sealed_and_holds_only_extension_sessions(cli_session: str) -> None:
    sid = sessions.active_session()
    _talk(sid, "Kestrel boards?")
    sessions.rename(sid, "Kestrel")

    reply = _send(_extension(), {"id": "l", "type": "sessions_list"})

    assert set(reply) == {"id", "type", "ok", "content"} and reply["ok"] is True
    assert "Kestrel" not in json.dumps(reply)
    body = _opened(reply["content"])
    assert body["truncated"] is False
    (item,) = body["sessions"]
    assert item["session_id"] == sid and item["title"] == "Kestrel" and item["preview"] == "Kestrel boards?"
    assert item["message_count"] == 2


@pytest.mark.parametrize(
    "frame",
    [
        {"limit": 0},
        {"limit": 201},
        {"limit": "10"},
        {"limit": True},
        {"offset": -1},
        {"offset": 1.5},
    ],
)
def test_sessions_list_bounds_are_checked(frame: dict[str, Any]) -> None:
    reply = _send(_extension(), {"id": "l", "type": "sessions_list", **frame})
    assert reply == {"id": "l", "type": "sessions_result", "ok": False, "error": "invalid_request"}


def test_sessions_list_pages() -> None:
    made = []
    for n in range(3):
        sid = sessions.new_session()
        _talk(sid, f"q{n}")
        made.append(sid)
    reply = _send(_extension(), {"id": "l", "type": "sessions_list", "limit": 2, "offset": 1})
    assert [s["session_id"] for s in _opened(reply["content"])["sessions"]] == made[::-1][1:3]


def test_sessions_list_fits_the_frame_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    for n in range(6):
        _talk(sessions.new_session(), f"question number {n}")
    monkeypatch.setattr(extension_api, "MAX_WS_FRAME_CHARS", 1200)
    reply = _send(_extension(), {"id": "l", "type": "sessions_list"})
    body = _opened(reply["content"])
    assert body["truncated"] is True and 0 < len(body["sessions"]) < 6
    assert len(extension_api._serialize_frame(reply)) <= 1200


def test_session_new_creates_one_and_reuses_an_empty_active_one() -> None:
    conn = _extension()
    first = _send(conn, {"id": "n1", "type": "session_new"})
    assert first["type"] == "session_created" and first["ok"] is True
    assert _send(conn, {"id": "n2", "type": "session_new"})["session_id"] == first["session_id"]
    _talk(first["session_id"])
    third = _send(conn, {"id": "n3", "type": "session_new"})
    assert third["session_id"] != first["session_id"] == sessions.list_sessions()[0]["session_id"]
    assert sessions.active_session() == third["session_id"]


def test_session_rename_takes_and_returns_a_sealed_title() -> None:
    sid = sessions.active_session()
    reply = _send(
        _extension(), {"id": "r", "type": "session_rename", "session_id": sid, "title": _sealed("  Trip   plans ")}
    )
    assert set(reply) == {"id", "type", "ok", "content"} and reply["ok"] is True
    assert _opened(reply["content"]) == {"session_id": sid, "title": "Trip plans"}


def test_session_rename_refusals_are_codes(cli_session: str) -> None:
    conn = _extension()
    sid = sessions.active_session()
    assert _send(conn, {"id": "r0", "type": "session_rename", "session_id": sid, "title": _sealed("Taken")})["ok"]
    _talk(sid)
    other = sessions.new_session()

    cases = [
        ({"session_id": sid, "title": "plaintext"}, "invalid_request"),
        ({"session_id": sid}, "invalid_request"),
        ({"session_id": 7, "title": _sealed("x")}, "invalid_request"),
        ({"session_id": sid, "title": _sealed("x", b"\x03" * 32)}, "undecryptable"),
        ({"session_id": cli_session, "title": _sealed("x")}, "session_not_found"),
        ({"session_id": other, "title": _sealed("Taken")}, "title_in_use"),
        ({"session_id": other, "title": _sealed("x" * 101)}, "title_invalid"),
        ({"session_id": other, "title": _sealed("x" * extension_api._MAX_SEALED_TITLE_CHARS)}, "title_invalid"),
    ]
    for fields, code in cases:
        reply = _send(conn, {"id": "r", "type": "session_rename", **fields})
        assert reply == {"id": "r", "type": "session_renamed", "ok": False, "error": code}, fields


def test_session_rename_needs_the_socket_key() -> None:
    conn = _extension()
    conn._session_key = None
    reply = _send(conn, {"id": "r", "type": "session_rename", "session_id": "x", "title": "y"})
    assert reply == {"id": "r", "type": "session_renamed", "ok": False, "error": "encryption_key_unavailable"}
    listed = _send(conn, {"id": "l", "type": "sessions_list"})
    assert listed == {"id": "l", "type": "sessions_result", "ok": False, "error": "encryption_key_unavailable"}


def test_session_delete_removes_only_extension_sessions(cli_session: str) -> None:
    sid = sessions.active_session()
    _talk(sid)
    conn = _extension()

    assert _send(conn, {"id": "d", "type": "session_delete", "session_id": sid}) == {
        "id": "d",
        "type": "session_deleted",
        "ok": True,
    }
    for target, code in ((sid, "session_not_found"), (cli_session, "session_not_found"), (None, "invalid_request")):
        reply = _send(conn, {"id": "d", "type": "session_delete", "session_id": target})
        assert reply == {"id": "d", "type": "session_deleted", "ok": False, "error": code}

    from hermes_state import SessionDB

    db = SessionDB(db_path=Path(sessions._state_db_path()))
    try:
        assert db.get_session(cli_session) is not None
    finally:
        db.close()


def test_session_frames_report_unavailable_sessions(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable() -> Any:
        raise sessions.SessionsUnavailable("sessions_unavailable")

    monkeypatch.setattr(sessions, "_session_db_class", unavailable)
    conn = _extension()
    for frame, reply_type in (
        ({"type": "sessions_list"}, "sessions_result"),
        ({"type": "session_new"}, "session_created"),
        ({"type": "session_rename", "session_id": "x", "title": _sealed("t")}, "session_renamed"),
        ({"type": "session_delete", "session_id": "x"}, "session_deleted"),
    ):
        reply = _send(conn, {"id": "u", **frame})
        assert reply == {"id": "u", "type": reply_type, "ok": False, "error": "sessions_unavailable"}
    assert _send(conn, {"id": "c", "type": "history_clear"}) == {
        "id": "c",
        "type": "error",
        "reason": "sessions_unavailable",
    }


def test_dispatch_returns_before_the_chat_session_is_resolved(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first resolve in a process opens state.db (and may import the old store): never on dispatch."""
    import threading

    release = threading.Event()
    real = sessions.resolve

    def slow(requested: str | None) -> str:
        release.wait(timeout=10)
        return real(requested)

    monkeypatch.setattr(sessions, "resolve", slow)
    conn = _extension()

    async def run() -> list[dict[str, Any]]:
        await asyncio.wait_for(conn.dispatch(json.dumps({"id": "c1", "type": "chat", "content": "hi"})), timeout=2)
        assert conn._chats and not conn.ws.sent  # type: ignore[attr-defined]
        release.set()
        await asyncio.gather(*list(conn._chats))
        return conn.ws.sent  # type: ignore[attr-defined,no-any-return]

    sent = asyncio.run(run())
    assert sent[-1] == {"id": "c1", "type": "chat_end", "session_id": sessions.active_session()}


def test_a_refused_session_is_reported_from_the_stream_task(cli_session: str) -> None:
    conn = _extension()

    async def run() -> None:
        await conn.dispatch(json.dumps({"id": "c1", "type": "chat", "content": "hi", "session_id": cli_session}))
        assert conn._chats  # the refusal comes from the task, not from dispatch
        await asyncio.gather(*list(conn._chats))

    asyncio.run(run())
    assert conn.ws.sent[-1] == {"id": "c1", "type": "chat_error", "reason": "session_not_found"}  # type: ignore[attr-defined]


def test_requests_without_a_session_id_work_when_the_latest_conversation_moved(tmp_path: Path) -> None:
    from hermes_state import SessionDB

    moved = sessions.active_session()
    _talk(moved)
    db = SessionDB(db_path=tmp_path / "state.db")
    db.end_session(moved, "compression")
    db.create_session(_CLI, source="cli", parent_session_id=moved)
    db.append_message(_CLI, role="user", content="cli secret")
    db.close()

    reply = _send(_extension(), {"id": "h", "type": "history_get"})
    assert "cli secret" not in str(reply) and reply["type"] != "error"
    active = sessions.active_session()
    assert active not in (moved, _CLI)
    named = _send(_extension(), {"id": "h2", "type": "history_get", "session_id": moved})
    assert named == {"id": "h2", "type": "error", "reason": "session_not_found"}
