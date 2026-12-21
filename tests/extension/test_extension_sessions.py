"""The extension chat's conversations as Hermes sessions in state.db (real SessionDB, temp home)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.extension import _windows_storage, crypto, history, pairing, sessions


@pytest.fixture
def home(tmp_path: Path) -> Path:
    return tmp_path  # the autouse fixture points HERMES_HOME here


@pytest.fixture
def other_db(home: Path) -> Any:
    """A second handle on the same state.db, as another Hermes client (the CLI) would hold."""
    from hermes_state import SessionDB

    sessions.active_session()  # creates state.db the way the extension does
    db = SessionDB(db_path=home / "state.db")
    yield db
    db.close()


def _turn(question: str, answer: str) -> list[dict[str, Any]]:
    return [{"role": "user", "content": question}, {"role": "assistant", "content": answer}]


def _talk(session_id: str, question: str = "q", answer: str = "a") -> None:
    sessions.append_messages(session_id, _turn(question, answer))


# --------------------------------------------------------------------------- #
# Scope                                                                       #
# --------------------------------------------------------------------------- #


def test_another_clients_session_is_refused_everywhere(other_db: Any) -> None:
    other_db.create_session("20261221_120000_cafebabe", source="cli")
    other_db.append_message("20261221_120000_cafebabe", role="user", content="cli secret")
    cli = "20261221_120000_cafebabe"

    for call in (
        lambda: sessions.resolve(cli),
        lambda: sessions.load_messages(cli),
        lambda: sessions.append_messages(cli, _turn("x", "y")),
        lambda: sessions.rename(cli, "mine now"),
        lambda: sessions.delete(cli),
        lambda: sessions.projected_history(cli),
        lambda: sessions.clear(cli),
    ):
        with pytest.raises(sessions.SessionNotFound):
            call()

    assert other_db.get_session(cli)["title"] is None
    assert [m["content"] for m in other_db.get_messages(cli)] == ["cli secret"]
    assert all(item["session_id"] != cli for item in sessions.list_sessions())


@pytest.mark.parametrize("bad", ["", "../state.db", "a" * 200, "x y", "id\n", "' OR 1=1 --"])
def test_malformed_ids_are_refused_before_any_query(bad: str) -> None:
    with pytest.raises(sessions.SessionNotFound):
        sessions.resolve(bad)


def test_an_unknown_id_is_not_found() -> None:
    with pytest.raises(sessions.SessionNotFound):
        sessions.load_messages("20261221_120000_deadbeef")


# --------------------------------------------------------------------------- #
# The active session                                                          #
# --------------------------------------------------------------------------- #


def test_the_first_use_creates_one_session_in_hermes_format() -> None:
    first = sessions.active_session()
    assert sessions.active_session() == first
    assert sessions.resolve(None) == first
    date, clock, tail = first.split("_")
    assert len(date) == 8 and len(clock) == 6 and len(tail) == 8


def test_a_new_session_becomes_active_and_empty_ones_do_not_pile_up() -> None:
    first = sessions.active_session()
    assert sessions.new_session() == first  # still empty: reused
    _talk(first)
    second = sessions.new_session()
    assert second != first
    assert sessions.active_session() == second
    assert sessions.new_session() == second  # still empty: reused


def test_the_active_session_is_the_one_with_the_latest_activity() -> None:
    older = sessions.active_session()
    _talk(older, "older")
    newer = sessions.new_session()
    _talk(newer, "newer")
    time.sleep(0.01)
    _talk(older, "back to the older one")
    assert sessions.active_session() == older


# --------------------------------------------------------------------------- #
# Messages                                                                    #
# --------------------------------------------------------------------------- #


def test_append_and_load_round_trip_tool_calls_and_reasoning() -> None:
    sid = sessions.active_session()
    call = {"id": "c1", "type": "function", "function": {"name": "mordred_memory_search", "arguments": "{}"}}
    written = sessions.append_messages(
        sid,
        [
            {"role": "user", "content": "how many?", "api_content": "how many?\n\n[Mordred memory]\n- 3"},
            {"role": "assistant", "content": "", "tool_calls": [call], "reasoning": "look it up"},
            {"role": "tool", "content": "3 boards", "tool_call_id": "c1", "tool_name": "mordred_memory_search"},
            {"role": "assistant", "content": [{"type": "text", "text": "Three."}], "finish_reason": "stop"},
            {"role": "assistant", "content": "(empty)", "_empty_recovery_synthetic": True},
        ],
    )

    loaded = sessions.load_messages(sid)
    assert written == 4
    assert [m["role"] for m in loaded] == ["user", "assistant", "tool", "assistant"]
    assert loaded[0]["content"] == "how many?"
    assert loaded[0]["api_content"].endswith("- 3")
    assert loaded[1]["tool_calls"] == [call] and loaded[1]["reasoning"] == "look it up"
    assert loaded[2]["tool_call_id"] == "c1" and loaded[2]["tool_name"] == "mordred_memory_search"
    assert loaded[3]["content"] == "Three." and loaded[3]["finish_reason"] == "stop"


def test_projection_is_user_and_assistant_text_with_status_and_session() -> None:
    empty = sessions.projected_history(None)
    assert empty.turns == [] and empty.status == "empty" and empty.session_id == sessions.active_session()

    sessions.append_messages(
        empty.session_id,
        [
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [{"type": "text", "text": "answer"}]},
            {"role": "tool", "content": "ignored", "tool_call_id": "t"},
        ],
    )
    loaded = sessions.projected_history(empty.session_id)
    assert loaded.turns == [{"role": "user", "content": "q"}, {"role": "assistant", "content": "answer"}]
    assert loaded.status == "ok"


# --------------------------------------------------------------------------- #
# Listing                                                                     #
# --------------------------------------------------------------------------- #


def test_the_list_holds_sessions_with_messages_newest_activity_first() -> None:
    first = sessions.active_session()
    _talk(first, "[active browser tab: https://example.com/a]\n\nWhat is on this page?")
    second = sessions.new_session()
    _talk(second, "[selected text on page]\nline one\n\nline two\n\nTranslate this")
    sessions.new_session()  # empty: not listed

    items = sessions.list_sessions()

    assert [item["session_id"] for item in items] == [second, first]
    assert items[0]["preview"] == "Translate this"
    assert items[1]["preview"] == "What is on this page?"
    assert set(items[0]) == {"session_id", "title", "preview", "started_at", "last_active", "message_count"}
    assert items[0]["message_count"] == 2 and items[0]["title"] == ""
    assert items[0]["last_active"] >= items[0]["started_at"]


def test_the_list_is_bounded_and_pages() -> None:
    made = []
    for n in range(5):
        sid = sessions.new_session()
        _talk(sid, f"question {n}")
        made.append(sid)
    assert [i["session_id"] for i in sessions.list_sessions(limit=2)] == made[::-1][:2]
    assert [i["session_id"] for i in sessions.list_sessions(limit=2, offset=2)] == made[::-1][2:4]
    assert len(sessions.list_sessions(limit=10_000)) == 5  # capped at MAX_LIST_LIMIT, not refused


def test_a_long_first_question_is_cut_in_the_preview() -> None:
    sid = sessions.active_session()
    _talk(sid, "word " * 40)
    (item,) = sessions.list_sessions()
    assert item["preview"].endswith("...") and len(item["preview"]) == sessions.PREVIEW_CHARS + 3


# --------------------------------------------------------------------------- #
# Rename, delete, clear                                                       #
# --------------------------------------------------------------------------- #


def test_rename_is_cleaned_by_hermes_and_kept_unique() -> None:
    first = sessions.active_session()
    _talk(first)
    assert sessions.rename(first, "  Budget\u200b   talk ") == "Budget talk"
    assert sessions.list_sessions()[0]["title"] == "Budget talk"

    second = sessions.new_session()
    _talk(second)
    with pytest.raises(sessions.TitleInUse):
        sessions.rename(second, "Budget talk")
    with pytest.raises(sessions.TitleInvalid):
        sessions.rename(second, "x" * 101)
    assert sessions.rename(first, "") == ""
    assert {i["title"] for i in sessions.list_sessions()} == {""}


def test_delete_removes_the_session_and_its_messages(other_db: Any) -> None:
    sid = sessions.active_session()
    _talk(sid)
    sessions.delete(sid)
    assert other_db.get_session(sid) is None
    assert other_db.get_messages(sid) == []
    with pytest.raises(sessions.SessionNotFound):
        sessions.delete(sid)


def test_clear_deletes_the_conversation_and_starts_an_empty_active_one(other_db: Any) -> None:
    old = sessions.active_session()
    _talk(old)
    kept = sessions.new_session()
    _talk(kept, "keep me")
    time.sleep(0.01)
    _talk(old, "latest")

    fresh = sessions.clear(None)  # an old client's "clear history": the active session

    assert other_db.get_session(old) is None
    assert fresh not in (old, kept)
    assert sessions.active_session() == fresh
    assert sessions.projected_history(None).turns == []
    assert [i["session_id"] for i in sessions.list_sessions()] == [kept]


# --------------------------------------------------------------------------- #
# Compression                                                                 #
# --------------------------------------------------------------------------- #


def test_a_compressed_conversation_resolves_to_its_tip_and_loads_whole(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root, "before compression", "early answer")
    other_db.end_session(root, "compression")
    tip = "20261221_130000_0badf00d"
    other_db.create_session(tip, source="extension", parent_session_id=root)
    other_db.append_message(tip, role="user", content="after compression")

    assert sessions.resolve(root) == tip
    assert [m["content"] for m in sessions.load_messages(tip)] == [
        "before compression",
        "early answer",
        "after compression",
    ]
    assert sessions.rename(root, "Long talk") == "Long talk"
    assert other_db.get_session(tip)["title"] == "Long talk"
    sessions.delete(root)  # the whole conversation, whichever part is named
    assert other_db.get_session(root) is None and other_db.get_session(tip) is None


def test_a_tip_owned_by_another_client_is_not_followed(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root)
    other_db.end_session(root, "compression")
    other_db.create_session("20261221_130000_c0ffee00", source="cli", parent_session_id=root)
    assert sessions.resolve(root) == root


# --------------------------------------------------------------------------- #
# Availability                                                                #
# --------------------------------------------------------------------------- #


def test_an_unopenable_database_is_unavailable_and_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    real = sessions._session_db_class

    def refuse() -> Any:
        raise sessions.SessionsUnavailable("sessions_unavailable")

    monkeypatch.setattr(sessions, "_session_db_class", refuse)
    with pytest.raises(sessions.SessionsUnavailable):
        sessions.resolve(None)
    assert sessions.projected_history(None) == sessions.SessionProjection([], "unavailable", None)

    monkeypatch.setattr(sessions, "_session_db_class", real)
    assert sessions.resolve(None)  # the failure was not cached


def test_a_failing_open_is_reported_as_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken:
        def __init__(self, **_kwargs: Any) -> None:
            raise OSError("disk I/O error at /Users/someone/.hermes/state.db")

    monkeypatch.setattr(sessions, "_session_db_class", lambda: Broken)
    with pytest.raises(sessions.SessionsUnavailable) as raised:
        sessions.active_session()
    assert str(raised.value) == "sessions_unavailable"


def test_armed_encryption_without_sqlcipher_never_opens_state_db(home: Path) -> None:
    """A process whose sqlite3 is the stdlib module must not create or open state.db once encryption is armed."""
    marker = home / "mordred" / "db-encryption.marker"
    marker.parent.mkdir()
    marker.write_bytes(b"1\n")

    with pytest.raises(sessions.SessionsUnavailable):
        sessions.active_session()
    assert not (home / "state.db").exists()


# --------------------------------------------------------------------------- #
# The old single-conversation store                                           #
# --------------------------------------------------------------------------- #


def _write_legacy(home: Path, messages: Any) -> Path:
    paired = pairing.ensure_master()
    path = home / "extension" / "history.enc"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(crypto.encrypt_message(paired.aes_key, json.dumps(messages)), encoding="utf-8")
    return path


def test_the_old_conversation_is_imported_then_removed(home: Path) -> None:
    old = [*_turn("old question", "old answer"), *_turn("second", "reply")]
    path = _write_legacy(home, old)

    projection = sessions.projected_history(None)

    assert projection.turns == old
    assert not path.exists()
    assert [i["preview"] for i in sessions.list_sessions()] == ["old question"]


def test_an_undecryptable_old_store_is_left_in_place(home: Path) -> None:
    path = _write_legacy(home, _turn("q", "a"))
    path.write_text("\U0001f512ENC:v1:not-a-real-envelope", encoding="utf-8")
    before = path.read_bytes()

    assert sessions.projected_history(None).turns == []
    assert path.read_bytes() == before
    assert sessions.list_sessions() == []


def test_an_unpaired_old_store_is_left_in_place(home: Path) -> None:
    path = _write_legacy(home, _turn("q", "a"))
    pairing.clear_pairing()
    before = path.read_bytes()

    assert sessions.projected_history(None).status == "empty"
    assert path.read_bytes() == before


def test_a_failed_import_leaves_the_old_store_and_no_partial_session(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy(home, [*_turn("q1", "a1"), *_turn("q2", "a2")])
    before = path.read_bytes()
    real = sessions._append_one
    calls = {"n": 0}

    def flaky(db: Any, session_id: str, msg: dict[str, Any]) -> None:
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("database is locked")
        real(db, session_id, msg)

    monkeypatch.setattr(sessions, "_append_one", flaky)
    assert sessions.projected_history(None).turns == []
    assert path.read_bytes() == before
    assert sessions.list_sessions() == []


def test_an_old_store_that_cannot_be_removed_is_kept_and_not_duplicated(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy(home, _turn("q", "a"))
    real_clear = history.clear

    def refuse() -> None:
        raise _windows_storage.ExtensionStorageError("unsafe", "validate_object")

    monkeypatch.setattr(history, "clear", refuse)
    with pytest.raises(_windows_storage.ExtensionStorageError):
        sessions.active_session()
    assert path.exists()

    monkeypatch.setattr(history, "clear", real_clear)
    assert sessions.projected_history(None).turns == _turn("q", "a")
    assert len(sessions.list_sessions()) == 1  # imported once, not once per try
    assert not path.exists()


def test_an_old_store_that_stays_after_clear_is_not_imported_again(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """On POSIX ``history.clear`` ignores an OSError: a store still there would be imported at every start."""
    path = _write_legacy(home, _turn("q", "a"))
    monkeypatch.setattr(history, "clear", lambda: None)  # the unlink failed quietly

    for _ in range(2):  # two process starts
        sessions.close()
        assert sessions.projected_history(None).turns == []
        assert path.exists()
    assert sessions.list_sessions() == []


def test_the_old_store_reports_whether_it_is_there(home: Path) -> None:
    assert history.exists() is False
    path = _write_legacy(home, _turn("q", "a"))
    assert history.exists() is True
    path.unlink()
    path.symlink_to(home / "missing")
    assert history.exists() is True  # a dangling link is still a store left behind
