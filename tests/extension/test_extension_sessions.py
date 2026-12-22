"""The extension chat's conversations as Hermes sessions in state.db (real SessionDB, temp home)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred.extension import _windows_storage, crypto, history, pairing, sessions
from hermes_mordred.privacy_check import _reader_sessions, egress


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


def test_only_question_and_answer_text_is_stored(other_db: Any) -> None:
    sid = sessions.active_session()
    call = {"id": "c1", "type": "function", "function": {"name": "mordred_memory_search", "arguments": "{}"}}
    written = sessions.append_messages(
        sid,
        [
            {"role": "user", "content": "how many?", "api_content": "how many?\n\n[Mordred memory]\n- zirconium"},
            {"role": "assistant", "content": "", "tool_calls": [call], "reasoning": "ponder"},
            {"role": "tool", "content": "zirconium boards", "tool_call_id": "c1", "tool_name": "mordred_memory_search"},
            {
                "role": "assistant",
                "content": [{"type": "text", "text": "Three."}, {"type": "image_url", "image_url": {"url": "x"}}],
                "reasoning": "ponder",
                "finish_reason": "stop",
                "timestamp": 1_700_000_000.5,
            },
            {"role": "assistant", "content": "(empty)", "_empty_recovery_synthetic": True},
            {"role": "system", "content": "rules"},
            "not a message",
        ],
    )

    rows = other_db.get_messages(sid)
    assert written == 2
    assert [(m["role"], m["content"]) for m in rows] == [("user", "how many?"), ("assistant", "Three.\n[screenshot]")]
    assert rows[1]["timestamp"] == 1_700_000_000.5
    for row in rows:
        for key in ("tool_calls", "tool_name", "api_content", "reasoning", "reasoning_content", "finish_reason"):
            assert not row.get(key), key
    assert other_db.search_messages("Three")  # the search works, and finds none of the rest
    assert other_db.search_messages("zirconium") == [] and other_db.search_messages("ponder") == []


def test_an_assistant_message_with_tool_calls_keeps_its_words_only(other_db: Any) -> None:
    sid = sessions.active_session()
    call = {"id": "c1", "type": "function", "function": {"name": "t", "arguments": "{}"}}
    sessions.append_messages(sid, [{"role": "assistant", "content": "Let me look.", "tool_calls": [call]}])
    (row,) = other_db.get_messages(sid)
    assert row["content"] == "Let me look." and not row.get("tool_calls")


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


class _LoopDb:
    """A store that takes one message at a time, as Hermes 0.19.0 does."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def append_message(self, **kwargs: Any) -> None:
        self.calls.append(("one", kwargs))


class _BatchDb(_LoopDb):
    def append_messages_batch(self, session_id: str, messages: list[dict[str, Any]]) -> int:
        self.calls.append(("batch", (session_id, [dict(m) for m in messages])))
        for message in messages:
            message["_row_id"] = 1  # Hermes writes its bookkeeping into what it is given
        return len(messages)


def test_a_turn_is_appended_in_one_transaction_when_hermes_offers_it() -> None:
    db, rows = _BatchDb(), _turn("q", "a")
    sessions._append_all(db, "s", rows)
    assert db.calls == [("batch", ("s", _turn("q", "a")))]
    assert rows == _turn("q", "a")


def test_a_turn_is_appended_message_by_message_otherwise() -> None:
    db = _LoopDb()
    sessions._append_all(db, "s", _turn("q", "a"))
    assert db.calls == [("one", {"session_id": "s", **m}) for m in _turn("q", "a")]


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


def test_a_compressed_conversation_is_listed_once_as_its_tip(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root, "the first question")
    other_db.end_session(root, "compression")
    tip = "20261221_130000_0badf00d"
    other_db.create_session(tip, source="extension", parent_session_id=root)

    # The empty tip continues a conversation: it is not a fresh session to hand out.
    assert sessions.active_session() == tip
    assert sessions.new_session() != tip

    sessions.append_messages(root, _turn("after compression", "a"))  # lands in the tip
    assert [m["content"] for m in other_db.get_messages(tip)] == ["after compression", "a"]
    (item,) = sessions.list_sessions()
    assert item["session_id"] == tip and item["message_count"] == 2
    assert item["preview"] == "the first question"


# --------------------------------------------------------------------------- #
# Conversations another client continued                                      #
# --------------------------------------------------------------------------- #


def _continued_by_cli(db: Any, root: str, tail: str = "c0ffee00") -> str:
    """The CLI resumed ``root`` and Hermes compressed it into a session of the CLI's."""
    child = f"20261221_130000_{tail}"
    db.end_session(root, "compression")
    db.create_session(child, source="cli", parent_session_id=root)
    db.append_message(child, role="user", content="cli secret")
    db.set_session_title(child, f"CLI title {tail}")
    return child


def test_a_conversation_another_client_continued_leaves_the_list(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root, "mine once")
    kept = sessions.new_session()
    _talk(kept, "still mine")
    child = _continued_by_cli(other_db, root)

    items = sessions.list_sessions()

    assert [i["session_id"] for i in items] == [kept]
    assert not any(text in str(items) for text in (child, root, "CLI title", "cli secret", "mine once"))


def test_the_active_session_is_never_another_clients_continuation(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root)
    child = _continued_by_cli(other_db, root)
    active = sessions.active_session()
    assert active not in (root, child)
    assert other_db.get_session(active)["source"] == "extension"


def test_a_moved_conversation_is_not_found_by_id(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root)
    child = _continued_by_cli(other_db, root)

    for sid in (root, child):
        for call in (
            lambda sid=sid: sessions.resolve(sid),
            lambda sid=sid: sessions.load_messages(sid),
            lambda sid=sid: sessions.rename(sid, "x"),
            lambda sid=sid: sessions.append_messages(sid, _turn("x", "y")),
            lambda sid=sid: sessions.delete(sid),
        ):
            with pytest.raises(sessions.SessionNotFound):
                call()

    assert other_db.get_session(root) is not None and other_db.get_session(child) is not None
    assert [m["content"] for m in other_db.get_messages(child)] == ["cli secret"]


def test_the_list_pages_past_moved_conversations(other_db: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sessions, "_PAGE", 2)
    kept = []
    for n in range(8):
        sid = sessions.new_session()
        _talk(sid, f"question {n}")
        if n % 4 == 3:
            kept.append(sid)
        else:
            _continued_by_cli(other_db, sid, f"c0ffee{n:02d}")
    for _ in range(2):
        sid = sessions.new_session()
        _talk(sid)
        kept.append(sid)

    newest_first = kept[::-1]
    listed = [i["session_id"] for i in sessions.list_sessions()]
    assert sorted(listed) == sorted(newest_first)
    assert [i["session_id"] for n in range(4) for i in sessions.list_sessions(limit=1, offset=n)] == listed
    assert sessions.list_sessions(limit=1, offset=4) == []


def test_a_compression_ended_session_without_a_continuation_is_reopened_for_a_turn(other_db: Any) -> None:
    root = sessions.active_session()
    _talk(root, "one")
    other_db.delete_session(_continued_by_cli(other_db, root))

    sessions.append_messages(root, _turn("two", "b"))

    assert other_db.get_session(root)["ended_at"] is None
    assert [m["content"] for m in sessions.load_messages(root)] == ["one", "a", "two", "b"]


# --------------------------------------------------------------------------- #
# Empty sessions                                                              #
# --------------------------------------------------------------------------- #


def _empty_sessions(db: Any, count: int) -> list[str]:
    made = []
    for n in range(count):
        made.append(f"20261221_14000{n}_0000000{n}")
        db.create_session(made[-1], source="extension")
        time.sleep(0.01)
    return made


def test_empty_sessions_from_an_earlier_run_are_removed_at_the_first_open(home: Path, other_db: Any) -> None:
    talked = sessions.active_session()
    _talk(talked)
    stale = _empty_sessions(other_db, 3)
    other_db.create_session("20261221_150000_c11c11c1", source="cli")
    _reader_sessions.record(home, stale[0])

    sessions.close()  # a new process
    newest = sessions.active_session()

    assert newest == stale[-1]
    assert [other_db.get_session(sid) is None for sid in stale] == [True, True, False]
    assert other_db.get_session(talked) and other_db.get_session("20261221_150000_c11c11c1")
    assert not _reader_sessions.contains(home, stale[0])


def test_the_newest_empty_session_survives_the_first_open() -> None:
    sid = sessions.active_session()
    sessions.close()
    assert sessions.active_session() == sid


def test_a_titled_empty_session_survives_the_first_open(other_db: Any) -> None:
    titled, untitled, _newest = _empty_sessions(other_db, 3)
    other_db.set_session_title(titled, "kept for later")

    sessions.close()  # a new process
    sessions.active_session()

    assert other_db.get_session(titled) is not None
    assert other_db.get_session(untitled) is None


def test_clear_reuses_an_empty_active_session(other_db: Any) -> None:
    talked = sessions.active_session()
    _talk(talked)
    empty = sessions.new_session()
    assert sessions.clear(talked) == empty
    assert [r["id"] for r in other_db.list_sessions_rich(source="extension")] == [empty]


# --------------------------------------------------------------------------- #
# The durable reader record                                                   #
# --------------------------------------------------------------------------- #


def test_deleting_a_session_releases_its_reader_record(home: Path) -> None:
    sid = sessions.active_session()
    _talk(sid)
    _reader_sessions.record(home, sid)
    _reader_sessions.record(home, "another")
    sessions.delete(sid)
    assert _reader_sessions.load(home) == (_reader_sessions.digest("another"),)


def test_a_session_another_client_ran_keeps_its_reader_record(home: Path, other_db: Any) -> None:
    sid = "20261221_130000_0badf00d"
    other_db.create_session(sid, source="extension", model="some-model")
    _talk(sid)
    _reader_sessions.record(home, sid)
    sessions.delete(sid)
    assert other_db.get_session(sid) is None
    assert _reader_sessions.contains(home, sid)


def test_a_deleted_session_stays_guarded_in_this_process(home: Path) -> None:
    sid = sessions.active_session()
    _reader_sessions.record(home, sid)
    sessions.delete(sid)
    assert not _reader_sessions.contains(home, sid)
    assert egress.is_reader_session(sid, home=home) and egress.is_tainted(sid)


def test_a_failed_release_does_not_fail_the_delete(home: Path, other_db: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    sid = sessions.active_session()
    _reader_sessions.record(home, sid)

    def refuse(*_args: Any) -> bool:
        raise _reader_sessions.ReaderRecordError("io")

    monkeypatch.setattr(_reader_sessions, "forget", refuse)
    sessions.delete(sid)
    assert other_db.get_session(sid) is None
    assert _reader_sessions.contains(home, sid)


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


@pytest.mark.parametrize("failure", ["raises", "refuses", "loses a message"])
def test_a_failed_import_leaves_the_old_store_and_no_partial_session(
    home: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    from hermes_state import SessionDB

    path = _write_legacy(home, [*_turn("q1", "a1"), *_turn("q2", "a2")])
    before = path.read_bytes()
    real = SessionDB.import_sessions

    def flaky(self: Any, payload: list[dict[str, Any]]) -> Any:
        if failure == "raises":
            raise RuntimeError("database is locked")
        if failure == "refuses":
            return {"ok": False, "imported": 0, "skipped": 0, "errors": [{}]}
        return real(self, [{**payload[0], "messages": payload[0]["messages"][:-1]}])

    monkeypatch.setattr(SessionDB, "import_sessions", flaky)
    assert sessions.projected_history(None).turns == []
    assert path.read_bytes() == before
    assert sessions.list_sessions() == []

    monkeypatch.setattr(SessionDB, "import_sessions", real)
    sessions.close()
    assert len(sessions.list_sessions()) == 1 and not path.exists()


def test_only_questions_and_answers_are_imported(home: Path, other_db: Any) -> None:
    call = {"id": "c1", "type": "function", "function": {"name": "t", "arguments": "{}"}}
    path = _write_legacy(
        home,
        [
            {"role": "user", "content": "how many?", "api_content": "how many? + memory"},
            {"role": "assistant", "content": None, "tool_calls": [call]},
            {"role": "tool", "content": "private chat text", "tool_call_id": "c1"},
            {"role": "assistant", "content": "Three.", "reasoning": "r"},
        ],
    )
    sessions.close()
    (item,) = sessions.list_sessions()
    rows = other_db.get_messages(item["session_id"])
    assert [(m["role"], m["content"]) for m in rows] == _pairs(_turn("how many?", "Three."))
    assert not any(m.get(k) for m in rows for k in ("api_content", "tool_calls", "reasoning"))
    assert not path.exists()


def _pairs(messages: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(m["role"], m["content"]) for m in messages]


def test_an_old_store_with_nothing_to_keep_is_removed_without_a_session(home: Path) -> None:
    path = _write_legacy(home, [{"role": "tool", "content": "x", "tool_call_id": "c"}])
    assert sessions.list_sessions() == [] and not path.exists()


def test_the_imported_conversation_stays_in_reader_mode(home: Path) -> None:
    _write_legacy(home, _turn("q", "a"))
    _reader_sessions.record(home, "mordred-extension")  # the id every chat had before sessions
    (item,) = sessions.list_sessions()
    assert _reader_sessions.contains(home, item["session_id"])


def test_an_import_without_a_reader_record_adds_none(home: Path) -> None:
    _write_legacy(home, _turn("q", "a"))
    assert len(sessions.list_sessions()) == 1
    assert _reader_sessions.load(home) == ()


def test_an_import_whose_reader_record_cannot_be_written_leaves_the_store_and_no_session(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy(home, _turn("q", "a"))
    _reader_sessions.record(home, "mordred-extension")

    def full(*_args: Any) -> None:
        raise _reader_sessions.ReaderRecordError("record_full")

    monkeypatch.setattr(_reader_sessions, "record", full)
    assert sessions.list_sessions() == []
    assert path.exists()


def test_an_import_interrupted_before_the_store_is_removed_is_not_duplicated(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Killed(BaseException):
        pass

    def killed() -> None:
        raise Killed

    path = _write_legacy(home, _turn("q", "a"))
    with monkeypatch.context() as patch:
        patch.setattr(history, "clear", killed)
        with pytest.raises(Killed):
            sessions.active_session()
    assert path.exists()

    sessions.close()  # the next start
    assert sessions.projected_history(None).turns == _turn("q", "a")
    assert len(sessions.list_sessions()) == 1 and not path.exists()


def test_an_import_finished_by_an_earlier_run_is_not_dropped_when_the_store_stays(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write_legacy(home, _turn("q", "a"))
    blob = path.read_bytes()
    (item,) = sessions.list_sessions()
    _talk(item["session_id"], "later", "b")
    path.write_bytes(blob)
    monkeypatch.setattr(history, "clear", lambda: None)

    sessions.close()
    assert [m["content"] for m in sessions.load_messages(item["session_id"])] == ["q", "a", "later", "b"]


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
