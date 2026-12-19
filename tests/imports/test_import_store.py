"""Behaviour contract of ``ImportStore`` (plain SQLite through the opener seam) and its protection gate."""

from __future__ import annotations

import dataclasses
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hermes_mordred import dbcrypt
from hermes_mordred.activity._gate import ActivityRefused, refusal
from hermes_mordred.activity.store import ActivityStore
from hermes_mordred.imports import _schema
from hermes_mordred.imports import store as store_module
from hermes_mordred.imports.records import (
    ImportConversation,
    ImportMessage,
    OwnerClass,
    PartKind,
    ProvenanceQuality,
    RecordError,
    Source,
    content_digest,
)
from hermes_mordred.imports.store import (
    TELEGRAM_RETIRED_ACCOUNT,
    ImportRefused,
    ImportStore,
    WriteResult,
    open_import_store,
    open_import_store_readonly,
)
from hermes_mordred.keyvault import _storage as keyvault_storage
from tests._activity_protection import native_root as native_root
from tests._activity_protection import protected_runtime as protected_runtime

from ._factories import (
    MAIL_CONV_UID,
    OWNER,
    OWNER_ID,
    SUZUKI,
    TANAKA,
    TG_CONV_UID,
    authored,
    mail_conv,
    mail_uid,
    message,
    part,
    tg_conv,
    tg_uid,
    ts,
)

DAY1, DAY2, DAY3 = ts(2026, 10, 1, 12), ts(2026, 10, 2, 12), ts(2026, 10, 3, 12)


def plain_opener(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(path)


def make_store(home: Path) -> ImportStore:
    store = ImportStore(home / "mordred.db", plain_opener)
    store.initialize(home)
    return store


def commit(store: ImportStore, conv: ImportConversation, messages: list[ImportMessage]) -> WriteResult:
    run = store.run_begin(conv.source)
    result = store.write_thread(run, messages, conversation=conv)
    store.run_commit(run, {"inserted": result.inserted})
    return result


def rows(store: ImportStore, sql: str, *params: Any) -> list[tuple[Any, ...]]:
    with store.connection() as conn:
        return [tuple(row) for row in conn.execute(sql, params)]


def edited(msg: ImportMessage, text: str, *, revision: str | None) -> ImportMessage:
    parts = tuple(dataclasses.replace(p, text=text) if p.part_kind is PartKind.AUTHORED else p for p in msg.parts)
    digest = content_digest("".join(p.text for p in parts))
    return dataclasses.replace(msg, parts=parts, source_revision=revision, content_digest=digest)


def mail_message(message_id: str, text: str, *, sent_at: int | None = DAY2) -> ImportMessage:
    uid = mail_uid(message_id)
    authored_part = part(uid, author=OWNER, text=text)
    quoted = part(
        uid, PartKind.QUOTED, 1, ordinal=1, author=TANAKA, text="earlier words", quality=ProvenanceQuality.HEURISTIC
    )
    return message(uid, (authored_part, quoted), conv_uid=MAIL_CONV_UID, sent_at=sent_at, recipients=(TANAKA, SUZUKI))


# --- public conversation history reads ------------------------------------------------------------


def test_conversations_filter_source_and_account_and_round_trip_published_fields(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    custom = dataclasses.replace(SUZUKI, display_name="Custom observed participant", stable_id=None)
    conv = dataclasses.replace(tg_conv(participants=(custom,)), sync_cursor="10", archived=True)
    other = dataclasses.replace(tg_conv(), conv_uid="tg:123", conversation_id="123", source_account="100")
    for record in (conv, other, mail_conv()):
        store.upsert_conversation(record)

    assert store.conversations(Source.TELEGRAM, OWNER_ID) == {conv.conv_uid: conv}
    assert store.conversations("telegram", "100") == {other.conv_uid: other}
    assert store.conversations("mail", "work") == {MAIL_CONV_UID: mail_conv()}
    assert store.conversations("telegram", "absent") == {}
    with pytest.raises(RecordError, match="unknown_enum"):
        store.conversations("invalid", OWNER_ID)


def test_conversation_reads_see_only_committed_messages_across_sources(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, sent_at=DAY1), authored(2, sent_at=None)])
    commit(store, mail_conv(), [mail_message("m1@example.com", "mail", sent_at=DAY2)])
    other = dataclasses.replace(tg_conv(), conv_uid="tg:123", conversation_id="123", source_account="100")
    other_uid = "tg:123:1"
    other_message = message(other_uid, (part(other_uid),), conv_uid=other.conv_uid, sent_at=DAY3)
    commit(store, other, [other_message])
    empty = dataclasses.replace(tg_conv(), conv_uid="tg:456", conversation_id="456")
    store.upsert_conversation(empty)
    for state, number in (("open", 3), ("failed", 4)):
        for conv, msg in (
            (tg_conv(), authored(number, sent_at=DAY3)),
            (mail_conv(), mail_message(f"m{number}@example.com", "uncommitted")),
        ):
            run = store.run_begin(conv.source)
            store.write_thread(run, [msg], conversation=conv)
            if state == "failed":
                store.run_fail(run, {})

    wanted = [TG_CONV_UID, MAIL_CONV_UID, other.conv_uid, "absent", TG_CONV_UID]
    assert store.conversation_stats(iter(wanted)) == {
        TG_CONV_UID: (2, DAY1),
        MAIL_CONV_UID: (1, DAY2),
        other.conv_uid: (1, DAY3),
    }
    found = store.conversation_messages(wanted)
    assert {key: [msg.source_uid for msg in msgs] for key, msgs in found.items()} == {
        TG_CONV_UID: [tg_uid(1), tg_uid(2)],
        MAIL_CONV_UID: [mail_uid("m1@example.com")],
        other.conv_uid: [other_uid],
    }
    assert found[other.conv_uid] == [other_message]
    assert store.conversation_stats([]) == store.conversation_messages([]) == {}
    assert store.conversation_stats(["absent"]) == store.conversation_messages(["absent"]) == {}
    assert store.conversation_stats([empty.conv_uid]) == store.conversation_messages([empty.conv_uid]) == {}


@pytest.mark.parametrize(
    ("since", "until", "expected"),
    [
        (None, None, ["1", "2", "10", "11"]),
        (DAY2, DAY3, ["2", "10"]),
        (None, DAY2, ["1"]),
        (DAY3, None, []),
        (DAY2, DAY2, []),
    ],
)
def test_conversation_messages_preserve_half_open_dates_and_numeric_reading_order(
    tmp_path: Path, since: int | None, until: int | None, expected: list[str]
) -> None:
    store = make_store(tmp_path)
    commit(
        store,
        tg_conv(),
        [
            authored(10, sent_at=DAY2),
            authored(2, sent_at=DAY2),
            authored(11, sent_at=None),
            authored(1, sent_at=DAY1),
            authored(12, sent_at=DAY2),
        ],
    )
    # Damaged/old stores can contain messages without parts; history has always omitted them.
    with store.connection() as conn:
        conn.execute("DELETE FROM import_parts WHERE source_uid = ?", (tg_uid(12),))
    found = store.conversation_messages([TG_CONV_UID], since=since, until=until)
    assert [msg.message_id for msg in found.get(TG_CONV_UID, [])] == expected
    assert store.conversation_stats([TG_CONV_UID]) == {TG_CONV_UID: (5, DAY2)}


def test_conversation_reads_chunk_and_deduplicate_uids(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(2), authored(10)])
    mail = mail_message("m1@example.com", "mail")
    commit(store, mail_conv(), [mail])
    wanted = [MAIL_CONV_UID] + [f"tg:{number}" for number in range(501)] + [TG_CONV_UID, TG_CONV_UID]
    assert store.conversation_stats(wanted) == {MAIL_CONV_UID: (1, DAY2), TG_CONV_UID: (2, authored(2).sent_at)}
    assert store.conversation_messages(wanted) == {MAIL_CONV_UID: [mail], TG_CONV_UID: [authored(2), authored(10)]}


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("participants_json", '{"private":"SENSITIVE"}'),
        ("participants_json", '[{"kind":"invalid"}]'),
        ("participants_json", '"SENSITIVE"'),
        ("message_count", "SENSITIVE"),
        ("record_version", "SENSITIVE"),
    ],
)
def test_conversations_map_malformed_rows_to_content_free_refusals(tmp_path: Path, column: str, value: str) -> None:
    store = make_store(tmp_path)
    store.upsert_conversation(tg_conv())
    with store.connection() as conn:
        conn.execute(f"UPDATE import_conversations SET {column} = ?", (value,))
    with pytest.raises(ImportRefused) as caught:
        store.conversations("telegram", OWNER_ID)
    assert str(caught.value) == "store_unavailable" and "SENSITIVE" not in repr(caught.value)


@pytest.mark.parametrize(
    "sql",
    ["UPDATE import_messages SET recipients_json = 'SENSITIVE'", "UPDATE import_parts SET author_kind = 'SENSITIVE'"],
)
def test_conversation_messages_map_malformed_hydration_to_content_free_refusals(tmp_path: Path, sql: str) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(2)])
    with store.connection() as conn:
        conn.execute(sql)
    with pytest.raises(ImportRefused) as caught:
        store.conversation_messages([TG_CONV_UID])
    assert str(caught.value) == "store_unavailable" and "SENSITIVE" not in repr(caught.value)


def test_conversation_messages_hydrate_one_committed_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(2, text="snapshot")])
    with store.connection() as conn:
        assert conn.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
    hydrate = store._hydrate

    def change_after_selection(conn, uids):
        assert conn.in_transaction
        with sqlite3.connect(store.path) as writer:
            # Stored text is written once; failing the run hides the conversation instead.
            writer.execute("UPDATE import_runs SET state = 'failed'")
        return hydrate(conn, uids)

    monkeypatch.setattr(store, "_hydrate", change_after_selection)
    found = store.conversation_messages([TG_CONV_UID])
    assert found == {TG_CONV_UID: [authored(2, text="snapshot")]}
    assert rows(store, "SELECT state FROM import_runs") == [("failed",)]
    assert store.conversation_messages([TG_CONV_UID]) == {}


# --- schema and binding ----------------------------------------------------------------------------


def test_initialize_creates_only_import_tables_bound_to_the_profile(tmp_path: Path) -> None:
    store = ImportStore(tmp_path / "mordred.db", plain_opener)

    meta = store.initialize(tmp_path)

    assert (meta.schema_version, meta.profile_home) == (3, str(tmp_path.resolve()))
    names = {name for (name,) in rows(store, "SELECT name FROM sqlite_master WHERE type IN ('table', 'trigger')")}
    assert set(_schema.TABLES) | {"import_parts_fts"} <= names and "import_mail_refs" in names
    assert {"import_parts_fts_delete", "import_parts_text_immutable"} <= names
    assert not {"import_parts_fts_insert", "import_parts_fts_update"} & names  # the store writes the index
    assert not any(name.startswith("activity_") for name in names)
    assert store.initialize(tmp_path) == meta == store.meta()


def test_import_and_activity_tables_coexist_in_one_file(tmp_path: Path) -> None:
    activity = ActivityStore(tmp_path / "mordred.db", plain_opener)
    activity.initialize(tmp_path)
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1)])

    assert activity.initialize(tmp_path).schema_version >= 2
    assert "import_messages" not in activity.status().counts
    assert rows(store, "SELECT key FROM activity_meta WHERE key = 'schema_version'") == [("schema_version",)]
    assert store.contains([tg_uid(1)]) == {tg_uid(1)}


def test_a_store_bound_to_another_home_is_refused(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    ImportStore(tmp_path / "mordred.db", plain_opener).initialize(tmp_path / "a")

    with pytest.raises(ImportRefused) as caught:
        ImportStore(tmp_path / "mordred.db", plain_opener).initialize(tmp_path / "b")
    assert caught.value.code == "profile_mismatch"
    assert str(tmp_path) not in caught.value.refusal.detail


def test_a_newer_schema_is_refused_not_recreated(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    with store.connection() as conn:
        conn.execute("UPDATE import_meta SET value = '4' WHERE key = 'schema_version'")

    for call in (lambda: store.initialize(tmp_path), store.meta, store.status):
        with pytest.raises(ImportRefused) as caught:
            call()
        assert caught.value.code == "schema_newer"
    assert rows(store, "SELECT value FROM import_meta WHERE key = 'schema_version'") == [("4",)]


def test_a_store_without_a_schema_version_is_unavailable(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    with store.connection() as conn:
        conn.execute("DELETE FROM import_meta WHERE key = 'schema_version'")

    with pytest.raises(ImportRefused) as caught:
        store.initialize(tmp_path)
    assert caught.value.code == "store_unavailable"


def test_an_older_schema_is_upgraded_through_migrations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = make_store(tmp_path)
    monkeypatch.setattr(store_module, "SUPPORTED_SCHEMA_VERSION", 4)
    monkeypatch.setattr(
        _schema, "MIGRATIONS", {**_schema.MIGRATIONS, 3: ("ALTER TABLE import_runs ADD COLUMN note TEXT",)}
    )

    assert store.initialize(tmp_path).schema_version == 4
    assert rows(store, "SELECT value FROM import_meta WHERE key = 'schema_version'") == [("4",)]
    assert "note" in {row[1] for row in rows(store, "PRAGMA table_info(import_runs)")}


def _as_v1(store: ImportStore) -> None:
    """Turn a fresh store back into a schema-v1 one (no ``import_mail_refs``, no message-id index)."""
    with store.connection() as conn:
        conn.execute("DROP TABLE import_mail_refs")
        conn.execute("DROP INDEX import_messages_message_id")
        conn.execute("UPDATE import_meta SET value = '1' WHERE key = 'schema_version'")


def test_a_v1_store_is_upgraded_in_place_to_v2(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, mail_conv(), [mail_message("m1@example.com", "kept across the upgrade")])
    _as_v1(store)

    assert ImportStore(tmp_path / "mordred.db", plain_opener).initialize(tmp_path).schema_version == 3

    assert rows(store, "SELECT value FROM import_meta WHERE key = 'schema_version'") == [("3",)]
    names = {name for (name,) in rows(store, "SELECT name FROM sqlite_master WHERE type IN ('table', 'index')")}
    assert {"import_mail_refs", "import_mail_refs_ref", "import_messages_message_id"} <= names
    assert rows(store, "SELECT count(*) FROM import_mail_refs") == [(0,)]
    assert store.contains([mail_uid("m1@example.com")]) == {mail_uid("m1@example.com")}  # rows untouched


def test_a_missing_migration_step_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = make_store(tmp_path)
    monkeypatch.setattr(store_module, "SUPPORTED_SCHEMA_VERSION", 4)

    with pytest.raises(ImportRefused) as caught:
        store.initialize(tmp_path)
    assert caught.value.code == "store_unavailable"
    assert rows(store, "SELECT value FROM import_meta WHERE key = 'schema_version'") == [("3",)]


#: The v1/v2 character-trigram index, as those schemas created it.
_TRIGRAM_INDEX = (
    "CREATE VIRTUAL TABLE import_parts_fts USING fts5("
    "text, content = 'import_parts', content_rowid = 'id', tokenize = 'trigram')",
    "INSERT INTO import_parts_fts (import_parts_fts, rank) VALUES ('secure-delete', 1)",
    "CREATE TRIGGER import_parts_fts_insert AFTER INSERT ON import_parts BEGIN "
    "INSERT INTO import_parts_fts (rowid, text) VALUES (new.id, new.text); END",
    "CREATE TRIGGER import_parts_fts_delete AFTER DELETE ON import_parts BEGIN "
    "INSERT INTO import_parts_fts (import_parts_fts, rowid, text) VALUES ('delete', old.id, old.text); END",
    "CREATE TRIGGER import_parts_fts_update AFTER UPDATE ON import_parts BEGIN "
    "INSERT INTO import_parts_fts (import_parts_fts, rowid, text) VALUES ('delete', old.id, old.text); "
    "INSERT INTO import_parts_fts (rowid, text) VALUES (new.id, new.text); END",
)


def _as_v2(store: ImportStore) -> None:
    """Swap a fresh store's term index for the v2 trigram index, rebuilt over the stored parts."""
    with store.connection() as conn:
        for name in ("import_parts_fts_delete", "import_parts_text_immutable"):
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("DROP TABLE import_parts_fts")
        for statement in _TRIGRAM_INDEX:
            conn.execute(statement)
        conn.execute("INSERT INTO import_parts_fts (import_parts_fts) VALUES ('rebuild')")
        conn.execute("UPDATE import_meta SET value = '2' WHERE key = 'schema_version'")


def test_a_v2_store_gets_the_term_index_rebuilt_in_place(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, text="〆切は月末です"), authored(2, text="the pairing code")])
    _as_v2(store)
    matched = rows(store, "SELECT rowid FROM import_parts_fts WHERE import_parts_fts MATCH '\"air\"'")
    assert len(matched) == 1  # the trigram index matched inside "pairing"

    assert ImportStore(tmp_path / "mordred.db", plain_opener).initialize(tmp_path).schema_version == 3

    names = {name for (name,) in rows(store, "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
    assert names == {"import_parts_fts_delete", "import_parts_text_immutable"}
    assert "trigram" not in rows(store, "SELECT sql FROM sqlite_master WHERE name = 'import_parts_fts'")[0][0]
    assert [hit.source_uid for hit in store.search("締め切り")] == [tg_uid(1)]
    assert [hit.source_uid for hit in store.search("pair")] == [tg_uid(2)]
    assert store.search("air") == []


# --- write_thread: idempotency and revisions --------------------------------------------------------


def test_write_thread_is_idempotent_on_source_uid(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    thread = [authored(1, text="first"), authored(2, text="second")]

    assert commit(store, tg_conv(), thread) == WriteResult(2, 0, 0, 0)
    assert commit(store, tg_conv(), thread) == WriteResult(0, 2, 0, 0)
    assert rows(store, "SELECT count(*) FROM import_messages") == [(2,)]
    assert rows(store, "SELECT count(*) FROM import_parts") == [(2,)]


@pytest.mark.parametrize(
    ("stored", "incoming", "outcome", "text_after"),
    [
        ((None, "v1"), (None, "v1"), "duplicates", "v1"),
        ((None, "v1"), (None, "v2"), "conflicts", "v1"),
        ((None, "v1"), ("edit-1", "v2"), "revised", "v2"),
        (("edit-1", "v1"), ("edit-2", "v1"), "revised", "v1"),
        (("edit-1", "v1"), ("edit-1", "v1"), "duplicates", "v1"),
        (("edit-1", "v1"), ("edit-1", "v2"), "conflicts", "v1"),
    ],
)
def test_revision_matrix(
    tmp_path: Path, stored: tuple[str | None, str], incoming: tuple[str | None, str], outcome: str, text_after: str
) -> None:
    store = make_store(tmp_path)
    base = authored(1)
    commit(store, tg_conv(), [edited(base, stored[1], revision=stored[0])])

    result = commit(store, tg_conv(), [edited(base, incoming[1], revision=incoming[0])])

    assert dataclasses.asdict(result) == {"inserted": 0, "duplicates": 0, "revised": 0, "conflicts": 0} | {outcome: 1}
    assert rows(store, "SELECT text FROM import_parts") == [(text_after,)]
    expected_revision = incoming[0] if outcome == "revised" else stored[0]
    assert rows(store, "SELECT source_revision FROM import_messages") == [(expected_revision,)]


def test_a_revision_replaces_every_part_and_the_index(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    uid = tg_uid(1)
    original = message(
        uid, (part(uid, text="original words"), part(uid, PartKind.QUOTED, 1, ordinal=1, text="quoted line"))
    )
    commit(store, tg_conv(), [original])

    revision = message(uid, (part(uid, text="replacement words"),))
    result = commit(store, tg_conv(), [dataclasses.replace(revision, source_revision="edit-1")])

    assert result.revised == 1
    assert rows(store, "SELECT part_uid, text FROM import_parts") == [(f"{uid}#a", "replacement words")]
    assert store.search("quoted") == store.search("original") == []
    assert [hit.part_uid for hit in store.search("replacement")] == [f"{uid}#a"]


def test_legacy_never_replaces_an_api_record_and_is_upgraded_by_one(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    api = authored(1, text="api text")
    legacy = edited(authored(1, quality=ProvenanceQuality.LEGACY), "legacy text", revision="whatever")
    commit(store, tg_conv(), [api])

    assert commit(store, tg_conv(), [legacy]) == WriteResult(0, 1, 0, 0)
    assert rows(store, "SELECT text, provenance_quality FROM import_parts") == [("api text", "api_identity")]

    other = tmp_path / "other"
    other.mkdir()
    fresh = make_store(other)
    commit(fresh, tg_conv(), [legacy])
    assert commit(fresh, tg_conv(), [api]) == WriteResult(0, 0, 1, 0)
    assert rows(fresh, "SELECT provenance_quality FROM import_messages") == [("api_identity",)]


def test_an_invalid_record_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    broken = dataclasses.replace(authored(2), content_digest="not-a-digest")

    with pytest.raises(RecordError) as caught:
        store.write_thread(run, [authored(1), broken], conversation=tg_conv())
    assert caught.value.code == "bad_content_digest"
    assert rows(store, "SELECT count(*) FROM import_conversations") == [(0,)]
    assert rows(store, "SELECT count(*) FROM import_messages") == [(0,)]


def test_a_misfit_record_rolls_the_whole_thread_back(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    elsewhere = dataclasses.replace(authored(2), conv_uid="tg:-100999", source_uid="tg:-100999:2")
    elsewhere = dataclasses.replace(elsewhere, parts=(part("tg:-100999:2"),))

    with pytest.raises(RecordError) as caught:
        store.write_thread(run, [authored(1), elsewhere], conversation=tg_conv())
    assert caught.value.code == "unknown_conversation"
    assert rows(store, "SELECT count(*) FROM import_messages") == [(0,)]
    assert rows(store, "SELECT count(*) FROM import_parts_fts") == [(0,)]
    assert rows(store, "SELECT count(*) FROM import_conversations") == [(0,)]


def test_records_of_another_source_are_refused_by_the_run(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    store.upsert_conversation(mail_conv())

    with pytest.raises(RecordError) as caught:
        store.write_thread(run, [mail_message("m1@example.com", "hello")])
    assert caught.value.code == "source_mismatch"
    with pytest.raises(RecordError) as caught:
        store.write_thread(run, [], conversation=mail_conv())
    assert caught.value.code == "source_mismatch"


def test_a_conversation_of_another_account_is_a_conflict(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.upsert_conversation(tg_conv())
    store.upsert_conversation(dataclasses.replace(tg_conv(), title="Renamed"))

    with pytest.raises(ImportRefused) as caught:
        store.upsert_conversation(dataclasses.replace(tg_conv(), source_account="42"))
    assert caught.value.code == "conflict"
    assert rows(store, "SELECT title, source_account FROM import_conversations") == [("Renamed", OWNER_ID)]


# --- runs ---------------------------------------------------------------------------------------


def test_uncommitted_rows_are_invisible_then_reclaimed_by_the_next_run(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    store.write_thread(run, [authored(1, text="pending words")], conversation=tg_conv())

    assert store.search("pending") == []
    assert store.search(None) == []
    assert store.contains([tg_uid(1)]) == set()
    assert store.parts_for([f"{tg_uid(1)}#a"]) == {}
    assert store.neighbors(f"{tg_uid(1)}#a", 3) == []

    store.run_fail(run, {"inserted": 1})
    assert commit(store, tg_conv(), [authored(1, text="pending words")]) == WriteResult(1, 0, 0, 0)
    assert [hit.source_uid for hit in store.search("pending")] == [tg_uid(1)]


def test_a_thread_written_twice_in_one_run_is_a_duplicate(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    store.write_thread(run, [authored(1)], conversation=tg_conv())

    assert store.write_thread(run, [authored(1), authored(1)]) == WriteResult(0, 2, 0, 0)


def test_a_dry_run_reports_the_real_counts_and_keeps_nothing(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1)])
    run = store.run_begin("telegram", dry_run=True)

    result = store.write_thread(
        run, [authored(1), authored(2), edited(authored(3), "x", revision=None)], conversation=tg_conv()
    )
    store.run_commit(run, {"inserted": result.inserted, "duplicates": result.duplicates})

    assert result == WriteResult(2, 1, 0, 0)
    assert rows(store, "SELECT count(*) FROM import_messages") == [(1,)]
    assert rows(store, "SELECT state, counts_json FROM import_runs WHERE run_id = ?", run) == [
        ("dry_run", '{"duplicates":1,"inserted":2}')
    ]


def test_closed_unknown_and_malformed_runs_are_refused(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    run = store.run_begin("telegram")
    store.run_commit(run, {})

    for call in (
        lambda: store.write_thread(run, [authored(1)], conversation=tg_conv()),
        lambda: store.run_commit(run, {}),
        lambda: store.run_fail("no-such-run", {}),
    ):
        with pytest.raises(ImportRefused) as caught:
            call()
        assert caught.value.code == "run_not_open"
    for counts in ({"Inserted": 1}, {"inserted": -1}, {"inserted": True}, {"text with spaces": 1}):
        with pytest.raises(RecordError, match="bad_counts"):
            store.run_fail(store.run_begin("mail"), counts)
    with pytest.raises(RecordError, match="unknown_enum"):
        store.run_begin("fax")


# --- reads ----------------------------------------------------------------------------------------


@pytest.fixture
def archive(tmp_path: Path) -> ImportStore:
    store = make_store(tmp_path)
    commit(
        store,
        tg_conv(),
        [
            authored(1, text="田中太郎の見積もりの件 please", sent_at=DAY1),
            authored(2, text="Lunch tomorrow?", sent_at=DAY2),
            authored(3, text="見積もり revised 50% off", sent_at=DAY3),
            authored(4, text="undated 見積もり note", sent_at=None),
        ],
    )
    commit(store, mail_conv(), [mail_message("m1@example.com", "見積もり from mail")])
    return store


def uids(hits: list[Any]) -> list[str]:
    return [hit.source_uid for hit in hits]


def test_search_matches_japanese_substrings_through_the_index(archive: ImportStore) -> None:
    hits = archive.search("見積もり")

    assert set(uids(hits)) == {tg_uid(1), tg_uid(3), tg_uid(4), mail_uid("m1@example.com")}
    assert all(hit.rank != 0.0 for hit in hits)
    assert uids(archive.search("見積もり revised")) == [tg_uid(3)]
    assert uids(archive.search("LUNCH")) == [tg_uid(2)]


def test_short_words_match_through_the_index_and_symbols_match_nothing(archive: ImportStore) -> None:
    [hit] = archive.search("田中")
    assert hit.source_uid == tg_uid(1) and hit.rank < 0.0
    assert uids(archive.search("見積もり 件")) == [tg_uid(1)]
    assert archive.search("%") == []
    assert archive.search("_") == []


def test_words_match_whole_terms_never_inside_a_longer_word(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(
        store,
        tg_conv(),
        [
            authored(1, text="the pairing code is ready", sent_at=DAY1),
            authored(2, text="Use AI privately", sent_at=DAY2),
            authored(3, text="〆切を延ばした。打合せは来週", sent_at=DAY3),
            authored(4, text="経費精算の締め切りは月末", sent_at=DAY3 + 1),
        ],
    )

    assert uids(store.search("AI")) == [tg_uid(2)]  # not "pAIring"
    assert uids(store.search("pair")) == [tg_uid(1)]  # stems meet: pair / pairing
    assert uids(store.search("private")) == [tg_uid(2)]
    assert store.search("lunc") == []
    assert set(uids(store.search("締め切り"))) == {tg_uid(3), tg_uid(4)}  # 〆切 is normalised
    assert uids(store.search("打ち合わせ")) == [tg_uid(3)]
    assert uids(store.search("延ばす")) == [tg_uid(3)]  # the dictionary form of 延ばした
    assert uids(store.search("精算")) == [tg_uid(4)]  # a part of a compound
    assert uids(store.search("経費精算")) == [tg_uid(4)]
    assert store.search("精算経費") == []  # a phrase keeps its order
    assert store.search("は") == []  # a lone particle is no word


@pytest.mark.parametrize("query", ['"見積もり" OR lunch', "NEAR(lunch tomorrow)", "text:lunch", "lun*", '"', "a\x00b'"])
def test_query_syntax_is_never_interpreted(archive: ImportStore, query: str) -> None:
    assert archive.search(query) == []


def test_search_filters_apply_in_sql(archive: ImportStore) -> None:
    assert uids(archive.search("見積もり", source="mail")) == [mail_uid("m1@example.com")]
    assert set(uids(archive.search("見積もり", conv_uids=[TG_CONV_UID]))) == {tg_uid(1), tg_uid(3), tg_uid(4)}
    assert set(uids(archive.search("見積もり", since=DAY2, until=DAY3 + 1))) == {tg_uid(3), mail_uid("m1@example.com")}
    assert archive.search("見積もり", conv_uids=[]) == []
    assert archive.search("見積もり", limit=0) == []
    assert len(archive.search("見積もり", limit=1)) == 1


def test_search_without_text_lists_the_newest_parts_first(archive: ImportStore) -> None:
    hits = archive.search(None, conv_uids=[TG_CONV_UID])

    assert uids(hits) == [tg_uid(3), tg_uid(2), tg_uid(1), tg_uid(4)]
    assert archive.search("   ", conv_uids=[TG_CONV_UID]) == hits
    assert uids(archive.search(None, since=DAY3)) == [tg_uid(3)]


@pytest.mark.parametrize(
    ("query", "filters", "expected"),
    [
        ("LUNCH", {}, [tg_uid(2)]),
        ("田中", {}, [tg_uid(1)]),
        ("%", {}, []),
        ("_", {}, []),
        ('"見積もり" OR lunch', {}, []),
        (None, {"conv_uids": [TG_CONV_UID, TG_CONV_UID]}, [tg_uid(3), tg_uid(2), tg_uid(1), tg_uid(4)]),
        ("見積もり", {"source": "mail"}, [mail_uid("m1@example.com")]),
        ("見積もり", {"since": DAY3, "until": DAY3 + 1}, [tg_uid(3)]),
        (None, {"conv_uids": ["tg:unknown"]}, []),
    ],
)
def test_search_with_parts_preserves_selection_and_complete_records(archive, query, filters, expected):
    hits, hydrated = archive.search_with_parts(query, **filters)
    assert uids(hits) == expected
    assert hits == archive.search(query, **filters)
    assert list(hydrated) == [hit.part_uid for hit in hits]
    assert hydrated == archive.parts_for(hit.part_uid for hit in hits)


@pytest.mark.parametrize(
    ("limit", "parts_limit", "candidates", "parts"), [(2, 1, 2, 1), (1, 9, 1, 1), (3, 0, 3, 0), (3, -1, 3, 0)]
)
def test_search_with_parts_keeps_candidate_and_hydration_limits_independent(
    archive, limit, parts_limit, candidates, parts
):
    hits, hydrated = archive.search_with_parts(None, limit=limit, parts_limit=parts_limit)
    assert len(hits) == candidates
    assert list(hydrated) == [hit.part_uid for hit in hits[:parts]]


@pytest.mark.parametrize("filters", [{"limit": 0}, {"limit": -1}, {"conv_uids": []}])
def test_search_with_parts_early_returns_do_not_open(tmp_path, filters):
    def forbidden(_path):
        pytest.fail("early return must not open a store")

    store = ImportStore(tmp_path / "absent.db", forbidden)
    assert store.search_with_parts(None, **filters) == ([], {})
    assert not store.path.exists()


def test_search_with_parts_clamps_candidates_before_hydration(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(i) for i in range(1, 5)])
    monkeypatch.setattr(store_module, "MAX_SEARCH_LIMIT", 2)
    hits, hydrated = store.search_with_parts(None, limit=10, parts_limit=10)
    assert len(hits) == len(hydrated) == 2


def test_search_with_parts_excludes_uncommitted_and_orders_multipart(tmp_path):
    store = make_store(tmp_path)
    original = mail_message("m1@example.com", "earlier words")
    commit(store, mail_conv(), [original])
    run = store.run_begin("telegram")
    store.write_thread(run, [authored(1, text="earlier words")], conversation=tg_conv())
    hits, hydrated = store.search_with_parts(None)
    assert [hit.part_uid for hit in hits] == [f"{original.source_uid}#a", f"{original.source_uid}#q1"]
    assert all(found.message == original and found.conversation == mail_conv() for found in hydrated.values())
    assert store.search_with_parts("missing") == ([], {})


def test_search_with_parts_hydrates_one_snapshot_and_next_call_is_fresh(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    first, second = authored(1, text="budget original"), authored(2, text="budget deleted")
    commit(store, tg_conv(), [first, second])
    with store.connection() as conn:
        assert conn.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
    hydrate = store._hydrate
    changed = False

    def change_after_selection(conn, source_uids):
        nonlocal changed
        assert conn.in_transaction
        if not changed:
            changed = True
            with sqlite3.connect(store.path) as writer:
                # Stored text is written once; a deleted message is the change to miss.
                writer.execute("DELETE FROM import_parts WHERE source_uid = ?", (second.source_uid,))
                writer.execute("DELETE FROM import_messages WHERE source_uid = ?", (second.source_uid,))
        return hydrate(conn, source_uids)

    monkeypatch.setattr(store, "_hydrate", change_after_selection)
    hits, hydrated = store.search_with_parts("budget")
    assert set(uids(hits)) == {first.source_uid, second.source_uid}
    assert {found.message for found in hydrated.values()} == {first, second}
    next_hits, next_parts = store.search_with_parts("budget")
    assert uids(next_hits) == [first.source_uid]
    assert [found.part.text for found in next_parts.values()] == ["budget original"]


def test_search_with_parts_rolls_back_closes_and_sanitizes_hydration_failure(tmp_path, monkeypatch):
    seed = make_store(tmp_path)
    commit(seed, tg_conv(), [authored(1)])
    events = []

    class TrackedConnection(sqlite3.Connection):
        def rollback(self):
            events.append(("rollback", self.in_transaction))
            return super().rollback()

        def close(self):
            events.append(("close", self.in_transaction))
            return super().close()

    store = ImportStore(seed.path, lambda path: sqlite3.connect(path, factory=TrackedConnection))

    def fail_hydration(conn, _source_uids):
        assert conn.in_transaction
        raise sqlite3.DatabaseError("SENSITIVE hydration failure")

    monkeypatch.setattr(store, "_hydrate", fail_hydration)
    with pytest.raises(ImportRefused, match=r"^store_unavailable$"):
        store.search_with_parts(None)
    assert events == [("rollback", True), ("close", False)]
    assert seed.search(None)  # released connection and transaction


def test_parts_for_round_trips_the_stored_records(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    original = mail_message("m1@example.com", "見積もり from mail")
    commit(store, mail_conv(), [original])
    quoted, own = f"{original.source_uid}#q1", f"{original.source_uid}#a"

    found = store.parts_for([quoted, own, "tg:-1:1#a", quoted])

    assert list(found) == [quoted, own]
    assert found[quoted].conversation == mail_conv()
    assert found[quoted].message == original
    assert found[quoted].part.author_owner_class is OwnerClass.OTHER
    assert found[own].part == original.parts[0]


def test_neighbors_follow_reading_order(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    nine = message(
        tg_uid(9), (part(tg_uid(9), text="nine"), part(tg_uid(9), PartKind.QUOTED, 1, ordinal=1)), sent_at=200
    )
    commit(
        store,
        tg_conv(),
        [
            authored(11, sent_at=None),
            authored(10, sent_at=200),
            nine,
            authored(8, sent_at=100),
            authored(7, sent_at=50),
        ],
    )

    around_nine = [item.part.part_uid for item in store.neighbors(f"{tg_uid(9)}#a", 1)]
    around_ten = [item.message.message_id for item in store.neighbors(f"{tg_uid(10)}#a", 1)]

    assert around_nine == [f"{tg_uid(8)}#a", f"{tg_uid(9)}#a", f"{tg_uid(9)}#q1", f"{tg_uid(10)}#a"]
    assert around_ten == ["9", "9", "10", "11"]
    assert [item.message.message_id for item in store.neighbors(f"{tg_uid(9)}#q1", 0)] == ["9", "9"]
    assert store.neighbors(f"{tg_uid(9)}#a", -5) == store.neighbors(f"{tg_uid(9)}#a", 0)
    assert store.neighbors("tg:-100123:404#a", 2) == []


def test_delete_source_removes_one_account_and_its_text(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, text="zebrafinchmarker secret"), authored(2)])
    commit(store, mail_conv(), [mail_message("m1@example.com", "mail stays")])
    with store.connection() as conn:
        conn.execute("INSERT INTO import_accounts VALUES ('telegram', ?, '[]')", (OWNER_ID,))
    assert b"zebrafinchmarker" in (tmp_path / "mordred.db").read_bytes()

    assert store.delete_source("telegram", OWNER_ID) == 2

    assert store.search("zebrafinch") == []
    assert rows(store, "SELECT count(*) FROM import_conversations WHERE source = 'telegram'") == [(0,)]
    assert rows(store, "SELECT count(*) FROM import_accounts") == [(0,)]
    assert rows(store, "SELECT DISTINCT source_uid FROM import_parts") == [(mail_uid("m1@example.com"),)]
    assert b"zebrafinchmarker" not in (tmp_path / "mordred.db").read_bytes()
    assert store.delete_source("telegram", OWNER_ID) == 0


def test_status_reports_counts_and_the_latest_run_only(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, text="SECRET one"), authored(2, text="SECRET two")])
    run = store.run_begin("mail")
    store.write_thread(run, [mail_message("m1@example.com", "SECRET mail")], conversation=mail_conv())

    status = store.status()

    assert status["schema_version"] == 3
    assert status["sources"] == {
        "telegram": {"conversations": 1, "messages": 2, "parts": 2, "uncommitted_messages": 0},
        "mail": {"conversations": 1, "messages": 0, "parts": 0, "uncommitted_messages": 1},
    }
    assert status["runs"] == {"committed": 1, "open": 1}
    assert (status["last_run"]["run_id"], status["last_run"]["state"], status["last_run"]["counts"]) == (
        run,
        "open",
        {},
    )
    assert "SECRET" not in repr(status)


def test_an_empty_store_has_no_runs(tmp_path: Path) -> None:
    assert make_store(tmp_path).status() == {"schema_version": 3, "sources": {}, "runs": {}, "last_run": None}


def test_sources_count_committed_messages_only(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    assert store.sources() == {}
    commit(store, tg_conv(), [authored(1), authored(2)])
    run = store.run_begin("mail")
    store.write_thread(run, [mail_message("m1@example.com", "draft")], conversation=mail_conv())
    assert store.sources() == {"telegram": 2}  # the open mail run is invisible
    store.run_commit(run, {})
    assert store.sources() == {"mail": 1, "telegram": 2}


# --- import_meta markers --------------------------------------------------------------------------


def test_meta_markers_round_trip(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    key = store_module.TELEGRAM_RETIRED_ACCOUNT
    assert key == "telegram.retired_account" and store.get_meta(key) is None
    store.set_meta(key, OWNER_ID)
    assert store.get_meta(key) == OWNER_ID
    store.set_meta(key, "100")  # replaced, never duplicated
    assert store.get_meta(key) == "100"
    assert rows(store, "SELECT count(*) FROM import_meta WHERE key = ?", key) == [(1,)]
    store.delete_meta(key)
    store.delete_meta(key)  # absent is fine
    assert store.get_meta(key) is None
    assert store.get_meta("schema_version") == "3"  # reserved keys stay readable
    assert store.meta() == store_module.ImportMeta(3, str(tmp_path.resolve()))


@pytest.mark.parametrize("key", sorted(store_module.RESERVED_META_KEYS))
def test_reserved_meta_keys_are_never_settable(tmp_path: Path, key: str) -> None:
    store = make_store(tmp_path)
    before = rows(store, "SELECT key, value FROM import_meta ORDER BY key")
    for change in (lambda: store.set_meta(key, "x"), lambda: store.delete_meta(key)):
        with pytest.raises(RecordError) as raised:
            change()
        assert raised.value.code == "reserved_meta_key"
    assert rows(store, "SELECT key, value FROM import_meta ORDER BY key") == before
    assert store.meta().schema_version == 3


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("", "1"),
        ("Telegram.account", "1"),
        ("telegram..account", "1"),
        ("telegram.account; DROP TABLE import_meta", "1"),
        ("telegram.retired_account", "1\n2"),
        ("telegram.retired_account", "x" * 257),
        ("telegram.retired_account", 7),
    ],
)
def test_malformed_meta_is_refused(tmp_path: Path, key: str, value: Any) -> None:
    store = make_store(tmp_path)
    with pytest.raises(RecordError) as raised:
        store.set_meta(key, value)
    assert raised.value.code == "bad_meta"
    assert store.get_meta("telegram.retired_account") is None


# --- failures -------------------------------------------------------------------------------------


def test_a_busy_store_is_refused_without_retrying(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = make_store(tmp_path)
    monkeypatch.setattr(store_module, "WRITE_BUSY_TIMEOUT_S", 0.05)
    holder = sqlite3.connect(tmp_path / "mordred.db", isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(ImportRefused) as caught:
            store.run_begin("telegram")
    finally:
        holder.rollback()
        holder.close()
    assert caught.value.code == "busy"


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (sqlite3.OperationalError("database or disk is full"), "disk_full"),
        (sqlite3.DatabaseError("database disk image is malformed"), "store_unavailable"),
        (ActivityRefused(refusal("unkeyed_connection")), "unkeyed_connection"),
    ],
)
def test_opener_failures_become_content_free_refusals(tmp_path: Path, error: BaseException, expected: str) -> None:
    def failing(_path: Path) -> sqlite3.Connection:
        raise error

    with pytest.raises(ImportRefused) as caught:
        ImportStore(tmp_path / "mordred.db", failing).status()
    assert caught.value.code == expected
    assert str(caught.value) == expected
    assert "import store" in caught.value.refusal.detail


def _pend_reset(home: Path) -> None:
    """Any entry at the reset journal path fences the profile (``assert_keyvault_active``)."""
    journal = keyvault_storage.reset_journal_path(home / "mordred" / "keyvault")
    journal.parent.mkdir(parents=True, exist_ok=True)
    journal.write_bytes(b"pending")


def test_a_pending_keyvault_reset_is_a_store_refusal(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    _pend_reset(tmp_path)

    for call in (lambda: store.initialize(tmp_path), lambda: store.set_meta(TELEGRAM_RETIRED_ACCOUNT, "99")):
        with pytest.raises(ImportRefused) as caught:
            call()
        assert caught.value.code == "store_unavailable"
        assert caught.value.__cause__ is None and caught.value.__suppress_context__
        assert str(tmp_path) not in str(caught.value) + caught.value.refusal.detail
    assert store.get_meta(TELEGRAM_RETIRED_ACCOUNT) is None


def test_a_pending_keyvault_reset_refuses_before_creating_a_store(tmp_path: Path) -> None:
    _pend_reset(tmp_path)

    with pytest.raises(ImportRefused) as caught:
        ImportStore(tmp_path / "mordred.db", plain_opener).initialize(tmp_path)
    assert caught.value.code == "store_unavailable"
    assert not (tmp_path / "mordred.db").exists()


# --- shared runtime protection (fake custody, real SQLCipher) -------------------------------------


def test_missing_authority_refuses_both_paths_without_creating(protected_runtime, monkeypatch):
    home, _, _ = protected_runtime
    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", None)
    monkeypatch.setenv("HERMES_MEMORY_KEY", "hex:" + "11" * 32)
    for opening in (open_import_store, open_import_store_readonly):
        with pytest.raises(ImportRefused) as caught:
            opening(home)
        assert caught.value.code == "no_key"
    assert not (home / "plugin-data").exists()


def test_shared_writing_and_record_reading_reuse_runtime(protected_runtime, monkeypatch):
    home, provider, backend = protected_runtime
    authority = provider.authority
    _ = authority.key  # the runtime's one unwrap (on first use, not at startup)
    calls = list(backend.calls)
    monkeypatch.delenv("HERMES_MEMORY_KEY", raising=False)
    store = open_import_store(home)
    commit(store, tg_conv(), [authored(1, text="今日は東京で日本語を勉強します")])
    with open_import_store_readonly(home) as reader:
        assert reader.status()["sources"]["telegram"]["messages"] == 1
        assert [hit.source_uid for hit in reader.search("日本語")] == [tg_uid(1)]
    assert provider.current_authority is authority
    assert backend.calls == calls
    tables = {name for (name,) in rows(store, "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "activity_meta" not in tables


def test_readonly_uninitialised_refuses_without_creating(protected_runtime):
    home, provider, _ = protected_runtime
    assert provider.authority.root == home  # an authenticated runtime, but no store yet
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "store_uninitialised"
    assert not (home / "plugin-data").exists()


def test_readonly_never_raw_probes_database(protected_runtime, monkeypatch):
    home, _, _ = protected_runtime
    store = open_import_store(home)
    commit(store, tg_conv(), [authored(1)])
    from hermes_mordred.dbcrypt import _monitor

    def forbidden(*args, **kwargs):
        raise AssertionError("record reads cannot use raw DB probes")

    monkeypatch.setattr(_monitor, "is_plaintext", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    with open_import_store_readonly(home) as reader:
        assert reader.status()["sources"]["telegram"]["messages"] == 1


def test_readonly_writes_and_closed_reads_refuse(protected_runtime):
    home, _, _ = protected_runtime
    open_import_store(home)
    reader = open_import_store_readonly(home)
    with pytest.raises(ImportRefused):
        reader.set_meta("test.marker", "value")
    reader.close()
    with pytest.raises(ImportRefused):
        reader.status()


@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm"])
def test_readonly_sidecars_refuse_without_open(protected_runtime, suffix):
    home, _, _ = protected_runtime
    store = open_import_store(home)
    Path(f"{store.path}{suffix}").write_bytes(b"pending")
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "store_unavailable"


def test_readonly_wal_is_refused_through_guarded_sql(protected_runtime):
    home, _, _ = protected_runtime
    store = open_import_store(home)
    with store.connection() as conn:
        assert conn.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "store_unavailable"


def test_readonly_profile_and_newer_schema_refused(protected_runtime):
    home, _, _ = protected_runtime
    store = open_import_store(home)
    with store.connection() as conn:
        conn.execute("UPDATE import_meta SET value = ? WHERE key = 'profile_home'", (str(home / "foreign"),))
        conn.commit()
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "profile_mismatch"
    with store.connection() as conn:
        conn.execute("UPDATE import_meta SET value = ? WHERE key = 'profile_home'", (str(home),))
        conn.execute("UPDATE import_meta SET value = '9999' WHERE key = 'schema_version'")
        conn.commit()
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "schema_newer"


def test_terminal_runtime_refuses_held_record_reader(protected_runtime):
    home, provider, backend = protected_runtime
    open_import_store(home)
    reader = open_import_store_readonly(home)
    calls = list(backend.calls)
    provider.close()
    with pytest.raises(ImportRefused):
        reader.status()
    reader.close()
    assert backend.calls == calls


def test_refusal_codes_are_closed():
    assert store_module.refusal_code(ImportRefused("disk_full")) == "disk_full"
    assert store_module.refusal_code(ImportRefused("something new")) == "store_unavailable"
    assert store_module.refusal_code(RuntimeError("free text")) == "store_unavailable"


def test_readonly_worker_threads_reuse_authority_and_revoke_on_metadata_change(protected_runtime):
    import threading

    home, provider, backend = protected_runtime
    store = open_import_store(home)
    commit(store, tg_conv(), [authored(1, text="日本語の記録")])
    reader = open_import_store_readonly(home)
    calls = list(backend.calls)
    seen = []
    failures = []

    def read():
        try:
            seen.append(reader.status()["sources"]["telegram"]["messages"])
        except BaseException as error:
            failures.append(error)

    for _ in range(2):
        worker = threading.Thread(target=read)
        worker.start()
        worker.join(timeout=5)
        assert not worker.is_alive()
    assert failures == []
    assert seen == [1, 1]
    assert backend.calls == calls
    (home / "mordred/db-encryption.marker").unlink()
    worker = threading.Thread(target=read)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert len(failures) == 1 and isinstance(failures[0], ImportRefused)
    assert provider.current_authority.terminal
    assert backend.calls == calls
    reader.close()


def test_existing_import_store_never_retargets_replaced_provider(protected_runtime, monkeypatch):
    from hermes_mordred.dbcrypt._key import KeyProvider

    home, provider, _ = protected_runtime
    store = open_import_store(home)
    provider.close()
    fresh = KeyProvider(home=home)
    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", fresh)
    try:
        with pytest.raises(ImportRefused):
            store.status()
        assert fresh.current_authority is None
    finally:
        fresh.close()


def test_cold_readonly_status_never_acquires_native_authority(protected_runtime, monkeypatch):
    from hermes_mordred.dbcrypt._key import KeyProvider

    home, provider, backend = protected_runtime
    open_import_store(home)
    provider.close()
    fresh = KeyProvider(home=home)
    monkeypatch.setattr(dbcrypt._runtime, "_PROVIDER", fresh)
    calls = list(backend.calls)
    try:
        with pytest.raises(ImportRefused) as caught:
            open_import_store_readonly(home)
        assert caught.value.code == "no_key"
        assert fresh.current_authority is None
        assert backend.calls == calls
    finally:
        fresh.close()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "writable"])
def test_readonly_unsafe_destination_refuses_without_repair(protected_runtime, kind):
    import os

    home, _, _ = protected_runtime
    store = open_import_store(home)
    if kind == "symlink":
        original = home / "original.db"
        store.path.rename(original)
        store.path.symlink_to(original)
    elif kind == "hardlink":
        os.link(store.path, home / "alias.db")
    else:
        store.path.chmod(0o666)
    with pytest.raises(ImportRefused) as caught:
        open_import_store_readonly(home)
    assert caught.value.code == "store_unavailable"
    if kind == "writable":
        assert store.path.stat().st_mode & 0o777 == 0o666


def test_readonly_older_schema_remains_unmodified(protected_runtime):
    home, _, _ = protected_runtime
    store = open_import_store(home)
    with store.connection() as conn:
        conn.execute("UPDATE import_meta SET value = '1' WHERE key = 'schema_version'")
        conn.commit()
    before = store.path.stat().st_mtime_ns
    with open_import_store_readonly(home) as reader:
        assert reader.status()["schema_version"] == 1
    assert store.path.stat().st_mtime_ns == before
    assert store.meta().schema_version == 1


def test_readonly_replacement_after_admission_revokes_held_reader(protected_runtime):
    home, provider, _ = protected_runtime
    store = open_import_store(home)
    reader = open_import_store_readonly(home)
    store.path.rename(home / "previous.db")
    store.path.write_bytes(b"replacement")
    with pytest.raises(ImportRefused):
        reader.status()
    assert provider.current_authority.terminal
    reader.close()


@pytest.mark.parametrize("marker", [None, "other-account"])
def test_delete_source_retirement_guard_refuses_before_deletion(tmp_path: Path, marker: str | None) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, text="guarded history")])
    if marker is not None:
        store.set_meta(store_module.TELEGRAM_RETIRED_ACCOUNT, marker)
    with pytest.raises(ImportRefused):
        store.delete_source("telegram", OWNER_ID, expected_retired_account=OWNER_ID)
    assert store.contains([tg_uid(1)]) == {tg_uid(1)}
    assert store.get_meta(store_module.TELEGRAM_RETIRED_ACCOUNT) == marker


def test_delete_source_checks_retirement_marker_inside_transaction(tmp_path: Path, monkeypatch) -> None:
    from contextlib import contextmanager

    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1)])
    store.set_meta(store_module.TELEGRAM_RETIRED_ACCOUNT, OWNER_ID)
    original_transaction = store._transaction

    @contextmanager
    def replacement(**kwargs):
        # A different writer wins after the caller's observation, before BEGIN.
        with store.connection() as conn:
            conn.execute(
                "UPDATE import_meta SET value = 'new-account' WHERE key = ?", (store_module.TELEGRAM_RETIRED_ACCOUNT,)
            )
        with original_transaction(**kwargs) as conn:
            yield conn

    monkeypatch.setattr(store, "_transaction", replacement)
    with pytest.raises(ImportRefused):
        store.delete_source("telegram", OWNER_ID, expected_retired_account=OWNER_ID)
    monkeypatch.setattr(store, "_transaction", original_transaction)
    assert store.contains([tg_uid(1)]) == {tg_uid(1)}
    assert store.get_meta(store_module.TELEGRAM_RETIRED_ACCOUNT) == "new-account"


def test_delete_source_marker_failure_rolls_back_rows_and_marker(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1, text="retained history")])
    store.set_meta(store_module.TELEGRAM_RETIRED_ACCOUNT, OWNER_ID)
    with store.connection() as conn:
        conn.execute(
            "CREATE TRIGGER refuse_retirement_delete BEFORE DELETE ON import_meta "
            "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END"
        )
    with pytest.raises(ImportRefused):
        store.delete_source("telegram", OWNER_ID, expected_retired_account=OWNER_ID)
    assert store.contains([tg_uid(1)]) == {tg_uid(1)}
    assert store.get_meta(store_module.TELEGRAM_RETIRED_ACCOUNT) == OWNER_ID


def test_delete_source_removes_retirement_binding_with_rows(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1)])
    commit(store, mail_conv(), [mail_message("m1@example.com", "mail stays")])
    store.set_meta(store_module.TELEGRAM_RETIRED_ACCOUNT, OWNER_ID)
    assert store.delete_source("telegram", OWNER_ID, expected_retired_account=OWNER_ID) == 1
    assert store.get_meta(store_module.TELEGRAM_RETIRED_ACCOUNT) is None
    assert store.contains([mail_uid("m1@example.com")]) == {mail_uid("m1@example.com")}


@pytest.mark.parametrize(("source", "account"), [("mail", OWNER_ID), ("telegram", "different")])
def test_delete_source_retirement_guard_cannot_target_another_source_or_account(
    tmp_path: Path, source: str, account: str
) -> None:
    store = make_store(tmp_path)
    commit(store, tg_conv(), [authored(1)])
    store.set_meta(store_module.TELEGRAM_RETIRED_ACCOUNT, OWNER_ID)
    with pytest.raises(ImportRefused):
        store.delete_source(source, account, expected_retired_account=OWNER_ID)
    assert store.contains([tg_uid(1)]) == {tg_uid(1)}


def test_search_with_parts_protected_opens_each_run_full_integrity(protected_runtime, monkeypatch):
    from hermes_mordred.dbcrypt import _connection

    home, provider, backend = protected_runtime
    store = open_import_store(home)
    commit(store, tg_conv(), [authored(1, text="budget original")])
    verify = _connection._verify_database
    verified = []
    native_calls = list(backend.calls)

    def verify_database(connection):
        verify(connection)  # real SQLCipher full-page integrity path on every actual open
        verified.append(connection)

    monkeypatch.setattr(_connection, "_verify_database", verify_database)
    for count in (1, 2):
        hits, hydrated = store.search_with_parts("budget")
        assert uids(hits) == [tg_uid(1)]
        assert [found.part.text for found in hydrated.values()] == ["budget original"]
        assert len(verified) == count
    assert verified[0] is not verified[1]
    assert not provider.current_authority.terminal
    assert backend.calls == native_calls


@pytest.mark.parametrize("damage", ["marker", "path", "authority"])
def test_search_with_parts_protected_hydration_rechecks_authority(protected_runtime, monkeypatch, damage):
    home, provider, _ = protected_runtime
    store = open_import_store(home)
    commit(store, tg_conv(), [authored(1, text="budget original")])
    hydrate_parts = store._parts_for

    def revoke_after_selection(conn, uids):
        assert conn.in_transaction
        if damage == "marker":
            (home / "mordred/db-encryption.marker").unlink()
        elif damage == "path":
            store.path.rename(store.path.with_suffix(".replaced"))
        else:
            provider.close()
        return hydrate_parts(conn, uids)

    monkeypatch.setattr(store, "_parts_for", revoke_after_selection)
    with pytest.raises(ImportRefused):
        store.search_with_parts("budget")
    assert provider.current_authority.terminal
