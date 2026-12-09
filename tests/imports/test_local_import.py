"""Local transcript import (Codex, Claude Code, Grok Bot) over a plain-SQLite store (synthetic data)."""

from __future__ import annotations

import base64
import json
import os
import sqlite3
from pathlib import Path

import pytest

from mordred_hermes.imports.local import LocalImportError, claude_code, codex, grok_bot, run_local_import
from mordred_hermes.imports.local._model import READER_VERSION, place_key, place_recorded_key
from mordred_hermes.imports.local.runner import local_status
from mordred_hermes.imports.records import Source, local_conv_uid, local_source_uid, source_of
from mordred_hermes.imports.store import ImportStore
from mordred_hermes.recall.index import RecallIndex


def _jsonl(path: Path, rows: list[dict[str, object]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    return path


def _codex_rows() -> list[dict[str, object]]:
    def msg(role: str, text: str, at: str) -> dict[str, object]:
        kind = "input_text" if role == "user" else "output_text"
        return {
            "timestamp": at,
            "type": "response_item",
            "payload": {"type": "message", "role": role, "content": [{"type": kind, "text": text}]},
        }

    def make_typed_row(text: str, at: str) -> dict[str, object]:
        """An `event_msg` row recording what the owner typed."""
        item = {"type": "UserMessage", "id": "m-1", "content": [{"type": "text", "text": text}]}
        return {"timestamp": at, "type": "event_msg", "payload": {"type": "item_completed", "item": item}}

    return [
        {"timestamp": "2026-10-01T09:00:00Z", "type": "session_meta", "payload": {"id": "sess-1", "source": "cli"}},
        msg("user", "<environment_context>cwd</environment_context>", "2026-10-01T09:00:01Z"),
        msg("user", "経費精算の締め切りを調べて", "2026-10-01T09:00:02Z"),
        make_typed_row("経費精算の締め切りを調べて", "2026-10-01T09:00:02Z"),
        {"type": "response_item", "payload": {"type": "reasoning", "summary": []}},
        {"type": "response_item", "payload": {"type": "function_call", "name": "shell"}},
        msg("assistant", "\x1b[1m締め切りは毎月25日\x1b[0mです。", "2026-10-01T09:00:03Z"),
    ]


def _claude_rows() -> list[dict[str, object]]:
    return [
        {"type": "custom-title", "customTitle": "請求書の確認"},
        {
            "type": "user",
            "uuid": "u-1",
            "sessionId": "cc-1",
            "timestamp": "2026-10-02T10:00:00Z",
            "message": {"role": "user", "content": "源泉税の書類はどこ?"},
        },
        {
            "type": "user",
            "uuid": "u-meta",
            "sessionId": "cc-1",
            "isMeta": True,
            "message": {"content": "caveat"},
        },
        {
            "type": "assistant",
            "uuid": "a-1",
            "sessionId": "cc-1",
            "timestamp": "2026-10-02T10:00:05Z",
            "message": {
                "content": [
                    {"type": "thinking", "thinking": "hidden"},
                    {"type": "tool_use", "name": "Read"},
                    {"type": "text", "text": "しめきりは来週です。"},
                ]
            },
        },
        {
            "type": "user",
            "uuid": "u-2",
            "sessionId": "cc-1",
            "message": {"content": [{"type": "tool_result", "content": "file body"}]},
        },
        {"type": "assistant", "uuid": "side", "sessionId": "cc-1", "isSidechain": True, "message": {"content": "x"}},
    ]


def _blob_name(key: str) -> str:
    return base64.b32encode(key.encode()).decode().rstrip("=").lower() + ".blob"


def _grok_root(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    prefix = "sand.client.slice.account.acct"
    roster = {"schemaVersion": 1, "value": {"rows": [{"id": "bot-1", "name": "Research"}]}}
    replica = {
        "schemaVersion": 1,
        "value": {
            "entries": [
                {
                    "kind": "message",
                    "id": "e1",
                    "role": "user",
                    "content": "Codex の差分は?",
                    "timestampMs": 1_790_000_000_000,
                },
                {
                    "kind": "send-message",
                    "id": "e2",
                    "message": {"type": "text", "content": "リマインダーを設定しました"},
                },
                {"kind": "send-message", "id": "e3", "message": {"type": "widget", "widget": {}}},
                {"kind": "voice-call", "id": "e4", "call": {}},
            ]
        },
    }
    (root / _blob_name(f"{prefix}.roster.last-roster")).write_text(json.dumps(roster), encoding="utf-8")
    (root / _blob_name(f"{prefix}.transcript.replicas.bot-1")).write_text(json.dumps(replica), encoding="utf-8")
    (root / _blob_name(f"{prefix}.sidebar.last-sections")).write_text("{}", encoding="utf-8")
    return root


@pytest.fixture
def store(tmp_path: Path) -> ImportStore:
    store = ImportStore(tmp_path / "mordred.db", sqlite3.connect)
    store.initialize(tmp_path)
    return store


def _run(source: Source, store: ImportStore, home: Path, root: Path) -> dict[str, object]:
    return run_local_import(source, home=home, root=root, opener=lambda _home: store).as_dict()


def test_local_uids_round_trip() -> None:
    uid = local_source_uid(Source.CLAUDE_CODE, "cc-1", "u-1")
    assert uid == "claude:cc-1:u-1"
    assert source_of(uid) is Source.CLAUDE_CODE
    assert local_conv_uid(Source.GROK_BOT, "bot-1") == "grok:bot-1"
    assert source_of("codex:sess:000001") is Source.CODEX


def test_codex_keeps_only_the_turns(tmp_path: Path) -> None:
    [transcript] = codex.read(_jsonl(tmp_path / "2026/10/01/rollout-a.jsonl", _codex_rows()))
    assert transcript.key == "sess-1"
    assert [(e.role, e.text) for e in transcript.entries] == [
        ("owner", "経費精算の締め切りを調べて"),
        ("agent", "締め切りは毎月25日です。"),
    ]
    assert [e.key for e in transcript.entries] == ["000001", "000002"]


def test_codex_owner_turns_are_what_the_owner_typed(tmp_path: Path) -> None:
    rows = _codex_rows()
    agents_md = "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nrules\n</INSTRUCTIONS>"
    rows.insert(
        1,
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": agents_md}]},
        },
    )
    [transcript] = codex.read(_jsonl(tmp_path / "rollout-a.jsonl", rows))
    assert [(e.role, e.text) for e in transcript.entries] == [
        ("owner", "経費精算の締め切りを調べて"),
        ("agent", "締め切りは毎月25日です。"),
    ]
    assert transcript.title == "経費精算の締め切りを調べて"


def test_codex_reads_only_interactive_sessions(tmp_path: Path) -> None:
    def write_rollout(name: str, source: object) -> Path:
        """A rollout file whose `session_meta` names `source`."""
        rows = _codex_rows()
        rows[0] = {**rows[0], "payload": {"id": name, "source": source}}
        return _jsonl(tmp_path / f"rollout-{name}.jsonl", rows)

    subagent = {"subagent": {"thread_spawn": {"parent_thread_id": "parent"}}}
    assert codex.read(write_rollout("exec", "exec")) == []
    assert codex.read(write_rollout("sub", subagent)) == []
    assert [t.key for t in codex.read(write_rollout("cli", "cli"))] == ["cli"]


def test_claude_code_skips_meta_tools_and_sidechains(tmp_path: Path) -> None:
    [transcript] = claude_code.read(_jsonl(tmp_path / "proj/cc-1.jsonl", _claude_rows()))
    assert transcript.title == "請求書の確認"
    assert [(e.key, e.text) for e in transcript.entries] == [
        ("u-1", "源泉税の書類はどこ?"),
        ("a-1", "しめきりは来週です。"),
    ]


def test_claude_code_keeps_typed_turns_and_titles_by_them(tmp_path: Path) -> None:
    def make_user_row(uuid: str, content: object, **flags: object) -> dict[str, object]:
        """A Claude Code `user` row with `content` and extra row fields."""
        return {"type": "user", "uuid": uuid, "sessionId": "cc-2", "message": {"content": content}, **flags}

    clear = (
        "<command-name>/clear</command-name>\n<command-message>clear</command-message>\n<command-args></command-args>"
    )
    skill_with_arguments = [
        {
            "type": "text",
            "text": "<command-message>pstack:how</command-message>\n<command-name>/pstack:how</command-name>\n"
            "<command-args>https://example.com/pull/1\n詳しく</command-args>",
        },
        {"type": "text", "text": "Base directory for this skill: /skills/how\n\nExplain the PR."},
    ]
    skill_without_arguments = [
        {
            "type": "text",
            "text": "<command-message>pstack:bro</command-message>\n<command-name>/pstack:bro</command-name>\n",
        },
        {"type": "text", "text": "Base directory for this skill: /skills/bro"},
    ]
    summary = "This session is being continued from a previous conversation that ran out of context."
    rows = [
        make_user_row("u-1", clear),
        make_user_row("u-2", summary, isCompactSummary=True),
        make_user_row("u-3", skill_without_arguments),
        make_user_row("u-4", skill_with_arguments),
        make_user_row("u-5", "請求書を探して\n詳しく"),
    ]
    [transcript] = claude_code.read(_jsonl(tmp_path / "proj/cc-2.jsonl", rows))
    assert [e.text for e in transcript.entries] == [
        "/clear",
        "/pstack:bro",
        "/pstack:how https://example.com/pull/1\n詳しく",
        "請求書を探して\n詳しく",
    ]
    assert transcript.title == "請求書を探して"

    [only_clear] = claude_code.read(_jsonl(tmp_path / "proj/cc-3.jsonl", [make_user_row("u-1", clear)]))
    assert ([e.text for e in only_clear.entries], only_clear.title) == (["/clear"], "/clear")


def test_grok_bot_reads_replicas_with_bot_names(tmp_path: Path) -> None:
    root = _grok_root(tmp_path / "grok")
    [path] = list(grok_bot.files(root))
    [transcript] = grok_bot.read(path, grok_bot.bot_names(root))
    assert (transcript.key, transcript.title, transcript.agent_name) == ("bot-1", "Research", "Research")
    assert [(e.role, e.text) for e in transcript.entries] == [
        ("owner", "Codex の差分は?"),
        ("agent", "リマインダーを設定しました"),
    ]


def test_import_is_idempotent_and_skips_unchanged_files(tmp_path: Path, store: ImportStore) -> None:
    root = tmp_path / "codex"
    path = _jsonl(root / "2026/10/01/rollout-a.jsonl", _codex_rows())
    first = _run(Source.CODEX, store, tmp_path, root)
    assert (first["files_changed"], first["inserted"], first["duplicates"]) == (1, 2, 0)
    again = _run(Source.CODEX, store, tmp_path, root)
    assert (again["files_seen"], again["files_changed"], again["inserted"]) == (1, 0, 0)
    # A touched file is read again, but its messages are duplicates: nothing is written twice.
    os.utime(path, ns=(1, 1))
    touched = _run(Source.CODEX, store, tmp_path, root)
    assert (touched["files_changed"], touched["inserted"], touched["duplicates"]) == (1, 0, 2)
    assert store.status()["sources"]["codex"]["messages"] == 2


def test_appended_turns_are_the_only_inserts(tmp_path: Path, store: ImportStore) -> None:
    root = tmp_path / "claude"
    path = _jsonl(root / "proj/cc-1.jsonl", _claude_rows())
    _run(Source.CLAUDE_CODE, store, tmp_path, root)
    rows = [
        *_claude_rows(),
        {"type": "user", "uuid": "u-3", "sessionId": "cc-1", "message": {"content": "ありがとう"}},
    ]
    _jsonl(path, rows)
    os.utime(path, ns=(2, 2))
    result = _run(Source.CLAUDE_CODE, store, tmp_path, root)
    assert (result["inserted"], result["duplicates"]) == (1, 2)


def test_every_source_is_searchable(tmp_path: Path, store: ImportStore) -> None:
    _run(Source.CODEX, store, tmp_path, _jsonl(tmp_path / "codex/rollout-a.jsonl", _codex_rows()).parent)
    _run(Source.CLAUDE_CODE, store, tmp_path, _jsonl(tmp_path / "claude/p/cc-1.jsonl", _claude_rows()).parent.parent)
    _run(Source.GROK_BOT, store, tmp_path, _grok_root(tmp_path / "grok"))
    index = RecallIndex(store)
    assert {c.source for c in index.search("締め切り").cards} == {"codex"}
    assert {c.source for c in index.search("源泉税").cards} == {"claude_code"}
    assert {c.source for c in index.search("リマインダー").cards} == {"grok_bot"}


def test_refusals_are_codes(tmp_path: Path, store: ImportStore) -> None:
    with pytest.raises(LocalImportError) as missing:
        _run(Source.CODEX, store, tmp_path, tmp_path / "absent")
    assert missing.value.code == "source_not_found"
    with pytest.raises(LocalImportError) as unknown:
        run_local_import("telegram", home=tmp_path, root=tmp_path)
    assert unknown.value.code == "unknown_source"


def test_second_writer_is_refused(tmp_path: Path, store: ImportStore) -> None:
    root = _jsonl(tmp_path / "codex/rollout-a.jsonl", _codex_rows()).parent
    from mordred_hermes.imports.local.runner import _writer_lock

    with _writer_lock(tmp_path, Source.CODEX), pytest.raises(LocalImportError) as busy:
        _run(Source.CODEX, store, tmp_path, root)
    assert busy.value.code == "import_running"


def test_local_status_reports_folders_only(tmp_path: Path) -> None:
    (tmp_path / ".codex" / "sessions").mkdir(parents=True)
    status = local_status(tmp_path)
    assert status == {
        "codex": {"available": True},
        "claude_code": {"available": False},
        "grok_bot": {"available": False},
        "antigravity": {"available": False},
    }


def test_the_working_folder_is_kept_and_a_store_without_places_is_read_once_more(
    tmp_path: Path, store: ImportStore
) -> None:
    rows = _claude_rows()
    rows[1]["cwd"] = "/Users/me/repos/fpga-project-002"
    root = tmp_path / "claude"
    _jsonl(root / "proj/cc-1.jsonl", rows)
    [transcript] = claude_code.read(root / "proj/cc-1.jsonl")
    assert transcript.place == "/Users/me/repos/fpga-project-002"
    codex_rows = _codex_rows()
    codex_rows[0] = {**codex_rows[0], "payload": {"id": "sess-1", "cwd": "/Users/me/repos/app"}}
    [codex_transcript] = codex.read(_jsonl(tmp_path / "x/rollout-b.jsonl", codex_rows))
    assert codex_transcript.place == "/Users/me/repos/app"

    first = _run(Source.CLAUDE_CODE, store, tmp_path, root)
    assert first["files_changed"] == 1
    conv = local_conv_uid(Source.CLAUDE_CODE, "cc-1")
    places = store.meta_items("place.claude_code.")
    assert places[place_key("claude_code", conv)] == "/Users/me/repos/fpga-project-002"
    assert places[place_recorded_key("claude_code")] == "1"
    assert _run(Source.CLAUDE_CODE, store, tmp_path, root)["files_changed"] == 0

    # A store imported before places were kept reads every file once, without writing anything twice.
    store.delete_meta(place_recorded_key("claude_code"))
    store.delete_meta(place_key("claude_code", conv))
    again = _run(Source.CLAUDE_CODE, store, tmp_path, root)
    assert (again["files_changed"], again["inserted"]) == (1, 0)
    assert store.meta_items("place.claude_code.")[place_key("claude_code", conv)] == "/Users/me/repos/fpga-project-002"


def test_an_import_waits_for_the_topics_updaters_write(tmp_path: Path) -> None:
    """The topics updater holds the write lock for seconds; an import waits instead of failing busy."""
    import threading
    import time

    from mordred_hermes.imports.records import Source
    from mordred_hermes.imports.store import WRITE_BUSY_TIMEOUT_S, ImportStore

    store = ImportStore(tmp_path / "mordred.db", sqlite3.connect)
    store.initialize(tmp_path)
    holding = threading.Event()

    def topics_updater() -> None:
        conn = sqlite3.connect(tmp_path / "mordred.db", isolation_level=None)
        conn.execute("BEGIN IMMEDIATE")
        holding.set()
        time.sleep(3)  # longer than the old 2 s wait
        conn.execute("COMMIT")
        conn.close()

    writer = threading.Thread(target=topics_updater)
    writer.start()
    assert holding.wait(5)
    try:
        run_id = store.run_begin(Source.CLAUDE_CODE)
    finally:
        writer.join()
    assert run_id
    assert WRITE_BUSY_TIMEOUT_S >= 30


def _make_codex_turn_rows(answer: str) -> list[dict[str, object]]:
    """A one-turn Codex rollout whose assistant reply is `answer`."""
    return [
        {"timestamp": "2026-10-01T09:00:00Z", "type": "session_meta", "payload": {"id": "sess-1", "source": "cli"}},
        {
            "timestamp": "2026-10-01T09:00:02Z",
            "type": "event_msg",
            "payload": {
                "type": "item_completed",
                "item": {"type": "UserMessage", "id": "m1", "content": [{"type": "text", "text": "question"}]},
            },
        },
        {
            "timestamp": "2026-10-01T09:00:02Z",
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "question"}]},
        },
        {
            "timestamp": "2026-10-01T09:00:03Z",
            "type": "response_item",
            "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": answer}]},
        },
    ]


def _search_sources(store: ImportStore, word: str) -> set[str]:
    """The sources of the search cards that match `word`."""
    return {card.source for card in RecallIndex(store).search(word).cards}


def test_a_new_reader_version_replaces_the_stored_rows(
    tmp_path: Path, store: ImportStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "codex"
    path = _jsonl(root / "2026/10/01/rollout-a.jsonl", _make_codex_turn_rows("staleword"))
    _run(Source.CODEX, store, tmp_path, root)
    assert _search_sources(store, "staleword") == {"codex"}
    # Same size and mtime: only the version change makes the runner read the file again.
    signature = path.stat()
    _jsonl(path, _make_codex_turn_rows("freshword"))
    os.utime(path, ns=(signature.st_atime_ns, signature.st_mtime_ns))
    monkeypatch.setitem(READER_VERSION, Source.CODEX, READER_VERSION[Source.CODEX] + 1)

    rebuilt = _run(Source.CODEX, store, tmp_path, root)
    assert _search_sources(store, "staleword") == set()
    assert _search_sources(store, "freshword") == {"codex"}
    assert (rebuilt["files_changed"], rebuilt["conflicts"]) == (1, 0)
    again = _run(Source.CODEX, store, tmp_path, root)
    assert (again["files_changed"], again["inserted"]) == (0, 0)


def test_a_file_unreadable_during_the_rebuild_is_read_by_the_next_run(
    tmp_path: Path, store: ImportStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "codex"
    path = _jsonl(root / "2026/10/01/rollout-a.jsonl", _make_codex_turn_rows("keptword"))
    _run(Source.CODEX, store, tmp_path, root)
    monkeypatch.setitem(READER_VERSION, Source.CODEX, READER_VERSION[Source.CODEX] + 1)

    path.chmod(0)
    try:
        rebuilt = _run(Source.CODEX, store, tmp_path, root)
    finally:
        path.chmod(0o600)
    assert rebuilt["files_unreadable"] == 1
    assert _search_sources(store, "keptword") == set()
    after = _run(Source.CODEX, store, tmp_path, root)
    assert after["files_changed"] == 1
    assert _search_sources(store, "keptword") == {"codex"}
