"""When background model work may run, the state shown for it, and the stored pause."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from mordred_hermes.imports.store import ImportStore
from mordred_hermes.recall import background
from mordred_hermes.recall.background import WorkGate, decide_background_status


@pytest.fixture
def store(tmp_path: Path) -> ImportStore:
    store = ImportStore(tmp_path / "mordred.db", sqlite3.connect)
    store.initialize(tmp_path)
    return store


@pytest.mark.parametrize(
    ("paused", "left", "pending", "expected"),
    [
        (False, 5, False, ("running", 5)),
        (False, 5, True, ("running", 5)),
        (True, 5, False, ("paused", 5)),
        (True, 0, True, ("paused", 0)),
        (False, 0, True, ("starting", 0)),
        (False, 0, False, ("done", 0)),
    ],
)
def test_the_state_follows_pause_then_work_left_then_an_uncounted_import(
    paused: bool, left: int, pending: bool, expected: tuple[str, int]
) -> None:
    status = decide_background_status(paused=paused, items_left=left, rebuild_pending=lambda: pending)
    assert (status.state, status.items_left) == expected


def test_a_pause_survives_a_new_gate_and_a_resume_clears_it(store: ImportStore) -> None:
    gate = WorkGate()
    gate.set_paused(store, True)
    assert not gate.may_ask()

    restarted = WorkGate()
    restarted.load(store)
    assert restarted.is_paused() and not restarted.may_ask()

    restarted.set_paused(store, False)
    after = WorkGate()
    after.load(store)
    assert not after.is_paused() and after.may_ask()


def test_a_pause_set_before_the_first_load_is_not_undone_by_it(store: ImportStore) -> None:
    store.set_meta(background.PAUSED_META_KEY, "1")
    gate = WorkGate()
    gate.set_paused(store, False)
    gate.load(store)
    assert gate.may_ask()


@pytest.mark.parametrize(("paused", "left"), [(True, 0), (False, 5)])
def test_the_import_tables_are_not_read_when_the_pause_or_work_left_decides(paused: bool, left: int) -> None:
    def must_not_ask() -> bool:
        raise AssertionError("rebuild_pending was read")

    decide_background_status(paused=paused, items_left=left, rebuild_pending=must_not_ask)
