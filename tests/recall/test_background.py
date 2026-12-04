"""When background model work may run, the state shown for it, and the stored pause."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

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
    ("paused", "on_battery", "left", "expected"),
    [
        (False, False, 5, ("running", None, 5)),
        (False, True, 5, ("waiting", "on_battery", 5)),
        (True, True, 5, ("paused", None, 5)),
        (True, False, 0, ("paused", None, 0)),
        (False, True, 0, ("done", None, 0)),
        (False, False, 0, ("done", None, 0)),
    ],
)
def test_the_state_follows_pause_then_nothing_left_then_power(
    paused: bool, on_battery: bool, left: int, expected: tuple[str, str | None, int]
) -> None:
    status = decide_background_status(paused=paused, on_battery=on_battery, items_left=left)
    assert (status.state, status.reason, status.items_left) == expected


@pytest.mark.parametrize(
    ("battery", "expected"),
    [
        (None, False),
        (SimpleNamespace(power_plugged=True), False),
        (SimpleNamespace(power_plugged=False), True),
        (SimpleNamespace(power_plugged=None), True),
    ],
)
def test_only_a_battery_known_to_be_plugged_in_counts_as_ac(
    monkeypatch: pytest.MonkeyPatch, battery: Any, expected: bool
) -> None:
    monkeypatch.setattr(background.psutil, "sensors_battery", lambda: battery)
    assert background.is_on_battery() is expected


def test_a_pause_survives_a_new_gate_and_a_resume_clears_it(store: ImportStore) -> None:
    gate = WorkGate(on_battery=lambda: False)
    gate.set_paused(store, True)
    assert not gate.may_ask()

    restarted = WorkGate(on_battery=lambda: False)
    restarted.load(store)
    assert restarted.is_paused() and not restarted.may_ask()

    restarted.set_paused(store, False)
    after = WorkGate(on_battery=lambda: False)
    after.load(store)
    assert not after.is_paused() and after.may_ask()


def test_a_pause_set_before_the_first_load_is_not_undone_by_it(store: ImportStore) -> None:
    store.set_meta(background.PAUSED_META_KEY, "1")
    gate = WorkGate(on_battery=lambda: False)
    gate.set_paused(store, False)
    gate.load(store)
    assert gate.may_ask()


def test_a_pause_during_the_power_reading_holds(store: ImportStore) -> None:
    def pause_while_reading() -> bool:
        gate.set_paused(store, True)
        return False

    gate = WorkGate(on_battery=pause_while_reading)
    assert not gate.may_ask()
