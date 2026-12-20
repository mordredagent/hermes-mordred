"""``extension serve``: every unlock opens the vault and the databases' key under one Touch ID.

The start-up attempt and the extension's unlock button both go through
``VaultGate``'s opener (:func:`_open_vault_and_databases`), which opens the
"startup" presence window first. Fakes only: no helper, keychain or real home.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

import pytest

from hermes_mordred.extension import __main__ as extension_main
from hermes_mordred.extension.vault_gate import VaultGate
from hermes_mordred.keyvault import _presence
from hermes_mordred.keyvault._exceptions import WrapAuthCancelled


class _Timer:
    """Records the delayed close instead of running a thread."""

    started: ClassVar[list[_Timer]] = []

    def __init__(self, interval: float, function: Callable[[], None]) -> None:
        self.interval = interval
        self.function = function
        self.daemon = False

    def start(self) -> None:
        _Timer.started.append(self)


@pytest.fixture
def events(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A darwin home with attended keys; the window, vault and database key record their order."""
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    (tmp_path / "mordred").mkdir()
    _presence.enable_operation_presence(tmp_path)
    monkeypatch.setattr(sys, "platform", "darwin")
    log: list[str] = []

    def open_window(home: Path, purpose: str) -> Callable[[], None]:
        assert home == tmp_path
        log.append(f"window:{purpose}")
        return lambda: log.append("close")

    monkeypatch.setattr(_presence, "open_window", open_window)
    monkeypatch.setattr(extension_main, "_open_database_key", lambda: log.append("database key"))
    _Timer.started = []
    monkeypatch.setattr(extension_main.threading, "Timer", _Timer)
    return log


def _vault(log: list[str], *outcomes: str) -> Callable[[], int]:
    pending = list(outcomes)

    def opener() -> int:
        log.append("vault")
        outcome = pending.pop(0)
        if outcome == "cancel":
            raise WrapAuthCancelled("prompt refused")
        if outcome == "tamper":
            raise RuntimeError("anchor missing")
        return 3

    return opener


def test_the_window_opens_before_the_vault_and_the_database_key(events, monkeypatch) -> None:
    monkeypatch.setattr(extension_main, "_load_vault_managed_environment", _vault(events, "ok"))

    assert extension_main._open_vault_and_databases() == 3

    assert events == ["window:startup", "vault", "database key"]
    # Left open for the rest of start-up, then closed by the existing timer.
    [timer] = _Timer.started
    assert timer.interval == _presence.OPERATION_SECONDS["startup"] and timer.daemon
    timer.function()
    assert events[-1] == "close"


def test_a_cancelled_vault_open_asks_for_nothing_else_and_closes_the_window_at_once(events, monkeypatch) -> None:
    monkeypatch.setattr(extension_main, "_load_vault_managed_environment", _vault(events, "cancel"))

    with pytest.raises(WrapAuthCancelled):
        extension_main._open_vault_and_databases()

    assert events == ["window:startup", "vault", "close"]
    assert _Timer.started == []


def test_a_vault_that_cannot_be_trusted_closes_the_window_at_once(events, monkeypatch) -> None:
    monkeypatch.setattr(extension_main, "_load_vault_managed_environment", _vault(events, "tamper"))

    with pytest.raises(RuntimeError):
        extension_main._open_vault_and_databases()

    assert events == ["window:startup", "vault", "close"]
    assert _Timer.started == []


def test_the_unlock_button_after_a_locked_start_takes_the_same_path(events, monkeypatch) -> None:
    monkeypatch.setattr(extension_main, "_load_vault_managed_environment", _vault(events, "cancel", "ok"))
    gate = VaultGate(extension_main._open_vault_and_databases)

    assert gate.open_at_start() == "locked"
    assert events == ["window:startup", "vault", "close"]

    assert gate.unlock() == "open"
    assert events[3:] == ["window:startup", "vault", "database key"]
    assert len(_Timer.started) == 1
    # Open stays open: no further window or prompt.
    assert gate.unlock() == "open"
    assert events.count("vault") == 2 and events.count("window:startup") == 2


def test_serve_builds_its_gate_on_the_combined_opener(tmp_path, monkeypatch) -> None:
    pytest.importorskip("aiohttp")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    gates: list[VaultGate] = []

    def run_forever(server: object, host: str, port: int, color: bool, gate: VaultGate) -> int:
        gates.append(gate)
        return 0

    monkeypatch.setattr(extension_main, "_run_forever", run_forever)
    monkeypatch.setattr(extension_main, "_resolve_chat_handler", lambda *_: None)
    monkeypatch.setattr(extension_main, "_resolve_activity_receiver", lambda: None)

    assert extension_main.serve(port=7799) == 0
    [gate] = gates
    assert gate._opener is extension_main._open_vault_and_databases


def test_a_home_without_attended_keys_opens_no_window(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    (tmp_path / "mordred").mkdir()
    monkeypatch.setattr(sys, "platform", "darwin")
    log: list[str] = []
    monkeypatch.setattr(_presence, "open_window", lambda home, purpose: log.append("window") or (lambda: None))
    monkeypatch.setattr(extension_main, "_load_vault_managed_environment", _vault(log, "ok"))
    monkeypatch.setattr(extension_main, "_open_database_key", lambda: log.append("database key"))
    _Timer.started = []
    monkeypatch.setattr(extension_main.threading, "Timer", _Timer)

    assert extension_main._open_vault_and_databases() == 3

    assert log == ["vault", "database key"]
