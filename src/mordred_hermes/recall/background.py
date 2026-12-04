"""When recall's background model work may run, and the state the extension shows for it.

The work (:class:`.topics.TopicsUpdater`) asks the local model only on AC power
and while the user has not paused it. The pause is stored in ``import_meta`` so
it survives a restart.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

import psutil

#: The ``import_meta`` key that holds the user's pause; present means paused.
PAUSED_META_KEY: Final = "recall.background.paused"
_PAUSED_VALUE: Final = "1"

STATE_RUNNING: Final = "running"
STATE_WAITING: Final = "waiting"
STATE_PAUSED: Final = "paused"
STATE_DONE: Final = "done"
REASON_ON_BATTERY: Final = "on_battery"


def is_on_battery() -> bool:
    """True when the machine has a battery and is not known to be on AC power (no battery counts as AC)."""
    battery = psutil.sensors_battery()
    return battery is not None and battery.power_plugged is not True


@dataclass(frozen=True)
class BackgroundStatus:
    state: str
    reason: str | None
    items_left: int

    def as_dict(self) -> dict[str, Any]:
        """The reply fields of a background status request."""
        return {"state": self.state, "reason": self.reason, "items_left": self.items_left}


def decide_background_status(*, paused: bool, on_battery: bool, items_left: int) -> BackgroundStatus:
    """The state to show: the user's pause first, then nothing left, then waiting for AC power, else running."""
    if paused:
        return BackgroundStatus(STATE_PAUSED, None, items_left)
    if items_left == 0:
        return BackgroundStatus(STATE_DONE, None, 0)
    if on_battery:
        return BackgroundStatus(STATE_WAITING, REASON_ON_BATTERY, items_left)
    return BackgroundStatus(STATE_RUNNING, None, items_left)


class WorkGate:
    """Says whether background model work may send a request now; holds the user's pause and stores it."""

    def __init__(self, *, on_battery: Callable[[], bool] = is_on_battery) -> None:
        self._on_battery = on_battery
        self._paused = threading.Event()
        self._lock = threading.Lock()
        self._loaded = False

    def load(self, store: Any) -> None:
        """Reads the stored pause once, unless a pause or resume has already set it."""
        with self._lock:
            if self._loaded:
                return
            if store.get_meta(PAUSED_META_KEY) is not None:
                self._paused.set()
            self._loaded = True

    def set_paused(self, store: Any, paused: bool) -> None:
        """Stores the pause (or removes it) and applies it, as one step against a concurrent call."""
        with self._lock:
            if paused:
                store.set_meta(PAUSED_META_KEY, _PAUSED_VALUE)
                self._paused.set()
            else:
                store.delete_meta(PAUSED_META_KEY)
                self._paused.clear()
            self._loaded = True

    def is_paused(self) -> bool:
        """True while the user's pause is in effect."""
        return self._paused.is_set()

    def is_on_battery(self) -> bool:
        """The current power reading, through the injected check."""
        return self._on_battery()

    def may_ask(self) -> bool:
        """True when a model request may be sent now: on AC power and not paused."""
        # The power reading is slow; the pause is read last so a pause during it still holds.
        return not self._on_battery() and not self._paused.is_set()
