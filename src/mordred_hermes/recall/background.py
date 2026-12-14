"""When recall's background model work may run, and the state the extension shows for it.

The work (:class:`.topics.TopicsUpdater`) asks the local model only while the
user has not paused it. The pause is stored in ``import_meta`` so
it survives a restart.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

#: The ``import_meta`` key that holds the user's pause; present means paused.
PAUSED_META_KEY: Final = "recall.background.paused"
_PAUSED_VALUE: Final = "1"

STATE_RUNNING: Final = "running"
STATE_PAUSED: Final = "paused"
STATE_STARTING: Final = "starting"
STATE_DONE: Final = "done"


@dataclass(frozen=True)
class BackgroundStatus:
    state: str
    items_left: int

    def as_dict(self) -> dict[str, Any]:
        """The reply fields of a background status request."""
        return {"state": self.state, "items_left": self.items_left}


def decide_background_status(*, paused: bool, items_left: int, rebuild_pending: Callable[[], bool]) -> BackgroundStatus:
    """The state to show: pause, then work left, then an import not yet counted (asked only then), else done."""
    if paused:
        return BackgroundStatus(STATE_PAUSED, items_left)
    if items_left > 0:
        return BackgroundStatus(STATE_RUNNING, items_left)
    if rebuild_pending():
        return BackgroundStatus(STATE_STARTING, 0)
    return BackgroundStatus(STATE_DONE, 0)


class WorkGate:
    """Says whether background model work may send a request now; holds the user's pause and stores it."""

    def __init__(self) -> None:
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

    def may_ask(self) -> bool:
        """True when a model request may be sent now: the user has not paused the work."""
        return not self._paused.is_set()
