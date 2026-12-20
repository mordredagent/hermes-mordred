"""Recall for the extension gateway: opens the gated import store per call.

The store is opened afresh for every request, like the Telegram history path:
the protection gate (armed, keyed SQLCipher, no pending conversion) is checked
each time, and nothing is cached across a key change. Every failure becomes a
content-free :class:`RecallError` code; a store held by another connection past
the busy timeout is ``store_busy`` (retry shortly), any other refusal
``import_store_unavailable``.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from . import topics
from .background import WorkGate, decide_background_status
from .derive import selection_words
from .index import RecallIndex, RecallStore

if TYPE_CHECKING:
    from .translate import TranslationOutcome

_log = logging.getLogger(__name__)

#: The selection is cut here before it is searched (the extension cuts at 1000).
MAX_TEXT_CHARS = 4000
MAX_LIMIT = 20
MAX_CONTEXT = 5
#: Text one conversation view carries; a longer conversation is cut around the matched part.
MAX_CONVERSATION_CHARS = 400_000
MAX_EVENTS = 10
#: Episodes one summaries request may name (a detail view shows at most a few).
MAX_SUMMARIES = 8
#: A selection this short (whitespace-collapsed) is first searched as typed, like the search box.
SHORT_SELECTION_CHARS = 24

StoreOpener = Callable[[Path], RecallStore]
_T = TypeVar("_T")


class RecallError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _refused_code(store_code: str) -> str:
    """``store_busy`` while another connection holds the store (e.g. a topics rebuild), a
    passing state worth retrying; every other refusal is ``import_store_unavailable``."""
    return "store_busy" if store_code == "busy" else "import_store_unavailable"


def _default_opener(home: Path) -> RecallStore:
    from ..imports.store import open_import_store

    return open_import_store(home)


class RecallService:
    def __init__(self, *, opener: StoreOpener | None = None, home: Path | None = None) -> None:
        self._opener = opener or _default_opener
        self._home = home
        self._model_lock = threading.Lock()
        self._model: tuple[Any, Any] | None = None
        self._episode_summaries: Any = None
        self._updater: topics.TopicsUpdater | None = None

    def _store(self) -> RecallStore:
        home = self._home
        if home is None:
            from .._core._home import hermes_home

            home = hermes_home()
        return self._opener(home)

    def _index(self) -> RecallIndex:
        from ..imports.store import ImportRefused

        try:
            return RecallIndex(self._store())
        except ImportRefused as exc:
            _log.info("recall: import store not opened (%s)", exc.code)
            raise RecallError(_refused_code(exc.code)) from None

    def _guarded(self, run: Callable[[RecallIndex], _T]) -> _T:
        from ..imports.store import ImportRefused

        index = self._index()
        try:
            return run(index)
        except ImportRefused as exc:
            _log.info("recall: store refused (%s)", exc.code)
            raise RecallError(_refused_code(exc.code)) from None

    def query(self, text: str, *, limit: int = 8, words: bool = False) -> dict[str, Any]:
        """A selection's recall, or with ``words`` the parts containing every typed word."""
        cut = text[:MAX_TEXT_CHARS]
        if words:
            result = self._guarded(lambda index: index.search_words(cut, limit=limit))
        else:
            result = self._guarded(lambda index: index.search(cut, limit=limit))
        return result.as_dict(cut)

    def events(self, text: str, *, limit: int = 5, headlines: bool = True, selection: bool = False) -> dict[str, Any]:
        """The stored events holding the typed words (:mod:`.topics`); no grouping or model runs here.

        A store never built is built first (once, without lines). ``headlines``
        false leaves the stored lines out. With ``selection`` the text is a page
        selection: searched as typed when short, otherwise (or when that finds
        nothing) by the share of its nouns each event holds
        (:meth:`.topics.TopicIndex.selection_events`); the result then also
        carries ``derived``.
        """
        cut = text[:MAX_TEXT_CHARS]

        def run(index: RecallIndex) -> dict[str, Any]:
            built = topics.TopicIndex(index.store)
            if not built.built():
                _log.info("recall topics: first build on demand")
                topics.build(index.store)
            hidden = index.suppressed(time.time())
            typed = " ".join(cut.split())
            if not selection or len(typed) <= SHORT_SELECTION_CHARS:
                result = built.events(typed if selection else cut, limit=limit, suppressed=hidden)
            if selection and (len(typed) > SHORT_SELECTION_CHARS or not result.events):
                result = built.selection_events(selection_words(cut), limit=limit, suppressed=hidden)
            if not headlines:
                for event in result.events:
                    event.headline = None
                    for branch in event.branches:
                        branch.summary = None
            counts = topics.line_counts(index.store)
            found = {**result.as_dict(), "headlines": "stored" if headlines else "off", "lines": counts}
            if selection:
                found["derived"] = index.derive(cut).as_dict()
            return found

        return self._guarded(run)

    def recommend(
        self,
        text: str,
        *,
        selection: bool = False,
        on_item: Callable[[dict[str, Any]], None],
        cancelled: Callable[[], bool] = lambda: False,
    ) -> int:
        """Memories for what :meth:`events` searched, handed to ``on_item`` as the local model finds them.

        The words are the first answer's own (``query``), so the memories follow
        the same search; nothing comes back when no local model is configured.
        """
        from . import recommend

        target = recommend.target_from_environ()
        if target is None:
            raise RecallError("recall_agent_unavailable")
        first = self.events(text, limit=3, headlines=False, selection=selection)
        words = str(first.get("query") or "").split() or text.split()

        def run(index: RecallIndex) -> int:
            hidden = index.suppressed(time.time())
            given = 0
            for memory in recommend.Recommender(index.store, target).run(words, suppressed=hidden, cancelled=cancelled):
                on_item(memory)
                given += 1
            return given

        return self._guarded(run)

    def topics_updater(self, *, interval_s: float = 60.0) -> topics.TopicsUpdater:
        """A background updater over this service's store, with the configured local model (if any)."""
        gate = WorkGate()
        writer = self._headline_writer(may_ask=gate.may_ask)
        self._updater = topics.TopicsUpdater(self._store, writer, interval_s=interval_s, gate=gate)
        return self._updater

    def summaries(self, part_uids: list[str]) -> dict[str, str | None]:
        """The lines of the episodes holding ``part_uids`` (:mod:`.episode_summaries`), written now when missing."""
        from .episode_summaries import EpisodeSummaries

        with self._model_lock:
            if self._episode_summaries is None:
                self._episode_summaries = EpisodeSummaries(self._headline_writer_locked())
            summaries = self._episode_summaries
        return self._guarded(lambda index: summaries.summaries(index.store, part_uids))

    def _headline_writer(self, *, may_ask: Callable[[], bool] = lambda: True) -> Any:
        with self._model_lock:
            return self._headline_writer_locked(may_ask=may_ask)

    def _headline_writer_locked(self, *, may_ask: Callable[[], bool] = lambda: True) -> Any:
        """A writer for the configured local model (``None`` when unset); every writer shares one model server."""
        from .headlines import HeadlineWriter

        target, server = self._headline_model_locked()
        return HeadlineWriter(target, server=server, may_ask=may_ask) if target is not None else None

    def _headline_model_locked(self) -> tuple[Any, Any]:
        """Returns the headline model's target and its on-demand server (either ``None`` when unset), made once."""
        from ..extension.telegram.llm import LlmConfigError
        from .headlines import target_from_env

        if self._model is None:
            try:
                target = target_from_env()
            except LlmConfigError as exc:
                _log.info("recall lines off (%s)", exc.code)
                target = None
            self._model = (target, self._model_server(target) if target is not None else None)
        return self._model

    def large_local_model(self) -> tuple[Any, Any] | None:
        """Returns the large local model (the headline model) and its shared on-demand server, or ``None`` if unset."""
        with self._model_lock:
            target, server = self._headline_model_locked()
        return (target, server) if target is not None and server is not None else None

    def translate(
        self,
        text: str,
        language: str,
        *,
        model: str,
        on_piece: Callable[[str], None],
        on_loading: Callable[[], None],
        cancelled: Callable[[], bool],
    ) -> TranslationOutcome:
        """Translates a selection with the chosen ``model``: ``large`` uses the headline model through its shared
        server when both are configured, else the small model translates."""
        from ..config.recall import LOCAL_MODEL_LARGE
        from .translate import translate_selection

        large = self.large_local_model() if model == LOCAL_MODEL_LARGE else None
        return translate_selection(
            text, language, on_piece=on_piece, cancelled=cancelled, large=large, on_loading=on_loading
        )

    def background_status(self) -> dict[str, Any]:
        """The background model work's state and the items left, for the extension."""
        updater = self._model_updater()
        return self._guarded(lambda index: self._status(updater, index.store))

    def set_background_paused(self, paused: bool) -> dict[str, Any]:
        """Pauses or resumes the background model work (kept across restarts); the state after the change."""
        updater = self._model_updater()

        def run(index: RecallIndex) -> dict[str, Any]:
            updater.gate.set_paused(index.store, paused)
            return self._status(updater, index.store)

        return self._guarded(run)

    def _model_updater(self) -> topics.TopicsUpdater:
        """The running updater that asks a local model; ``recall_agent_unavailable`` when there is none."""
        if self._updater is None or not self._updater.has_model():
            raise RecallError("recall_agent_unavailable")
        return self._updater

    @staticmethod
    def _status(updater: topics.TopicsUpdater, store: Any) -> dict[str, Any]:
        """The status reply for ``updater``: its pause, the items left, and whether an import awaits a rebuild."""
        updater.gate.load(store)
        if not topics.TopicIndex(store).built():
            topics.build(store)
        left = topics.count_items_left(topics.line_counts(store))
        status = decide_background_status(
            paused=updater.gate.is_paused(),
            items_left=left,
            rebuild_pending=lambda: topics.built_fingerprint(store) != topics.fingerprint(store),
        )
        return status.as_dict()

    def _model_server(self, target: Any) -> Any:
        """The headline model's server when Hermes is to run it only while there is work (else ``None``)."""
        from .model_server import OnDemandServer, command_from_env, idle_from_env

        argv = command_from_env()
        if argv is None:
            return None
        home = self._home
        if home is None:
            from .._core._home import hermes_home

            home = hermes_home()
        _log.info("recall model: started on demand, stopped after %ds idle", int(idle_from_env()))
        return OnDemandServer(argv, target.base_url, home=home, idle_s=idle_from_env())

    def open(self, part_uid: str, *, before: int = 2, after: int = 2) -> list[dict[str, Any]]:
        return self._guarded(lambda index: index.open(part_uid, before=before, after=after))

    def conversation(self, part_uid: str) -> dict[str, Any]:
        """The whole conversation around ``part_uid`` (cut to :data:`MAX_CONVERSATION_CHARS` around it)."""
        return self._guarded(lambda index: index.conversation(part_uid, max_chars=MAX_CONVERSATION_CHARS))

    def dismiss(self, conv_uid: str) -> None:
        self._guarded(lambda index: index.dismiss(conv_uid))

    def restore(self, conv_uid: str) -> None:
        self._guarded(lambda index: index.restore(conv_uid))

    def hidden(self) -> list[dict[str, Any]]:
        return self._guarded(lambda index: index.hidden(time.time()))
