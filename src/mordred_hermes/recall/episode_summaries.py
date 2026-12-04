"""Episode lines, written when a person first opens an episode instead of for every episode after an import.

An episode's line titles its row in the extension's detail views; until it
exists the row shows its event's headline. The line is stored in
``recall_lines`` by the episode's digest like every other line, so a later
open, and a restart, reuse it. Two opens of the same episode while its line is
being written share one model request.
"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from concurrent.futures import Future
from typing import Any

from . import topics


class EpisodeSummaries:
    """Gives the stored lines of opened episodes and writes the missing ones, one request per episode."""

    def __init__(self, writer: Any) -> None:
        self._writer = writer
        self._lock = threading.Lock()
        self._writing: dict[str, Future[str | None]] = {}

    def summaries(self, store: Any, part_uids: Sequence[str]) -> dict[str, str | None]:
        """``{part_uid: line}`` for the episodes holding ``part_uids``; ``None`` where there is none to show.

        ``None`` means the row keeps its fallback: the episode is alone in its event, no model is
        configured, or the model gave no usable line (it is asked again on the next open).
        """
        result: dict[str, str | None] = dict.fromkeys(part_uids)
        waiting: dict[str, Future[str | None]] = {}
        mine: list[tuple[topics.LineJob, Future[str | None]]] = []
        with self._lock:
            for found in topics.find_episode_lines(store, part_uids):
                if found.text is not None or self._writer is None:
                    result[found.part_uid] = found.text
                    continue
                future = self._writing.get(found.job.digest)
                if future is None:
                    future = Future()
                    self._writing[found.job.digest] = future
                    mine.append((found.job, future))
                waiting[found.part_uid] = future
        if mine:
            self._write(store, mine)
        for part_uid, future in waiting.items():
            result[part_uid] = future.result()
        return result

    def _write(self, store: Any, mine: Sequence[tuple[topics.LineJob, Future[str | None]]]) -> None:
        """Asks the model for ``mine``, stores the usable lines, and hands every answer to whoever waits for it."""
        answers: list[str | None] = [None] * len(mine)
        try:
            answers = self._writer.lines([(job.kind, job.material) for job, _future in mine])
            topics.store_lines(
                store, zip([job for job, _future in mine], answers, strict=True), self._writer.target.model
            )
        finally:
            with self._lock:
                for (job, future), text in zip(mine, answers, strict=True):
                    self._writing.pop(job.digest, None)
                    future.set_result(text)
