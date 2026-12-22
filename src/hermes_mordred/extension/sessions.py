"""The extension chat's conversations, stored as Hermes sessions in ``state.db``.

Every conversation is one Hermes session whose ``source`` is ``"extension"``,
written and read through Hermes's own :class:`hermes_state.SessionDB` (public
methods only). This module is the only place in the extension that touches it.

Scope: a session id that arrives from the wire is accepted only when it names
an existing session whose source is ``"extension"``. The extension can never
read, continue, rename or delete a CLI, gateway or other client's session; any
other id is reported as :class:`SessionNotFound`, the same as a missing one.
A conversation that another client resumed and Hermes then compressed goes on
in that client's session, so it belongs to that client: it leaves the list and
its id is not found, though its rows stay.

Contents: a session holds the questions as sent and the answers as shown
(:func:`_kept_row`). Tool calls, tool results, reasoning and the memory added to
a turn are not stored: any Hermes client can search ``state.db``.

Empty sessions: the first use in a process removes the ones earlier runs left
behind, except the newest.

Encryption: ``state.db`` is opened by ``sqlite3`` as Hermes's module bound it.
When Hermes's databases are encrypted (``hermes-mordred databases``), that is
Mordred's SQLCipher module, installed at interpreter start-up
(:func:`hermes_mordred.dbcrypt.install`), which keys ``state.db`` and refuses to
open it without the key. A process whose ``hermes_state`` did not get that
module while encryption is armed is refused here before ``SessionDB`` is built,
so this module never creates or opens a plaintext ``state.db`` beside an
encrypted one.

The functions are synchronous (SQLite I/O): async callers run them in an
executor.

Before the first use in a process the old single-conversation store
(``extension/history.enc``, :mod:`.history`) is imported as one session and
removed once the imported messages read back; a store that does not decrypt is
left in place. The session's id comes from the store's digest, so an
interrupted import is finished, not repeated, and it is in reader mode when the
old conversation was.
"""

from __future__ import annotations

import importlib
import logging
import math
import re
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from ._windows_storage import ExtensionStorageError

logger = logging.getLogger(__name__)

SOURCE: Final = "extension"

#: Sessions per ``list_sessions`` page: the default and the ceiling.
DEFAULT_LIST_LIMIT: Final = 50
MAX_LIST_LIMIT: Final = 200
#: The largest ``list_sessions`` offset accepted (a bound, not a real expectation).
MAX_LIST_OFFSET: Final = 100_000
#: Characters of a session's first question shown in the list.
PREVIEW_CHARS: Final = 60

STATUS_OK: Final = "ok"
STATUS_EMPTY: Final = "empty"
STATUS_UNAVAILABLE: Final = "unavailable"

# Hermes's ids are ``YYYYmmdd_HHMMSS_<8 hex>``; the check is wider (any id this
# store may hold), but bounded and limited to a safe alphabet before any query.
_SESSION_ID_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")

# Hermes never persists these recovery messages (``run_agent._EPHEMERAL_SCAFFOLDING_FLAGS``).
_SCAFFOLDING_FLAGS: Final = (
    "_empty_recovery_synthetic",
    "_empty_terminal_sentinel",
    "_thinking_prefill",
    "_verification_stop_synthetic",
    "_pre_verify_synthetic",
    "_kanban_stop_synthetic",
)

# The one id every conversation had while the chat kept a single one (reader mode is recorded under it).
_LEGACY_SESSION_ID: Final = "mordred-extension"

# Rows read per query while listing, and looked at for empty sessions at the first use.
_PAGE: Final = 200
_PRUNE_SCAN: Final = 1000

# What a session row carries once another client's agent ran in it (the extension's agent writes none of these).
_AGENT_FIELDS: Final = ("model", "system_prompt", "input_tokens", "output_tokens", "api_call_count")

# Bound walks along ``parent_session_id`` (compression forks), like Hermes does.
_MAX_LINEAGE: Final = 100


class _StoreKept(Exception):
    """The old store is still there after the import removed it."""


class SessionsUnavailable(Exception):
    """``state.db`` cannot be used now (not importable, not openable, or unprotected)."""


class SessionNotFound(Exception):
    """No extension session has this id (it may be missing, malformed, or another client's)."""


class TitleInvalid(Exception):
    """The title is too long once Hermes cleaned it."""


class TitleInUse(Exception):
    """Another session already has this title (Hermes keeps titles unique)."""


@dataclass(frozen=True, slots=True)
class SessionProjection:
    """Viewer-facing turns of one session, the read's status and the session it came from."""

    turns: list[dict[str, str]]
    status: str
    session_id: str | None


_LOCK = threading.RLock()
_open: tuple[Path, Any] | None = None
# state.db paths whose legacy store was dealt with in this process.
_migrated: set[Path] = set()


# --------------------------------------------------------------------------- #
# Opening state.db                                                            #
# --------------------------------------------------------------------------- #


def _state_db_path() -> Path:
    from .._core._home import hermes_home

    return Path(hermes_home()) / "state.db"


def _session_db_class() -> Any:
    """``hermes_state.SessionDB``, refused when encryption is armed but ``sqlite3`` is not SQLCipher."""
    try:
        hermes_state = importlib.import_module("hermes_state")
    except Exception:
        logger.warning("extension sessions: hermes_state is not importable")
        raise SessionsUnavailable("sessions_unavailable") from None
    _refuse_unprotected(hermes_state)
    return hermes_state.SessionDB


def _refuse_unprotected(hermes_state: Any) -> None:
    """Never let ``SessionDB`` open ``state.db`` with plain SQLite while encryption is armed."""
    from .._core._home import hermes_home
    from ..dbcrypt import _runtime, _shim

    root = _runtime.root_home(Path(hermes_home()))
    if not _runtime.protected_state_present(root):
        return
    if not getattr(getattr(hermes_state, "sqlite3", None), _shim.MARKER, False):
        logger.warning("extension sessions: database encryption is armed but this process did not load SQLCipher")
        raise SessionsUnavailable("sessions_unavailable")


def _db() -> Any:
    """The process's ``SessionDB`` for this home's ``state.db``, the legacy store imported first."""
    global _open
    path = _state_db_path()
    with _LOCK:
        if _open is not None and _open[0] == path:
            db = _open[1]
        else:
            close()
            session_db = _session_db_class()
            try:
                db = session_db(db_path=path)
            except Exception as exc:
                # A failure is not cached: the next call tries again.
                logger.warning("extension sessions: state.db could not be opened (%s)", type(exc).__name__)
                raise SessionsUnavailable("sessions_unavailable") from None
            _open = (path, db)
        if path not in _migrated:
            try:
                _import_legacy_history(db)
            except ExtensionStorageError:
                raise  # a refused checked-storage read (Windows): reported, and tried again next call
            except Exception as exc:
                logger.warning("extension sessions: the old conversation was not read (%s)", type(exc).__name__)
            _prune_empty(db)
            _migrated.add(path)
        return db


def close() -> None:
    """Close the open ``SessionDB`` and forget this process's migration state."""
    global _open
    with _LOCK:
        if _open is not None:
            try:
                _open[1].close()
            except Exception:
                logger.debug("extension sessions: close failed", exc_info=True)
        _open = None
        _migrated.clear()


# --------------------------------------------------------------------------- #
# Scope                                                                       #
# --------------------------------------------------------------------------- #


def _new_id() -> str:
    return f"{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:8]}"


def _valid_id(session_id: object) -> bool:
    return isinstance(session_id, str) and _SESSION_ID_RE.fullmatch(session_id) is not None


def _owned(db: Any, session_id: object) -> dict[str, Any]:
    """The session row, when ``session_id`` names an extension session; else :class:`SessionNotFound`."""
    if not _valid_id(session_id):
        raise SessionNotFound("session_not_found")
    row = db.get_session(session_id)
    if not isinstance(row, dict) or row.get("source") != SOURCE or _moved(db, row):
        raise SessionNotFound("session_not_found")
    return row


def _moved(db: Any, row: dict[str, Any]) -> bool:
    """Whether the conversation goes on in another client's session."""
    if row.get("end_reason") != "compression":
        return False
    tip = _tip(db, str(row["id"]))
    return tip != row["id"] and not _is_extension(db, tip)


def _is_extension(db: Any, session_id: str) -> bool:
    row = db.get_session(session_id)
    return isinstance(row, dict) and row.get("source") == SOURCE


def _tip(db: Any, session_id: str) -> str:
    """The live end of a compressed conversation (:func:`_owned` refuses one that is another client's)."""
    tip = db.get_compression_tip(session_id)
    return tip if isinstance(tip, str) and tip else session_id


def _lineage(db: Any, session_id: str) -> tuple[list[str], bool]:
    """Ids from the conversation's first session to ``session_id``, and whether every one is the extension's."""
    chain = [session_id]
    current = db.get_session(session_id)
    while isinstance(current, dict) and current.get("parent_session_id") and len(chain) < _MAX_LINEAGE:
        parent_id = current["parent_session_id"]
        parent = db.get_session(parent_id)
        if not isinstance(parent, dict) or parent_id in chain:
            break
        if parent.get("source") != SOURCE:
            return list(reversed(chain)), False
        chain.append(parent_id)
        current = parent
    return list(reversed(chain)), True


def _visible(db: Any, *, limit: int, offset: int = 0, min_message_count: int = 0) -> list[dict[str, Any]]:
    """The extension's conversations, latest activity first, each as its live tip.

    Hermes gives a compressed conversation the id, title, count and activity of
    its tip, plus ``_lineage_root_id``; one whose tip is another client's is left out.
    """
    wanted = offset + limit
    page = min(_PAGE, wanted + 10)
    kept: list[dict[str, Any]] = []
    start = 0
    while len(kept) < wanted:
        rows = db.list_sessions_rich(
            source=SOURCE,
            limit=page,
            offset=start,
            min_message_count=min_message_count,
            project_compression_tips=True,
            order_by_last_active=True,
            compact_rows=True,
        )
        kept += [r for r in rows if not r.get("_lineage_root_id") or _is_extension(db, str(r["id"]))]
        if len(rows) < page:
            break
        start += page
        page = _PAGE  # many conversations left out: read on in full pages
    return kept[offset:wanted]


def _latest(db: Any) -> dict[str, Any] | None:
    """The extension session with the latest activity (an empty one by its start)."""
    rows = _visible(db, limit=1)
    return rows[0] if rows else None


def _empty(row: dict[str, Any]) -> bool:
    """Whether a :func:`_visible` row is a conversation nobody wrote in yet."""
    return not row.get("message_count") and not row.get("_lineage_root_id")


def _create(db: Any) -> str:
    session_id = _new_id()
    db.create_session(session_id, source=SOURCE)
    return session_id


# --------------------------------------------------------------------------- #
# Public API                                                                  #
# --------------------------------------------------------------------------- #


def active_session() -> str:
    """The extension session with the latest activity, created when there is none."""
    with _LOCK:
        db = _db()
        latest = _latest(db)
        return str(latest["id"]) if latest else _create(db)


def resolve(session_id: str | None) -> str:
    """``None``: the active session. Otherwise the extension session ``session_id`` names (its live tip)."""
    if session_id is None:
        return active_session()
    with _LOCK:
        db = _db()
        _owned(db, session_id)
        return _tip(db, session_id)


def new_session() -> str:
    """A new, empty session, which becomes the active one; the active session itself when it is still empty."""
    with _LOCK:
        db = _db()
        latest = _latest(db)
        if latest is not None and _empty(latest):
            return str(latest["id"])
        return _create(db)


def list_sessions(limit: int = DEFAULT_LIST_LIMIT, offset: int = 0) -> list[dict[str, Any]]:
    """Extension sessions with at least one message, latest activity first."""
    limit = max(1, min(int(limit), MAX_LIST_LIMIT))
    offset = max(0, min(int(offset), MAX_LIST_OFFSET))
    with _LOCK:
        db = _db()
        rows = _visible(db, limit=limit, offset=offset, min_message_count=1)
        return [
            {
                "session_id": str(row["id"]),
                "title": row.get("title") or "",
                "preview": _preview(db, str(row.get("_lineage_root_id") or row["id"])),
                "started_at": float(row.get("started_at") or 0.0),
                "last_active": float(row.get("last_active") or row.get("started_at") or 0.0),
                "message_count": int(row.get("message_count") or 0),
            }
            for row in rows
        ]


def load_messages(session_id: str) -> list[dict[str, Any]]:
    """The conversation in OpenAI message shape, earlier compressed parts included."""
    with _LOCK:
        db = _db()
        _owned(db, session_id)
        _, own_lineage = _lineage(db, session_id)
        messages = db.get_messages_as_conversation(session_id, include_ancestors=own_lineage)
        return [m for m in messages if isinstance(m, dict)]


def append_messages(session_id: str, messages: list[Any]) -> int:
    """Append one turn's question and answer (:func:`_kept_row`) to the conversation. Returns how many."""
    with _LOCK:
        db = _db()
        _owned(db, session_id)
        rows = _kept_rows(messages)
        if not rows:
            return 0
        session_id = _tip(db, session_id)
        row = db.get_session(session_id)
        if isinstance(row, dict) and row.get("ended_at") is not None:
            db.reopen_session(session_id)
        _append_all(db, session_id, rows)
        return len(rows)


def projected_history(session_id: str | None) -> SessionProjection:
    """A session's user and assistant text (the active session for ``None``), for a viewer."""
    try:
        resolved = resolve(session_id)
        messages = load_messages(resolved)
    except SessionsUnavailable:
        return SessionProjection([], STATUS_UNAVAILABLE, None)
    turns = projected_turns(messages)
    return SessionProjection(turns, STATUS_OK if turns else STATUS_EMPTY, resolved)


def rename(session_id: str, title: str) -> str:
    """Set (or, with an empty title, clear) a session's title; returns the title as Hermes stored it."""
    with _LOCK:
        db = _db()
        _owned(db, session_id)
        session_id = _tip(db, session_id)
        try:
            cleaned = type(db).sanitize_title(title)
        except ValueError:
            raise TitleInvalid("title_invalid") from None
        try:
            db.set_session_title(session_id, cleaned or "")
        except ValueError:
            raise TitleInUse("title_in_use") from None
        return cleaned or ""


def delete(session_id: str) -> None:
    """Delete a session and the earlier parts of its conversation, with their messages."""
    with _LOCK:
        db = _db()
        _owned(db, session_id)
        chain, _ = _lineage(db, _tip(db, session_id))
        for member in reversed(chain):
            row = db.get_session(member)
            if db.delete_session(member):
                _release_reader_record(db, member, row)


def clear(session_id: str | None) -> str:
    """Delete the session (the active one for ``None``); returns the empty, active one (:func:`new_session`)."""
    with _LOCK:
        delete(resolve(session_id))
        return new_session()


def _release_reader_record(db: Any, session_id: str, row: Any) -> None:
    """Free a deleted session's reader record, unless another client's agent ran it and may still hold it."""
    from ..privacy_check import hooks

    if not isinstance(row, dict) or row.get("source") != SOURCE or any(row.get(f) for f in _AGENT_FIELDS):
        return
    if db.get_session(session_id) is None:
        hooks.forget_reader_session(session_id)


def _prune_empty(db: Any) -> None:
    """Remove the empty sessions earlier runs left behind, except the newest session."""
    try:
        for row in _visible(db, limit=_PRUNE_SCAN)[1:]:
            if not _empty(row):
                continue
            session_id = str(row["id"])
            full_row = db.get_session(session_id)
            if db.delete_session_if_empty(session_id):
                _release_reader_record(db, session_id, full_row)
    except Exception as exc:
        logger.warning("extension sessions: empty sessions were not removed (%s)", type(exc).__name__)


# --------------------------------------------------------------------------- #
# Messages                                                                    #
# --------------------------------------------------------------------------- #


def _kept_row(msg: Any) -> dict[str, Any] | None:
    """What a session stores of ``msg``: the words of a question or an answer, else ``None``."""
    if not isinstance(msg, dict) or msg.get("role") not in ("user", "assistant"):
        return None
    if any(msg.get(flag) for flag in _SCAFFOLDING_FLAGS):
        return None
    content = msg.get("content")
    if isinstance(content, list):
        # OpenAI-style parts: keep the text, mark images (Hermes does the same).
        texts = []
        for part in content:
            if not isinstance(part, dict):
                continue
            if part.get("type") in ("image", "image_url", "input_image"):
                texts.append("[screenshot]")
            elif isinstance(part.get("text"), str):
                texts.append(part["text"])
        content = "\n".join(texts)
    if not isinstance(content, str) or not content.strip():
        return None
    row = {"role": msg["role"], "content": content}
    timestamp = msg.get("timestamp")
    if isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool) and math.isfinite(timestamp):
        row["timestamp"] = timestamp
    return row


def _kept_rows(messages: list[Any]) -> list[dict[str, Any]]:
    return [row for row in map(_kept_row, messages) if row is not None]


def _append_all(db: Any, session_id: str, rows: list[dict[str, Any]]) -> None:
    """Append :func:`_kept_rows`, in one transaction where Hermes offers it."""
    batch = getattr(db, "append_messages_batch", None)
    if callable(batch):
        batch(session_id, [dict(row) for row in rows])  # Hermes adds its own keys to what it is given
        return
    for row in rows:
        db.append_message(session_id=session_id, **row)


def projected_turns(messages: list[dict[str, Any]]) -> list[dict[str, str]]:
    """User and assistant messages as plain text, everything else left out."""
    out: list[dict[str, str]] = []
    for msg in messages:
        role = msg.get("role")
        if role not in ("user", "assistant"):
            continue
        text = content_text(msg.get("content"))
        if text:
            out.append({"role": str(role), "content": text})
    return out


def content_text(content: Any) -> str:
    """The text of a message's ``content`` (a string or OpenAI-style parts)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, dict):
                if p.get("type") in ("text", "input_text", "output_text") and p.get("text"):
                    parts.append(str(p["text"]))
                elif "text" in p and isinstance(p["text"], str):
                    parts.append(p["text"])
        return "\n".join(parts)
    return ""


def _preview(db: Any, session_id: str) -> str:
    """The session's first question as typed: without the page context the chat added to it."""
    first = next((m for m in db.get_messages(session_id, limit=4) if m.get("role") == "user"), None)
    return question_preview(content_text(first.get("content")) if first else "")


def question_preview(text: str) -> str:
    """``text`` without the page context the chat adds before a question, cut to :data:`PREVIEW_CHARS`."""
    from ..recall.turn_context import strip_search_block

    parts = strip_search_block(text).split("\n\n")
    if parts and parts[0].startswith("[active browser tab: ") and parts[0].endswith("]"):
        parts = parts[1:]
    if parts and parts[0].startswith("[selected text on page]"):
        # The selection may hold blank lines itself; the question is the last paragraph.
        parts = parts[-1:]
    words = " ".join(" ".join(parts).split())
    return words[:PREVIEW_CHARS] + ("..." if len(words) > PREVIEW_CHARS else "")


# --------------------------------------------------------------------------- #
# The old single-conversation store                                           #
# --------------------------------------------------------------------------- #


def _import_legacy_history(db: Any) -> None:
    """Import ``history.enc`` as one session and remove it once its messages read back.

    An undecryptable store, or one without a pairing key to decrypt it, is left
    untouched (a later process tries again). So is one that cannot be imported:
    Hermes refuses it (over 10,000 messages or 5 MiB), or its reader mode cannot
    be recorded for the new session. A refused checked-storage access propagates
    (:class:`ExtensionStorageError`).
    """
    from ..privacy_check import hooks
    from . import history

    loaded = history.load_history()
    if loaded.status != history.STATUS_OK:
        return
    rows = _kept_rows(loaded.messages)
    if not rows:
        history.clear()
        return
    session_id = f"extension_import_{loaded.digest[:16]}"
    created = False
    try:
        # Before the session exists: it must never hold these messages unguarded.
        hooks.carry_reader_mode(_LEGACY_SESSION_ID, session_id)
        if db.get_session(session_id) is None:
            created = _import_rows(db, session_id, rows)
        if not _is_extension(db, session_id):
            raise RuntimeError("the import's id is another client's session")
        history.clear()
        if history.exists():
            # Not removed (POSIX ``clear`` ignores an OSError): this copy goes and the
            # store stays, or a conversation deleted later would come back.
            raise _StoreKept("the old store could not be removed")
    except ExtensionStorageError:
        if created:
            _drop(db, session_id)
        raise
    except Exception as exc:
        if created:
            _drop(db, session_id)
        logger.warning("extension sessions: the old conversation was not imported (%s); it stays", type(exc).__name__)
        return
    logger.info("extension sessions: imported the old conversation (%d messages)", len(rows))


def _import_rows(db: Any, session_id: str, rows: list[dict[str, Any]]) -> bool:
    """Create the import's session in one transaction; ``False`` when another process just did."""
    result = db.import_sessions([{"id": session_id, "source": SOURCE, "messages": [dict(row) for row in rows]}])
    if not result.get("ok") or result.get("imported", 0) + result.get("skipped", 0) != 1:
        raise RuntimeError("Hermes refused the import")
    if not result.get("imported"):
        return False
    if [m.get("role") for m in db.get_messages(session_id)] != [row["role"] for row in rows]:
        _drop(db, session_id)
        raise RuntimeError("imported messages did not read back")
    return True


def _drop(db: Any, session_id: str) -> None:
    try:
        db.delete_session(session_id)
    except Exception:
        logger.warning("extension sessions: a partial import could not be removed")
