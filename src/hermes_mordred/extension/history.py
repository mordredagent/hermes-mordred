"""The extension chat's old single-conversation store, read once for its import.

The chat used to keep one conversation in ``~/.hermes/extension/history.enc``:
one ``🔒ENC:v1:`` blob, sealed with the pairing's shared AES key, whose
plaintext is the JSON agent-message list. Conversations are Hermes sessions
now (:mod:`.sessions`); this module only reads that blob so it can be imported
as a session, and removes it once the import read back.

On Windows the blob is read and removed through the checked private directory
of :mod:`._windows_storage` (bounded, identity-bound reads; identity-bound
clear). Storage refusals raise :class:`._windows_storage.ExtensionStorageError`
and are never reported as an empty or undecryptable store.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import _windows_storage as _storage
from .crypto import decrypt_message
from .pairing import load_pairing

logger = logging.getLogger(__name__)

# Load outcomes. "empty" and "undecryptable" used to be the same ``[]``: after a
# re-pairing the stored blob is encrypted under a key that no longer exists, and
# a viewer rendered that as "you have never talked to Hermes" rather than "your
# history is here but unreadable".
STATUS_OK = "ok"
STATUS_EMPTY = "empty"
STATUS_UNAVAILABLE = "unavailable"  # not paired — no key to decrypt with
STATUS_UNDECRYPTABLE = "undecryptable"

# One warning per process for an undecryptable store, not one per read.
_undecryptable_warned = False


@dataclass(frozen=True, slots=True)
class HistoryLoad:
    """One history read: the messages plus *why* the list looks like it does."""

    messages: list[dict[str, Any]]
    status: str
    #: SHA-256 of the sealed blob, set when it decrypted: the same store always gives the same value.
    digest: str = ""

    @property
    def undecryptable(self) -> bool:
        return self.status == STATUS_UNDECRYPTABLE


def _history_path() -> Path:
    from .._core._home import hermes_home

    return hermes_home() / "extension" / "history.enc"


def _key() -> bytes | None:
    p = load_pairing()
    return p.aes_key if p else None


def _warn_undecryptable_once() -> None:
    global _undecryptable_warned
    if _undecryptable_warned:
        return
    _undecryptable_warned = True
    logger.warning(
        "the old extension history is undecryptable and stays in place, not imported "
        "(a re-pairing replaces the key the blob was sealed with)",
        exc_info=True,
    )


def load_history() -> HistoryLoad:
    """Decrypt the old store's agent message list and report why it is what it is."""
    key = _key()
    if key is None:
        return HistoryLoad([], STATUS_UNAVAILABLE)
    path = _history_path()
    if _storage.enabled():
        raw = _storage.read_file(path)
        if raw is None:
            return HistoryLoad([], STATUS_EMPTY)
        return _decrypt_history(key, lambda: raw.decode("utf-8"))
    if not path.exists():
        return HistoryLoad([], STATUS_EMPTY)
    return _decrypt_history(key, lambda: path.read_text("utf-8"))


def _decrypt_history(key: bytes, text: Callable[[], str]) -> HistoryLoad:
    global _undecryptable_warned
    try:
        blob = text().strip()
        data = json.loads(decrypt_message(key, blob))
    except Exception:
        _warn_undecryptable_once()
        return HistoryLoad([], STATUS_UNDECRYPTABLE)
    if not isinstance(data, list):
        _warn_undecryptable_once()
        return HistoryLoad([], STATUS_UNDECRYPTABLE)
    _undecryptable_warned = False
    return HistoryLoad(data, STATUS_OK, hashlib.sha256(blob.encode("utf-8")).hexdigest())


def clear() -> None:
    """Remove the old store (after its import read back)."""
    global _undecryptable_warned
    if _storage.enabled():
        _storage.delete_file(_history_path())
        _undecryptable_warned = False
        return
    with contextlib.suppress(OSError):
        _history_path().unlink()
    _undecryptable_warned = False


def exists() -> bool:
    """Whether the old store is still there (checked on Windows; a dangling link counts on POSIX)."""
    path = _history_path()
    if _storage.enabled():
        return _storage.read_file(path) is not None
    return path.exists() or path.is_symlink()
