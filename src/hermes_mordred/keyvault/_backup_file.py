"""A backup file that restores the keyvault on its own: no passphrase to type.

``setup --no-prompts`` (the one-step installer) never asks for a passphrase.
It generates one, uses it for the keyvault ceremony and the at-rest vault's
recovery, and saves it inside the backup file next to the ``export_backup``
blob that it protects. The file alone then restores the keyvault on another
device, so the file itself is the secret: whoever holds it holds the keyvault.

Layout (all lengths big-endian)::

    b"MRKF1\\n" | u16 passphrase length | passphrase (UTF-8) | export_backup blob

A file without the magic is a plain ``export_backup`` blob (``keyvault
export``, ``keyvault init --backup-file``): it needs the passphrase typed.
"""

from __future__ import annotations

import secrets
import struct
from typing import Final

MAGIC: Final = b"MRKF1\n"
_LENGTH: Final = struct.Struct(">H")
#: 32 random bytes, URL-safe base64 (43 characters): far beyond any guessing.
GENERATED_BYTES: Final = 32
#: The blob's header: ``b"MRKV"``, then the KDF parameters, salt and check value.
_BLOB_MAGIC: Final = b"MRKV"
_BLOB_HEADER: Final = 70
#: Enough of a file's start to hold the longest passphrase and the blob's header.
HEAD_BYTES: Final = len(MAGIC) + _LENGTH.size + 0xFFFF + _BLOB_HEADER


class BackupFileCorrupt(ValueError):
    """The file starts like a self-contained backup but is not a valid one."""


def generate_passphrase() -> str:
    return secrets.token_urlsafe(GENERATED_BYTES)


def pack(passphrase: str, blob: bytes) -> bytes:
    """The self-contained backup file for ``blob`` and the ``passphrase`` protecting it."""
    encoded = passphrase.encode("utf-8")
    if not encoded or len(encoded) > 0xFFFF:
        raise ValueError("passphrase length out of range")
    return MAGIC + _LENGTH.pack(len(encoded)) + encoded + blob


def embedded_digest(head: bytes) -> bytes | None:
    """The keyvault check value a self-contained backup file carries in clear, or ``None``.

    ``head`` is the file's first :data:`HEAD_BYTES` bytes. Nothing is decrypted:
    the blob's header holds the keyvault's verification digest unencrypted, the
    value the keyvault keeps in ``digests/<key>.commit``.
    """
    if not head.startswith(MAGIC) or len(head) < len(MAGIC) + _LENGTH.size:
        return None
    (length,) = _LENGTH.unpack_from(head, len(MAGIC))
    start = len(MAGIC) + _LENGTH.size + length
    blob = head[start : start + _BLOB_HEADER]
    # Mirrors the frozen MRKV header in backup.py (verification_digest at 34..66 of a 70-byte header).
    if length == 0 or len(blob) != _BLOB_HEADER or blob[:4] != _BLOB_MAGIC:
        return None
    return blob[34:66]


def unpack(data: bytes) -> tuple[str | None, bytes]:
    """``(passphrase, blob)``; ``passphrase`` is ``None`` for a plain ``export_backup`` blob."""
    if not data.startswith(MAGIC):
        return None, data
    head = len(MAGIC)
    if len(data) < head + _LENGTH.size:
        raise BackupFileCorrupt("truncated")
    (length,) = _LENGTH.unpack_from(data, head)
    start = head + _LENGTH.size
    if length == 0 or len(data) <= start + length:
        raise BackupFileCorrupt("truncated")
    try:
        passphrase = data[start : start + length].decode("utf-8")
    except UnicodeDecodeError:
        raise BackupFileCorrupt("passphrase is not UTF-8") from None
    return passphrase, data[start + length :]
