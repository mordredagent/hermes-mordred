"""The keyvault check value a self-contained backup file carries in clear (``_backup_file.embedded_digest``)."""

from __future__ import annotations

import pytest

from mordred_hermes.keyvault import backup
from mordred_hermes.keyvault._backup_file import HEAD_BYTES, embedded_digest, pack

DIGEST = bytes(range(32))


@pytest.fixture(scope="module")
def blob() -> bytes:
    return backup.export(b"\x07" * 32, "passphrase for the blob", verification_digest=DIGEST)


def test_the_digest_is_read_without_decrypting(blob: bytes) -> None:
    data = pack("pw", blob)
    assert embedded_digest(data[:HEAD_BYTES]) == DIGEST
    assert embedded_digest(data[:HEAD_BYTES]) == backup.parse_header(blob).verification_digest


def test_the_longest_passphrase_still_fits_the_head(blob: bytes) -> None:
    data = pack("p" * 0xFFFF, blob)
    assert embedded_digest(data[:HEAD_BYTES]) == DIGEST


def test_a_plain_blob_carries_no_file_digest(blob: bytes) -> None:
    assert embedded_digest(blob[:HEAD_BYTES]) is None


def test_a_truncated_head_has_no_digest(blob: bytes) -> None:
    data = pack("pw", blob)
    assert embedded_digest(data[: len(data) - len(blob) + 69]) is None
    assert embedded_digest(data[:7]) is None


def test_a_wrong_inner_magic_has_no_digest(blob: bytes) -> None:
    assert embedded_digest(pack("pw", b"XXXX" + blob[4:])[:HEAD_BYTES]) is None
