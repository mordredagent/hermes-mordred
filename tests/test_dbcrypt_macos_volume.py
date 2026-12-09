"""macOS database roots bind to the boot-stable volume UUID, not to st_dev (issue #355)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

darwin_only = pytest.mark.skipif(sys.platform != "darwin", reason="macOS volume UUID")


@darwin_only
def test_root_identity_uses_volume_uuid_and_lock_still_checks_live_device(tmp_path: Path) -> None:
    from mordred_hermes._core._database_locking_posix import identify_root, open_lock
    from mordred_hermes._core._macos_volume import derive_volume_id, read_volume_uuid

    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        volume_uuid = read_volume_uuid(fd)
    finally:
        os.close(fd)
    assert volume_uuid is not None

    identity = identify_root(tmp_path)
    assert identity.volume == derive_volume_id(volume_uuid)
    assert identity.volume != tmp_path.stat().st_dev

    lock = open_lock(tmp_path)
    try:
        assert lock.identity == identity
        lock.check()
    finally:
        lock.close()


@darwin_only
def test_volume_id_ignores_the_boot_assigned_device_number(tmp_path: Path) -> None:
    from mordred_hermes._core._macos_volume import read_stable_volume_id

    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert read_stable_volume_id(fd, 16777231) == read_stable_volume_id(fd, 16777232)
    finally:
        os.close(fd)


def test_volume_without_uuid_keeps_the_device_number(monkeypatch: pytest.MonkeyPatch) -> None:
    from mordred_hermes._core import _macos_volume

    monkeypatch.setattr(_macos_volume, "read_volume_uuid", lambda fd: None)
    assert _macos_volume.read_stable_volume_id(3, 16777232) == 16777232
