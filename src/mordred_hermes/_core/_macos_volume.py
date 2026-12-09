"""Boot-stable macOS volume identity from the volume UUID."""

from __future__ import annotations

import ctypes as c
import hashlib
from functools import cache

_ATTR_BIT_MAP_COUNT = 5
_ATTR_VOL_INFO = 0x80000000
_ATTR_VOL_UUID = 0x00040000
_UUID_SIZE = 16
_LENGTH_SIZE = 4
_VOLUME_ID_DOMAIN = b"mordred-hermes/macos-volume-uuid/v1\0"


class _AttrList(c.Structure):
    _fields_ = [
        ("bitmapcount", c.c_ushort),
        ("reserved", c.c_uint16),
        ("commonattr", c.c_uint32),
        ("volattr", c.c_uint32),
        ("dirattr", c.c_uint32),
        ("fileattr", c.c_uint32),
        ("forkattr", c.c_uint32),
    ]


@cache
def _libc() -> c.CDLL:
    library = c.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    library.fgetattrlist.argtypes = [c.c_int, c.POINTER(_AttrList), c.c_void_p, c.c_size_t, c.c_uint]
    library.fgetattrlist.restype = c.c_int
    return library


def read_volume_uuid(fd: int) -> bytes | None:
    """Return the 16-byte UUID of the volume holding ``fd``, or None when the volume or libc reports none."""
    try:
        library = _libc()
    except OSError:
        return None
    request = _AttrList(_ATTR_BIT_MAP_COUNT, 0, 0, _ATTR_VOL_INFO | _ATTR_VOL_UUID, 0, 0, 0)
    buffer = c.create_string_buffer(_LENGTH_SIZE + _UUID_SIZE)
    if library.fgetattrlist(fd, c.byref(request), buffer, len(buffer), 0) != 0:
        return None
    if int.from_bytes(buffer.raw[:_LENGTH_SIZE], "little") < _LENGTH_SIZE + _UUID_SIZE:
        return None
    volume_uuid = buffer.raw[_LENGTH_SIZE:]
    return None if volume_uuid == bytes(_UUID_SIZE) else volume_uuid


def derive_volume_id(volume_uuid: bytes) -> int:
    """Map a volume UUID to the integer below 2**64 that database records store as ``volume``."""
    return int.from_bytes(hashlib.sha256(_VOLUME_ID_DOMAIN + volume_uuid).digest()[:8], "big")


def read_stable_volume_id(fd: int, st_dev: int) -> int:
    """Return the UUID-derived volume id for ``fd``, or ``st_dev`` when the volume has no UUID."""
    volume_uuid = read_volume_uuid(fd)
    return st_dev if volume_uuid is None else derive_volume_id(volume_uuid)
