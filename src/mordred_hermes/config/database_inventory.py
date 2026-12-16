"""File names of SQLite databases and their sidecars."""

from typing import Final

#: Suffix of SQLite's WAL index file; every read rewrites it, and it holds no committed data.
SQLITE_WAL_INDEX_SUFFIX: Final = "-shm"
#: Suffixes of the files SQLite keeps beside a database.
SQLITE_SIDECAR_SUFFIXES: Final = ("-wal", SQLITE_WAL_INDEX_SUFFIX, "-journal")
