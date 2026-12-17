"""Initialize TrapNet SQLite storage and provide configured connections."""

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from time import monotonic, sleep

SCHEMA_VERSION = 1
_SCHEMA = Path(__file__).with_name("schema.sql")


def database_path(path: str | Path | None = None) -> Path:
    """Resolve an explicit path, an environment override, or the local default."""
    if path is None:
        path = os.environ.get("TRAPNET_DB_PATH") or Path.home() / ".trapnet" / "trapnet.sqlite3"
    return Path(os.path.abspath(Path(path).expanduser()))


@contextmanager
def connect_database(
    path: str | Path | None = None, *, read_only: bool = False
) -> Iterator[sqlite3.Connection]:
    """Open an existing database with foreign keys and a five-second busy timeout."""
    with _connect(database_path(path), mode="ro" if read_only else "rw") as connection:
        yield connection


@contextmanager
def write_transaction(path: str | Path | None = None) -> Iterator[sqlite3.Connection]:
    """Commit the entire batch on success and roll it back on failure."""
    with connect_database(path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.execute("COMMIT")


@contextmanager
def _connect(path: Path, *, mode: str) -> Iterator[sqlite3.Connection]:
    connection = sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, autocommit=True)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        yield connection
    finally:
        connection.close()


def _enable_wal(connection: sqlite3.Connection) -> None:
    deadline = monotonic() + 5
    while True:
        try:
            mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            break
        except sqlite3.OperationalError as error:
            # Changing journal mode can return SQLITE_BUSY without honoring busy_timeout.
            if error.sqlite_errorcode != sqlite3.SQLITE_BUSY or monotonic() >= deadline:
                raise
            sleep(0.05)
    if mode != "wal":
        raise RuntimeError("Could not enable WAL for the TrapNet database")


def initialize_database(path: str | Path | None = None) -> Path:
    """Create schema v1 atomically or open an already initialized v1 database."""
    path = database_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(path, mode="rwc") as connection:
        connection.execute("BEGIN IMMEDIATE")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            if connection.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone():
                raise RuntimeError("Refusing to initialize a nonempty, unversioned database")
            connection.executescript(_SCHEMA.read_text(encoding="utf-8"))
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        elif version != SCHEMA_VERSION:
            raise RuntimeError(f"Unsupported TrapNet schema version {version}")
        connection.execute("COMMIT")
        _enable_wal(connection)
    return path


if __name__ == "__main__":
    print(initialize_database())
