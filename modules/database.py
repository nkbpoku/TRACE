"""TRACE SQLite database examination module."""

import json
import shutil
import sqlite3

from pathlib import Path
from tempfile import TemporaryDirectory


def open_database(database):
    """Open the main database in immutable, read-only mode."""
    path = Path(database).resolve()

    if not path.is_file():
        raise FileNotFoundError(path)

    return sqlite3.connect(
        path.as_uri() + "?mode=ro&immutable=1",
        uri=True
    )


def inspect_database(database):
    """Identify database tables and check structural integrity."""
    conn = open_database(database)

    try:
        integrity = conn.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        tables = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' ORDER BY name"
        ).fetchall()

        return {
            "integrity": [row[0] for row in integrity],
            "tables": [row[0] for row in tables]
        }

    finally:
        conn.close()


def extract_conversations(database):
    """Extract conversations from the main database."""
    conn = open_database(database)
    conn.row_factory = sqlite3.Row

    try:
        rows = conn.execute(
            "SELECT id, title, created_at, updated_at "
            "FROM chat ORDER BY created_at"
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def extract_messages(database, chat_id=None):
    """Extract individual conversation messages."""
    conn = open_database(database)
    conn.row_factory = sqlite3.Row

    try:
        query = (
            "SELECT id, chat_id, role, content, parent_id, "
            "created_at, updated_at FROM chat_message"
        )

        if chat_id is not None:
            rows = conn.execute(
                query + " WHERE chat_id=? ORDER BY created_at, id",
                (chat_id,)
            ).fetchall()

        else:
            rows = conn.execute(
                query + " ORDER BY created_at, id"
            ).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def create_current_snapshot(database, destination):
    """Create a portable WAL-aware logical database snapshot."""
    source = Path(database).resolve()
    destination = Path(destination).resolve()

    if not source.is_file():
        raise FileNotFoundError(source)

    if destination.exists():
        raise FileExistsError(destination)

    created = False

    try:
        with TemporaryDirectory(prefix="TRACE-SQLite-") as folder:
            working = Path(folder) / source.name

            # Copy the database and WAL only.
            # SQLite rebuilds the SHM index on the temporary copy.
            for suffix in ("", "-wal"):
                artefact = Path(str(source) + suffix)

                if artefact.is_file():
                    copied = Path(str(working) + suffix)
                    shutil.copyfile(artefact, copied)

            conn = sqlite3.connect(
                working.as_uri() + "?mode=ro",
                uri=True
            )

            try:
                with destination.open("xb"):
                    created = True

                output = sqlite3.connect(destination)

                try:
                    conn.backup(output)
                finally:
                    output.close()

            finally:
                conn.close()

        return destination

    except BaseException:
        if created:
            destination.unlink(missing_ok=True)

        raise


def identify_deleted_conversations(historical_db, current_db):
    """Identify historical conversations absent from the current state."""
    historical = extract_conversations(historical_db)
    current = extract_conversations(current_db)

    current_ids = {chat["id"] for chat in current}

    return [
        chat for chat in historical
        if chat["id"] not in current_ids
    ]


def extract_chat_history(database, chat_id):
    """Extract embedded conversation history."""
    connection = open_database(database)

    try:
        row = connection.execute(
            "SELECT chat FROM chat WHERE id = ?",
            (chat_id,)
        ).fetchone()

        if row is None:
            return None

        document = json.loads(row[0])
        history = document.get("history", {})

        return {
            "chat_id": chat_id,
            "current_id": history.get("currentId"),
            "messages": history.get("messages", {})
        }

    finally:
        connection.close()