"""TRACE artefact extraction and correlation module."""

import json
import re
import sqlite3

from pathlib import Path, PureWindowsPath, PurePosixPath
from collections import defaultdict

from modules.database import open_database
from modules.integrity import sha256_file, is_junction


def extract_memories(database):
    """Extract stored Open WebUI memory records."""
    connection = open_database(database)

    try:
        connection.row_factory = sqlite3.Row

        exists = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = 'memory'"
        ).fetchone()

        if exists is None:
            return []

        rows = connection.execute(
            "SELECT id, user_id, content, created_at, "
            "updated_at FROM memory ORDER BY created_at"
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def extract_files(database):
    """Extract uploaded file metadata."""
    connection = open_database(database)

    try:
        connection.row_factory = sqlite3.Row

        exists = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = 'file'"
        ).fetchone()

        if exists is None:
            return []

        rows = connection.execute(
            "SELECT id, filename, hash, path, meta, "
            "created_at, updated_at FROM file "
            "ORDER BY created_at"
        ).fetchall()

        results = []

        for row in rows:
            item = dict(row)

            try:
                item["meta"] = json.loads(item["meta"])
            except (ValueError, TypeError):
                pass

            results.append(item)

        return results

    finally:
        connection.close()


def portable_storage_filename(stored_path):
    """Extract a safe filename from Windows or POSIX storage paths."""
    if not isinstance(stored_path, str) or not stored_path:
        raise ValueError("Invalid storage path")

    if "\x00" in stored_path:
        raise ValueError("Invalid storage path")

    portable = stored_path.replace("\\", "/")

    if portable.endswith("/"):
        raise ValueError("Storage path does not identify a file")

    if portable.split("/")[-1] in ("", ".", ".."):
        raise ValueError("Invalid storage filename")

    filename = PurePosixPath(portable).name

    if filename in ("", ".", ".."):
        raise ValueError("Invalid storage filename")

    if any(character in filename for character in '<>:"|?*'):
        raise ValueError("Unsupported storage filename")

    if filename.endswith((" ", ".")):
        raise ValueError("Unsupported storage filename")

    if any(ord(character) < 32 for character in filename):
        raise ValueError("Invalid storage filename")

    reserved = filename.split(".")[0].rstrip(" ").upper()

    if reserved in {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        *(f"COM{i}" for i in "123456789¹²³"),
        *(f"LPT{i}" for i in "123456789¹²³")
    }:
        raise ValueError("Reserved storage filename")

    windows = PureWindowsPath(filename)

    if windows.drive or windows.root:
        raise ValueError("Unsafe storage filename")

    return filename


def verify_uploaded_files(evidence_directory, records):
    """Verify uploaded files against recorded physical hashes."""
    uploads = Path(evidence_directory).absolute() / "uploads"
    results = []

    for item in records:
        meta = item.get("meta")
        expected = (
            meta.get("file_hash")
            if isinstance(meta, dict) else None
        )

        actual = None
        stored_path = item.get("path")

        if not stored_path:
            status = "NO_STORAGE_PATH"

        else:
            try:
                filename = portable_storage_filename(stored_path)
            except ValueError:
                status = "INVALID_STORAGE_PATH"

            else:
                path = uploads / filename
                components = (path, *path.parents)

                if any(p.is_symlink() for p in components):
                    status = "UNSUPPORTED_SYMLINK"

                elif any(is_junction(p) for p in components):
                    status = "UNSUPPORTED_JUNCTION"

                elif not uploads.is_dir():
                    status = "NOT_EXAMINED"

                elif not path.resolve().is_relative_to(
                    uploads.resolve()
                ):
                    status = "UNSAFE_PATH"

                elif not path.is_file():
                    status = "MISSING"

                elif not expected:
                    status = "NO_RECORDED_HASH"

                elif (
                    not isinstance(expected, str)
                    or not re.fullmatch(
                        r"[0-9a-fA-F]{64}", expected
                    )
                ):
                    status = "INVALID_RECORDED_HASH"

                else:
                    actual = sha256_file(path)

                    status = (
                        "MATCH"
                        if actual == expected.lower()
                        else "MISMATCH"
                    )

        results.append({
            "file_id": item["id"],
            "filename": item["filename"],
            "expected_hash": expected,
            "actual_hash": actual,
            "status": status
        })

    return results


def extract_vector_documents(database):
    """Extract stored document metadata from ChromaDB."""
    connection = open_database(database)

    try:
        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT
                c.name AS collection,
                e.embedding_id,
                m.string_value AS content
            FROM embeddings AS e
            JOIN segments AS s
                ON e.segment_id = s.id
            JOIN collections AS c
                ON s.collection = c.id
            JOIN embedding_metadata AS m
                ON e.id = m.id
            WHERE m.key = 'chroma:document'
            ORDER BY c.name, e.embedding_id
        """).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def correlate_memories(memories, vector_records):
    """Correlate stored memories using indexed vector records."""
    results = []
    index = defaultdict(list)

    for record in vector_records:
        collection = record.get("collection")

        if (
            isinstance(collection, str)
            and collection.startswith("user-memory-")
        ):
            index[record["embedding_id"]].append(record)

    for memory in memories:
        candidates = list(index.get(memory["id"], []))

        user_id = memory.get("user_id")

        expected_collection = (
            "user-memory-" + user_id
            if isinstance(user_id, str) else None
        )

        matches = [
            record for record in candidates
            if record["content"] == memory["content"]
            and record["collection"] == expected_collection
        ]

        if matches:
            status = "MATCH"
        elif candidates:
            status = "MISMATCH"
        else:
            status = "NO_VECTOR_RECORD"

        results.append({
            "memory_id": memory["id"],
            "content": memory["content"],
            "matching_records": len(matches),
            "status": status,
            "vector_records": candidates
        })

    return results