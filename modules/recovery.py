from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import closing

from modules.history import (
    identify_branches,
    compare_message_sources
)
from modules.wal import (
    require_valid_wal,
    validate_database_header,
    _replay_validated_states,
    DEFAULT_MAX_DATABASE_BYTES
)
from modules.database import (
    create_current_snapshot,
    identify_deleted_conversations,
    extract_messages,
    extract_chat_history,
    inspect_database,
    extract_conversations
)


def validate_recovery_inputs(database):
    """Validate database and WAL before SQLite processing."""
    database = Path(database)
    wal = Path(str(database) + "-wal")

    metadata = validate_database_header(
        database,
        max_database_bytes=DEFAULT_MAX_DATABASE_BYTES
    )

    if not wal.is_file() or wal.stat().st_size == 0:
        return None

    if wal.stat().st_size < 32:
        raise ValueError("Incomplete WAL header detected")

    validation = require_valid_wal(wal)

    if metadata["page_size"] != validation["header"]["page_size"]:
        raise ValueError("Database and WAL page sizes differ")

    return validation


def discover_deleted_conversations(database, current):
    """Validate WAL and discover historical deletion candidates."""
    validation = validate_recovery_inputs(database)

    if validation is None:
        return {
            "commits_examined": 0,
            "skipped_commits": [],
            "deletion_candidates": []
        }

    return _discover_validated_conversations(
        database, current, validation
    )


def _discover_validated_conversations(
    database, current, validation
):
    """Discover deletion candidates using validated WAL metadata."""
    database = Path(database)
    wal = Path(str(database) + "-wal")

    current_ids = {
        chat["id"] for chat in extract_conversations(current)
    }

    recovered = {}
    skipped = []
    commits_examined = 0

    with TemporaryDirectory() as folder:
        historical = Path(folder) / "historical.db"

        with closing(_replay_validated_states(
            database,
            wal,
            historical,
            validation
        )) as states:

            for commit, snapshot in states:
                commits_examined += 1

                if inspect_database(snapshot)["integrity"] != ["ok"]:
                    skipped.append(commit)
                    continue

                candidates = [
                    chat for chat in extract_conversations(snapshot)
                    if chat["id"] not in current_ids
                ]

                for chat in candidates:
                    chat_id = chat["id"]

                    if chat_id not in recovered:
                        recovered[chat_id] = {
                            "conversation": chat,
                            "first_observed_frame": commit
                        }

                    history = extract_chat_history(
                        snapshot, chat_id
                    )

                    recovered[chat_id]["history"] = history

                    recovered[chat_id]["branch_analysis"] = (
                        identify_branches(history)
                        if history is not None else None
                    )

                    recovered[chat_id].update({
                        "conversation": chat,
                        "last_observed_frame": commit,
                        "messages": extract_messages(
                            snapshot, chat_id
                        )
                    })

    if commits_examined != validation["commit_count"]:
        raise ValueError("Historical commit count mismatch")

    for chat_id, item in recovered.items():
        item["source_verification"] = (
            compare_message_sources(
                chat_id,
                item["messages"],
                item["history"]
            )
            if item["history"] is not None else None
        )

    return {
        "commits_examined": commits_examined,
        "skipped_commits": skipped,
        "deletion_candidates": list(recovered.values())
    }


def discover_main_database_residuals(database, current):
    """Identify conversations remaining in the main database."""
    database = Path(database)
    recovered = []

    candidates = identify_deleted_conversations(
        database, current
    )

    for chat in candidates:
        chat_id = chat["id"]
        messages = extract_messages(database, chat_id)
        history = extract_chat_history(database, chat_id)

        recovered.append({
            "conversation": chat,
            "source": "MAIN_DATABASE",
            "messages": messages,
            "history": history,
            "branch_analysis": (
                identify_branches(history)
                if history is not None else None
            ),
            "source_verification": (
                compare_message_sources(
                    chat_id, messages, history
                )
                if history is not None else None
            )
        })

    return recovered


def recover_conversations(database, current=None):
    """Validate evidence and run complementary recovery methods."""
    database = Path(database)
    validation = validate_recovery_inputs(database)

    if current is None:
        with TemporaryDirectory() as folder:
            snapshot = Path(folder) / "current.db"
            create_current_snapshot(database, snapshot)

            return _recover_from_validated_snapshot(
                database, snapshot, validation
            )

    return _recover_from_validated_snapshot(
        database, Path(current), validation
    )


def _recover_from_validated_snapshot(
    database, current, validation
):
    """Internal recovery using stable, previously validated evidence."""
    main_results = discover_main_database_residuals(
        database, current
    )

    wal_results = {
        "commits_examined": 0,
        "skipped_commits": [],
        "deletion_candidates": []
    }

    wal_available = validation is not None

    if wal_available:
        wal_results = _discover_validated_conversations(
            database, current, validation
        )

    combined = {}

    for source, candidates in (
        ("MAIN_DATABASE", main_results),
        ("HISTORICAL_WAL", wal_results["deletion_candidates"])
    ):
        for item in candidates:
            chat_id = item["conversation"]["id"]

            if chat_id not in combined:
                combined[chat_id] = {
                    "conversation_id": chat_id,
                    "sources": [],
                    "recoveries": []
                }

            combined[chat_id]["sources"].append(source)
            item["source"] = source
            combined[chat_id]["recoveries"].append(item)

    return {
        "wal_available": wal_available,
        "commits_examined": wal_results["commits_examined"],
        "skipped_commits": wal_results["skipped_commits"],
        "unique_candidates": len(combined),
        "conversations": list(combined.values())
    }