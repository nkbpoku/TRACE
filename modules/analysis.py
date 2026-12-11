from pathlib import Path
from tempfile import TemporaryDirectory
from shutil import copyfile

from modules.integrity import hash_evidence
from modules.database import (
    create_current_snapshot,
    inspect_database,
    extract_conversations
)
from modules.recovery import (
    _recover_from_validated_snapshot,
    validate_recovery_inputs
)
from modules.artefacts import (
    extract_memories,
    extract_files,
    verify_uploaded_files,
    extract_vector_documents,
    correlate_memories
)


def inspect_evidence_paths(evidence):
    """Inspect evidence paths without following symbolic links."""
    excluded = {}

    for item in evidence.rglob("*"):
        if item.is_symlink():
            relative = item.relative_to(evidence)

            if relative.parts[0] == "cache" and len(relative.parts) > 1:
                excluded[str(relative)] = str(item.readlink())
            else:
                raise ValueError(
                    f"Symbolic link detected in evidence: {item}"
                )

        elif getattr(item, "is_junction", lambda: False)():
            raise ValueError(f"Junction detected in evidence: {item}")

        elif not item.is_file() and not item.is_dir():
            raise ValueError(
                f"Unsupported filesystem object: {item}"
            )

    return excluded


def create_verified_working_copy(evidence, working, expected_hashes):
    """Copy evidence and verify the copied file contents."""
    working.mkdir(exist_ok=False)

    for item in evidence.rglob("*"):
        relative = item.relative_to(evidence)
        destination = working / relative

        if item.is_symlink():
            continue

        if getattr(item, "is_junction", lambda: False)():
            raise ValueError(f"Junction detected: {item}")

        if item.is_dir():
            destination.mkdir(parents=True, exist_ok=True)

        elif item.is_file():
            destination.parent.mkdir(parents=True, exist_ok=True)
            copyfile(item, destination)

        else:
            raise ValueError(
                f"Unsupported filesystem object: {item}"
            )

    copied_hashes = hash_evidence(working)

    if copied_hashes != expected_hashes:
        raise ValueError("Working copy integrity verification failed")

    return working


def analyse_evidence(evidence_directory):
    """Run TRACE analysis using a verified private working copy."""
    evidence = Path(evidence_directory).absolute()

    for item in (evidence, *evidence.parents):
        if item.is_symlink():
            raise ValueError(f"Symbolic link detected: {item}")

        if getattr(item, "is_junction", lambda: False)():
            raise ValueError(f"Junction detected: {item}")

    evidence = evidence.resolve()

    if not evidence.is_dir():
        raise NotADirectoryError(str(evidence))

    excluded_links = inspect_evidence_paths(evidence)

    if not (evidence / "webui.db").is_file():
        raise FileNotFoundError("webui.db not found")

    before = hash_evidence(evidence)

    with TemporaryDirectory(prefix="TRACE-") as folder:
        workspace = Path(folder)
        working = workspace / "evidence"

        create_verified_working_copy(
            evidence, working, before
        )

        if inspect_evidence_paths(evidence) != excluded_links:
            raise ValueError("Evidence paths changed during copying")

        if hash_evidence(evidence) != before:
            raise ValueError("Original evidence changed during copying")

        database = working / "webui.db"

        validation = validate_recovery_inputs(database)

        snapshot = workspace / "current.db"

        create_current_snapshot(database, snapshot)

        inspection = inspect_database(snapshot)

        if inspection["integrity"] != ["ok"]:
            raise ValueError("Database integrity check failed")

        conversations = extract_conversations(snapshot)
        memories = extract_memories(snapshot)
        files = extract_files(snapshot)

        if hash_evidence(working) != before:
            raise ValueError(
                "Working evidence changed before historical recovery"
            )

        recovery = _recover_from_validated_snapshot(
            database,
            snapshot,
            validation
        )

        file_checks = verify_uploaded_files(working, files)

        vector_db = working / "vector_db/chroma.sqlite3"
        vector_available = vector_db.is_file()
        vectors = []

        if vector_available:
            # Validate the vector database and any associated WAL.
            validate_recovery_inputs(vector_db)

            # Create a WAL-aware logical snapshot.
            vector_snapshot = workspace / "vector_current.db"

            create_current_snapshot(
                vector_db,
                vector_snapshot
            )

            # Verify structural integrity before extraction.
            vector_inspection = inspect_database(vector_snapshot)

            if vector_inspection["integrity"] != ["ok"]:
                raise ValueError(
                    "Vector database integrity check failed"
                )

            vectors = extract_vector_documents(vector_snapshot)

        correlation = correlate_memories(memories, vectors)

        if not vector_available:
            for record in correlation:
                record["status"] = "NOT_EXAMINED"

        if hash_evidence(working) != before:
            raise ValueError("Working evidence changed during analysis")

    links_after = inspect_evidence_paths(evidence)
    after = hash_evidence(evidence)

    return {
        "evidence_directory": str(evidence),
        "integrity": {
            "before": before,
            "after": after,
            "unchanged": before == after and excluded_links == links_after,
            "excluded_symbolic_links": excluded_links
        },
        "database_inspection": inspection,
        "current_conversations": conversations,
        "recovery": recovery,
        "memories": memories,
        "uploaded_files": files,
        "file_verification": file_checks,
        "vector_database_available": vector_available,
        "vector_documents": vectors,
        "memory_correlation": correlation
    }