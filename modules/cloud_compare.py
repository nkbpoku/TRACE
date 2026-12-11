
"""TRACE cloud evidence comparison engine."""

from collections import Counter


def compare_records(before, after, fingerprint):
    results = []

    for identifier in sorted(set(before) | set(after)):
        old = before.get(identifier)
        new = after.get(identifier)

        if identifier not in before:
            status = "ADDED"
        elif identifier not in after:
            status = "MISSING"
        elif fingerprint(old) == fingerprint(new):
            status = "UNCHANGED"
        else:
            status = "MODIFIED"

        results.append({
            "identifier": identifier,
            "status": status,
            "before": old,
            "after": new,
        })

    counts = Counter(
        record["status"] for record in results
    )

    return {
        "before_count": len(before),
        "after_count": len(after),
        "summary": {
            status: counts.get(status, 0)
            for status in (
                "UNCHANGED",
                "MODIFIED",
                "MISSING",
                "ADDED",
            )
        },
        "records": results,
    }


def compare_files(before, after):
    return compare_records(
        before["files"],
        after["files"],
        lambda record: record["sha256"]
    )


def index_records(records, field):
    indexed = {}

    for record in records:
        identifier = record.get(field)

        if not isinstance(identifier, str) or not identifier:
            raise ValueError(f"Invalid identifier: {field}")

        if identifier in indexed:
            raise ValueError(
                f"Duplicate identifier: {identifier}"
            )

        indexed[identifier] = record

    return indexed


def compare_messages(before, after):
    old = index_records(before, "node_id")
    new = index_records(after, "node_id")

    fields = (
        "message_id",
        "role",
        "content_type",
        "content",
        "parent_id",
        "children",
        "created_at",
        "updated_at",
    )

    return compare_records(
        old,
        new,
        lambda record: {
            field: record.get(field)
            for field in fields
        }
    )


def compare_conversations(before, after):
    old = index_records(
        before["conversations"],
        "conversation_id"
    )

    new = index_records(
        after["conversations"],
        "conversation_id"
    )

    result = compare_records(
        old,
        new,
        lambda record: record["record_sha256"]
    )

    for record in result["records"]:
        previous = record["before"]
        current = record["after"]

        record["message_comparison"] = compare_messages(
            previous["messages"] if previous else [],
            current["messages"] if current else []
        )

        record["selected_path_changed"] = (
            previous["selected_path"] != current["selected_path"]
            if previous is not None and current is not None
            else None
        )

    return result


def compare_exports(
    before_archive,
    after_archive,
    before_history,
    after_history
):
    return {
        "archive_hashes_match": (
            before_archive["integrity"]["before"]
            == after_archive["integrity"]["before"]
        ),
        "file_comparison": compare_files(
            before_archive,
            after_archive
        ),
        "conversation_comparison": compare_conversations(
            before_history,
            after_history
        ),
        "limitations": [
            "Missing records indicate absence from the examined export.",
            "Unchanged records indicate matching examined fingerprints.",
            "Export comparison cannot establish permanent backend deletion.",
            "Message comparison covers selected extracted fields.",
            "Archive timestamp differences require separate examination.",
        ],
    }
