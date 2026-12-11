"""TRACE integrated cloud forensic analysis engine."""

from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from modules.cloud import (
    inspect_archive,
    sha256_file,
    validate_archive
)
from modules.cloud_history import extract_conversations
from modules.cloud_compare import compare_exports
from modules.cloud_timestamps import compare_timestamps


def prepare_evidence(source, destination):
    source = Path(source)

    if source.is_symlink() or not source.is_file():
        raise ValueError("Invalid evidence file")

    source = source.resolve()

    validate_archive(source)
    original_hash = sha256_file(source)

    copyfile(source, destination)

    if sha256_file(destination) != original_hash:
        raise RuntimeError("Working copy integrity mismatch")

    if sha256_file(source) != original_hash:
        raise RuntimeError("Original evidence changed during copying")

    return {
        "source": str(source),
        "sha256": original_hash,
        "working_copy_verified": True
    }


def examine_working_copy(path):
    archive = inspect_archive(path)
    history = extract_conversations(path)

    return {
        "archive": archive,
        "history": history
    }


def verify_evidence(metadata, working_copy):
    original_after = sha256_file(metadata["source"])
    working_after = sha256_file(working_copy)

    unchanged = (
        original_after == metadata["sha256"]
        and working_after == metadata["sha256"]
    )

    if not unchanged:
        raise RuntimeError("Evidence integrity verification failed")

    return {
        "source": metadata["source"],
        "before_sha256": metadata["sha256"],
        "after_sha256": original_after,
        "working_copy_sha256": working_after,
        "working_copy_verified": True,
        "unchanged": True
    }


def analyse_cloud_export(path):
    with TemporaryDirectory(prefix="trace-cloud-") as folder:
        working = Path(folder) / "evidence.zip"

        metadata = prepare_evidence(path, working)
        findings = examine_working_copy(working)
        integrity = verify_evidence(metadata, working)

        findings["archive"]["archive"] = metadata["source"]

        return {
            "analysis_type": "CLOUD_EXPORT",
            "integrity": integrity,
            "archive": findings["archive"],
            "history": findings["history"],
            "limitations": [
                "Analysis is limited to the supplied export.",
                "Export contents do not establish live backend state.",
                "Missing records do not prove permanent deletion."
            ]
        }


def analyse_cloud_comparison(before_path, after_path):
    with TemporaryDirectory(prefix="trace-compare-") as folder:
        before_copy = Path(folder) / "before.zip"
        after_copy = Path(folder) / "after.zip"

        before_metadata = prepare_evidence(
            before_path, before_copy
        )

        after_metadata = prepare_evidence(
            after_path, after_copy
        )

        before = examine_working_copy(before_copy)
        after = examine_working_copy(after_copy)

        comparison = compare_exports(
            before["archive"],
            after["archive"],
            before["history"],
            after["history"]
        )

        timestamps = compare_timestamps(
            before_copy, after_copy
        )

        before_integrity = verify_evidence(
            before_metadata, before_copy
        )

        after_integrity = verify_evidence(
            after_metadata, after_copy
        )

        before["archive"]["archive"] = before_metadata["source"]
        after["archive"]["archive"] = after_metadata["source"]

        return {
            "analysis_type": "CLOUD_COMPARISON",
            "integrity": {
                "before": before_integrity,
                "after": after_integrity,
                "unchanged": True
            },
            "before": before,
            "after": after,
            "comparison": comparison,
            "timestamp_analysis": timestamps,
            "limitations": [
                "Comparison is limited to the supplied exports.",
                "Export generation and backend acquisition times may differ.",
                "Identical export contents may reflect previously generated data.",
                "Permanent backend deletion cannot be established."
            ]
        }