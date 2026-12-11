#!/usr/bin/env python3

"""TRACE - AI Conversation Forensic Analysis."""

import argparse
import os
import sys
import platform
import sqlite3

from pathlib import Path
from time import perf_counter

from modules.analysis import analyse_evidence
from modules.report_bundle import generate_report_bundle
from modules.cloud_analysis import (
    analyse_cloud_export,
    analyse_cloud_comparison
)
from modules.cloud_report_bundle import (
    generate_cloud_report_bundle
)
from modules.version import VERSION


def print_local_summary(result):
    print("Evidence:", result["evidence_directory"])
    print("Evidence unchanged:", result["integrity"]["unchanged"])

    print("Current conversations:",
          len(result["current_conversations"]))

    print("Recovered conversations:",
          result["recovery"]["unique_candidates"])

    print("Historical commits examined:",
          result["recovery"]["commits_examined"])

    print("Stored memories:", len(result["memories"]))
    print("Uploaded files:", len(result["uploaded_files"]))

    print("Vector documents:",
          len(result["vector_documents"])
          if result["vector_database_available"]
          else "NOT_EXAMINED")

    print("Historical WAL available:",
          result["recovery"]["wal_available"])

    print("Excluded symbolic links:",
          len(result["integrity"]["excluded_symbolic_links"]))

    skipped = result["recovery"]["skipped_commits"]

    print("Skipped historical commits:", len(skipped))

    if skipped:
        print("WARNING: Historical examination incomplete")

    return bool(skipped)


def print_cloud_summary(result):
    history = result["history"]
    archive = result["archive"]
    integrity = result["integrity"]

    print("Analysis mode: Cloud export")
    print("Evidence:", integrity["source"])
    print("SHA-256:", integrity["before_sha256"])
    print("Evidence unchanged:", integrity["unchanged"])
    print("Working copy verified:",
          integrity["working_copy_verified"])

    print("Archive entries:",
          archive["validation"]["entry_count"])

    print("Archive CRC validation:",
          archive["validation"]["crc_validation"])

    print("Conversations:", history["conversation_count"])
    print("Messages:", history["message_count"])
    print("Branch points:", history["branch_count"])

    warnings = sum(
        len(chat["structural_warnings"])
        for chat in history["conversations"]
    )

    print("Structural warnings:", warnings)

    print("\nInterpretation:")
    print("Findings are limited to the supplied export.")

    return bool(warnings)


def print_comparison_summary(result):
    comparison = result["comparison"]
    timestamps = result["timestamp_analysis"]
    integrity = result["integrity"]

    print("Analysis mode: Cloud export comparison")
    print("Before evidence:", integrity["before"]["source"])
    print("After evidence:", integrity["after"]["source"])

    print("Before SHA-256:",
          integrity["before"]["before_sha256"])

    print("After SHA-256:",
          integrity["after"]["before_sha256"])

    print("Evidence unchanged:", integrity["unchanged"])

    print("Original archive hashes match:",
          comparison["archive_hashes_match"])

    print("Normalised archive hashes match:",
          timestamps["normalised_hashes_match"])

    print("Archive classification:",
          timestamps["classification"])

    for label, key in [
        ("FILE COMPARISON", "file_comparison"),
        ("CONVERSATION COMPARISON", "conversation_comparison")
    ]:
        section = comparison[key]

        print("\n" + label)
        print("Before:", section["before_count"])
        print("After:", section["after_count"])

        for status, count in section["summary"].items():
            print(f"{status}: {count}")

    records = comparison["conversation_comparison"]["records"]

    message_totals = {
        "UNCHANGED": 0,
        "MODIFIED": 0,
        "MISSING": 0,
        "ADDED": 0
    }

    for record in records:
        summary = record["message_comparison"]["summary"]

        for status in message_totals:
            message_totals[status] += summary[status]

    print("\nMESSAGE COMPARISON")

    for status, count in message_totals.items():
        print(f"{status}: {count}")

    branch_changes = sum(
        record["selected_path_changed"] is True
        for record in records
    )

    print("Selected path changes:", branch_changes)

    warnings = sum(
        len(chat["structural_warnings"])
        for side in ("before", "after")
        for chat in result[side]["history"]["conversations"]
    )

    print("Structural warnings:", warnings)

    print("\nInterpretation:")
    print("Missing records indicate absence from the examined export.")
    print("Matching exports do not establish live backend state.")
    print("Permanent backend deletion cannot be established.")

    return bool(warnings)


def validate_output(args):
    if args.output is None:
        return None

    output = args.output.resolve()

    if args.evidence is not None:
        sources = [args.evidence.resolve()]

    elif args.cloud_export is not None:
        sources = [args.cloud_export.resolve()]

    else:
        sources = [
            path.resolve()
            for path in args.cloud_compare
        ]

    for source in sources:
        if output == source or source in output.parents:
            raise ValueError(
                "Output cannot overwrite or be inside evidence"
            )

    if output.exists():
        raise FileExistsError(
            f"Output already exists: {output}"
        )

    return output


def main():
    parser = argparse.ArgumentParser(
        description="TRACE - AI Conversation Forensic Analysis"
    )

    modes = parser.add_mutually_exclusive_group(required=True)

    modes.add_argument(
        "--evidence",
        type=Path,
        help="Path to the acquired local evidence directory"
    )

    modes.add_argument(
        "--cloud-export",
        type=Path,
        help="Path to a cloud export ZIP archive"
    )

    modes.add_argument(
        "--cloud-compare",
        nargs=2,
        type=Path,
        metavar=("BEFORE", "AFTER"),
        help="Compare two cloud export ZIP archives"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"TRACE {VERSION}"
    )

    parser.add_argument(
        "--output",
        type=Path,
        help="Directory for forensic reports"
    )

    parser.add_argument(
        "--case",
        type=Path,
        help="Path to case metadata JSON"
    )

    args = parser.parse_args()
    os.umask(0o077)

    print("=" * 60)
    print("TRACE - AI CONVERSATION FORENSIC ANALYSIS")
    print(f"Version {VERSION} | Research Prototype")
    print("=" * 60)

    print("Platform:", platform.system(), platform.machine())
    print("Python:", platform.python_version())
    print("SQLite:", sqlite3.sqlite_version)
    print("=" * 60)

    try:
        output = validate_output(args)

    except Exception as error:
        print("Invalid output:", error, file=sys.stderr)
        return 3

    start = perf_counter()

    try:
        if args.evidence is not None:
            result = analyse_evidence(args.evidence)
            incomplete = print_local_summary(result)

        elif args.cloud_export is not None:
            result = analyse_cloud_export(args.cloud_export)
            incomplete = print_cloud_summary(result)

        else:
            before, after = args.cloud_compare
            result = analyse_cloud_comparison(before, after)
            incomplete = print_comparison_summary(result)

    except KeyboardInterrupt:
        print("\nAnalysis interrupted", file=sys.stderr)
        return 130

    except Exception as error:
        print("Analysis failed:", error, file=sys.stderr)
        return 1

    print("=" * 60)

    print("Analysis time:",
          round(perf_counter() - start, 2), "seconds")

    if not result["integrity"]["unchanged"]:
        print(
            "WARNING: Evidence integrity changed",
            file=sys.stderr
        )
        return 2

    if args.case is not None:
        try:
            import json

            with args.case.open(encoding="utf-8") as file:
                case = json.load(file)

            allowed = {
                "case_reference", "case_title",
                "examiner", "organisation",
                "acquisition_reference",
                "examination_type", "case_status",
                "notes"
            }

            if not isinstance(case, dict):
                raise ValueError("Invalid case metadata")

            if not all(
                key in allowed and isinstance(value, str)
                for key, value in case.items()
            ):
                raise ValueError("Invalid case metadata fields")

            result["case_information"] = case

        except Exception as error:
            print("Case metadata error:", error, file=sys.stderr)
            return 3

    if output is not None:
        try:
            if args.evidence is not None:
                reports = generate_report_bundle(
                    result, output
                )

            else:
                reports = generate_cloud_report_bundle(
                    result, output
                )

            print("Reports generated:")

            for report in reports:
                print(report)

        except KeyboardInterrupt:
            print(
                "\nReport generation interrupted",
                file=sys.stderr
            )
            return 130

        except Exception as error:
            print(
                "Report generation failed:",
                error,
                file=sys.stderr
            )
            return 3

    print("Total execution time:",
          round(perf_counter() - start, 2), "seconds")

    if incomplete:
        print("Analysis completed with additional limitations")
    else:
        print("Analysis completed")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())