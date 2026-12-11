"""TRACE forensic report integrity verification."""

from pathlib import Path
from modules.integrity import sha256_file


REPORT_FILES = (
    "trace_report.json",
    "trace_recovered_messages.csv",
    "trace_report.html"
)


def generate_report_manifest(output_directory):
    """Generate SHA-256 fingerprints for completed reports."""
    output = Path(output_directory).resolve()

    if not output.is_dir():
        raise NotADirectoryError(output)

    lines = []

    for name in REPORT_FILES:
        report = output / name

        if report.is_symlink() or not report.is_file():
            raise ValueError(
                f"Missing or unsupported report: {name}"
            )

        digest = sha256_file(report)
        lines.append(f"{digest}  {name}\n")

    destination = output / "SHA256SUMS.txt"

    with destination.open("x", encoding="utf-8", newline="\n") as file:
        file.writelines(lines)

    return destination