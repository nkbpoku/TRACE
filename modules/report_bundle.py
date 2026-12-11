"""TRACE protected report bundle generation."""

from pathlib import Path
from shutil import rmtree

from modules.reporting import (
    generate_json_report,
    generate_csv_report,
    generate_html_report
)

from modules.report_integrity import generate_report_manifest


def generate_report_bundle(result, output_directory):
    """Generate a complete report collection or clean up on failure."""
    output = Path(output_directory).resolve()
    evidence = Path(result["evidence_directory"]).resolve()

    if output == evidence or evidence in output.parents:
        raise ValueError("Reports cannot be written inside evidence")

    if not result["integrity"]["unchanged"]:
        raise ValueError("Evidence integrity verification failed")

    output.mkdir(parents=True, exist_ok=False)

    try:
        reports = [
            generate_json_report(result, output),
            generate_csv_report(result, output),
            generate_html_report(result, output),
            generate_report_manifest(output)
        ]

        return reports

    except BaseException:
        rmtree(output)
        raise