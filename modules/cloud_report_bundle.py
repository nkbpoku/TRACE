"""TRACE protected cloud forensic report bundles."""

from pathlib import Path
from shutil import rmtree

from modules.cloud import sha256_file
from modules.cloud_reporting import (
    generate_cloud_json,
    generate_cloud_csv,
    generate_cloud_html
)


def generate_cloud_manifest(directory, reports):
    directory = Path(directory)
    manifest = directory / "SHA256SUMS.txt"

    with manifest.open("x", encoding="utf-8", newline="\n") as file:
        for report in reports:
            report = Path(report)

            if report.is_symlink() or not report.is_file():
                raise ValueError(
                    f"Invalid report file: {report}"
                )

            if report.resolve().parent != directory.resolve():
                raise ValueError("Report outside output directory")

            fingerprint = sha256_file(report)

            file.write(
                f"{fingerprint}  {report.name}\n"
            )

    return manifest


def generate_cloud_report_bundle(result, output_directory):
    output = Path(output_directory).resolve()

    if result["analysis_type"] == "CLOUD_EXPORT":
        sources = [
            Path(result["integrity"]["source"]).resolve()
        ]

    elif result["analysis_type"] == "CLOUD_COMPARISON":
        sources = [
            Path(result["integrity"][side]["source"]).resolve()
            for side in ("before", "after")
        ]

    else:
        raise ValueError("Unsupported cloud analysis type")

    if not result["integrity"]["unchanged"]:
        raise RuntimeError(
            "Cannot generate reports: evidence integrity changed"
        )

    for source in sources:
        if output == source or source in output.parents:
            raise ValueError(
                "Output cannot overwrite or be inside evidence"
            )

    if output.exists():
        raise FileExistsError(
            f"Output already exists: {output}"
        )

    output.mkdir(parents=True, exist_ok=False)

    try:
        reports = [
            generate_cloud_json(
                result,
                output / "trace_cloud_report.json"
            ),
            generate_cloud_csv(
                result,
                output / "trace_cloud_messages.csv"
            ),
            generate_cloud_html(
                result,
                output / "trace_cloud_report.html"
            )
        ]

        manifest = generate_cloud_manifest(
            output, reports
        )

        reports.append(manifest)

        return reports

    except BaseException:
        rmtree(output)
        raise