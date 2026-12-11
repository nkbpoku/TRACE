"""Aggregate document and media inventory."""

from pathlib import PurePosixPath
from html import escape


def render_cloud_attachments(result):
    categories = {
        "Documents": {".pdf", ".docx", ".txt", ".doc"},
        "Images": {".png", ".jpg", ".jpeg", ".webp", ".gif"},
        "Spreadsheets": {".xlsx", ".xls", ".csv"},
        "Presentations": {".pptx", ".ppt"},
        "Audio": {".mp3", ".wav", ".m4a"},
        "Video": {".mp4", ".mov", ".webm"},
        "Structured data": {".json", ".xml", ".html"}
    }

    sources = (
        [("Before export", result["before"]),
         ("After export", result["after"])]
        if result["analysis_type"] == "CLOUD_COMPARISON"
        else [("Account export", result)]
    )

    parts = [
        '<section id="cloud-attachments">',
        '<h2>Document and Media Overview</h2>'
    ]

    for label, source in sources:
        parts.append(f"<h3>{escape(label)}</h3>")
        files = source.get("archive", {}).get("files")

        if not isinstance(files, dict):
            parts.append("<p>Not examined.</p>")
            continue

        counts = dict.fromkeys(categories, 0)
        counts["Other"] = 0

        for name in files:
            suffix = PurePosixPath(name).suffix.lower()

            category = next(
                (k for k, v in categories.items() if suffix in v),
                "Other"
            )

            counts[category] += 1

        parts.append("<table><tr><th>Category</th>"
                     "<th>Entries</th></tr>")

        for category, count in counts.items():
            parts.append(
                f"<tr><td>{escape(category)}</td>"
                f"<td>{count}</td></tr>"
            )

        parts.append("</table>")

    parts.append(
        "<p>Categories are based on filename extensions. "
        "They do not establish file contents, upload provenance "
        "or conversation associations.</p></section>"
    )

    return "".join(parts)
