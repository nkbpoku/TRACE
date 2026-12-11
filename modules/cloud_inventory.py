"""Aggregate archive inventory presentation."""

from html import escape


def render_cloud_inventory(result):
    comparison = result["analysis_type"] == "CLOUD_COMPARISON"

    sources = (
        [("Before export", result["before"]),
         ("After export", result["after"])]
        if comparison else [("Account export", result)]
    )

    parts = [
        '<section id="cloud-inventory">',
        '<h2>Archive Inventory</h2>'
    ]

    for label, source in sources:
        files = source.get("archive", {}).get("files")

        parts.append(f"<h3>{escape(label)}</h3>")

        if not isinstance(files, dict):
            parts.append("<p>Archive inventory not available.</p>")
            continue

        records = list(files.values())

        size = sum(r.get("size", 0) for r in records)
        compressed = sum(
            r.get("compressed_size", 0) for r in records
        )

        timestamps = sum(
            bool(r.get("zip_timestamp")) for r in records
        )

        rows = [
            ("Archive entries", len(records)),
            ("Uncompressed size", f"{size:,} bytes"),
            ("Compressed entry size", f"{compressed:,} bytes"),
            ("Entries with ZIP timestamps", timestamps)
        ]

        parts.append("<table>")

        for name, value in rows:
            parts.append(
                f"<tr><th>{escape(name)}</th>"
                f"<td>{escape(str(value))}</td></tr>"
            )

        parts.append("</table>")

    parts.append(
        "<p>ZIP timestamps do not independently establish "
        "the time of evidence acquisition.</p></section>"
    )

    return "".join(parts)
