"""Presentation of existing timestamp comparison findings."""

from html import escape


def render_cloud_timeline(result):
    parts = [
        '<section id="cloud-timeline">',
        '<h2>Timestamp Analysis</h2>'
    ]

    data = result.get("timestamp_analysis")

    if not data:
        parts.append(
            "<p>Cross-export timestamp comparison "
            "not examined.</p></section>"
        )
        return "".join(parts)

    rows = [
        ("Classification", "classification"),
        ("Original hashes match", "original_hashes_match"),
        ("Normalised hashes match", "normalised_hashes_match")
    ]

    parts.append("<table>")

    for label, key in rows:
        value = data.get(key, "Not examined")

        if isinstance(value, bool):
            value = "Yes" if value else "No"

        parts.append(
            f"<tr><th>{escape(label)}</th>"
            f"<td>{escape(str(value))}</td></tr>"
        )

    parts.append("</table>")

    for limitation in data.get("limitations", []):
        parts.append(f"<p>{escape(str(limitation))}</p>")

    parts.append("</section>")

    return "".join(parts)
