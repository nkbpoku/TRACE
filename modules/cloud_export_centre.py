"""Presentation of supported report formats."""

from html import escape


def render_cloud_export_centre(result):
    formats = [
        ("HTML", "Interactive forensic examination report"),
        ("JSON", "Structured examination findings"),
        ("CSV", "Tabular examination report"),
        ("SHA-256", "Report integrity verification manifest"),
        ("PDF", "Printable report via browser print function")
    ]

    parts = [
        '<section id="cloud-export-centre">',
        '<h2>Export Centre</h2>',
        '<table><tr><th>Format</th>'
        '<th>Purpose</th></tr>'
    ]

    for name, description in formats:
        parts.append(
            f'<tr><th>{escape(name)}</th>'
            f'<td>{escape(description)}</td></tr>'
        )

    parts.append(
        '</table><p>Generated reports should be reviewed '
        'for sensitive information before distribution.</p>'
        '<p>PDF printing creates a derivative report, '
        'not an original evidence artefact.</p></section>'
    )

    return "".join(parts)
