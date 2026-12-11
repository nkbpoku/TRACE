"""Presentation of recorded validation results."""

from pathlib import Path
from html import escape
import re


def render_forensic_validation(result):
    root = Path(__file__).resolve().parents[1]
    folder = root / "validation"

    parts = [
        '<section id="forensic-validation">',
        '<h2>Forensic Validation</h2>',
        '<h3>Recorded Regression Results</h3>',
        '<p class="forensic-note">'
        'Development test results; not live case validation.'
        '</p>',
        '<table>',
        '<tr><th>Test run</th><th>Checks passed</th>'
        '<th>Result</th></tr>'
    ]

    logs = sorted(folder.glob("*regression.txt"))
    details = []

    for path in logs:
        if path.is_symlink() or not path.is_file():
            continue

        content = path.read_text(
            encoding="utf-8", errors="replace"
        )

        checks = re.findall(
            r"Checks passed:\s*(\d+/\d+)", content
        )

        statuses = re.findall(
            r"Validation:\s*(PASS|FAIL)", content
        )

        status = statuses[-1] if statuses else "INCOMPLETE"
        count = checks[-1] if checks else "Not available"

        if count == "0/0":
            count = "Not completed"

        name = escape(path.name)

        parts.append(
            f"<tr><td>{name}</td>"
            f"<td>{escape(count)}</td>"
            f"<td>{escape(status)}</td></tr>"
        )

        details.append(
            f"<details><summary>{name}</summary>"
            f"<pre>{escape(content)}</pre></details>"
        )

    if not logs:
        parts.append(
            '<tr><td colspan="3">'
            'No recorded validation runs.'
            '</td></tr>'
        )

    parts.append("</table>")
    parts.append("<h3>Supporting Test Records</h3>")
    parts.extend(details)
    parts.append("</section>")

    return "".join(parts)
