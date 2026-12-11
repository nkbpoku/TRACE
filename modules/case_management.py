"""TRACE case metadata presentation."""

from html import escape


def render_case_information(result):
    case = result.get("case_information", {})

    fields = [
        ("Case reference", "case_reference"),
        ("Case title", "case_title"),
        ("Examiner", "examiner"),
        ("Organisation", "organisation"),
        ("Acquisition reference", "acquisition_reference"),
        ("Examination type", "examination_type"),
        ("Case status", "case_status"),
        ("Examination notes", "notes")
    ]

    parts = [
        '<section id="case-information">',
        '<h2>Case Information</h2>',
        '<table>'
    ]

    for label, key in fields:
        value = case.get(key) or "Not specified"
        parts.append(
            f"<tr><th>{escape(label)}</th>"
            f"<td>{escape(str(value))}</td></tr>"
        )

    parts.extend(["</table>", "</section>"])

    return "".join(parts)
