"""Visual presentation of documented evidence relationships."""

from html import escape


def clean(value):
    return escape(str(value), quote=True)


def relationship_row(left, relation, right, target, status):
    return (
        '<div class="relationship-row">'
        '<div class="relationship-node">'
        f'<strong>{clean(left)}</strong></div>'
        '<div class="relationship-edge">'
        f'{clean(relation)}<br>&#8594;</div>'
        f'<a class="relationship-node" href="#{clean(target)}">'
        f'<strong>{clean(right)}</strong>'
        f'<small>{clean(status)}</small></a>'
        '</div>'
    )


def render_relationship_explorer(findings):
    parts = [
        '<section id="relationship-explorer">',
        '<h2>Artefact Correlation</h2>',
        '<details open><summary>File Verification Relationships</summary>'
    ]

    files = {
        item["id"]: item
        for item in findings.get("uploaded_files", [])
        if item.get("id")
    }

    count = 0

    for record in findings.get("file_verification", []):
        identifier = record.get("file_id")

        if identifier not in files:
            continue

        count += 1

        parts.append(relationship_row(
            files[identifier].get("filename", identifier),
            "Matching file ID",
            "Verification record",
            "uploaded-file-verification",
            record.get("status", "UNKNOWN")
        ))

    if not count:
        parts.append('<p>No linked file records.</p>')

    parts.append('</details><details open><summary>Memory Relationships</summary>')

    memories = {
        item["id"]
        for item in findings.get("memories", [])
        if item.get("id")
    }

    count = 0

    for record in findings.get("memory_correlation", []):
        identifier = record.get("memory_id")

        if identifier not in memories:
            continue

        count += 1

        parts.append(relationship_row(
            "Persistent memory",
            "Matching memory ID",
            "Correlation record",
            "memory-correlation",
            record.get("status", "UNKNOWN")
        ))

    if not count:
        parts.append('<p>No linked memory records.</p>')

    parts.append('</details><details open><summary>Conversation Relationships</summary>')

    candidates = findings.get(
        "recovery", {}
    ).get("conversations", [])

    if candidates:
        parts.append(relationship_row(
            "Historical conversation findings",
            "Related analysis",
            "Conversation History",
            "version-inspector",
            f"{len(candidates)} candidate records"
        ))
    else:
        parts.append('<p>No historical candidates.</p>')

    parts.append('</details></section>')

    return "".join(parts)
