"""Searchable presentation of existing TRACE findings."""

import json
from html import escape


def build_index(findings):
    records = []

    def add(kind, source, state, record, identifier):
        records.append({
            "type": kind,
            "source": source,
            "state": state,
            "identifier": str(identifier or ""),
            "record": record
        })

    groups = [
        ("current_conversations", "Conversation metadata",
         "Current database", "Current", "id"),
        ("memories", "Persistent memory",
         "Memory records", "Current", "id"),
        ("uploaded_files", "File metadata",
         "File records", "Current", "id"),
        ("file_verification", "File verification",
         "Verification findings", "Verification", "file_id"),
        ("vector_documents", "Vector document",
         "Vector findings", "Current", "id"),
        ("memory_correlation", "Memory correlation",
         "Correlation findings", "Verification", "memory_id")
    ]

    for key, kind, source, state, identifier in groups:
        for record in findings.get(key, []):
            add(kind, source, state, record,
                record.get(identifier))

    for candidate in findings.get("recovery", {}).get(
        "conversations", []
    ):
        add(
            "Historical candidate",
            "Historical recovery findings",
            "Historical",
            {
                "conversation_id": candidate.get("conversation_id"),
                "sources": candidate.get("sources", [])
            },
            candidate.get("conversation_id")
        )

    return records


def render_explorer(findings):
    records = build_index(findings)

    def clean(value):
        return escape(str(value), quote=True)

    parts = [
        '<section id="evidence-explorer">',
        '<h2>Artefact Explorer</h2>',
        '<p>Search existing extracted findings across artefact types. '
        'Current conversation entries contain metadata only. '
        'Search results do not establish evidence completeness.</p>',
        '<input id="explorer-search" class="search-box" '
        'type="search" placeholder="Search extracted findings..." '
        'aria-label="Search extracted findings">',
        '<div class="explorer-filters">'
    ]

    for field in ("type", "source", "state"):
        parts.append(
            f'<label>{clean(field.title())} '
            f'<select id="explorer-{field}">'
            '<option value="">All</option>'
        )

        for value in sorted({r[field] for r in records}):
            parts.append(
                f'<option value="{clean(value)}">'
                f'{clean(value)}</option>'
            )

        parts.append('</select></label>')

    parts.extend([
        '</div>',
        f'<p id="explorer-count">{len(records)} indexed records</p>'
    ])

    for item in records:
        data = json.dumps(
            item["record"], indent=2, ensure_ascii=False
        )

        parts.append(
            '<details class="record explorer-record" '
            f'data-type="{clean(item["type"])}" '
            f'data-source="{clean(item["source"])}" '
            f'data-state="{clean(item["state"])}">'
            f'<summary>{clean(item["type"])}'
            f' — {clean(item["identifier"])}</summary>'
            f'<div class="record-meta">'
            f'{clean(item["source"])} | {clean(item["state"])}'
            '</div>'
            f'<pre>{clean(data)}</pre></details>'
        )

    parts.append('</section>')

    return "".join(parts)
