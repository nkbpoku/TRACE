"""Presentation of existing conversation history findings."""

from html import escape
import json
from difflib import SequenceMatcher


def clean(value):
    return escape(str(value), quote=True)


def display_content(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, indent=2)


def render_difference(left, right):
    a = display_content(left)
    b = display_content(right)

    if len(a) + len(b) > 20000:
        return clean(a), clean(b)

    old, new = [], []

    matcher = SequenceMatcher(
        None, a.splitlines(keepends=True),
        b.splitlines(keepends=True)
    )

    for tag, i, j, k, l in matcher.get_opcodes():
        x = clean("".join(matcher.a[i:j]))
        y = clean("".join(matcher.b[k:l]))

        if tag == "equal":
            old.append(x)
            new.append(y)
        else:
            old.append(f'<span class="version-difference">{x}</span>')
            new.append(f'<span class="version-difference">{y}</span>')

    return "".join(old), "".join(new)


def render_version_inspector(findings):
    parts = [
        '<section id="version-inspector">',
        '<h2>Conversation History</h2>',
        '<p>Examine recorded conversation states and alternative '
        'message branches. Branches do not independently establish '
        'editing or regeneration actions.</p>'
    ]

    candidates = findings.get(
        "recovery", {}
    ).get("conversations", [])

    if not candidates:
        parts.append('<p>No historical candidates reported.</p>')

    for candidate in candidates:
        recoveries = candidate.get("recoveries", [])

        parts.append(
            '<article class="record">'
            f'<h3>{clean(candidate.get("conversation_id"))}</h3>'
            f'<p>Reported recovery records: {len(recoveries)}</p>'
        )

        for number, recovery in enumerate(recoveries, 1):
            history = recovery.get("history", {})
            nodes = history.get("messages", {})
            current = history.get("current_id")
            analysis = recovery.get("branch_analysis", {})
            branches = analysis.get("branches", [])
            conversation = recovery.get("conversation", {})

            parts.append(
                '<div class="version-state">'
                f'<h3>{clean(conversation.get("title", "Untitled"))}</h3>'
                f'<p>Recovery record {number} | '
                f'{len(nodes)} embedded message nodes | '
                f'{len(branches)} branch points</p>'
                '<div class="record-meta">'
                f'Source: {clean(recovery.get("source"))}<br>'
                f'First observed frame: '
                f'{clean(recovery.get("first_observed_frame"))}<br>'
                f'Last observed frame: '
                f'{clean(recovery.get("last_observed_frame"))}<br>'
                f'Recorded current node: {clean(current)}'
                '</div>'
            )

            if not branches:
                parts.append('<p>No branch points reported.</p>')

            for branch in branches:
                parent_id = branch.get("parent_id")
                parent = nodes.get(parent_id, {})
                alternatives = branch.get("alternatives", [])

                parts.append(
                    '<div class="version-parent">'
                    '<strong>Recorded parent message</strong>'
                    f'<p>{clean(parent_id)}</p>'
                    '<div class="version-content">'
                    f'{clean(display_content(parent.get("content")))}'
                    '</div></div>'
                )

                parts.append('<div class="version-grid">')

                for i, alternative in enumerate(alternatives, 1):
                    identifier = alternative.get("id")

                    status = (
                        "Recorded current node"
                        if identifier == current
                        else "Alternative node"
                    )

                    parts.append(
                        '<div class="version-alternative">'
                        f'<h4>Alternative {i}</h4>'
                        f'<div class="record-meta">{clean(status)}<br>'
                        f'Role: {clean(alternative.get("role"))}<br>'
                        f'ID: {clean(identifier)}</div>'
                        '<div class="version-content">'
                        f'{clean(display_content(alternative.get("content")))}'
                        '</div></div>'
                    )

                parts.append('</div>')

                if len(alternatives) == 2:
                    left, right = render_difference(
                        alternatives[0].get("content"),
                        alternatives[1].get("content")
                    )

                    parts.append(
                        '<details class="record">'
                        '<summary>Compare alternative content</summary>'
                        '<p>Highlighted lines differ between alternatives. '
                        'This is not a chronological edit comparison.</p>'
                        '<div class="version-grid">'
                        f'<div class="version-content">{left}</div>'
                        f'<div class="version-content">{right}</div>'
                        '</div></details>'
                    )

            parts.append(
                '<details class="record">'
                '<summary>Message source verification</summary>'
                '<pre>'
                + clean(json.dumps(
                    recovery.get("source_verification", []),
                    indent=2, ensure_ascii=False
                ))
                + '</pre></details></div>'
            )

        parts.append('</article>')

    parts.append(
        '<p>Frame numbers represent historical observation positions, '
        'not wall-clock timestamps. A single recovered state cannot '
        'establish a complete conversation version history.</p>'
        '</section>'
    )

    return "".join(parts)
