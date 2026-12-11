"""TRACE cloud examination summary."""

from html import escape


def render_cloud_dashboard(result):
    comparison_mode = (
        result["analysis_type"] == "CLOUD_COMPARISON"
    )

    parts = [
        '<section id="cloud-summary">',
        '<h2>Examination Summary</h2>',
        '<table>',
        '<tr><th>Evidence integrity</th><td>'
        + (
            "Unchanged"
            if result["integrity"]["unchanged"]
            else "Verification failed"
        )
        + '</td></tr>'
    ]

    sources = (
        [("Before", result["before"]),
         ("After", result["after"])]
        if comparison_mode
        else [("Export", result)]
    )


    verified = result["integrity"].get("unchanged")
    status = (
        "Unchanged" if verified is True else
        "Changed" if verified is False else
        "Not examined"
    )

    status_class = "good" if verified is True else "warning"

    hero = (
        '<div class="hero">'
        '<div class="hero-panel">'
        '<div class="eyebrow">Cloud Evidence Analysis</div>'
        '<h2>Analysis Report</h2>'
        '<p>Account export examination</p>'
        '</div>'
        '<a class="hero-panel integrity-panel integrity-link" '
        'href="#evidence-integrity">'
        '<div class="eyebrow">Evidence Integrity</div>'
        f'<h2 class="{status_class}">{status}</h2>'
        '<p>SHA-256 preservation comparison</p>'
        '<p>Inspect verification &#8599;</p></a></div>'
    )

    cards = ['<div class="metrics">']

    for label, source in sources:
        target = (
            label.lower() + "-export"
            if comparison_mode
            else "conversation-reconstruction"
        )

        for title, key in [
            ("Conversations", "conversation_count"),
            ("Messages", "message_count"),
            ("Branch points", "branch_count")
        ]:
            value = source["history"].get(key, "N/E")

            cards.append(
                f'<a class="metric-link" href="#{target}">'
                '<div class="metric">'
                f'<span>{escape(label + ": " + title)}</span>'
                f'<strong>{escape(str(value))}</strong>'
                '</div></a>'
            )

    cards.append("</div>")
    parts.insert(0, hero + "".join(cards))

    for label, source in sources:
        history = source["history"]

        for title, key in [
            ("Conversations", "conversation_count"),
            ("Messages", "message_count"),
            ("Branch points", "branch_count")
        ]:
            value = history.get(key, "Not examined")

            parts.append(
                f"<tr><th>{label}: {title}</th>"
                f"<td>{escape(str(value))}</td></tr>"
            )

    parts.extend(["</table>", "</section>"])

    if comparison_mode:
        parts.extend([
            '<section id="comparison-summary">',
            '<h2>Comparison Summary</h2>',
            '<table>',
            '<tr><th>Artefact type</th>'
            '<th>Unchanged</th><th>Modified</th>'
            '<th>Missing</th><th>Added</th></tr>'
        ])

        for label, key in [
            ("Archive entries", "file_comparison"),
            ("Conversations", "conversation_comparison")
        ]:
            summary = result["comparison"][key]["summary"]

            cells = "".join(
                f"<td>{escape(str(summary.get(status, 'N/E')))}</td>"
                for status in (
                    "UNCHANGED", "MODIFIED", "MISSING", "ADDED"
                )
            )

            parts.append(
                f"<tr><th>{label}</th>{cells}</tr>"
            )

        parts.extend(["</table>", "</section>"])

    return "".join(parts)
