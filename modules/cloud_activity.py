"""Cloud activity overview from existing aggregate findings."""

from html import escape


def render_cloud_activity(result):
    comparison = result["analysis_type"] == "CLOUD_COMPARISON"

    sources = (
        [("Before export", result["before"]),
         ("After export", result["after"])]
        if comparison else [("Account export", result)]
    )

    parts = [
        '<section id="cloud-activity">',
        '<h2>Account Activity Overview</h2>'
    ]

    for label, source in sources:
        history = source.get("history", {})

        conversations = history.get("conversation_count")
        messages = history.get("message_count")
        branches = history.get("branch_count")

        parts.append(f"<h3>{escape(label)}</h3>")
        parts.append('<div class="metrics">')

        for name, value in [
            ("Conversations", conversations),
            ("Messages", messages),
            ("Branch points", branches)
        ]:
            display = "N/E" if value is None else str(value)

            parts.append(
                '<div class="metric">'
                f'<span>{escape(name)}</span>'
                f'<strong>{escape(display)}</strong>'
                '</div>'
            )

        parts.append("</div>")

        if isinstance(conversations, int) and conversations > 0:
            if isinstance(messages, int):
                average = messages / conversations

                parts.append(
                    '<p>Average messages per conversation: '
                    f'<strong>{average:.2f}</strong></p>'
                )

            if isinstance(branches, int):
                ratio = branches / conversations

                parts.append(
                    '<p>Branch points per conversation: '
                    f'<strong>{ratio:.2f}</strong></p>'
                )


    parts.append(
        '<p class="forensic-note">'
        'Activity statistics describe the supplied export, '
        'not necessarily the complete account history.'
        '</p></section>'
    )

    return "".join(parts)
