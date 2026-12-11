"""Read-only conversation presentation component."""

from html import escape


def render_conversation_viewer(conversations):
    parts = [
        '<section id="conversation-browser">',
        '<h2>Conversation Browser</h2>',
        '<p>Read-only conversation workspace</p>'
    ]

    for conversation in conversations:
        title = escape(str(conversation.get(
            "title", "Untitled conversation"
        )))

        parts.append(
            f'<details class="record">'
            f'<summary>{title}</summary>'
        )

        for message in conversation.get("messages", []):
            role = escape(str(message.get("role", "Unknown")))
            text = escape(str(message.get("text", "")))

            background = (
                "#eef0f3" if role == "user" else "#ffffff"
            )

            parts.append(
                f'<div style="background:{background};'
                'padding:18px;margin:12px 0;'
                'border:1px solid #e4e5e9;border-radius:10px">'
                f'<strong>{role.upper()}</strong>'
                f'<p style="white-space:pre-wrap;'
                f'overflow-wrap:anywhere">{text}</p></div>'
            )

        parts.append("</details>")

    if not conversations:
        parts.append("<p>No conversations supplied.</p>")

    parts.append("</section>")

    return "".join(parts)
