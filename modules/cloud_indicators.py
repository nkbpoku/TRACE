"""Presentation of aggregate cloud examination indicators."""

from html import escape


def render_cloud_indicators(result):
    comparison_mode = (
        result["analysis_type"] == "CLOUD_COMPARISON"
    )

    source = result["after"] if comparison_mode else result
    history = source.get("history", {})

    indicators = [
        (
            "Observed branch points",
            history.get("branch_count", "N/E"),
            "Recorded conversation structure"
        )
    ]

    if comparison_mode:
        summary = result.get("comparison", {}).get(
            "conversation_comparison", {}
        ).get("summary", {})

        for label, key in [
            ("Modified conversations", "MODIFIED"),
            ("Missing conversations", "MISSING"),
            ("Added conversations", "ADDED"),
            ("Unchanged conversations", "UNCHANGED")
        ]:
            indicators.append((
                label,
                summary.get(key, "N/E"),
                "Comparison finding"
            ))
    else:
        indicators.append((
            "Cross-export changes",
            "N/E",
            "Comparison required"
        ))

    parts = [
        '<section id="cloud-anomalies">',
        '<h2>Evidence Anomalies</h2>',
        '<div class="intelligence-grid">'
    ]

    for label, value, status in indicators:
        parts.append(
            '<div class="intelligence-card">'
            f'<div class="intelligence-label">{escape(label)}</div>'
            f'<div class="intelligence-value">{escape(str(value))}</div>'
            f'<div class="intelligence-status">{escape(status)}</div>'
            '</div>'
        )

    parts.extend([
        '</div>',
        '<p class="forensic-note">'
        'Observed differences do not independently establish '
        'deliberate manipulation or permanent deletion.'
        '</p></section>'
    ])

    return "".join(parts)
