"""Cross-reference existing cloud examination findings."""

from html import escape


def render_cloud_correlation(result):
    rows = [
        (
            "Archive inventory",
            "Archive composition",
            "cloud-inventory"
        ),
        (
            "Conversation statistics",
            "Recorded account activity",
            "cloud-activity"
        ),
        (
            "Branch observations",
            "Conversation structure",
            "cloud-anomalies"
        ),
        (
            "Evidence preservation",
            "Integrity verification",
            "evidence-integrity"
        )
    ]

    if result["analysis_type"] == "CLOUD_COMPARISON":
        rows.extend([
            (
                "Observed differences",
                "Comparative findings",
                "comparison-summary"
            ),
            (
                "Archive fingerprints",
                "Timestamp comparison",
                "cloud-timeline"
            )
        ])

    parts = [
        '<section id="cloud-correlation">',
        '<h2>Artefact Correlation</h2>',
        '<table><tr><th>Observation</th>'
        '<th>Supporting examination</th>'
        '<th>Reference</th></tr>'
    ]

    for observation, relationship, target in rows:
        parts.append(
            f'<tr><td>{escape(observation)}</td>'
            f'<td>{escape(relationship)}</td>'
            f'<td><a href="#{target}">Inspect findings</a></td></tr>'
        )

    parts.append(
        '</table><p>These references connect examination '
        'findings. They do not independently establish '
        'causal relationships.</p></section>'
    )

    return "".join(parts)
