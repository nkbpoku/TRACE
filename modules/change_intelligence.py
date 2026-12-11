"""Evidence change indicators derived from TRACE findings."""

from html import escape


def analyse_indicators(findings):
    recovery = findings.get("recovery", {})
    candidates = recovery.get("conversations", [])

    branches = 0
    alternatives = 0
    discrepancies = 0
    comparisons = 0

    for candidate in candidates:
        for record in candidate.get("recoveries", []):
            analysis = record.get("branch_analysis", {})

            for branch in analysis.get("branches", []):
                branches += 1
                alternatives += len(
                    branch.get("alternatives", [])
                )

            for check in record.get("source_verification", []):
                comparisons += 1

                if check.get("status") in (
                    "MISMATCH", "SQL_ONLY", "JSON_ONLY"
                ):
                    discrepancies += 1

    checks = findings.get("file_verification", [])

    hash_mismatches = sum(
        item.get("status") == "MISMATCH"
        for item in checks
    )

    integrity = findings.get("integrity", {}).get("unchanged")

    return [
        {
            "label": "Historical Candidates",
            "value": len(candidates),
            "target": "recovered-conversations",
            "status": "OBSERVED" if candidates else "NONE REPORTED"
        },
        {
            "label": "Observed Branches",
            "value": branches,
            "target": "version-inspector",
            "status": "OBSERVED" if branches else "NONE REPORTED"
        },
        {
            "label": "Alternative Message Nodes",
            "value": alternatives,
            "target": "version-inspector",
            "status": "OBSERVED" if alternatives else "NONE REPORTED"
        },
        {
            "label": "Source Discrepancies",
            "value": discrepancies if comparisons else "N/E",
            "target": "version-inspector",
            "status": (
                "REVIEW" if discrepancies else
                "NONE REPORTED" if comparisons else
                "NOT EXAMINED"
            )
        },
        {
            "label": "File Hash Mismatches",
            "value": hash_mismatches if any(
                item.get("actual_hash") and
                item.get("expected_hash")
                for item in checks
            ) else "N/E",
            "target": "uploaded-file-verification",
            "status": "REVIEW" if hash_mismatches else "SEE VERIFICATION"
        },
        {
            "label": "Persistent Memories",
            "value": len(findings.get("memories", [])),
            "target": "persistent-memories",
            "status": "ARTEFACT"
        },
        {
            "label": "Evidence Integrity",
            "value": (
                "Unchanged" if integrity is True else
                "Changed" if integrity is False else
                "N/E"
            ),
            "target": "evidence-integrity",
            "status": (
                "VERIFIED" if integrity is True else
                "REVIEW" if integrity is False else
                "NOT EXAMINED"
            )
        }
    ]


def render_change_intelligence(findings):
    def clean(value):
        return escape(str(value), quote=True)

    parts = [
        '<section id="change-intelligence">',
        '<h2>Evidence Anomalies</h2>',
        '<div class="intelligence-grid">'
    ]

    for item in analyse_indicators(findings):
        parts.append(
            f'<a class="intelligence-card" '
            f'href="#{clean(item["target"])}">'
            f'<div class="intelligence-label">'
            f'{clean(item["label"])}</div>'
            f'<div class="intelligence-value">'
            f'{clean(item["value"])}</div>'
            f'<div class="intelligence-status">'
            f'{clean(item["status"])}'
            '<span>↗</span></div></a>'
        )

    parts.append('</div></section>')

    return "".join(parts)
