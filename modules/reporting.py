import json
from pathlib import Path
from datetime import datetime, timezone
from modules.version import VERSION, get_environment


def generate_json_report(result, output_directory):
    """Export complete forensic findings to JSON."""

    output = Path(output_directory).resolve()
    evidence = Path(result["evidence_directory"]).resolve()

    if output == evidence or evidence in output.parents:
        raise ValueError("Reports cannot be written inside evidence")

    output.mkdir(parents=True, exist_ok=True)

    report = {
        "tool": "TRACE",
        "version": VERSION,
        "environment": get_environment(),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": result
    }

    destination = output / "trace_report.json"

    with destination.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return destination


def generate_csv_report(result, output_directory):
    """Export recovered message records with source provenance."""
    import csv

    output = Path(output_directory).resolve()
    evidence = Path(result["evidence_directory"]).resolve()

    if output == evidence or evidence in output.parents:
        raise ValueError("Reports cannot be written inside evidence")

    output.mkdir(parents=True, exist_ok=True)
    destination = output / "trace_recovered_messages.csv"

    fields = [
        "conversation_id",
        "source",
        "message_id",
        "role",
        "content",
        "parent_id",
        "created_at",
        "updated_at"
    ]

    def safe_cell(value):
        if isinstance(value, str):
            if value.lstrip().startswith(("=", "+", "-", "@")):
                return "'" + value
        return value

    with destination.open("x", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for conversation in result["recovery"]["conversations"]:
            for recovery in conversation["recoveries"]:
                for message in recovery["messages"]:
                    row = {
                        "conversation_id": conversation["conversation_id"],
                        "source": recovery["source"],
                        "message_id": message["id"],
                        "role": message["role"],
                        "content": message["content"],
                        "parent_id": message["parent_id"],
                        "created_at": message["created_at"],
                        "updated_at": message["updated_at"]
                    }

                    writer.writerow({
                        key: safe_cell(value)
                        for key, value in row.items()
                    })

    return destination


def generate_html_report(result, output_directory):
    """Generate a standalone HTML forensic report."""
    from html import escape
    from modules.evidence_explorer import render_explorer
    from modules.version_inspector import render_version_inspector
    from modules.change_intelligence import render_change_intelligence
    from modules.relationship_explorer import render_relationship_explorer
    from modules.forensic_validation import render_forensic_validation
    from modules.case_management import render_case_information

    output = Path(output_directory).resolve()
    evidence = Path(result["evidence_directory"]).resolve()

    if output == evidence or evidence in output.parents:
        raise ValueError("Reports cannot be written inside evidence")

    output.mkdir(parents=True, exist_ok=True)
    destination = output / "trace_report.html"

    def clean(value):
        return escape(str(value))

    sections = [
        """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TRACE - Forensic Report</title>
<style>
:root {
  --ink: #252629;
  --muted: #777b83;
  --line: #e4e5e9;
  --paper: #ffffff;
  --canvas: #f4f5f7;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--canvas);
  color: var(--ink);
  font: 14px/1.6 system-ui, sans-serif;
}
aside {
  position: fixed;
  inset: 0 auto 0 0;
  width: 245px;
  background: white;
  border-right: 1px solid var(--line);
  padding: 26px 18px;
  overflow-y: auto;
}
.brand img {
  width: 100%;
  max-width: 190px;
  display: block;
  margin: 0 auto 12px;
}
.brand p {
  text-align: center;
  font-size: 11px;
  letter-spacing: 1px;
  color: var(--muted);
}
.version {
  text-align: center;
  background: #f0f1f3;
  padding: 8px;
  border-radius: 6px;
  font-size: 11px;
}
.nav-label {
  font-size: 10px;
  letter-spacing: 2px;
  color: var(--muted);
  margin: 28px 10px 10px;
}
nav a {
  display: block;
  text-decoration: none;
  color: #575b63;
  padding: 11px 12px;
  margin: 3px 0;
  border-radius: 6px;
  transition: background .18s, color .18s;
}
nav a:hover, nav a:focus {
  background: #303236;
  color: white;
}
nav a:first-child {
  background: #303236;
  color: white;
}
main {
  margin-left: 245px;
  padding: 32px;
  max-width: 1700px;
}
header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--line);
  padding-bottom: 22px;
  margin-bottom: 24px;
}
h1 {
  font-size: 30px;
  letter-spacing: -1px;
  margin: 0;
}
header p { color: var(--muted); margin: 4px 0; }
.eyebrow {
  font-size: 10px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--muted);
}
.hero {
  display: grid;
  grid-template-columns: 1.6fr 1fr;
  gap: 18px;
  margin-bottom: 18px;
}
.hero-panel, .metric, section {
  background: white;
  border: 1px solid var(--line);
  border-radius: 10px;
  box-shadow: 0 3px 12px #00000004;
}
.hero-panel { padding: 24px; }
.hero-panel h2 { font-size: 25px; margin: 8px 0; }
.integrity-panel {
  background: #303236;
  color: white;
}
.integrity-panel .eyebrow { color: #b9bdc4; }
.integrity-panel h2 { color: white; }
.good { color: #a8dfb7; }
.warning { color: #ffcf92; }
.metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0,1fr));
  gap: 15px;
  margin-bottom: 18px;
}
.metric {
  padding: 20px;
  border-left: 3px solid #a9abb2;
  transition: transform .18s, box-shadow .18s;
}
.metric:hover {
  transform: translateY(-2px);
  box-shadow: 0 6px 16px #0000000c;
}
.metric strong {
  display: block;
  font-size: 32px;
  letter-spacing: -1px;
  font-variant-numeric: tabular-nums;
}
.metric span { color: var(--muted); font-size: 12px; }
section {
  padding: 24px;
  margin: 18px 0;
  scroll-margin-top: 20px;
}
h2 { font-size: 19px; margin: 0 0 16px; }
table { width: 100%; border-collapse: collapse; }
th, td {
  padding: 11px 14px;
  text-align: left;
  border-bottom: 1px solid var(--line);
  overflow-wrap: anywhere;
}
th {
  width: 36%;
  background: #f8f8fa;
  font-weight: 550;
}
pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f7f8fa;
  padding: 18px;
  border: 1px solid var(--line);
  border-radius: 6px;
  font: 12px/1.65 monospace;
  max-height: 600px;
  overflow-y: auto;
}
summary {
  cursor: pointer;
  font-weight: 600;
  padding: 8px 0;
}
details[open] summary { margin-bottom: 12px; }
footer {
  color: var(--muted);
  font-size: 11px;
  padding: 20px 0;
  border-top: 1px solid var(--line);
}
@media(max-width: 1000px) {
  aside { width: 205px; }
  main { margin-left: 205px; padding: 20px; }
  .metrics { grid-template-columns: repeat(2,1fr); }
}
@media(max-width: 700px) {
  aside { position: static; width: auto; }
  main { margin-left: 0; }
  .hero { grid-template-columns: 1fr; }
}
@media(prefers-reduced-motion: reduce) {
  html { scroll-behavior: auto; }
  * { transition: none !important; }
}
@media print {
  aside { display: none; }
  main { margin: 0; padding: 0; }
  body { background: white; }
  pre { max-height: none; overflow: visible; }
  .metric, .hero-panel { break-inside: avoid; }
}

.metric-link {
    text-decoration: none;
    color: inherit;
    display: block;
}
.metric-link:hover .metric {
    border-left-color: #303236;
    background: #fafafa;
}
.metric-link .metric { height: 100%; }
.metric-link:focus-visible {
    outline: 2px solid #303236;
    border-radius: 10px;
}
.record {
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 18px;
    margin: 14px 0;
    background: #fff;
}
.record-title {
    font-size: 15px;
    font-weight: 650;
    margin-bottom: 10px;
    overflow-wrap: anywhere;
}
.record-meta {
    font: 11px/1.7 monospace;
    color: #747780;
    overflow-wrap: anywhere;
}
.message {
    padding: 16px 20px;
    margin: 12px 0;
    background: #f5f6f7;
    border-left: 3px solid #777;
    border-radius: 6px;
}
.message.user { border-left-color: #a18455; }
.message.assistant { border-left-color: #58836b; }
.message-role {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 1.4px;
    text-transform: uppercase;
    margin-bottom: 8px;
}
.message-content {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    line-height: 1.75;
}
.search-box {
    width: 100%;
    padding: 12px 15px;
    border: 1px solid #d8dadd;
    border-radius: 6px;
    font: inherit;
    margin-bottom: 15px;
}
section:target {
    border-color: #92959b;
}
nav a.active {
    background: #303236;
    color: white;
}
nav a:not(.active) {
    background: transparent;
    color: #575b63;
}
nav a:hover {
    background: #303236;
    color: white;
}
.empty-state {
    background: #f5f6f7;
    color: #666;
    padding: 18px;
    border-radius: 6px;
}
.table-wrap { overflow-x: auto; }
.evidence-table th {
    width: auto;
    font-size: 12px;
}
.evidence-table td {
    font-size: 12px;
    vertical-align: top;
}
[hidden] { display: none !important; }

.forensic-note {
    color: #777b83;
    font-size: 12px;
    margin: 8px 0 18px;
}
.hash-value {
    font: 11px/1.6 monospace;
    overflow-wrap: anywhere;
}
.status-match {
    color: #32734d;
    font-weight: 650;
}
.status-review {
    color: #9a5e20;
    font-weight: 650;
}
.timeline-entry {
    border-left: 2px solid #b9bdc4;
    padding: 10px 18px;
    margin-left: 8px;
}
.timeline-time {
    font: 12px monospace;
    color: #747780;
}
.timeline-event {
    font-weight: 600;
    margin: 5px 0;
}
.integrity-panel h2.good { color: #a8dfb7; }
.integrity-panel h2.warning { color: #ffcf92; }

.explorer-filters {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 18px;
}
.explorer-filters label {
    flex: 1;
    min-width: 150px;
    font-size: 12px;
    color: #575b63;
}
.explorer-filters select {
    display: block;
    width: 100%;
    padding: 10px;
    margin-top: 5px;
    border: 1px solid #d8dadd;
    border-radius: 6px;
    background: white;
    color: #252629;
    font: inherit;
}
#explorer-count {
    color: #777b83;
    font-size: 12px;
}
.explorer-record {
    margin: 8px 0;
}
.explorer-record summary {
    overflow-wrap: anywhere;
}
.explorer-record:hover {
    border-color: #a9abb2;
}

.version-state {
    margin: 20px 0;
}
.version-parent,
.version-alternative {
    padding: 18px;
    border: 1px solid #e4e5e9;
    border-radius: 8px;
    background: #fff;
    min-width: 0;
}
.version-parent {
    margin: 18px 0;
    border-left: 4px solid #575b63;
}
.version-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin: 16px 0;
}
.version-content {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 13px;
    line-height: 1.7;
    padding: 12px;
    background: #f4f5f7;
    border-radius: 6px;
}
.version-difference {
    background: #eee4cf;
}
@media (max-width: 900px) {
    .version-grid {
        grid-template-columns: 1fr;
    }
}

/* Fixed sidebar branding */
aside .brand {
    position: sticky;
    top: 0;
    z-index: 20;
    background: #ffffff;
    cursor: pointer;
    padding-bottom: 16px;
}

/* Evidence Anomalies */
.intelligence-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    margin: 18px 0;
}
.intelligence-card {
    display: block;
    background: #ffffff;
    border: 1px solid #e4e5e9;
    border-radius: 8px;
    padding: 18px;
    text-decoration: none;
    color: #252629;
    transition: border-color .15s, background .15s;
}
.intelligence-card:hover {
    background: #f8f9fa;
    border-color: #93979e;
}
.intelligence-label {
    font-size: 12px;
    color: #777b83;
}
.intelligence-value {
    font-size: 26px;
    font-weight: 600;
    margin: 10px 0;
    overflow-wrap: anywhere;
}
.intelligence-status {
    display: flex;
    justify-content: space-between;
    font-size: 10px;
    letter-spacing: .6px;
    color: #777b83;
}
@media (max-width: 1000px) {
    .intelligence-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}
@media (max-width: 600px) {
    .intelligence-grid {
        grid-template-columns: 1fr;
    }
}

aside {
    display: flex;
    flex-direction: column;
    overflow: hidden;
}
.sidebar-header {
    flex: 0 0 auto;
    background: #ffffff;
    padding-bottom: 12px;
}
aside .brand {
    position: static;
    padding-bottom: 0;
}
.sidebar-scroll {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    scrollbar-width: thin;
}


.integrity-link {
    display: block;
    text-decoration: none;
    color: white;
}
.integrity-link:hover {
    outline: 2px solid #92979e;
}
.integrity-action {
    font-size: 12px;
    margin-top: 16px;
}
.integrity-stats {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin: 18px 0;
}
.integrity-tools {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin: 20px 0;
}
.integrity-tools a {
    border: 1px solid #e4e5e9;
    border-radius: 6px;
    padding: 12px 16px;
    color: #303236;
    text-decoration: none;
}
.integrity-tools a:hover {
    background: #f4f5f7;
}
@media (max-width: 900px) {
    .integrity-stats {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

.relationship-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 130px minmax(0, 1fr);
    align-items: center;
    gap: 12px;
    margin: 12px 0;
}
.relationship-node {
    display: block;
    border: 1px solid #dfe2e7;
    border-radius: 8px;
    background: #f8f9fa;
    padding: 18px;
    color: #303236;
    text-decoration: none;
    overflow-wrap: anywhere;
    font-size: 13px;
}
.relationship-node small {
    display: block;
    margin-top: 8px;
    color: #777b83;
    font-size: 11px;
}
a.relationship-node:hover {
    border-color: #777b83;
    background: #f0f1f3;
}
.relationship-edge {
    text-align: center;
    font-size: 11px;
    color: #777b83;
}
@media (max-width: 800px) {
    .relationship-row {
        grid-template-columns: 1fr;
    }
}
</style>
</head>
<body>
<aside>
<div class="sidebar-header">
<div class="brand" onclick="location.hash='overview'" style="cursor:pointer;" role="link" tabindex="0" aria-label="Return to dashboard" onkeydown="if(event.key==='Enter') location.hash='overview'">
<img src="TRACE_LOGO_DATA" alt="TRACE logo">
<p>Tool for Reconstructing<br>AI Chat Evidence</p>
</div>
<div class="version">vTRACE_VERSION / Research Prototype</div>
</div>
<div class="sidebar-scroll">
<div class="nav-label">WORKSPACE</div>
<nav>
<a href="#overview">Case Overview</a>
<a href="#change-intelligence">Evidence Anomalies</a>
<a href="#evidence-explorer">Artefact Explorer</a>
<a href="#version-inspector">Conversation History</a>
<a href="#relationship-explorer">Artefact Correlation</a>
<a href="#forensic-timeline">Timeline Analysis</a>
<a href="#artefact-availability">Evidence Sources</a>
<a href="#database-examination">Database Examination</a>
<a href="#current-conversations">Current Conversations</a>
<a href="#recovered-conversations">Recovered Records</a>
<a href="#persistent-memories">Persistent Memory</a>
<a href="#uploaded-file-metadata">Uploaded Files</a>
<a href="#vector-database-documents">Vector Documents</a>
<a href="#memory-correlation">Memory Correlation</a>
<a href="#uploaded-file-verification">File Verification</a>
<a href="#evidence-integrity">Evidence Integrity</a>
<a href="#case-information">Case Information</a>
<a href="#forensic-validation">Forensic Validation</a>
<a href="#limitations">Limitations</a>
</nav>
<div class="nav-label">REPORT MODE</div>
<div class="version">Offline / Local Evidence</div>
</div>
</aside>
<main id="overview">
<header>
<div>
<div class="eyebrow">Forensic workspace</div>
<h1>Investigation Overview</h1>
<p>Conversational AI evidence analysis</p>
</div>
<div class="version">TRACE vTRACE_VERSION</div>
</header>"""
    ]

    sections[0] = sections[0].replace("TRACE_VERSION", VERSION)

    summary = {
        "TRACE version": VERSION,
        **get_environment(),
        "Evidence directory": result["evidence_directory"],
        "Evidence unchanged": result["integrity"]["unchanged"],
        "Database integrity": result["database_inspection"]["integrity"],
        "Current conversations": len(result["current_conversations"]),
        "Recovered conversation candidates":
            result["recovery"]["unique_candidates"],
        "Historical commits examined":
            result["recovery"]["commits_examined"],
        "Stored memories": len(result["memories"]),
        "Uploaded files": len(result["uploaded_files"]),
        "Vector database available":
            result["vector_database_available"],
        "Vector documents": (
            len(result["vector_documents"])
            if result["vector_database_available"]
            else "NOT_EXAMINED"
        ),
        "Historical WAL available":
            result["recovery"]["wal_available"],
        "Skipped historical commits":
            len(result["recovery"]["skipped_commits"]),
        "Excluded symbolic links":
            len(result["integrity"]["excluded_symbolic_links"])
    }


    import base64

    logo = Path(__file__).resolve().parent.parent / "assets" / "trace-logo.jpg"

    if logo.is_file():
        logo_data = base64.b64encode(logo.read_bytes()).decode("ascii")
        sections[0] = sections[0].replace(
            "TRACE_LOGO_DATA",
            "data:image/jpeg;base64," + logo_data
        )
    else:
        sections[0] = sections[0].replace(
            '<img src="TRACE_LOGO_DATA" alt="TRACE logo">',
            '<h1>TRACE</h1>'
        )

    unchanged = result["integrity"]["unchanged"]
    status = "Unchanged" if unchanged else "Changed"
    status_class = "good" if unchanged else "warning"
    case_name = Path(result["evidence_directory"]).name

    sections.append(f"""
    <div class="hero">
      <div class="hero-panel">
        <div class="eyebrow">Evidence acquisition</div>
        <h2>Analysis Report</h2>
        <p>Case: {clean(case_name)}</p>
        <p>Historical WAL: {clean(result["recovery"]["wal_available"])}</p>
      </div>
      <a class="hero-panel integrity-panel integrity-link" href="#evidence-integrity">
        <div class="eyebrow">Evidence integrity</div>
        <h2 class="{status_class}">{status}</h2>
        <p>SHA-256 preservation comparison</p>
        <p class="integrity-action">Inspect verification &#8599;</p>
      </a>
    </div>
    """)


    metric_targets = {
        "Current conversations": "current-conversations",
        "Recovered candidates": "recovered-conversations",
        "Historical commits": "recovered-conversations",
        "Uploaded files": "uploaded-file-metadata",
        "Persistent memories": "persistent-memories",
        "Skipped commits": "recovered-conversations",
        "Vector documents": "vector-database-documents",
        "Excluded symbolic links": "evidence-integrity"
    }
    metrics = [
        ("Current conversations", len(result["current_conversations"])),
        ("Recovered candidates", result["recovery"]["unique_candidates"]),
        ("Historical commits", result["recovery"]["commits_examined"]),
        ("Uploaded files", len(result["uploaded_files"])),
        ("Persistent memories", len(result["memories"])),
        ("Skipped commits", len(result["recovery"]["skipped_commits"])),
        ("Vector documents", summary["Vector documents"]),
        ("Excluded symbolic links", summary["Excluded symbolic links"])
    ]

    sections.append('<div class="metrics">')
    for label, value in metrics:
        target = metric_targets[label]

        if value == "NOT_EXAMINED":
            target = "artefact-availability"

        if label == "Historical commits":
            target = "database-examination"

        display_value = "Not examined" if value == "NOT_EXAMINED" else value

        card = (
            f'<div class="metric"><span>{clean(label)}</span>'
            f'<strong style="overflow-wrap:anywhere;font-size:clamp(16px,2vw,32px)">'
            f'{clean(display_value)}</strong></div>'
        )

        if value == 0:
            sections.append(card)
        else:
            sections.append(
                f'<a class="metric-link" href="#{target}">'
                f'{card}</a>'
            )
    sections.append('</div>')

    sections.append("<section><h2>Analysis Summary</h2><table>")

    for key, value in summary.items():
        sections.append(
            f"<tr><th>{clean(key)}</th><td>{clean(value)}</td></tr>"
        )

    sections.append("</table></section>")


    def evidence_table(records, fields):
        if not records:
            return '<p class="empty-state">No records available in this report.</p>'

        parts = ['<div class="table-wrap"><table class="evidence-table"><thead><tr>']

        for field, label in fields:
            parts.append(f"<th>{clean(label)}</th>")

        parts.append("</tr></thead><tbody>")

        for record in records:
            parts.append('<tr class="searchable">')

            for field, label in fields:
                value = record.get(field)
                if value is None:
                    value = "Not available"
                parts.append(f"<td>{clean(value)}</td>")

            parts.append("</tr>")

        parts.append("</tbody></table></div>")
        return "".join(parts)


    def forensic_timeline():
        events = []

        categories = [
            ("Current conversation", result["current_conversations"]),
            ("Persistent memory", result["memories"]),
            ("Uploaded file", result["uploaded_files"])
        ]

        for category, records in categories:
            for record in records:
                name = (
                    record.get("title")
                    or record.get("filename")
                    or record.get("id")
                    or "Unknown"
                )

                for field in ("created_at", "updated_at"):
                    raw = record.get(field)

                    if isinstance(raw, bool):
                        continue

                    if not isinstance(raw, (int, float)):
                        continue

                    try:
                        timestamp = datetime.fromtimestamp(
                            raw, timezone.utc
                        )
                        if not 1970 <= timestamp.year <= 2100:
                            continue
                    except (ValueError, OverflowError, OSError):
                        continue

                    events.append((
                        timestamp,
                        category,
                        field,
                        name,
                        record.get("id", ""),
                        raw
                    ))

        events.sort(key=lambda item: item[0])

        parts = [
            '<section id="forensic-timeline">',
            '<h2>Timeline Analysis</h2>',
            '<p class="forensic-note">Recorded application timestamps '
            'interpreted as Unix seconds and displayed in UTC. '
            'These are metadata observations, not independently '
            'verified user actions. Historical frame numbers are '
            'not treated as wall-clock timestamps.</p>',
            f'<p><strong>{len(events)} timestamp observations</strong></p>',
            '<input class="search-box" type="search" '
            'placeholder="Search timeline..." aria-label="Search timeline">'
        ]

        for timestamp, category, field, name, identifier, raw in events:
            parts.append(
                '<div class="timeline-entry searchable">'
                f'<div class="timeline-time">{clean(timestamp.isoformat())}</div>'
                f'<div class="timeline-event">{clean(category)} / {clean(field)}</div>'
                f'<div>{clean(name)}</div>'
                f'<div class="record-meta">ID: {clean(identifier)} | Raw: {clean(raw)}</div>'
                '</div>'
            )

        if not events:
            parts.append('<p>No supported timestamps available.</p>')

        parts.append('</section>')
        return "".join(parts)

    def integrity_comparison(records):
        before = records["before"]
        after = records["after"]

        names = set(before) | set(after)
        matched = sum(
            before.get(n) is not None
            and before.get(n) == after.get(n)
            for n in names
        )
        incomplete = sum(
            before.get(n) is None or after.get(n) is None
            for n in names
        )
        mismatched = len(names) - matched - incomplete

        parts = [
            '<div class="integrity-stats">',
            f'<div class="metric"><span>Files compared</span><strong>{len(names)}</strong></div>',
            f'<div class="metric"><span>Matched</span><strong>{matched}</strong></div>',
            f'<div class="metric"><span>Mismatched</span><strong>{mismatched}</strong></div>',
            f'<div class="metric"><span>Incomplete</span><strong>{incomplete}</strong></div>',
            '</div>',
            '<div class="integrity-tools">',
            '<a href="#database-examination">Database integrity &#8599;</a>',
            '<a href="SHA256SUMS.txt">Report manifest &#8599;</a>',
            '</div>',
            '<h3>Evidence File Verification</h3>',
            '<div class="table-wrap"><table class="evidence-table">',
            '<thead><tr><th>Evidence file</th><th>Before SHA-256</th>',
            '<th>After SHA-256</th><th>Comparison</th></tr></thead><tbody>'
        ]

        for name in sorted(set(before) | set(after)):
            first = before.get(name)
            last = after.get(name)

            if first is None or last is None:
                status = "Missing comparison value"
                style = "status-review"
            elif first == last:
                status = "MATCH"
                style = "status-match"
            else:
                status = "MISMATCH"
                style = "status-review"

            parts.append(
                f'<tr><td>{clean(name)}</td>'
                f'<td class="hash-value">{clean(first)}</td>'
                f'<td class="hash-value">{clean(last)}</td>'
                f'<td class="{style}">{status}</td></tr>'
            )

        parts.append('</tbody></table></div>')
        return "".join(parts)

    def artefact_availability():
        recovery = result["recovery"]

        rows = [
            {
                "source": "Current conversation metadata",
                "status": "Reported",
                "observations": len(result["current_conversations"])
            },
            {
                "source": "Historical WAL",
                "status": "Available" if recovery["wal_available"]
                          else "Unavailable",
                "observations": recovery["commits_examined"]
            },
            {
                "source": "Persistent memory records",
                "status": "Reported",
                "observations": len(result["memories"])
            },
            {
                "source": "Uploaded file metadata",
                "status": "Reported",
                "observations": len(result["uploaded_files"])
            },
            {
                "source": "Vector database",
                "status": "Available" if result["vector_database_available"]
                          else "NOT_EXAMINED",
                "observations": len(result["vector_documents"])
                    if result["vector_database_available"]
                    else "Not examined"
            }
        ]

        return (
            '<section id="artefact-availability">'
            '<h2>Evidence Sources</h2>'
            '<p class="forensic-note">Availability and reported counts '
            'are derived from existing TRACE findings. Counts represent '
            'different artefact types and are not additive. Reported '
            'records do not establish completeness.</p>'
            + evidence_table(rows, [
                ("source", "Evidence source"),
                ("status", "Reported status"),
                ("observations", "Observations")
            ])
            + '</section>'
        )

    def evidence_view(title, records):
        search = (
            '<input class="search-box" type="search" '
            'placeholder="Search evidence records..." '
            'aria-label="Search evidence records">'
        )

        if title == "Evidence Integrity":
            return integrity_comparison(records)

        if title == "Current Conversations":
            return (
                '<p>Conversation metadata available in the current database. '
                'Message content is not included in this report section.</p>'
                + search + evidence_table(records, [
                    ("title", "Conversation"),
                    ("id", "Identifier"),
                    ("created_at", "Created (raw)"),
                    ("updated_at", "Updated (raw)")
                ])
            )

        if title == "Uploaded File Metadata":
            return search + evidence_table(records, [
                ("filename", "Filename"),
                ("id", "File identifier"),
                ("created_at", "Created (raw)"),
                ("updated_at", "Updated (raw)")
            ])

        if title == "Uploaded File Verification":
            return search + evidence_table(records, [
                ("filename", "Filename"),
                ("status", "Verification status"),
                ("expected_hash", "Expected hash"),
                ("actual_hash", "Actual hash")
            ])

        if title == "Persistent Memories":
            return search + evidence_table(records, [
                ("content", "Memory content"),
                ("id", "Memory identifier"),
                ("created_at", "Created (raw)")
            ])

        if title == "Memory Correlation":
            return evidence_table(records, [
                ("memory_id", "Memory identifier"),
                ("matching_records", "Matching records"),
                ("status", "Correlation status")
            ])

        if title == "Vector Database Documents":
            if not result["vector_database_available"]:
                return '<p class="empty-state">NOT_EXAMINED — evidence source unavailable.</p>'

        if title == "Recovered Conversations":
            parts = [search]

            for conversation in records["conversations"]:
                parts.append('<article class="record searchable">')
                parts.append(
                    '<div class="record-title">Historical conversation candidate</div>'
                    f'<div class="record-meta">ID: {clean(conversation["conversation_id"])}</div>'
                )

                for recovery in conversation["recoveries"]:
                    parts.append(
                        '<div class="record">'
                        f'<div class="record-title">Source: {clean(recovery.get("source"))}</div>'
                        f'<div class="record-meta">First observed frame: {clean(recovery.get("first_observed_frame"))}</div>'
                        f'<div class="record-meta">Last observed frame: {clean(recovery.get("last_observed_frame"))}</div>'
                    )


                    for key, label in [
                        ("source_verification", "Source Verification"),
                        ("branch_analysis", "Branch Analysis"),
                        ("history", "Historical Observations")
                    ]:
                        parts.append(
                            f'<details><summary>{clean(label)}</summary>'
                            f'<pre>{clean(json.dumps(recovery.get(key), indent=2, ensure_ascii=False))}</pre>'
                            '</details>'
                        )

                    for message in recovery["messages"]:
                        role = message.get("role", "unknown")
                        role_class = role if role in ("user", "assistant") else "other"

                        parts.append(
                            f'<div class="message {role_class}">'
                            f'<div class="message-role">{clean(role)}</div>'
                            f'<div class="message-content">{clean(message.get("content"))}</div>'
                            '<details><summary>Message metadata</summary>'
                            f'<pre>{clean(json.dumps(message, indent=2, ensure_ascii=False))}</pre>'
                            '</details></div>'
                        )

                    parts.append('</div>')

                parts.append('</article>')

            if not records["conversations"]:
                parts.append('<p class="empty-state">No recovered candidates.</p>')

            return "".join(parts)

        return ""

    sections.append(render_change_intelligence(result))
    sections.append(render_explorer(result))
    sections.append(render_version_inspector(result))
    sections.append(render_relationship_explorer(result))
    sections.append(render_case_information(result))
    sections.append(render_forensic_validation(result))
    sections.append(artefact_availability())
    sections.append(forensic_timeline())

    groups = [
        ("Database Examination", result["database_inspection"]),
        ("Current Conversations", result["current_conversations"]),
        ("Recovered Conversations", result["recovery"]),
        ("Uploaded File Metadata", result["uploaded_files"]),
        ("Vector Database Documents", result["vector_documents"]),
        ("Persistent Memories", result["memories"]),
        ("Memory Correlation", result["memory_correlation"]),
        ("Uploaded File Verification", result["file_verification"]),
        ("Evidence Integrity", result["integrity"])
    ]

    for title, records in groups:
        content = json.dumps(records, indent=2, ensure_ascii=False)
        sections.append(
            f'<section id="{clean(title.lower().replace(" ", "-"))}">'
            f'<h2>{clean(title)}</h2>'
            f'{evidence_view(title, records)}'
            f'<details><summary>View original extracted data / JSON</summary>'
            f'<pre>{clean(content)}</pre></details></section>' 
        )

    sections.append("""
<section id="limitations">
<h2>Interpretation and Limitations</h2>
<p>Recovered records are historical evidence candidates.
Their absence from the current database does not independently
establish deliberate deletion.</p>
<p>Unchanged evidence hashes demonstrate preservation during
analysis, not original authenticity.</p>
<p>Failure to recover records does not prove permanent erasure.</p>
<p>NOT_EXAMINED indicates that the required evidence source
was unavailable for examination.</p>
<p>Cache symbolic links are documented but not followed.
File hashes cover regular files within the evidence directory.</p>
<p>CSV values may contain protective apostrophe prefixes.
Consult the JSON report for original extracted values.</p>
</section>
<footer>TRACE / Tool for Reconstructing AI Chat Evidence / Research Prototype</footer></main>
<script>
document.querySelectorAll('.search-box').forEach(input => {
    input.addEventListener('input', () => {
        const query = input.value.toLowerCase();
        const section = input.closest('section');
        section.querySelectorAll('.searchable').forEach(record => {
            record.hidden = !record.textContent.toLowerCase().includes(query);
        });
    });
});

function updateNavigation() {
    const target = location.hash || '#overview';
    document.querySelectorAll('nav a').forEach(link => {
        link.classList.toggle('active', link.getAttribute('href') === target);
    });
}

window.addEventListener('hashchange', updateNavigation);
updateNavigation();

const explorer = document.getElementById('evidence-explorer');

if (explorer) {
    const search = document.getElementById('explorer-search');
    const fields = ['type', 'source', 'state'];
    const records = Array.from(
        explorer.querySelectorAll('.explorer-record')
    );

    function filterExplorer() {
        const query = search.value.trim().toLowerCase();
        let visible = 0;

        records.forEach(record => {
            const textMatch = record.textContent
                .toLowerCase().includes(query);

            const filterMatch = fields.every(field => {
                const selected = document.getElementById(
                    'explorer-' + field
                ).value;

                return !selected ||
                    record.dataset[field] === selected;
            });

            record.hidden = !(textMatch && filterMatch);

            if (!record.hidden) visible++;
        });

        document.getElementById('explorer-count').textContent =
            visible + ' of ' + records.length + ' indexed records';
    }

    search.addEventListener('input', filterExplorer);

    fields.forEach(field => {
        document.getElementById('explorer-' + field)
            .addEventListener('change', filterExplorer);
    });

    filterExplorer();
}

</script>
</body></html>
""")

    with destination.open("x", encoding="utf-8") as file:
        file.write("\n".join(sections))

    return destination
