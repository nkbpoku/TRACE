"""TRACE cloud forensic report generation."""

import csv
import json

from datetime import datetime, timezone
from html import escape
from pathlib import Path

from modules.version import VERSION, get_environment
from modules.case_management import render_case_information
from modules.cloud_dashboard import render_cloud_dashboard
from modules.cloud_indicators import render_cloud_indicators
from modules.cloud_activity import render_cloud_activity
from modules.cloud_inventory import render_cloud_inventory
from modules.cloud_timeline import render_cloud_timeline
from modules.cloud_correlation import render_cloud_correlation
from modules.cloud_attachments import render_cloud_attachments
from modules.cloud_export_centre import render_cloud_export_centre
from modules.cloud_privacy import render_cloud_privacy
from modules.conversation_viewer import render_conversation_viewer


def safe_cell(value):
    if value is None:
        return ""

    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)

    value = str(value)

    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value

    return value


def report_metadata():
    return {
        "tool": "TRACE",
        "version": VERSION,
        "environment": get_environment(),
        "generated_at": datetime.now(timezone.utc).isoformat()
    }


def generate_cloud_json(result, destination):
    destination = Path(destination)

    report = {
        **report_metadata(),
        "findings": result
    }

    with destination.open("x", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            ensure_ascii=False,
            indent=2
        )

    return destination


def iter_message_rows(result):
    if result["analysis_type"] == "CLOUD_EXPORT":
        for chat in result["history"]["conversations"]:
            for message in chat["messages"]:
                yield {
                    "conversation_id": chat["conversation_id"],
                    "source": "EXPORT",
                    "status": "OBSERVED",
                    **message
                }

    else:
        comparison = result["comparison"]
        records = comparison["conversation_comparison"]["records"]

        for record in records:
            messages = record["message_comparison"]["records"]

            for message in messages:
                for side in ("before", "after"):
                    data = message[side]

                    if data is not None:
                        yield {
                            "conversation_id": record["identifier"],
                            "source": side.upper(),
                            "status": message["status"],
                            **data
                        }


def generate_cloud_csv(result, destination):
    destination = Path(destination)

    fields = [
        "conversation_id",
        "source",
        "status",
        "node_id",
        "message_id",
        "role",
        "content_type",
        "content",
        "parent_id",
        "children",
        "created_at",
        "updated_at",
        "selected"
    ]

    with destination.open(
        "x",
        encoding="utf-8",
        newline=""
    ) as file:

        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for record in iter_message_rows(result):
            writer.writerow({
                field: safe_cell(record.get(field))
                for field in fields
            })

    return destination


def html_section(title, data):
    content = escape(
        json.dumps(data, ensure_ascii=False, indent=2)
    )

    rows = []

    if isinstance(data, dict):
        for key, value in data.items():
            label = escape(
                str(key).replace("_", " ").capitalize()
            )

            if isinstance(value, dict):
                display = f"{len(value)} fields"
            elif isinstance(value, list):
                display = f"{len(value)} records"
            elif value is None:
                display = "Not available"
            elif isinstance(value, bool):
                display = "Yes" if value else "No"
            else:
                display = str(value)

            rows.append(
                f"<tr><th>{label}</th>"
                f"<td>{escape(display)}</td></tr>"
            )

    elif isinstance(data, list):
        for value in data:
            if isinstance(value, str):
                rows.append(
                    f"<tr><td>{escape(value)}</td></tr>"
                )

    summary = (
        "<table>" + "".join(rows) + "</table>"
        if rows else "<p>No summary fields available.</p>"
    )

    return (
        f'<section id="{escape(title.lower().replace(" ", "-"))}">'
        f"<h2>{escape(title)}</h2>"
        f"{summary}"
        "<details><summary>Supporting technical data</summary>"
        f"<pre>{content}</pre></details></section>"
    )


def generate_cloud_html(result, destination):
    destination = Path(destination)

    sections = [
        html_section("Report Metadata", report_metadata()),
        html_section("Evidence Integrity", result["integrity"])
    ]

    sections.insert(0, render_cloud_dashboard(result))
    sections.insert(1, render_cloud_indicators(result))
    sections.insert(2, render_cloud_activity(result))
    sections.append(render_cloud_inventory(result))
    sections.append(render_cloud_timeline(result))
    sections.append(render_cloud_correlation(result))
    sections.append(render_cloud_attachments(result))
    sections.append(render_cloud_export_centre(result))
    sections.append(render_cloud_privacy(result))
    sections.insert(3, render_conversation_viewer(
        result.get("preview_conversations", [])
    ))
    sections.append(render_case_information(result))

    if result["analysis_type"] == "CLOUD_EXPORT":
        sections.extend([
            html_section(
                "Archive Examination",
                result["archive"]
            ),
            html_section(
                "Conversation Reconstruction",
                result["history"]
            )
        ])

    else:
        sections.extend([
            html_section(
                "Before Export",
                result["before"]
            ),
            html_section(
                "After Export",
                result["after"]
            ),
            html_section(
                "Evidence Comparison",
                result["comparison"]
            ),
            html_section(
                "ZIP Timestamp Analysis",
                result["timestamp_analysis"]
            )
        ])

    sections.append(
        html_section("Forensic Limitations", result["limitations"])
    )


    if result["analysis_type"] == "CLOUD_COMPARISON":
        mode_navigation = """
        <a href="#comparison-summary">Comparison Summary</a>
        <a href="#before-export">Before Export</a>
        <a href="#after-export">After Export</a>
        <a href="#evidence-comparison">Evidence Comparison</a>
        <a href="#zip-timestamp-analysis">Timestamp Analysis</a>
        """
    else:
        mode_navigation = """
        <a href="#archive-examination">Archive Examination</a>
        <a href="#conversation-reconstruction">Conversation History</a>
        """

    import base64

    logo = Path(__file__).resolve().parents[1] / "assets/trace-logo.jpg"

    brand = "TRACE"

    if logo.is_file():
        encoded = base64.b64encode(logo.read_bytes()).decode("ascii")
        brand = (
            '<img alt="TRACE" style="width:100%;height:auto" '
            'src="data:image/jpeg;base64,' + encoded + '">'
        )

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>TRACE Cloud Forensic Report</title>
<style>
:root {{
  --ink: #252629;
  --muted: #777b83;
  --line: #e4e5e9;
  --paper: #ffffff;
  --canvas: #f4f5f7;
}}
* {{ box-sizing: border-box; }}
html {{ scroll-behavior: smooth; }}
body {{
  margin: 0;
  background: var(--canvas);
  color: var(--ink);
  font: 14px/1.6 system-ui, sans-serif;
}}
aside {{
  position: fixed;
  inset: 0 auto 0 0;
  width: 245px;
  background: white;
  border-right: 1px solid var(--line);
  padding: 26px 18px;
  overflow-y: auto;
}}
.brand img {{
  width: 100%;
  max-width: 190px;
  display: block;
  margin: 0 auto 12px;
}}
.brand p {{
  text-align: center;
  font-size: 11px;
  letter-spacing: 1px;
  color: var(--muted);
}}
.version {{
  text-align: center;
  background: #f0f1f3;
  padding: 8px;
  border-radius: 6px;
  font-size: 11px;
}}
.nav-label {{
  font-size: 10px;
  letter-spacing: 2px;
  color: var(--muted);
  margin: 28px 10px 10px;
}}
nav a {{
  display: block;
  text-decoration: none;
  color: #575b63;
  padding: 11px 12px;
  margin: 3px 0;
  border-radius: 6px;
  transition: background .18s, color .18s;
}}
nav a:hover, nav a:focus {{
  background: #303236;
  color: white;
}}
nav a:first-child {{
  background: #303236;
  color: white;
}}
main {{
  margin-left: 245px;
  padding: 32px;
  max-width: 1700px;
}}
header {{
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-bottom: 1px solid var(--line);
  padding-bottom: 22px;
  margin-bottom: 24px;
}}
h1 {{
  font-size: 30px;
  letter-spacing: -1px;
  margin: 0;
}}
header p {{ color: var(--muted); margin: 4px 0; }}
.eyebrow {{
  font-size: 10px;
  letter-spacing: 2px;
  text-transform: uppercase;
  color: var(--muted);
}}
.hero {{
  display: grid;
  grid-template-columns: 1.6fr 1fr;
  gap: 18px;
  margin-bottom: 18px;
}}
.hero-panel, .metric, section {{
  background: white;
  border: 1px solid var(--line);
  border-radius: 10px;
  box-shadow: 0 3px 12px #00000004;
}}
.hero-panel {{ padding: 24px; }}
.hero-panel h2 {{ font-size: 25px; margin: 8px 0; }}
.integrity-panel {{
  background: #303236;
  color: white;
}}
.integrity-panel .eyebrow {{ color: #b9bdc4; }}
.integrity-panel h2 {{ color: white; }}
.good {{ color: #a8dfb7; }}
.warning {{ color: #ffcf92; }}
.metrics {{
  display: grid;
  grid-template-columns: repeat(4, minmax(0,1fr));
  gap: 15px;
  margin-bottom: 18px;
}}
.metric {{
  padding: 20px;
  border-left: 3px solid #a9abb2;
  transition: transform .18s, box-shadow .18s;
}}
.metric:hover {{
  transform: translateY(-2px);
  box-shadow: 0 6px 16px #0000000c;
}}
.metric strong {{
  display: block;
  font-size: 32px;
  letter-spacing: -1px;
  font-variant-numeric: tabular-nums;
}}
.metric span {{ color: var(--muted); font-size: 12px; }}
section {{
  padding: 24px;
  margin: 18px 0;
  scroll-margin-top: 20px;
}}
h2 {{ font-size: 19px; margin: 0 0 16px; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{
  padding: 11px 14px;
  text-align: left;
  border-bottom: 1px solid var(--line);
  overflow-wrap: anywhere;
}}
th {{
  width: 36%;
  background: #f8f8fa;
  font-weight: 550;
}}
pre {{
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f7f8fa;
  padding: 18px;
  border: 1px solid var(--line);
  border-radius: 6px;
  font: 12px/1.65 monospace;
  max-height: 600px;
  overflow-y: auto;
}}
summary {{
  cursor: pointer;
  font-weight: 600;
  padding: 8px 0;
}}
details[open] summary {{ margin-bottom: 12px; }}
footer {{
  color: var(--muted);
  font-size: 11px;
  padding: 20px 0;
  border-top: 1px solid var(--line);
}}
@media(max-width: 1000px) {{
  aside {{ width: 205px; }}
  main {{ margin-left: 205px; padding: 20px; }}
  .metrics {{ grid-template-columns: repeat(2,1fr); }}
}}
@media(max-width: 700px) {{
  aside {{ position: static; width: auto; }}
  main {{ margin-left: 0; }}
  .hero {{ grid-template-columns: 1fr; }}
}}
@media(prefers-reduced-motion: reduce) {{
  html {{ scroll-behavior: auto; }}
  * {{ transition: none !important; }}
}}
@media print {{
  aside {{ display: none; }}
  main {{ margin: 0; padding: 0; }}
  body {{ background: white; }}
  pre {{ max-height: none; overflow: visible; }}
  .metric, .hero-panel {{ break-inside: avoid; }}
}}

.metric-link {{
    text-decoration: none;
    color: inherit;
    display: block;
}}
.metric-link:hover .metric {{
    border-left-color: #303236;
    background: #fafafa;
}}
.metric-link .metric {{ height: 100%; }}
.metric-link:focus-visible {{
    outline: 2px solid #303236;
    border-radius: 10px;
}}
.record {{
    border: 1px solid var(--line);
    border-radius: 8px;
    padding: 18px;
    margin: 14px 0;
    background: #fff;
}}
.record-title {{
    font-size: 15px;
    font-weight: 650;
    margin-bottom: 10px;
    overflow-wrap: anywhere;
}}
.record-meta {{
    font: 11px/1.7 monospace;
    color: #747780;
    overflow-wrap: anywhere;
}}
.message {{
    padding: 16px 20px;
    margin: 12px 0;
    background: #f5f6f7;
    border-left: 3px solid #777;
    border-radius: 6px;
}}
.message.user {{ border-left-color: #a18455; }}
.message.assistant {{ border-left-color: #58836b; }}
.message-role {{
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 1.4px;
    text-transform: uppercase;
    margin-bottom: 8px;
}}
.message-content {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    line-height: 1.75;
}}
.search-box {{
    width: 100%;
    padding: 12px 15px;
    border: 1px solid #d8dadd;
    border-radius: 6px;
    font: inherit;
    margin-bottom: 15px;
}}
section:target {{
    border-color: #92959b;
}}
nav a.active {{
    background: #303236;
    color: white;
}}
nav a:not(.active) {{
    background: transparent;
    color: #575b63;
}}
nav a:hover {{
    background: #303236;
    color: white;
}}
.empty-state {{
    background: #f5f6f7;
    color: #666;
    padding: 18px;
    border-radius: 6px;
}}
.table-wrap {{ overflow-x: auto; }}
.evidence-table th {{
    width: auto;
    font-size: 12px;
}}
.evidence-table td {{
    font-size: 12px;
    vertical-align: top;
}}
[hidden] {{ display: none !important; }}

.forensic-note {{
    color: #777b83;
    font-size: 12px;
    margin: 8px 0 18px;
}}
.hash-value {{
    font: 11px/1.6 monospace;
    overflow-wrap: anywhere;
}}
.status-match {{
    color: #32734d;
    font-weight: 650;
}}
.status-review {{
    color: #9a5e20;
    font-weight: 650;
}}
.timeline-entry {{
    border-left: 2px solid #b9bdc4;
    padding: 10px 18px;
    margin-left: 8px;
}}
.timeline-time {{
    font: 12px monospace;
    color: #747780;
}}
.timeline-event {{
    font-weight: 600;
    margin: 5px 0;
}}
.integrity-panel h2.good {{ color: #a8dfb7; }}
.integrity-panel h2.warning {{ color: #ffcf92; }}

.explorer-filters {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 18px;
}}
.explorer-filters label {{
    flex: 1;
    min-width: 150px;
    font-size: 12px;
    color: #575b63;
}}
.explorer-filters select {{
    display: block;
    width: 100%;
    padding: 10px;
    margin-top: 5px;
    border: 1px solid #d8dadd;
    border-radius: 6px;
    background: white;
    color: #252629;
    font: inherit;
}}
#explorer-count {{
    color: #777b83;
    font-size: 12px;
}}
.explorer-record {{
    margin: 8px 0;
}}
.explorer-record summary {{
    overflow-wrap: anywhere;
}}
.explorer-record:hover {{
    border-color: #a9abb2;
}}

.version-state {{
    margin: 20px 0;
}}
.version-parent,
.version-alternative {{
    padding: 18px;
    border: 1px solid #e4e5e9;
    border-radius: 8px;
    background: #fff;
    min-width: 0;
}}
.version-parent {{
    margin: 18px 0;
    border-left: 4px solid #575b63;
}}
.version-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 16px;
    margin: 16px 0;
}}
.version-content {{
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 13px;
    line-height: 1.7;
    padding: 12px;
    background: #f4f5f7;
    border-radius: 6px;
}}
.version-difference {{
    background: #eee4cf;
}}
@media (max-width: 900px) {{
    .version-grid {{
        grid-template-columns: 1fr;
    }}
}}

/* Fixed sidebar branding */
aside .brand {{
    position: sticky;
    top: 0;
    z-index: 20;
    background: #ffffff;
    cursor: pointer;
    padding-bottom: 16px;
}}

/* Evidence Anomalies */
.intelligence-grid {{
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    margin: 18px 0;
}}
.intelligence-card {{
    display: block;
    background: #ffffff;
    border: 1px solid #e4e5e9;
    border-radius: 8px;
    padding: 18px;
    text-decoration: none;
    color: #252629;
    transition: border-color .15s, background .15s;
}}
.intelligence-card:hover {{
    background: #f8f9fa;
    border-color: #93979e;
}}
.intelligence-label {{
    font-size: 12px;
    color: #777b83;
}}
.intelligence-value {{
    font-size: 26px;
    font-weight: 600;
    margin: 10px 0;
    overflow-wrap: anywhere;
}}
.intelligence-status {{
    display: flex;
    justify-content: space-between;
    font-size: 10px;
    letter-spacing: .6px;
    color: #777b83;
}}
@media (max-width: 1000px) {{
    .intelligence-grid {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}
@media (max-width: 600px) {{
    .intelligence-grid {{
        grid-template-columns: 1fr;
    }}
}}

aside {{
    display: flex;
    flex-direction: column;
    overflow: hidden;
}}
.sidebar-header {{
    flex: 0 0 auto;
    background: #ffffff;
    padding-bottom: 12px;
}}
aside .brand {{
    position: static;
    padding-bottom: 0;
}}
.sidebar-scroll {{
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    scrollbar-width: thin;
}}


.integrity-link {{
    display: block;
    text-decoration: none;
    color: white;
}}
.integrity-link:hover {{
    outline: 2px solid #92979e;
}}
.integrity-action {{
    font-size: 12px;
    margin-top: 16px;
}}
.integrity-stats {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 12px;
    margin: 18px 0;
}}
.integrity-tools {{
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin: 20px 0;
}}
.integrity-tools a {{
    border: 1px solid #e4e5e9;
    border-radius: 6px;
    padding: 12px 16px;
    color: #303236;
    text-decoration: none;
}}
.integrity-tools a:hover {{
    background: #f4f5f7;
}}
@media (max-width: 900px) {{
    .integrity-stats {{
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }}
}}

.relationship-row {{
    display: grid;
    grid-template-columns: minmax(0, 1fr) 130px minmax(0, 1fr);
    align-items: center;
    gap: 12px;
    margin: 12px 0;
}}
.relationship-node {{
    display: block;
    border: 1px solid #dfe2e7;
    border-radius: 8px;
    background: #f8f9fa;
    padding: 18px;
    color: #303236;
    text-decoration: none;
    overflow-wrap: anywhere;
    font-size: 13px;
}}
.relationship-node small {{
    display: block;
    margin-top: 8px;
    color: #777b83;
    font-size: 11px;
}}
a.relationship-node:hover {{
    border-color: #777b83;
    background: #f0f1f3;
}}
.relationship-edge {{
    text-align: center;
    font-size: 11px;
    color: #777b83;
}}
@media (max-width: 800px) {{
    .relationship-row {{
        grid-template-columns: 1fr;
    }}
}}
</style>
</head>
<body>
<aside>
    <a href="#overview" class="brand">{brand}</a>
    <p class="subtitle">Cloud Evidence Analysis</p>
    <nav>
        <a href="#overview">Case Overview</a>
        <a href="#case-information">Case Information</a>
        <a href="#cloud-summary">Examination Summary</a>
        <a href="#cloud-anomalies">Evidence Anomalies</a>
        <a href="#cloud-activity">Account Activity</a>
        <a href="#cloud-inventory">Archive Inventory</a>
        <a href="#cloud-timeline">Timestamp Analysis</a>
        <a href="#cloud-correlation">Artefact Correlation</a>
        <a href="#cloud-attachments">Documents and Media</a>
        <a href="#cloud-export-centre">Export Centre</a>
        <a href="#cloud-privacy">Privacy and Evidence Handling</a>
        <a href="#conversation-browser">Conversation Browser</a>
        <a href="#report-metadata">Report Metadata</a>
        <a href="#evidence-integrity">Evidence Integrity</a>
        {mode_navigation}
        <a href="#forensic-limitations">Limitations</a>
    </nav>
</aside>
<main>
<header id="overview">
<h1>TRACE Cloud Forensic Report</h1>
<p>Version {escape(VERSION)} | Research Prototype</p>
<p>{escape(result["analysis_type"])}</p>
</header>
{''.join(sections)}
<footer>
<p>Findings are limited to the examined evidence.</p>
</footer>
</main>
</body>
</html>
"""

    with destination.open("x", encoding="utf-8") as file:
        file.write(document)

    return destination