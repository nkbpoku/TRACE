# TRACE
### Tool for Reconstructing AI Chat Evidence

![Version](https://img.shields.io/badge/version-0.4.0--dev-blue)
![Python](https://img.shields.io/badge/language-Python-3776AB)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-Research%20Prototype-orange)
![Integrity](https://img.shields.io/badge/integrity-SHA--256-green)
![Validation](https://img.shields.io/badge/validation-Partial-yellow)

TRACE is a Python-based digital forensic research prototype developed to examine AI conversation evidence, reconstruct available conversation activity and investigate evidence persistence following deletion.

The project was developed as part of research into the digital forensic analysis of Open WebUI and AI conversation data.

## Key Features

- Local evidence examination, including SQLite databases and WAL files.
- Examination of current and historical conversation records.
- Recovery of available conversation artefacts.
- Cloud conversation export analysis.
- Comparison of cloud exports before and after deletion.
- Examination of conversation history, uploaded files and persistent-memory artefacts.
- Timeline and artefact relationship analysis.
- Anomaly indicators to support forensic examination.
- SHA-256 evidence integrity verification.
- Generation of visual HTML forensic reports.

## Interactive Workspace

TRACE also includes a standalone interactive workspace demonstration.

To open it, navigate to the `demo` folder and open `index.html` in a web browser.

The workspace uses synthetic demonstration data. It is separate from the Python analysis engine and does not automatically load a live investigation.

## Requirements

- Python 3 with SQLite support.
- A compatible operating system.

TRACE currently uses Python's standard library and does not require additional third-party Python packages.

Development and testing environment:

- Ubuntu 26.04.1 LTS
- Python 3.14.4
- SQLite 3.46.1

Other operating systems and Python versions have not all been independently validated.

## Getting Started

Download or clone this repository.

Open a terminal in the project directory.

Check your Python installation:

    python3 --version

Check TRACE:

    python3 trace.py --version
    python3 trace.py --help

No separate package installation is currently required.

## Usage

TRACE provides three analysis modes.

### 1. Local Evidence Analysis

Examine an acquired local evidence directory:

    python3 trace.py --evidence /path/to/evidence

Generate reports:

    python3 trace.py --evidence /path/to/evidence --output /path/to/reports

### 2. Cloud Export Analysis

Examine a cloud conversation export ZIP archive:

    python3 trace.py --cloud-export /path/to/export.zip

Generate reports:

    python3 trace.py --cloud-export /path/to/export.zip --output /path/to/reports

### 3. Cloud Export Comparison

Compare two cloud conversation export ZIP archives:

    python3 trace.py --cloud-compare /path/to/before.zip /path/to/after.zip

Generate reports:

    python3 trace.py --cloud-compare /path/to/before.zip /path/to/after.zip --output /path/to/reports

The output directory must not already exist. Choose a separate location outside the source evidence directory.

## HTML Reports

When report output is requested, TRACE generates forensic reports in HTML format. These present examination results in a structured, browser-readable format.

The reports support the review of evidence summaries, conversation activity, timelines, artefact findings and integrity information, depending on the analysis performed.

## Evidence Handling

TRACE incorporates SHA-256 hashing and integrity checks to help assess whether supplied evidence remains unchanged during examination.

For responsible forensic practice:

- Work from appropriately acquired evidence copies.
- Preserve original evidence.
- Record acquisition and examination details.
- Keep generated reports separate from source evidence.
- Independently verify important findings.
- Examine only evidence you are authorised to access.

Private conversations, personal account exports and sensitive forensic evidence should not be shared through public repository issues.

## Research Validation

Earlier versions of TRACE passed 122 documented regression checks across Windows and Ubuntu. Performance optimisation achieved an approximately 11.9-fold speedup within the tested workload.

The current version, v0.4.0-dev, remains partially validated and requires further independent testing.

## Limitations

TRACE is a research prototype and is not a validated commercial forensic product or a replacement for established forensic procedures.

Recovery depends on the available evidence and acquisition conditions. Missing records do not establish permanent deletion, and findings from exported data do not necessarily represent the live state of a service.

Anomaly indicators do not independently prove malicious activity, and artefact relationships do not automatically establish causation.

Further testing and independent validation are required.

## Repository Structure

    TRACE/
    ├── assets/          Supporting project assets
    ├── demo/            Interactive HTML demonstration
    ├── modules/         Python forensic analysis modules
    ├── screenshots/     Interface screenshots
    ├── .gitignore       Git exclusion configuration
    ├── LICENSE          MIT licence
    ├── README.md        Project documentation
    ├── SHA256SUMS.txt   File integrity manifest
    └── trace.py         Main application entry point

## Licence

TRACE is distributed under the MIT Licence.

Copyright (c) 2026 nkbpoku

See the LICENSE file for the full licence terms.
