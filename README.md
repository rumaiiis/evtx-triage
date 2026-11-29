# evtx-triage

[![CI](https://github.com/rumaiiis/evtx-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/evtx-triage/actions/workflows/ci.yml)

DFIR command-line tool for fast incident response triage of Windows event logs.

> **Status:** Working against JSON event data and synthetic samples. EVTX parsing requires the `python-evtx` library and real `.evtx` files.

![evtx-triage report](docs/screenshots/report.png)

*HTML incident report generated from the synthetic sample logs.*

## Overview

evtx-triage reads a directory of Windows event log files (`.evtx` or pre-parsed `.json`), normalises them into a unified UTC timeline, runs built-in detection rules and optional Sigma rule matching, and outputs a ranked findings list with an HTML incident report and CSV super-timeline.

Built for incident responders, SOC analysts, and detection engineers who need quick triage of collected Windows logs without spinning up a full SIEM.

## Features

- Parse `.evtx` files (Security, System, Sysmon, PowerShell Operational, Defender) and `.json` event files
- Normalise events to a common schema with UTC timestamps
- 8 built-in detection rules covering common attack patterns
- Lightweight Sigma rule matcher supporting field modifiers (contains, startswith, endswith, wildcard, regex)
- Sorted super-timeline with finding overlay
- HTML incident report with dark theme, severity ranking, and ATT&CK mapping
- CSV timeline export for further analysis in spreadsheets or other tools
- Configurable minimum severity threshold
- Runs fully offline with no external API dependencies

## Architecture

```mermaid
flowchart LR
    A[".evtx / .json files"] --> B["Parser"]
    B --> C["Normalizer"]
    C --> D["Built-in Detections"]
    C --> E["Sigma Matcher"]
    D --> F["Timeline Builder"]
    E --> F
    F --> G["Reporter"]
    G --> H["CSV Super-Timeline"]
    G --> I["HTML Incident Report"]
```

## Installation

```bash
git clone https://github.com/rumaiiis/evtx-triage.git
cd evtx-triage
pip install -e ".[dev]"
```

Or install dependencies directly:

```bash
pip install -r requirements.txt
```

## Usage

### Basic triage

```bash
evtx-triage ./collected-logs -o ./output
```

### With custom Sigma rules

```bash
evtx-triage ./collected-logs -s ./my-sigma-rules -o ./output
```

### JSON event data (for testing or pre-parsed logs)

```bash
evtx-triage ./samples/synthetic -o ./output
```

### Options

```
evtx-triage <input-dir> [options]

  -o, --output DIR        Output directory (default: ./output)
  -s, --sigma-rules DIR   Path to Sigma rules directory
  --no-sigma              Skip Sigma rule matching
  --no-builtin            Skip built-in detection rules
  --format csv,html       Output formats (default: csv,html)
  --severity LEVEL        Minimum severity to report (default: low)
  -v, --verbose           Verbose output
```

### Running as a module

```bash
python -m evtx_triage ./collected-logs -o ./output
```

## Sample Output

### HTML Report

The HTML report includes:

- **Executive summary** with event counts, files processed, and findings by severity
- **Findings table** sorted by severity with rule name, description, ATT&CK techniques, and evidence snippets
- **Attack timeline** showing findings in chronological order with colour-coded severity
- **ATT&CK coverage** summary listing all observed tactics and techniques

The report uses a dark theme with inline CSS and requires no external resources to view.

### CSV Timeline

The super-timeline CSV contains one row per event with these columns:

| Column | Description |
|--------|-------------|
| timestamp | UTC ISO 8601 timestamp |
| hostname | Source host |
| username | Associated user account |
| event_id | Windows event ID |
| channel | Log channel (Security, System, Sysmon, etc.) |
| process_name | Executable path |
| command_line | Full command line |
| parent_process | Parent process path |
| source_ip | Source IP address if available |
| finding | Detection rule name if this event triggered a finding |
| severity | Finding severity if applicable |

A screenshot of the generated report is shown at the top of this README (`docs/screenshots/report.png`).

## Built-in Detections

| Detection | Event IDs | ATT&CK | Severity |
|-----------|-----------|--------|----------|
| Brute Force then Success | 4625, 4624 | T1110.001, T1078 | High |
| New Account Added to Admin Group | 4720, 4732 | T1136.001, T1098 | High |
| New Service Installed | 7045 | T1543.003 | Medium |
| Security Log Cleared | 1102 | T1070.001 | High |
| Encoded PowerShell Command | 4104, 4688 | T1059.001, T1027 | High |
| LSASS Memory Access | Sysmon 10 | T1003.001 | Critical |
| RDP Logon Detected | 4624 (Type 10) | T1021.001 | Medium |
| Windows Defender Disabled | 5001 | T1562.001 | High |

## Sigma Rules Included

Five curated rules adapted from [SigmaHQ](https://github.com/SigmaHQ/sigma) (Detection Rule License):

| Rule | Techniques | Level |
|------|-----------|-------|
| Suspicious Encoded PowerShell Command Line | T1059.001, T1027 | High |
| LSASS Memory Access for Credential Dumping | T1003.001 | Critical |
| PsExec Service Installation | T1569.002, T1021.002 | High |
| Net.exe User and Group Enumeration | T1087.001, T1087.002 | Medium |
| Certutil Used to Download File | T1105, T1140 | High |

Add your own Sigma rules to the `sigma-rules/` directory or point to a custom directory with `-s`.

## MITRE ATT&CK Coverage

| Tactic | Techniques |
|--------|-----------|
| Initial Access | T1078 (Valid Accounts) |
| Execution | T1059.001 (PowerShell), T1569.002 (Service Execution) |
| Persistence | T1136.001 (Local Account), T1098 (Account Manipulation), T1543.003 (Windows Service) |
| Privilege Escalation | T1098, T1543.003 |
| Defense Evasion | T1027 (Obfuscated Files), T1070.001 (Clear Logs), T1140 (Deobfuscate), T1562.001 (Disable Tools) |
| Credential Access | T1003.001 (LSASS Memory), T1110.001 (Password Guessing) |
| Discovery | T1087.001 (Local Account Discovery), T1087.002 (Domain Account Discovery) |
| Lateral Movement | T1021.001 (RDP), T1021.002 (SMB/Windows Admin Shares) |
| Command and Control | T1105 (Ingress Tool Transfer) |

## Running Tests

```bash
pytest -v
```

Or with coverage:

```bash
pytest --cov=evtx_triage --cov-report=term-missing
```

## Limitations

- **EVTX parsing** depends on the `python-evtx` library, which may not handle every edge case in corrupted or non-standard log files. The tool logs warnings and skips unreadable records.
- **Sigma matcher** supports a subset of the Sigma specification: basic field matching with common modifiers (contains, startswith, endswith, wildcard, regex), selection groups with AND/OR conditions, and NOT filters. Advanced features like aggregation, near, and pipe-based conditions are not implemented.
- **Detection thresholds** (e.g., 5 failed logons for brute force) are fixed. Different environments may need different thresholds.
- **No EVTX generation.** The tool cannot create synthetic `.evtx` files for testing. Use the included JSON sample data or publicly available EVTX samples such as [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
- **Single-host analysis.** The tool processes logs from one collection directory. It does not correlate across multiple independent evidence sets.

## Roadmap

- [x] EVTX and JSON parsing
- [x] Event normalisation to UTC timeline
- [x] Built-in detection rules (8 rules)
- [x] Lightweight Sigma rule matching
- [x] HTML incident report with ATT&CK mapping
- [x] CSV super-timeline export
- [x] Synthetic sample data
- [ ] Additional detection rules (Kerberoasting, DCSync, Pass-the-Hash)
- [ ] Configurable thresholds via YAML config file
- [ ] STIX 2.1 IOC export
- [ ] Correlation rules across log sources (e.g., RDP brute force then lateral movement)
- [ ] Support for additional log formats (XML exports, CSV, Elasticsearch JSON)
- [ ] Interactive terminal dashboard

## See Also

- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- YAML-based IR playbook execution with API integrations
- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD pipeline for Sigma rule validation and SIEM conversion
- [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) -- PCAP analysis with beaconing detection and DNS tunneling

## Author

**Rumais PP** · Cyber Threat Detection Engineer · [rumaiiis.github.io](https://rumaiiis.github.io) · [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT License. See [LICENSE](LICENSE) for details.
