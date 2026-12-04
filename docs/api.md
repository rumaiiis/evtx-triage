# API Reference

## Core modules

### `parser.py`

Reads `.evtx` files via python-evtx or pre-parsed `.json`. Yields normalized event dictionaries.

### `detector.py`

Runs detection rules against parsed events. Each rule returns findings with severity, ATT&CK technique ID, and evidence.

### `process_tree.py`

Reconstructs parent-child process chains from Sysmon Event ID 1. Outputs tree data structure and SVG visualization.

### `lateral_movement.py`

Heuristic detectors for lateral movement patterns:
- RDP pivot detection (4624 Type 10 across hosts)
- Remote service install (7045 from network logon)
- PsExec pattern (pipe creation + service install)
- WMI remote execution

### `ioc_extractor.py`

Pulls IOCs from event fields:
- IPv4/IPv6 addresses
- Domain names
- File hashes (MD5, SHA1, SHA256)
- Suspicious file paths

### `reporter.py`

Generates HTML report with inline SVG charts, ATT&CK mapping table, timeline visualization, and finding cards.
