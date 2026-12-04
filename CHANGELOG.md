# Changelog

## 0.3.0

- Added Sigma rule matching with support for field modifiers (contains, startswith, endswith, wildcard, regex)
- Included five bundled Sigma rules (encoded PowerShell, LSASS dump, PsExec, net.exe recon, certutil download)
- Added --severity flag to filter findings by minimum severity level
- Added CSV super-timeline output with per-event finding overlay
- Support for custom Sigma rule directories via -s flag

## 0.2.0

- Added HTML incident report with executive summary and ATT&CK technique mapping
- Added --demo flag to generate a sample report with synthetic data
- Added --format flag to select output formats (csv, html, or both)
- Expanded built-in detections to eight rules (brute force, admin group changes, new service, log clearing, encoded PowerShell, LSASS access, RDP logon, Defender disabled)

## 0.1.0

- Initial release
- EVTX and JSON event file parsing with recursive directory walk
- Event normalisation to UTC with field extraction
- Built-in detection rules for brute force and privilege escalation patterns
- Basic timeline builder and console output
