# evtx-triage

Point it at a directory of Windows event logs, get back a UTC timeline, ranked findings, and an HTML incident report with ATT&CK mapping. No SIEM required.

## Features

- **8 built-in detection rules** plus optional Sigma matching
- **UTC super-timeline** across all log sources
- **Process tree reconstruction** from Sysmon events
- **Lateral movement detection** (RDP, PsExec, remote services, WMI)
- **IOC extraction** (IPs, domains, hashes, suspicious file paths)
- **HTML report** with ATT&CK mapping and severity charts

## Quick links

- [Getting Started](getting-started.md) -- install and triage your first logs
- [Usage](usage.md) -- CLI flags and output formats
- [Architecture](architecture.md) -- parsing pipeline
- [API Reference](api.md) -- detection modules
