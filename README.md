# evtx-triage

[![CI](https://github.com/rumaiiis/evtx-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/rumaiiis/evtx-triage/actions/workflows/ci.yml)

![Python](https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square) ![License](https://img.shields.io/badge/license-MIT-green?style=flat-square) [![Docs](https://img.shields.io/badge/docs-mkdocs-blue?style=flat-square)](https://rumaiiis.github.io/evtx-triage)
[![CodeQL](https://github.com/rumaiiis/evtx-triage/actions/workflows/codeql.yml/badge.svg)](https://github.com/rumaiiis/evtx-triage/actions/workflows/codeql.yml)

```bash
evtx-triage ./collected-logs -o ./report
```

Point it at a directory of Windows event logs (`.evtx` or pre-parsed `.json`), get back a UTC super-timeline, a ranked findings list, and an HTML incident report with ATT&CK mapping. No SIEM required.

![evtx-triage report](docs/screenshots/report.png)

## Why

You just got handed a bag of .evtx files from an endpoint. You need answers fast: was there a brute force? Did someone dump LSASS? Any encoded PowerShell? Loading everything into a SIEM takes time you don't have during triage.

evtx-triage runs 8 built-in detection rules plus optional Sigma matching, normalises everything to UTC, and gives you a report you can hand to management while you keep digging.

## Install

```bash
git clone https://github.com/rumaiiis/evtx-triage.git
cd evtx-triage
pip install -e ".[dev]"
```

## Usage

```bash
# basic triage
evtx-triage ./collected-logs -o ./output

# bring your own Sigma rules
evtx-triage ./collected-logs -s ./my-sigma-rules -o ./output

# just the built-ins, skip Sigma
evtx-triage ./collected-logs --no-sigma -o ./output

# test with included synthetic data
evtx-triage ./samples/synthetic -o ./output
```

## Sample output

```text
$ evtx-triage ./samples/synthetic -o ./output
[+] Loading logs from ./samples/synthetic/
    Security.evtx       12,847 events
    Sysmon.evtx          8,431 events
    PowerShell.evtx       2,156 events
    ──────────────────────────────
    Total                23,434 events

[+] Running 8 built-in detection rules...
    [!] CRITICAL  Credential Dumping (LSASS)         3 hits   T1003.001
    [!] HIGH      Encoded PowerShell Execution        7 hits   T1059.001
    [!] HIGH      Remote Service Installation         2 hits   T1021.002
    [!] MEDIUM    Scheduled Task Created              4 hits   T1053.005
    [!] MEDIUM    Registry Run Key Modified           3 hits   T1547.001
    [-] LOW       Event Log Cleared                   1 hit    T1070.001
    [-] INFO      New Service Installed               8 hits   T1543.003
    [-] INFO      User Account Created                2 hits   T1136.001

[+] Timeline: 2024-12-01T08:14:22Z to 2024-12-01T16:52:08Z (8h 37m)
[+] Findings: 30 detections across 7 ATT&CK techniques

[*] HTML report -> output/report.html
[*] CSV export  -> output/findings.csv
[*] Timeline    -> output/timeline.csv
```

HTML report includes severity charts, ATT&CK technique mapping, event timeline, and process tree reconstruction.

Options:

```
-o, --output DIR        Where reports go (default: ./output)
-s, --sigma-rules DIR   Custom Sigma rules directory
--no-sigma              Skip Sigma matching
--no-builtin            Skip built-in rules
--format csv,html       Output formats (default: both)
--severity LEVEL        Minimum severity to include
-v, --verbose           Detailed output
```

## Built-in detections

| Rule | Events | ATT&CK | Severity |
|------|--------|--------|----------|
| Brute force then success | 4625, 4624 | T1110.001, T1078 | High |
| Account added to admin group | 4720, 4732 | T1136.001, T1098 | High |
| New service installed | 7045 | T1543.003 | Medium |
| Security log cleared | 1102 | T1070.001 | High |
| Encoded PowerShell | 4104, 4688 | T1059.001, T1027 | High |
| LSASS memory access | Sysmon 10 | T1003.001 | Critical |
| RDP logon | 4624 type 10 | T1021.001 | Medium |
| Defender disabled | 5001 | T1562.001 | High |

Five Sigma rules also ship in `sigma-rules/` (encoded PowerShell, LSASS dump, PsExec, net.exe recon, certutil download). Drop your own `.yml` files in that directory or use `-s` to point elsewhere.

## Output

**HTML report** -- executive summary, findings ranked by severity, attack timeline, ATT&CK coverage. Self-contained, no external resources needed.

**CSV super-timeline** -- one row per event with timestamp, hostname, user, event ID, channel, process, command line, parent process, source IP, and finding overlay.

## How it works

```
.evtx / .json --> Parser --> Normalizer --> Detection Engine --> Timeline Builder --> Reports
                                              |                      |
                                         Built-in rules         CSV + HTML
                                         Sigma matcher
```

The Sigma matcher supports basic field matching with contains, startswith, endswith, wildcard, and regex modifiers. Selection groups with AND/OR/NOT conditions work. Aggregation and near conditions are not implemented.

## Limitations

- EVTX parsing depends on `python-evtx`. Corrupted records get skipped with a warning.
- Brute-force threshold (5 failed logons) is hardcoded. Different environments may need tuning.
- Single-host analysis only. No cross-host correlation yet.
- Cannot generate synthetic .evtx files. Use the included JSON samples or grab [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).

## Tests

```bash
pytest -v
```

## See also

- [ir-playbook-runner](https://github.com/rumaiiis/ir-playbook-runner) -- YAML-based IR playbook execution
- [detection-as-code](https://github.com/rumaiiis/detection-as-code) -- CI/CD for Sigma rules
- [network-pcap-analyzer](https://github.com/rumaiiis/network-pcap-analyzer) -- PCAP analysis with beacon detection

## Author

**Rumais PP** -- Detection Engineer -- [rumaiiis.github.io](https://rumaiiis.github.io) -- [LinkedIn](https://www.linkedin.com/in/rumais-pp)

## License

MIT
