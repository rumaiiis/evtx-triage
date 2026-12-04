# Getting Started

## Installation

```bash
git clone https://github.com/rumaiiis/evtx-triage.git
cd evtx-triage
pip install -e ".[dev]"
```

## First triage

```bash
# demo mode with bundled sample logs
evtx-triage --demo -o ./report

# real EVTX files
evtx-triage ./collected-logs -o ./report
```

## Output

- `report/timeline.csv` -- UTC super-timeline
- `report/findings.json` -- ranked findings with ATT&CK mapping
- `report/report.html` -- HTML incident report
- `report/process_tree.svg` -- process tree visualization (if Sysmon data present)
