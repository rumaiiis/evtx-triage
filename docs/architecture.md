# Architecture

## Pipeline

```
.evtx / .json files
    |
    v
Parser          Reads EVTX (via python-evtx) or pre-parsed JSON
    |
    v
Normalizer      Converts all timestamps to UTC, standardizes field names
    |
    v
Detector        Runs 8 built-in rules + optional Sigma matching
    |
    v
Correlator      Links related events (process trees, lateral movement chains)
    |
    v
Reporter        Generates timeline CSV, findings JSON, HTML report
```

## Built-in detections

1. Brute force (4625 volume spike)
2. LSASS access (Sysmon 10 targeting lsass.exe)
3. Encoded PowerShell (-enc/-encodedcommand)
4. Service install from temp paths
5. RDP logins from unusual sources
6. Scheduled task creation
7. Registry run key modification
8. Event log clearing (1102)

## Process tree reconstruction

Uses Sysmon Event ID 1 (process creation) with ProcessGuid and ParentProcessGuid to build parent-child chains. Outputs SVG visualization.

## Lateral movement detection

Heuristics for: remote service installs, RDP pivots between hosts, PsExec patterns, WMI remote execution.
