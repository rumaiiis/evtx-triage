# Sigma Rules

This directory contains curated Sigma detection rules for use with evtx-triage.

## Attribution

These rules are based on the [SigmaHQ](https://github.com/SigmaHQ/sigma) community rule repository.

The original rules are released under the **Detection Rule License (DRL) v1.1** by the SigmaHQ project. See the SigmaHQ repository for full licence text: https://github.com/SigmaHQ/sigma/blob/master/LICENSE.Detection.Rules.md

Individual rule authors are credited in the `author` field of each YAML file.

## Rules Included

| Rule | Category | Source |
|------|----------|--------|
| Suspicious Encoded PowerShell Command Line | process_creation | Adapted from SigmaHQ |
| LSASS Memory Dump via Process Access | sysmon | Adapted from SigmaHQ |
| PsExec Service Installation | system | Adapted from SigmaHQ |
| Net.exe User and Group Enumeration | process_creation | Adapted from SigmaHQ |
| Certutil Download to Disk | process_creation | Adapted from SigmaHQ |

## Usage

Point evtx-triage at this directory:

```bash
evtx-triage ./evidence -s ./sigma-rules
```

Or place additional Sigma YAML files here and they will be picked up automatically.
