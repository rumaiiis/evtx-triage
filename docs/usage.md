# Usage

```bash
evtx-triage <log-directory> [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `-o, --output` | Output directory |
| `--demo` | Use bundled sample logs |
| `--sigma-dir <path>` | Additional Sigma rules to match |
| `--process-tree` | Reconstruct process trees from Sysmon |
| `--lateral-movement` | Run lateral movement detection heuristics |
| `--ioc-extract` | Extract IOCs from all events |
| `--format <fmt>` | Output format: html, json, csv |
| `--verbose` | Debug logging |

## Examples

```bash
# Full triage with all extras
evtx-triage ./logs -o ./report --process-tree --lateral-movement --ioc-extract

# Quick timeline only
evtx-triage ./logs -o ./report --format csv

# With custom Sigma rules
evtx-triage ./logs -o ./report --sigma-dir ./my-rules/
```
