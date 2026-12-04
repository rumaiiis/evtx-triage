# Contributing to EVTX Triage

Contributions welcome. New detection patterns, parser improvements, report enhancements, and bug fixes all appreciated.

## Setup

```bash
git clone https://github.com/rumaiiis/evtx-triage.git
cd evtx-triage
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest
pytest --cov=evtx_triage
```

Tests use synthetic EVTX data. No real event logs required.

## Code Style

- Format with **black** (line length 100)
- Lint with **ruff**
- Type hints encouraged

```bash
black --line-length 100 src/ tests/
ruff check src/ tests/
```

## What to Contribute

- **Detection patterns** -- add new built-in detections in `src/evtx_triage/detections/`
- **Parser improvements** -- better field normalization, new event ID support
- **Report templates** -- HTML report enhancements or new output formats
- **Sigma integration** -- improved Sigma rule matching
- **Bug fixes** -- edge cases in EVTX parsing or timeline generation

## Adding a Detection

1. Add your detection logic in `src/evtx_triage/detections/`
2. Map to relevant Windows Event IDs
3. Include MITRE ATT&CK technique references where applicable
4. Write tests with synthetic event data
5. Update the README detection table

## Submitting a PR

1. Fork the repo and create a feature branch
2. Write tests for new functionality
3. Run `pytest` and confirm all tests pass
4. Keep commits focused -- one logical change per commit
5. Open a PR describing what changed and why

## Data Rules

- All test data must be synthetic -- no real event logs or hostnames
- Use fictional computer names, usernames, and domains
- Never commit data from real incident investigations

## Questions

Open an issue for bugs, feature requests, or questions.
