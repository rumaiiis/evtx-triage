"""Tests for the Sigma rule matcher."""

from pathlib import Path

from evtx_triage.sigma_matcher import SigmaRule, load_sigma_rules, match_events, _match_field
from evtx_triage.models import NormalizedEvent
from tests.conftest import _make_event, BASE_TIME


SIGMA_DIR = Path(__file__).resolve().parent.parent / "sigma-rules"


def test_load_sigma_rules():
    rules = load_sigma_rules(SIGMA_DIR)
    assert len(rules) >= 5
    titles = [r.title for r in rules]
    assert any("Certutil" in t for t in titles)
    assert any("Encoded" in t or "PowerShell" in t for t in titles)


def test_sigma_rule_parses_tags():
    data = {
        "title": "Test Rule",
        "detection": {"selection": {"CommandLine|contains": "test"}, "condition": "selection"},
        "tags": ["attack.execution", "attack.t1059.001"],
        "level": "high",
    }
    rule = SigmaRule(data)
    assert "Execution" in rule.mitre_tactics
    assert "T1059.001" in rule.mitre_techniques


def test_match_encoded_powershell(encoded_powershell_events):
    rules = load_sigma_rules(SIGMA_DIR)
    findings = match_events(encoded_powershell_events, rules)
    rule_names = [f.rule_name for f in findings]
    assert any("Encoded" in name or "PowerShell" in name for name in rule_names)


def test_match_certutil_download(certutil_event):
    rules = load_sigma_rules(SIGMA_DIR)
    findings = match_events([certutil_event], rules)
    rule_names = [f.rule_name for f in findings]
    assert any("Certutil" in name for name in rule_names)


def test_match_net_enum(net_enum_event):
    rules = load_sigma_rules(SIGMA_DIR)
    findings = match_events([net_enum_event], rules)
    rule_names = [f.rule_name for f in findings]
    assert any("Net" in name for name in rule_names)


def test_match_lsass_access(lsass_access_events):
    rules = load_sigma_rules(SIGMA_DIR)
    findings = match_events(lsass_access_events, rules)
    rule_names = [f.rule_name for f in findings]
    assert any("LSASS" in name for name in rule_names)


def test_no_matches_on_benign():
    benign = _make_event(
        timestamp=BASE_TIME,
        event_id=4688,
        process_name="C:\\Windows\\System32\\notepad.exe",
        command_line="notepad.exe readme.txt",
        parent_process="C:\\Windows\\explorer.exe",
    )
    rules = load_sigma_rules(SIGMA_DIR)
    findings = match_events([benign], rules)
    assert len(findings) == 0


def test_match_field_contains():
    evt = _make_event(command_line="certutil.exe -urlcache -split -f http://test")
    assert _match_field(evt, "CommandLine|contains", "-urlcache") is True
    assert _match_field(evt, "CommandLine|contains", "mimikatz") is False


def test_match_field_endswith():
    evt = _make_event(process_name="C:\\Windows\\System32\\certutil.exe")
    assert _match_field(evt, "Image|endswith", "\\certutil.exe") is True
    assert _match_field(evt, "Image|endswith", "\\notepad.exe") is False
