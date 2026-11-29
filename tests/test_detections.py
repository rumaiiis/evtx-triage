"""Tests for built-in detection rules."""

from evtx_triage.detections import (
    detect_brute_force_then_success,
    detect_defender_disabled,
    detect_encoded_powershell,
    detect_log_clearing,
    detect_lsass_access,
    detect_new_admin_account,
    detect_new_service,
    detect_rdp_logons,
    run_all_detections,
)


def test_brute_force_detected(brute_force_events):
    findings = detect_brute_force_then_success(brute_force_events)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert "T1110.001" in findings[0].mitre_techniques


def test_brute_force_not_enough_failures(brute_force_events):
    findings = detect_brute_force_then_success(brute_force_events[:3])
    assert len(findings) == 0


def test_new_admin_account(admin_creation_events):
    findings = detect_new_admin_account(admin_creation_events)
    assert len(findings) == 1
    assert "T1136.001" in findings[0].mitre_techniques


def test_encoded_powershell(encoded_powershell_events):
    findings = detect_encoded_powershell(encoded_powershell_events)
    assert len(findings) >= 1
    assert findings[0].severity == "high"


def test_lsass_access(lsass_access_events):
    findings = detect_lsass_access(lsass_access_events)
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "T1003.001" in findings[0].mitre_techniques


def test_log_clearing(log_clearing_events):
    findings = detect_log_clearing(log_clearing_events)
    assert len(findings) == 1
    assert "T1070.001" in findings[0].mitre_techniques


def test_new_service(new_service_events):
    findings = detect_new_service(new_service_events)
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_defender_disabled(defender_disabled_events):
    findings = detect_defender_disabled(defender_disabled_events)
    assert len(findings) == 1
    assert "T1562.001" in findings[0].mitre_techniques


def test_rdp_logon(rdp_logon_events):
    findings = detect_rdp_logons(rdp_logon_events)
    assert len(findings) == 1
    assert "T1021.001" in findings[0].mitre_techniques


def test_run_all_finds_multiple(mixed_events):
    findings = run_all_detections(mixed_events)
    assert len(findings) >= 5
    severities = {f.severity for f in findings}
    assert "critical" in severities
    assert "high" in severities


def test_no_findings_on_empty():
    findings = run_all_detections([])
    assert findings == []
