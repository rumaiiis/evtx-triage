"""Tests for the report generator."""

import tempfile
from datetime import datetime, timezone
from pathlib import Path

from evtx_triage.models import Finding, TriageReport
from evtx_triage.reporter import generate_html_report, write_reports
from tests.conftest import _make_event, BASE_TIME


def _make_report(events=None, findings=None) -> TriageReport:
    events = events or []
    findings = findings or []
    return TriageReport(
        source_path="/test/input",
        start_time=BASE_TIME,
        end_time=BASE_TIME,
        total_events=len(events),
        files_processed=1,
        timeline=events,
        findings=findings,
    )


def test_generate_html_report_basic():
    report = _make_report()
    html = generate_html_report(report)
    assert "<!DOCTYPE html>" in html
    assert "evtx-triage Incident Report" in html
    assert "Total Events" in html


def test_generate_html_report_with_findings():
    finding = Finding(
        rule_name="Test Finding",
        severity="high",
        description="Something bad",
        events=[_make_event(timestamp=BASE_TIME, username="testuser")],
        mitre_tactics=["Credential Access"],
        mitre_techniques=["T1003.001"],
        timestamp=BASE_TIME,
    )
    report = _make_report(findings=[finding])
    html = generate_html_report(report)
    assert "Test Finding" in html
    assert "T1003.001" in html
    assert "Credential Access" in html


def test_severity_counts():
    findings = [
        Finding(rule_name="A", severity="high", description="", timestamp=BASE_TIME),
        Finding(rule_name="B", severity="high", description="", timestamp=BASE_TIME),
        Finding(rule_name="C", severity="critical", description="", timestamp=BASE_TIME),
    ]
    report = _make_report(findings=findings)
    counts = report.severity_counts()
    assert counts["high"] == 2
    assert counts["critical"] == 1


def test_findings_sorted_by_severity():
    findings = [
        Finding(rule_name="Low", severity="low", description="", timestamp=BASE_TIME),
        Finding(rule_name="Critical", severity="critical", description="", timestamp=BASE_TIME),
        Finding(rule_name="Medium", severity="medium", description="", timestamp=BASE_TIME),
    ]
    report = _make_report(findings=findings)
    sorted_f = report.findings_by_severity
    assert sorted_f[0].severity == "critical"
    assert sorted_f[-1].severity == "low"


def test_write_reports_creates_files():
    events = [_make_event(timestamp=BASE_TIME)]
    report = _make_report(events=events)
    with tempfile.TemporaryDirectory() as tmpdir:
        written = write_reports(report, tmpdir)
        paths = [p.name for p in written]
        assert "timeline.csv" in paths
        assert "incident_report.html" in paths
        for p in written:
            assert p.exists()
            assert p.stat().st_size > 0


def test_write_reports_csv_only():
    report = _make_report()
    with tempfile.TemporaryDirectory() as tmpdir:
        written = write_reports(report, tmpdir, formats={"csv"})
        assert len(written) == 1
        assert written[0].name == "timeline.csv"
