"""Tests for timeline building and CSV export."""

from datetime import timedelta

from evtx_triage.models import Finding
from evtx_triage.timeline import build_timeline, export_csv
from tests.conftest import _make_event, BASE_TIME


def test_build_timeline_sorts_by_timestamp():
    events = [
        _make_event(timestamp=BASE_TIME + timedelta(minutes=5)),
        _make_event(timestamp=BASE_TIME),
        _make_event(timestamp=BASE_TIME + timedelta(minutes=2)),
    ]
    timeline = build_timeline(events)
    assert timeline[0].timestamp <= timeline[1].timestamp <= timeline[2].timestamp


def test_build_timeline_empty():
    assert build_timeline([]) == []


def test_export_csv_has_header_and_rows(brute_force_events):
    timeline = build_timeline(brute_force_events)
    csv_str = export_csv(timeline, [])
    lines = csv_str.strip().split("\n")
    assert lines[0].startswith("timestamp")
    assert len(lines) == len(brute_force_events) + 1


def test_export_csv_includes_finding_overlay(lsass_access_events):
    finding = Finding(
        rule_name="LSASS Access",
        severity="critical",
        description="test",
        events=lsass_access_events,
        timestamp=BASE_TIME,
    )
    timeline = build_timeline(lsass_access_events)
    csv_str = export_csv(timeline, [finding])
    assert "LSASS Access" in csv_str
    assert "critical" in csv_str


def test_export_csv_no_findings(brute_force_events):
    timeline = build_timeline(brute_force_events)
    csv_str = export_csv(timeline, [])
    lines = csv_str.strip().split("\n")
    for line in lines[1:]:
        fields = [f.strip() for f in line.split(",")]
        assert fields[-2] == ""
        assert fields[-1] == ""
