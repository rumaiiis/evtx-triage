"""Tests for the event normalizer."""

from datetime import datetime, timezone

from evtx_triage.normalizer import normalize_json_event, normalize_xml_event, _parse_timestamp


def test_parse_timestamp_iso_utc():
    result = _parse_timestamp("2026-11-28T14:30:00.000Z")
    assert result.year == 2026
    assert result.month == 11
    assert result.hour == 14
    assert result.tzinfo == timezone.utc


def test_parse_timestamp_no_millis():
    result = _parse_timestamp("2026-11-28T14:30:00Z")
    assert result.minute == 30


def test_parse_timestamp_empty():
    result = _parse_timestamp("")
    assert result == datetime.min.replace(tzinfo=timezone.utc)


def test_normalize_json_event_basic():
    evt_dict = {
        "timestamp": "2026-11-28T14:30:00Z",
        "hostname": "WS-PC-001",
        "username": "testuser",
        "event_id": 4625,
        "channel": "Security",
        "provider": "Microsoft-Windows-Security-Auditing",
        "source_ip": "198.51.100.10",
        "logon_type": 3,
    }
    evt = normalize_json_event(evt_dict)
    assert evt.hostname == "WS-PC-001"
    assert evt.event_id == 4625
    assert evt.logon_type == 3
    assert evt.source_ip == "198.51.100.10"


def test_normalize_json_event_missing_fields():
    evt = normalize_json_event({"event_id": 1102})
    assert evt.event_id == 1102
    assert evt.hostname == ""
    assert evt.username == ""


def test_normalize_xml_event_valid():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"/>
        <EventID>4625</EventID>
        <TimeCreated SystemTime="2026-11-28T14:30:00.000Z"/>
        <Computer>WS-PC-001</Computer>
        <Channel>Security</Channel>
      </System>
      <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="IpAddress">198.51.100.10</Data>
        <Data Name="LogonType">3</Data>
      </EventData>
    </Event>"""
    evt = normalize_xml_event(xml)
    assert evt is not None
    assert evt.event_id == 4625
    assert evt.username == "testuser"
    assert evt.source_ip == "198.51.100.10"
    assert evt.logon_type == 3


def test_normalize_xml_event_invalid_xml():
    result = normalize_xml_event("not xml at all")
    assert result is None


def test_normalize_json_event_sysmon_description():
    evt = normalize_json_event({
        "event_id": 1,
        "provider": "Microsoft-Windows-Sysmon",
    })
    assert evt.description == "Process created (Sysmon)"
