"""Normalise raw parsed events into NormalizedEvent objects."""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from evtx_triage.models import NormalizedEvent

logger = logging.getLogger(__name__)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _parse_timestamp(ts_str: str) -> datetime:
    """Parse a Windows event timestamp string to UTC datetime."""
    if not ts_str:
        return datetime.min.replace(tzinfo=timezone.utc)
    ts_str = ts_str.strip()
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    logger.debug("Could not parse timestamp: %s", ts_str)
    return datetime.min.replace(tzinfo=timezone.utc)


def _get_event_data(root: ET.Element) -> dict[str, str]:
    """Extract EventData name-value pairs from XML."""
    data: dict[str, str] = {}
    for elem in root.findall(".//e:EventData/e:Data", NS):
        name = elem.get("Name", "")
        value = elem.text or ""
        if name:
            data[name] = value
    return data


def _get_system_data(root: ET.Element) -> dict[str, str]:
    """Extract System element values from XML."""
    sys_data: dict[str, str] = {}

    time_created = root.find(".//e:System/e:TimeCreated", NS)
    if time_created is not None:
        sys_data["timestamp"] = time_created.get("SystemTime", "")

    provider = root.find(".//e:System/e:Provider", NS)
    if provider is not None:
        sys_data["provider"] = provider.get("Name", "")

    event_id_elem = root.find(".//e:System/e:EventID", NS)
    if event_id_elem is not None:
        sys_data["event_id"] = event_id_elem.text or "0"

    computer = root.find(".//e:System/e:Computer", NS)
    if computer is not None:
        sys_data["computer"] = computer.text or ""

    channel = root.find(".//e:System/e:Channel", NS)
    if channel is not None:
        sys_data["channel"] = channel.text or ""

    return sys_data


EVENT_DESCRIPTIONS: dict[int, str] = {
    1102: "Audit log cleared",
    4104: "PowerShell script block",
    4624: "Successful logon",
    4625: "Failed logon",
    4648: "Logon with explicit credentials",
    4672: "Special privileges assigned",
    4688: "Process created",
    4720: "User account created",
    4732: "Member added to security-enabled local group",
    5001: "Windows Defender real-time protection disabled",
    1116: "Windows Defender detected malware",
    7045: "New service installed",
    7040: "Service start type changed",
}

SYSMON_DESCRIPTIONS: dict[int, str] = {
    1: "Process created (Sysmon)",
    3: "Network connection (Sysmon)",
    10: "Process accessed (Sysmon)",
}


def normalize_xml_event(xml_str: str) -> NormalizedEvent | None:
    """Parse a single XML event record into a NormalizedEvent."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as exc:
        logger.debug("XML parse error: %s", exc)
        return None

    sys_data = _get_system_data(root)
    evt_data = _get_event_data(root)

    event_id = int(sys_data.get("event_id", "0"))
    channel = sys_data.get("channel", "")
    provider = sys_data.get("provider", "")

    username = (
        evt_data.get("TargetUserName")
        or evt_data.get("SubjectUserName")
        or evt_data.get("User")
        or ""
    )

    process_name = (
        evt_data.get("NewProcessName")
        or evt_data.get("Image")
        or evt_data.get("ServiceFileName")
        or ""
    )

    command_line = (
        evt_data.get("CommandLine")
        or evt_data.get("ProcessCommandLine")
        or evt_data.get("ScriptBlockText", "")[:500]
        or ""
    )

    parent_process = (
        evt_data.get("ParentImage")
        or evt_data.get("ParentProcessName")
        or ""
    )

    source_ip = (
        evt_data.get("IpAddress")
        or evt_data.get("SourceAddress")
        or evt_data.get("SourceIp")
        or ""
    )
    if source_ip == "-":
        source_ip = ""

    logon_type_str = evt_data.get("LogonType")
    logon_type: int | None = None
    if logon_type_str and logon_type_str.isdigit():
        logon_type = int(logon_type_str)

    desc_map = SYSMON_DESCRIPTIONS if "sysmon" in provider.lower() else EVENT_DESCRIPTIONS
    description = desc_map.get(event_id, f"Event {event_id}")

    return NormalizedEvent(
        timestamp=_parse_timestamp(sys_data.get("timestamp", "")),
        hostname=sys_data.get("computer", ""),
        username=username,
        event_id=event_id,
        channel=channel,
        provider=provider,
        process_name=process_name,
        command_line=command_line,
        parent_process=parent_process,
        source_ip=source_ip,
        logon_type=logon_type,
        description=description,
        raw_xml=xml_str,
    )


def normalize_json_event(evt: dict[str, Any]) -> NormalizedEvent:
    """Normalise a JSON event dict into a NormalizedEvent."""
    ts_raw = evt.get("timestamp", evt.get("TimeCreated", ""))
    if isinstance(ts_raw, datetime):
        timestamp = ts_raw if ts_raw.tzinfo else ts_raw.replace(tzinfo=timezone.utc)
    else:
        timestamp = _parse_timestamp(str(ts_raw))

    event_id = int(evt.get("event_id", evt.get("EventID", 0)))

    logon_type_raw = evt.get("logon_type", evt.get("LogonType"))
    logon_type: int | None = None
    if logon_type_raw is not None:
        try:
            logon_type = int(logon_type_raw)
        except (ValueError, TypeError):
            pass

    desc_map = EVENT_DESCRIPTIONS
    provider = evt.get("provider", evt.get("Provider", ""))
    if "sysmon" in provider.lower():
        desc_map = SYSMON_DESCRIPTIONS

    return NormalizedEvent(
        timestamp=timestamp,
        hostname=evt.get("hostname", evt.get("Computer", "")),
        username=evt.get("username", evt.get("TargetUserName", evt.get("SubjectUserName", ""))),
        event_id=event_id,
        channel=evt.get("channel", evt.get("Channel", "")),
        provider=provider,
        process_name=evt.get("process_name", evt.get("Image", evt.get("NewProcessName", ""))),
        command_line=evt.get("command_line", evt.get("CommandLine", "")),
        parent_process=evt.get("parent_process", evt.get("ParentImage", "")),
        source_ip=evt.get("source_ip", evt.get("IpAddress", "")),
        logon_type=logon_type,
        description=evt.get("description", desc_map.get(event_id, f"Event {event_id}")),
        raw_xml=evt.get("raw_xml", ""),
    )


def normalize_all(
    xml_records: list[str], json_events: list[dict]
) -> list[NormalizedEvent]:
    """Normalise all parsed records into a single event list."""
    events: list[NormalizedEvent] = []

    for xml_str in xml_records:
        evt = normalize_xml_event(xml_str)
        if evt is not None:
            events.append(evt)

    for jdict in json_events:
        events.append(normalize_json_event(jdict))

    logger.info("Normalised %d events", len(events))
    return events
