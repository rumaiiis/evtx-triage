"""Detect persistence mechanisms in Windows event logs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from evtx_triage.models import Finding, NormalizedEvent


@dataclass
class PersistenceItem:
    mechanism: str = ""
    description: str = ""
    technique_id: str = ""
    severity: str = "high"
    events: list[NormalizedEvent] = field(default_factory=list)
    hostname: str = ""
    username: str = ""


PERSISTENCE_PATTERNS: list[dict[str, Any]] = [
    {
        "name": "scheduled_task_creation",
        "event_ids": [4698],
        "keywords": ["schtasks", "Register-ScheduledTask"],
        "technique_id": "T1053.005",
        "severity": "high",
        "description": "Scheduled task created for persistence",
    },
    {
        "name": "service_installation",
        "event_ids": [4697, 7045],
        "keywords": ["sc create", "New-Service"],
        "technique_id": "T1543.003",
        "severity": "high",
        "description": "New service installed for persistence",
    },
    {
        "name": "registry_run_key",
        "event_ids": [13],
        "keywords": [
            r"CurrentVersion\Run",
            r"CurrentVersion\RunOnce",
            r"CurrentVersion\Explorer\Shell Folders",
        ],
        "technique_id": "T1547.001",
        "severity": "high",
        "description": "Registry run key modified for auto-start persistence",
    },
    {
        "name": "wmi_event_subscription",
        "event_ids": [5861],
        "keywords": ["EventConsumer", "CommandLineEventConsumer", "__EventFilter"],
        "technique_id": "T1546.003",
        "severity": "critical",
        "description": "WMI event subscription created for fileless persistence",
    },
    {
        "name": "startup_folder",
        "event_ids": [11],
        "keywords": [r"Startup", r"Start Menu\Programs\Startup"],
        "technique_id": "T1547.001",
        "severity": "medium",
        "description": "File placed in startup folder",
    },
    {
        "name": "dll_hijacking",
        "event_ids": [7],
        "keywords": ["unsigned", "not_signed"],
        "technique_id": "T1574.001",
        "severity": "high",
        "description": "Unsigned DLL loaded from suspicious path",
    },
    {
        "name": "bits_job",
        "event_ids": [3, 59],
        "keywords": ["bitsadmin", "Start-BitsTransfer"],
        "technique_id": "T1197",
        "severity": "medium",
        "description": "BITS job created for persistence or download",
    },
    {
        "name": "account_creation",
        "event_ids": [4720],
        "keywords": [],
        "technique_id": "T1136.001",
        "severity": "high",
        "description": "Local account created (potential backdoor account)",
    },
]


def detect_persistence(events: list[NormalizedEvent]) -> list[PersistenceItem]:
    """Scan normalized events for persistence mechanism indicators."""
    items: list[PersistenceItem] = []

    for pattern in PERSISTENCE_PATTERNS:
        matching_events = []
        for event in events:
            if event.event_id in pattern["event_ids"]:
                matching_events.append(event)
                continue
            cmd = event.command_line.lower()
            desc = event.description.lower()
            for kw in pattern["keywords"]:
                if kw.lower() in cmd or kw.lower() in desc:
                    matching_events.append(event)
                    break

        if matching_events:
            items.append(PersistenceItem(
                mechanism=pattern["name"],
                description=pattern["description"],
                technique_id=pattern["technique_id"],
                severity=pattern["severity"],
                events=matching_events,
                hostname=matching_events[0].hostname,
                username=matching_events[0].username,
            ))

    return items


def persistence_to_findings(items: list[PersistenceItem]) -> list[Finding]:
    """Convert persistence items to standard Finding objects."""
    findings = []
    for item in items:
        findings.append(Finding(
            rule_name=f"persistence_{item.mechanism}",
            severity=item.severity,
            description=f"{item.description} ({len(item.events)} events, "
                        f"host: {item.hostname}, user: {item.username})",
            events=item.events,
            mitre_tactics=["persistence"],
            mitre_techniques=[item.technique_id],
            timestamp=item.events[0].timestamp if item.events else Finding().timestamp,
        ))
    return findings


def format_persistence_report(items: list[PersistenceItem]) -> str:
    """Format persistence findings as terminal text."""
    if not items:
        return "No persistence mechanisms detected."

    lines = [
        "Persistence Mechanism Detection",
        "=" * 60,
        f"Mechanisms found: {len(items)}",
        "",
        f"{'Mechanism':<28s} {'Technique':<14s} {'Severity':<10s} {'Events':>6s} {'Host'}",
        "-" * 70,
    ]
    for item in sorted(items, key=lambda i: ["critical", "high", "medium", "low"].index(i.severity)):
        lines.append(
            f"{item.mechanism:<28s} {item.technique_id:<14s} "
            f"{item.severity:<10s} {len(item.events):>6d} {item.hostname}"
        )

    unique_techniques = sorted({i.technique_id for i in items})
    lines.extend([
        "",
        f"Unique MITRE techniques: {', '.join(unique_techniques)}",
    ])
    return "\n".join(lines)
