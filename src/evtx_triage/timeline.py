"""Build and export the super-timeline from normalised events and findings."""

from __future__ import annotations

import csv
import io
from typing import TextIO

from evtx_triage.models import Finding, NormalizedEvent

TIMELINE_COLUMNS = [
    "timestamp",
    "hostname",
    "username",
    "event_id",
    "channel",
    "process_name",
    "command_line",
    "parent_process",
    "source_ip",
    "finding",
    "severity",
]


def build_timeline(events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    """Sort events by timestamp to form a super-timeline."""
    return sorted(events, key=lambda e: e.timestamp)


def _finding_lookup(findings: list[Finding]) -> dict[int, tuple[str, str]]:
    """Map event id() to finding name and severity for overlay."""
    lookup: dict[int, tuple[str, str]] = {}
    for finding in findings:
        for evt in finding.events:
            lookup[id(evt)] = (finding.rule_name, finding.severity)
    return lookup


def export_csv(
    timeline: list[NormalizedEvent],
    findings: list[Finding],
    output: TextIO | None = None,
) -> str:
    """Export the timeline to CSV. Returns CSV string if no output handle given."""
    buf = output or io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(TIMELINE_COLUMNS)

    lookup = _finding_lookup(findings)

    for evt in timeline:
        finding_name, severity = lookup.get(id(evt), ("", ""))
        writer.writerow([
            evt.timestamp.isoformat(),
            evt.hostname,
            evt.username,
            evt.event_id,
            evt.channel,
            evt.process_name,
            evt.command_line,
            evt.parent_process,
            evt.source_ip,
            finding_name,
            severity,
        ])

    if output is None:
        return buf.getvalue()
    return ""
