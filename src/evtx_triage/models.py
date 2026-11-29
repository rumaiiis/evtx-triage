"""Data models for evtx-triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class NormalizedEvent:
    """A single normalised event from any Windows log source."""

    timestamp: datetime
    hostname: str = ""
    username: str = ""
    event_id: int = 0
    channel: str = ""
    provider: str = ""
    process_name: str = ""
    command_line: str = ""
    parent_process: str = ""
    source_ip: str = ""
    logon_type: int | None = None
    description: str = ""
    raw_xml: str = ""

    def to_dict(self) -> dict:
        """Return a flat dictionary for CSV export."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "hostname": self.hostname,
            "username": self.username,
            "event_id": self.event_id,
            "channel": self.channel,
            "provider": self.provider,
            "process_name": self.process_name,
            "command_line": self.command_line,
            "parent_process": self.parent_process,
            "source_ip": self.source_ip,
            "logon_type": self.logon_type if self.logon_type is not None else "",
            "description": self.description,
        }


@dataclass
class Finding:
    """A detection finding with ATT&CK mapping."""

    rule_name: str
    severity: str
    description: str
    events: list[NormalizedEvent] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.min)

    SEVERITY_ORDER: dict[str, int] = field(
        default_factory=lambda: {
            "critical": 0,
            "high": 1,
            "medium": 2,
            "low": 3,
            "info": 4,
        },
        repr=False,
    )

    @property
    def severity_rank(self) -> int:
        """Numeric rank for sorting (lower = more severe)."""
        return self.SEVERITY_ORDER.get(self.severity.lower(), 5)


@dataclass
class TriageReport:
    """Full triage output container."""

    source_path: str
    start_time: datetime
    end_time: datetime
    total_events: int
    files_processed: int = 0
    timeline: list[NormalizedEvent] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def findings_by_severity(self) -> list[Finding]:
        """Findings sorted most severe first."""
        return sorted(self.findings, key=lambda f: f.severity_rank)

    def severity_counts(self) -> dict[str, int]:
        """Count findings per severity level."""
        counts: dict[str, int] = {}
        for f in self.findings:
            key = f.severity.lower()
            counts[key] = counts.get(key, 0) + 1
        return counts
