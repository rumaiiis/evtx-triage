"""Lateral movement detection heuristics.

Identifies remote service installations, RDP logins between hosts,
PsExec patterns, and WMI remote execution.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from evtx_triage.models import Finding, NormalizedEvent


def detect_lateral_movement(events: list[NormalizedEvent]) -> list[Finding]:
    """Run all lateral movement heuristics and return findings."""
    findings: list[Finding] = []
    findings.extend(_detect_rdp_lateral(events))
    findings.extend(_detect_remote_service_install(events))
    findings.extend(_detect_psexec(events))
    findings.extend(_detect_wmi_remote(events))
    return findings


def _detect_rdp_lateral(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect RDP (type 10) logons between internal hosts."""
    rdp_logons = [
        e for e in events
        if e.event_id in (4624, 4625)
        and e.logon_type == 10
        and e.source_ip
    ]

    host_pairs: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for e in rdp_logons:
        pair = (e.source_ip, e.hostname)
        host_pairs[pair].append(e)

    findings = []
    for (src, dst), pair_events in host_pairs.items():
        if len(pair_events) >= 1:
            findings.append(Finding(
                rule_name="RDP Lateral Movement",
                severity="high",
                description=f"RDP logon from {src} to {dst} ({len(pair_events)} session(s))",
                events=pair_events[:5],
                mitre_tactics=["Lateral Movement"],
                mitre_techniques=["T1021.001"],
                timestamp=pair_events[0].timestamp,
            ))

    return findings


def _detect_remote_service_install(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect new service installations (EID 7045, 4697) on remote hosts."""
    service_events = [
        e for e in events
        if e.event_id in (7045, 4697)
    ]

    findings = []
    for e in service_events:
        proc = (e.process_name or "").lower()
        suspicious = any(p in proc for p in (
            "\\temp\\", "\\tmp\\", "\\appdata\\",
            "\\public\\", "\\downloads\\",
        ))
        if suspicious:
            findings.append(Finding(
                rule_name="Suspicious Remote Service Installation",
                severity="critical",
                description=f"Service installed from suspicious path on {e.hostname}: {e.process_name}",
                events=[e],
                mitre_tactics=["Lateral Movement", "Persistence"],
                mitre_techniques=["T1021.002", "T1543.003"],
                timestamp=e.timestamp,
            ))

    return findings


def _detect_psexec(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect PsExec-style execution patterns."""
    findings = []
    for e in events:
        proc = (e.process_name or "").lower()
        cmd = (e.command_line or "").lower()

        if "psexec" in proc or "psexec" in cmd:
            findings.append(Finding(
                rule_name="PsExec Execution Detected",
                severity="high",
                description=f"PsExec usage on {e.hostname} by {e.username}",
                events=[e],
                mitre_tactics=["Lateral Movement", "Execution"],
                mitre_techniques=["T1021.002", "T1569.002"],
                timestamp=e.timestamp,
            ))

    return findings


def _detect_wmi_remote(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect WMI remote process creation patterns."""
    findings = []
    for e in events:
        cmd = (e.command_line or "").lower()
        parent = (e.parent_process or "").lower()

        if "wmiprvse" in parent and e.event_id in (4688, 1):
            findings.append(Finding(
                rule_name="WMI Remote Process Execution",
                severity="high",
                description=f"Process spawned by WMI on {e.hostname}: {e.process_name}",
                events=[e],
                mitre_tactics=["Lateral Movement", "Execution"],
                mitre_techniques=["T1047"],
                timestamp=e.timestamp,
            ))
        elif "wmic" in cmd and ("process" in cmd or "node:" in cmd):
            findings.append(Finding(
                rule_name="WMIC Remote Command",
                severity="medium",
                description=f"WMIC remote execution on {e.hostname}: {e.command_line[:80]}",
                events=[e],
                mitre_tactics=["Lateral Movement"],
                mitre_techniques=["T1047"],
                timestamp=e.timestamp,
            ))

    return findings
