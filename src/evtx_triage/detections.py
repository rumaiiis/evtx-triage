"""Built-in detection rules for common attack patterns."""

from __future__ import annotations

import base64
import re
from collections import defaultdict
from datetime import timedelta
from typing import Callable

from evtx_triage.models import Finding, NormalizedEvent

DetectionFunc = Callable[[list[NormalizedEvent]], list[Finding]]


def detect_brute_force_then_success(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect 5+ failed logons from one source followed by a success within 1 hour."""
    findings: list[Finding] = []
    failures_by_source: dict[str, list[NormalizedEvent]] = defaultdict(list)
    successes_by_source: dict[str, list[NormalizedEvent]] = defaultdict(list)

    for evt in events:
        if evt.event_id == 4625 and evt.source_ip:
            failures_by_source[evt.source_ip].append(evt)
        elif evt.event_id == 4624 and evt.source_ip:
            successes_by_source[evt.source_ip].append(evt)

    for source_ip, failures in failures_by_source.items():
        if len(failures) < 5:
            continue
        successes = successes_by_source.get(source_ip, [])
        for success in successes:
            recent_failures = [
                f for f in failures
                if timedelta() < (success.timestamp - f.timestamp) < timedelta(hours=1)
            ]
            if len(recent_failures) >= 5:
                matched = recent_failures + [success]
                findings.append(Finding(
                    rule_name="Brute Force Followed by Successful Logon",
                    severity="high",
                    description=(
                        f"{len(recent_failures)} failed logons from {source_ip} "
                        f"followed by successful logon as {success.username}"
                    ),
                    events=matched,
                    mitre_tactics=["Credential Access", "Initial Access"],
                    mitre_techniques=["T1110.001", "T1078"],
                    timestamp=success.timestamp,
                ))
                break

    return findings


def detect_new_admin_account(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect user creation (4720) followed by addition to an admin group (4732)."""
    findings: list[Finding] = []
    creations = [e for e in events if e.event_id == 4720]
    additions = [e for e in events if e.event_id == 4732]

    for creation in creations:
        for addition in additions:
            if (
                creation.username
                and creation.username.lower() == addition.username.lower()
                and addition.timestamp >= creation.timestamp
                and (addition.timestamp - creation.timestamp) < timedelta(hours=24)
            ):
                findings.append(Finding(
                    rule_name="New Account Added to Admin Group",
                    severity="high",
                    description=(
                        f"Account {creation.username} created and added to privileged group"
                    ),
                    events=[creation, addition],
                    mitre_tactics=["Persistence", "Privilege Escalation"],
                    mitre_techniques=["T1136.001", "T1098"],
                    timestamp=creation.timestamp,
                ))
    return findings


def detect_new_service(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect new service installation (System event 7045)."""
    findings: list[Finding] = []
    for evt in events:
        if evt.event_id == 7045:
            findings.append(Finding(
                rule_name="New Service Installed",
                severity="medium",
                description=f"New service installed: {evt.process_name or 'unknown'}",
                events=[evt],
                mitre_tactics=["Persistence", "Privilege Escalation"],
                mitre_techniques=["T1543.003"],
                timestamp=evt.timestamp,
            ))
    return findings


def detect_log_clearing(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect audit log clearing (Security event 1102)."""
    findings: list[Finding] = []
    for evt in events:
        if evt.event_id == 1102:
            findings.append(Finding(
                rule_name="Security Log Cleared",
                severity="high",
                description=f"Security audit log cleared by {evt.username or 'unknown'}",
                events=[evt],
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1070.001"],
                timestamp=evt.timestamp,
            ))
    return findings


def detect_encoded_powershell(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect encoded PowerShell execution via -EncodedCommand or base64 patterns."""
    findings: list[Finding] = []
    encoded_pattern = re.compile(
        r"(-enc\b|-encodedcommand\b|-ec\b)", re.IGNORECASE
    )
    b64_pattern = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")

    for evt in events:
        cmd = evt.command_line
        if not cmd:
            continue
        if evt.event_id in (4104, 4688, 1) and encoded_pattern.search(cmd):
            findings.append(Finding(
                rule_name="Encoded PowerShell Command",
                severity="high",
                description="PowerShell executed with encoded command argument",
                events=[evt],
                mitre_tactics=["Execution", "Defense Evasion"],
                mitre_techniques=["T1059.001", "T1027"],
                timestamp=evt.timestamp,
            ))
        elif evt.event_id == 4104 and b64_pattern.search(cmd):
            try:
                match = b64_pattern.search(cmd)
                if match and len(match.group()) > 60:
                    findings.append(Finding(
                        rule_name="PowerShell Script with Large Base64 Block",
                        severity="medium",
                        description="PowerShell script block contains long base64-encoded string",
                        events=[evt],
                        mitre_tactics=["Execution", "Defense Evasion"],
                        mitre_techniques=["T1059.001", "T1027"],
                        timestamp=evt.timestamp,
                    ))
            except Exception:
                pass

    return findings


def detect_lsass_access(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect LSASS memory access (Sysmon event 10)."""
    findings: list[Finding] = []
    for evt in events:
        if evt.event_id == 10 and "lsass.exe" in evt.process_name.lower():
            findings.append(Finding(
                rule_name="LSASS Memory Access",
                severity="critical",
                description=f"Process accessed LSASS memory: {evt.parent_process}",
                events=[evt],
                mitre_tactics=["Credential Access"],
                mitre_techniques=["T1003.001"],
                timestamp=evt.timestamp,
            ))
    return findings


def detect_rdp_logons(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect RDP logons (4624 with LogonType 10)."""
    findings: list[Finding] = []
    for evt in events:
        if evt.event_id == 4624 and evt.logon_type == 10:
            findings.append(Finding(
                rule_name="RDP Logon Detected",
                severity="medium",
                description=(
                    f"RDP logon by {evt.username} from {evt.source_ip or 'unknown'}"
                ),
                events=[evt],
                mitre_tactics=["Lateral Movement"],
                mitre_techniques=["T1021.001"],
                timestamp=evt.timestamp,
            ))
    return findings


def detect_defender_disabled(events: list[NormalizedEvent]) -> list[Finding]:
    """Detect Windows Defender real-time protection being disabled (event 5001)."""
    findings: list[Finding] = []
    for evt in events:
        if evt.event_id == 5001:
            findings.append(Finding(
                rule_name="Windows Defender Disabled",
                severity="high",
                description="Windows Defender real-time protection was disabled",
                events=[evt],
                mitre_tactics=["Defense Evasion"],
                mitre_techniques=["T1562.001"],
                timestamp=evt.timestamp,
            ))
    return findings


ALL_DETECTIONS: list[DetectionFunc] = [
    detect_brute_force_then_success,
    detect_new_admin_account,
    detect_new_service,
    detect_log_clearing,
    detect_encoded_powershell,
    detect_lsass_access,
    detect_rdp_logons,
    detect_defender_disabled,
]


def run_all_detections(events: list[NormalizedEvent]) -> list[Finding]:
    """Run all built-in detections and return combined findings."""
    findings: list[Finding] = []
    for detection in ALL_DETECTIONS:
        findings.extend(detection(events))
    return findings
