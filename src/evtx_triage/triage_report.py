"""Automated triage summary generator -- produces executive and technical summaries."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from evtx_triage.models import Finding, NormalizedEvent, TriageReport


@dataclass
class TriageSummary:
    executive_summary: str
    total_events: int
    total_findings: int
    severity_breakdown: dict[str, int]
    hosts_involved: list[str]
    users_involved: list[str]
    attack_timeline: list[dict]
    mitre_coverage: dict[str, list[str]]
    risk_rating: str
    recommendations: list[str]


RISK_THRESHOLDS = {
    "critical": {"critical": 1, "high": 0},
    "high": {"critical": 0, "high": 2},
    "medium": {"critical": 0, "high": 1},
    "low": {"critical": 0, "high": 0},
}


def _assess_risk(severity_counts: dict[str, int]) -> str:
    crit = severity_counts.get("critical", 0)
    high = severity_counts.get("high", 0)

    if crit >= 1:
        return "critical"
    if high >= 3:
        return "critical"
    if high >= 2:
        return "high"
    if high >= 1:
        return "medium"
    return "low"


def _build_executive_summary(
    report: TriageReport,
    risk: str,
    hosts: list[str],
    users: list[str],
) -> str:
    sev = report.severity_counts()
    findings_text = ", ".join(f"{v} {k}" for k, v in sev.items() if v > 0)
    duration = (report.end_time - report.start_time).total_seconds() / 3600

    lines = [
        f"Triage of {report.total_events} events from {report.files_processed} source(s) "
        f"spanning {duration:.1f} hours.",
        f"Overall risk: {risk.upper()}.",
        f"Findings: {findings_text or 'none'}.",
        f"Hosts involved: {', '.join(hosts[:5]) or 'unknown'}.",
        f"Users observed: {', '.join(users[:5]) or 'unknown'}.",
    ]
    return " ".join(lines)


def _build_attack_timeline(findings: list[Finding]) -> list[dict]:
    timeline = []
    for f in sorted(findings, key=lambda x: x.timestamp):
        entry = {
            "timestamp": f.timestamp.isoformat() if f.timestamp != datetime.min else "unknown",
            "rule": f.rule_name,
            "severity": f.severity,
            "description": f.description,
        }
        if f.mitre_techniques:
            entry["techniques"] = f.mitre_techniques
        timeline.append(entry)
    return timeline


def _build_mitre_map(findings: list[Finding]) -> dict[str, list[str]]:
    tactic_techniques: dict[str, list[str]] = defaultdict(list)
    for f in findings:
        for tactic in f.mitre_tactics:
            for tech in f.mitre_techniques:
                if tech not in tactic_techniques[tactic]:
                    tactic_techniques[tactic].append(tech)
    return dict(tactic_techniques)


def _generate_recommendations(
    findings: list[Finding],
    risk: str,
) -> list[str]:
    recs = []
    sev_counts = Counter(f.severity.lower() for f in findings)

    if sev_counts.get("critical", 0) > 0:
        recs.append("Immediate containment required -- isolate affected hosts and disable compromised accounts")

    tactics = set()
    for f in findings:
        tactics.update(f.mitre_tactics)

    if "Lateral Movement" in tactics:
        recs.append("Review network segmentation and restrict RDP/SMB between workstations")
    if "Persistence" in tactics:
        recs.append("Audit scheduled tasks, services, and registry run keys on affected hosts")
    if "Defense Evasion" in tactics:
        recs.append("Verify audit logging is enabled and forwarded to SIEM on all hosts")
    if "Credential Access" in tactics:
        recs.append("Force password reset for affected accounts and review MFA enrollment")
    if "Initial Access" in tactics:
        recs.append("Review inbound access logs and check for compromised VPN/RDP sessions")

    if risk in ("critical", "high"):
        recs.append("Engage incident response team for full forensic investigation")
    if not recs:
        recs.append("Continue monitoring -- no immediate action required")

    return recs


def generate_triage_summary(report: TriageReport) -> TriageSummary:
    sev_counts = report.severity_counts()
    risk = _assess_risk(sev_counts)

    hosts = sorted(set(e.hostname for e in report.timeline if e.hostname))
    users = sorted(set(e.username for e in report.timeline if e.username))

    executive = _build_executive_summary(report, risk, hosts, users)
    timeline = _build_attack_timeline(report.findings)
    mitre_map = _build_mitre_map(report.findings)
    recommendations = _generate_recommendations(report.findings, risk)

    return TriageSummary(
        executive_summary=executive,
        total_events=report.total_events,
        total_findings=len(report.findings),
        severity_breakdown=sev_counts,
        hosts_involved=hosts,
        users_involved=users,
        attack_timeline=timeline,
        mitre_coverage=mitre_map,
        risk_rating=risk,
        recommendations=recommendations,
    )


def print_triage_summary(summary: TriageSummary) -> None:
    print("=" * 70)
    print("  AUTOMATED TRIAGE SUMMARY")
    print("=" * 70)
    print(f"\n  Risk Rating: {summary.risk_rating.upper()}")
    print(f"\n  {summary.executive_summary}")

    print(f"\n  Findings ({summary.total_findings}):")
    for sev, count in summary.severity_breakdown.items():
        print(f"    {sev}: {count}")

    if summary.mitre_coverage:
        print(f"\n  MITRE ATT&CK Coverage:")
        for tactic, techniques in summary.mitre_coverage.items():
            print(f"    {tactic}: {', '.join(techniques)}")

    if summary.attack_timeline:
        print(f"\n  Attack Timeline:")
        for entry in summary.attack_timeline:
            ts = entry["timestamp"][:19] if entry["timestamp"] != "unknown" else "?"
            print(f"    [{ts}] [{entry['severity'].upper()}] {entry['rule']}")

    print(f"\n  Recommendations:")
    for i, rec in enumerate(summary.recommendations, 1):
        print(f"    {i}. {rec}")

    print("=" * 70)
