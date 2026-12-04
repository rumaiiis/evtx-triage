"""Cross-EVTX timeline correlation -- links events across hosts into attack chains."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

from evtx_triage.models import NormalizedEvent, Finding


@dataclass
class CorrelationLink:
    source_event: NormalizedEvent
    target_event: NormalizedEvent
    link_type: str
    confidence: str = "medium"
    description: str = ""


@dataclass
class AttackChain:
    chain_id: str
    events: list[NormalizedEvent]
    links: list[CorrelationLink]
    hosts_involved: list[str]
    techniques: list[str] = field(default_factory=list)
    description: str = ""

    @property
    def duration_seconds(self) -> float:
        if len(self.events) < 2:
            return 0.0
        timestamps = [e.timestamp for e in self.events]
        return (max(timestamps) - min(timestamps)).total_seconds()


@dataclass
class CorrelationReport:
    total_events: int
    total_links: int
    chains: list[AttackChain]
    cross_host_logins: list[CorrelationLink]


LATERAL_MOVEMENT_IDS = {4624, 4625, 4648}
PROCESS_CREATION_IDS = {4688, 1}
SERVICE_IDS = {7045, 4697}
LOGON_TYPES_LATERAL = {3, 10}


def _find_lateral_movement_links(
    events: list[NormalizedEvent],
    time_window: timedelta = timedelta(minutes=5),
) -> list[CorrelationLink]:
    links = []
    logon_events = [
        e for e in events
        if e.event_id in LATERAL_MOVEMENT_IDS and e.source_ip
    ]

    process_events = [e for e in events if e.event_id in PROCESS_CREATION_IDS]

    for logon in logon_events:
        if logon.logon_type not in LOGON_TYPES_LATERAL:
            continue
        for proc in process_events:
            if proc.hostname != logon.hostname:
                continue
            delta = proc.timestamp - logon.timestamp
            if timedelta(0) <= delta <= time_window:
                if proc.username == logon.username or not proc.username:
                    links.append(CorrelationLink(
                        source_event=logon,
                        target_event=proc,
                        link_type="lateral_movement_to_execution",
                        confidence="high" if logon.logon_type == 10 else "medium",
                        description=(
                            f"Logon from {logon.source_ip} to {logon.hostname} "
                            f"followed by {proc.process_name or 'process'} execution"
                        ),
                    ))
    return links


def _find_credential_relay(
    events: list[NormalizedEvent],
    time_window: timedelta = timedelta(minutes=10),
) -> list[CorrelationLink]:
    links = []
    logons_by_user: dict[str, list[NormalizedEvent]] = defaultdict(list)

    for e in events:
        if e.event_id == 4624 and e.username:
            logons_by_user[e.username.lower()].append(e)

    for user, user_logons in logons_by_user.items():
        user_logons.sort(key=lambda e: e.timestamp)
        for i in range(len(user_logons) - 1):
            a = user_logons[i]
            b = user_logons[i + 1]
            if a.hostname == b.hostname:
                continue
            delta = b.timestamp - a.timestamp
            if timedelta(0) <= delta <= time_window:
                links.append(CorrelationLink(
                    source_event=a,
                    target_event=b,
                    link_type="credential_relay",
                    confidence="medium",
                    description=(
                        f"User '{user}' logged into {a.hostname} then "
                        f"{b.hostname} within {delta.total_seconds():.0f}s"
                    ),
                ))
    return links


def _find_service_install_chains(
    events: list[NormalizedEvent],
    time_window: timedelta = timedelta(minutes=15),
) -> list[CorrelationLink]:
    links = []
    service_events = [e for e in events if e.event_id in SERVICE_IDS]
    logon_events = [
        e for e in events
        if e.event_id == 4624 and e.logon_type in LOGON_TYPES_LATERAL
    ]

    for svc in service_events:
        for logon in logon_events:
            if logon.hostname != svc.hostname:
                continue
            delta = svc.timestamp - logon.timestamp
            if timedelta(0) <= delta <= time_window:
                links.append(CorrelationLink(
                    source_event=logon,
                    target_event=svc,
                    link_type="remote_service_install",
                    confidence="high",
                    description=(
                        f"Remote logon to {logon.hostname} followed by "
                        f"service install ({svc.process_name or 'unknown'})"
                    ),
                ))
    return links


def _build_chains(links: list[CorrelationLink]) -> list[AttackChain]:
    if not links:
        return []

    event_to_links: dict[int, list[int]] = defaultdict(list)
    for i, link in enumerate(links):
        event_to_links[id(link.source_event)].append(i)
        event_to_links[id(link.target_event)].append(i)

    visited: set[int] = set()
    chains: list[AttackChain] = []
    chain_num = 0

    for link_idx in range(len(links)):
        if link_idx in visited:
            continue
        chain_num += 1
        component_links: list[CorrelationLink] = []
        component_events: set[int] = set()
        stack = [link_idx]

        while stack:
            idx = stack.pop()
            if idx in visited:
                continue
            visited.add(idx)
            link = links[idx]
            component_links.append(link)
            component_events.add(id(link.source_event))
            component_events.add(id(link.target_event))

            for eid in [id(link.source_event), id(link.target_event)]:
                for neighbor_idx in event_to_links.get(eid, []):
                    if neighbor_idx not in visited:
                        stack.append(neighbor_idx)

        all_events = []
        seen_ids: set[int] = set()
        for cl in component_links:
            for ev in [cl.source_event, cl.target_event]:
                if id(ev) not in seen_ids:
                    seen_ids.add(id(ev))
                    all_events.append(ev)

        all_events.sort(key=lambda e: e.timestamp)
        hosts = sorted(set(e.hostname for e in all_events if e.hostname))

        techniques = []
        for cl in component_links:
            if cl.link_type == "lateral_movement_to_execution":
                techniques.append("T1021")
            elif cl.link_type == "credential_relay":
                techniques.append("T1550")
            elif cl.link_type == "remote_service_install":
                techniques.append("T1543.003")

        chains.append(AttackChain(
            chain_id=f"CHAIN-{chain_num:03d}",
            events=all_events,
            links=component_links,
            hosts_involved=hosts,
            techniques=sorted(set(techniques)),
            description=f"Attack chain across {len(hosts)} host(s) with {len(component_links)} correlation(s)",
        ))

    chains.sort(key=lambda c: len(c.events), reverse=True)
    return chains


def correlate_events(
    events: list[NormalizedEvent],
    time_window_minutes: int = 10,
) -> CorrelationReport:
    window = timedelta(minutes=time_window_minutes)

    all_links: list[CorrelationLink] = []
    all_links.extend(_find_lateral_movement_links(events, window))
    all_links.extend(_find_credential_relay(events, window))
    all_links.extend(_find_service_install_chains(events, window))

    chains = _build_chains(all_links)

    cross_host = [
        link for link in all_links
        if link.source_event.hostname != link.target_event.hostname
        or link.link_type == "credential_relay"
    ]

    return CorrelationReport(
        total_events=len(events),
        total_links=len(all_links),
        chains=chains,
        cross_host_logins=cross_host,
    )


def print_correlation_report(report: CorrelationReport) -> None:
    print("=" * 70)
    print("  CROSS-HOST EVENT CORRELATION")
    print("=" * 70)
    print(f"  Events analyzed: {report.total_events}")
    print(f"  Correlation links: {report.total_links}")
    print(f"  Attack chains: {len(report.chains)}")
    print(f"  Cross-host links: {len(report.cross_host_logins)}")

    for chain in report.chains:
        print(f"\n  {chain.chain_id}: {chain.description}")
        print(f"    Hosts: {', '.join(chain.hosts_involved)}")
        print(f"    Duration: {chain.duration_seconds:.0f}s")
        if chain.techniques:
            print(f"    MITRE: {', '.join(chain.techniques)}")
        for link in chain.links:
            print(f"    -> {link.link_type}: {link.description} [{link.confidence}]")

    print("=" * 70)
