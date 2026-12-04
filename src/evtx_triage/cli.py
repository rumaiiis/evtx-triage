"""Command-line interface for evtx-triage."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from evtx_triage.cross_correlator import correlate_events, print_correlation_report
from evtx_triage.detections import run_all_detections
from evtx_triage.ioc_extractor import export_iocs_csv, extract_iocs, ioc_summary_text
from evtx_triage.lateral_movement import detect_lateral_movement
from evtx_triage.persistence import detect_persistence, format_persistence_report, persistence_to_findings
from evtx_triage.models import Finding, NormalizedEvent, TriageReport
from evtx_triage.normalizer import normalize_all
from evtx_triage.parser import walk_input_directory
from evtx_triage.process_tree import build_process_tree, format_process_tree, process_tree_svg
from evtx_triage.reporter import generate_html_report, write_reports
from evtx_triage.sigma_matcher import load_sigma_rules, match_events
from evtx_triage.timeline import build_timeline
from evtx_triage.triage_report import generate_triage_summary, print_triage_summary

SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="evtx-triage",
        description="DFIR tool for fast incident response triage of Windows event logs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Triage a directory of EVTX files with default settings
  evtx-triage /cases/incident-42/evtx

  # Generate HTML and CSV reports to a custom output directory
  evtx-triage /cases/incident-42/evtx -o /cases/incident-42/reports

  # Filter findings to high severity and above
  evtx-triage /cases/incident-42/evtx --severity high

  # Run with custom Sigma rules directory
  evtx-triage /cases/incident-42/evtx -s ./custom-sigma-rules

  # Skip Sigma matching and use only built-in detections
  evtx-triage /cases/incident-42/evtx --no-sigma

  # Skip built-in detections and use only Sigma rules
  evtx-triage /cases/incident-42/evtx --no-builtin -s ./sigma-rules

  # Output only CSV format for downstream processing
  evtx-triage /cases/incident-42/evtx --format csv -o ./output

  # Generate a demo report with synthetic data
  evtx-triage --demo

  # Extract IOCs from event data
  evtx-triage /cases/incident-42/evtx --ioc-extract

  # Show process tree reconstruction
  evtx-triage /cases/incident-42/evtx --process-tree

  # Focus on lateral movement detections
  evtx-triage /cases/incident-42/evtx --lateral-movement

  # Verbose mode for debugging parsing issues
  evtx-triage /cases/incident-42/evtx -v
""",
    )
    parser.add_argument(
        "input_dir",
        nargs="?",
        default=None,
        help="Directory containing .evtx and/or .json event files",
    )
    parser.add_argument(
        "-o", "--output",
        default="./output",
        help="Output directory for reports (default: ./output)",
    )
    parser.add_argument(
        "-s", "--sigma-rules",
        default=None,
        help="Path to directory containing Sigma rule YAML files",
    )
    parser.add_argument(
        "--no-sigma",
        action="store_true",
        help="Skip Sigma rule matching",
    )
    parser.add_argument(
        "--no-builtin",
        action="store_true",
        help="Skip built-in detection rules",
    )
    parser.add_argument(
        "--format",
        default="csv,html",
        help="Output formats, comma-separated (default: csv,html)",
    )
    parser.add_argument(
        "--severity",
        default="low",
        choices=SEVERITY_LEVELS,
        help="Minimum severity to include in report (default: low)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose/debug logging",
    )
    parser.add_argument(
        "--ioc-extract",
        action="store_true",
        help="Extract IPs, domains, hashes, and file paths from events",
    )
    parser.add_argument(
        "--process-tree",
        action="store_true",
        help="Reconstruct and display process trees from creation events",
    )
    parser.add_argument(
        "--lateral-movement",
        action="store_true",
        help="Run lateral movement detection heuristics (RDP, PsExec, WMI, services)",
    )
    parser.add_argument(
        "--persistence",
        action="store_true",
        help="Detect persistence mechanisms (scheduled tasks, services, registry, WMI)",
    )
    parser.add_argument(
        "--correlate",
        action="store_true",
        help="Run cross-host event correlation to find attack chains",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Generate automated triage summary with risk rating and recommendations",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate a demo HTML report with synthetic data and exit",
    )
    args = parser.parse_args(argv)

    if not args.demo and args.input_dir is None:
        parser.error("input_dir is required unless --demo is used")

    return args


def _build_demo_data() -> TriageReport:
    """Build synthetic triage data for demonstrating the HTML report."""
    base_time = datetime(2024, 11, 15, 8, 12, 0, tzinfo=timezone.utc)

    events = [
        # Logon events on WS-PC01
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=0),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=4624,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="192.0.2.10",
            logon_type=10,
            description="Successful logon (RemoteInteractive)",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=3),
            hostname="WS-PC01.corp.test",
            username="admin_svc",
            event_id=4624,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="198.51.100.44",
            logon_type=3,
            description="Successful logon (Network)",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=5),
            hostname="WS-PC01.corp.test",
            username="unknown_user",
            event_id=4625,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="192.0.2.55",
            logon_type=10,
            description="Failed logon attempt",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=6),
            hostname="WS-PC01.corp.test",
            username="unknown_user",
            event_id=4625,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="192.0.2.55",
            logon_type=10,
            description="Failed logon attempt",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=7),
            hostname="WS-PC01.corp.test",
            username="unknown_user",
            event_id=4625,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="192.0.2.55",
            logon_type=10,
            description="Failed logon attempt",
        ),
        # Process creation with suspicious command line
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=15),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=4688,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\System32\\cmd.exe",
            command_line="cmd.exe /c whoami /priv",
            parent_process="C:\\Windows\\explorer.exe",
            description="New process created",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=18),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=4688,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            command_line="powershell.exe -enc SQBFAFgAIAAoA...",
            parent_process="C:\\Windows\\System32\\cmd.exe",
            description="New process created",
        ),
        # Service installation on DC01
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=42),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=7045,
            channel="System",
            provider="Service Control Manager",
            process_name="C:\\Windows\\Temp\\svc_update.exe",
            description="New service installed",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=43),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=4697,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\Temp\\svc_update.exe",
            description="Service installed in the system",
        ),
        # Lateral movement RDP to DC01
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=38),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=4624,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="192.0.2.10",
            logon_type=10,
            description="Successful logon (RemoteInteractive)",
        ),
        # Account manipulation
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=55),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=4728,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            description="Member added to security-enabled global group",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=56),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=4732,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            description="Member added to security-enabled local group",
        ),
        # Audit log cleared
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=72),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=1102,
            channel="Security",
            provider="Microsoft-Windows-Eventlog",
            description="Audit log was cleared",
        ),
        # Additional process activity
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=20),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=4688,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\System32\\net.exe",
            command_line="net user admin_svc /domain",
            parent_process="C:\\Windows\\System32\\cmd.exe",
            description="New process created",
        ),
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=22),
            hostname="WS-PC01.corp.test",
            username="jsmith",
            event_id=4688,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\System32\\nltest.exe",
            command_line="nltest /dclist:corp.test",
            parent_process="C:\\Windows\\System32\\cmd.exe",
            description="New process created",
        ),
        # Scheduled task creation
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=65),
            hostname="DC01.corp.test",
            username="admin_svc",
            event_id=4698,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            process_name="C:\\Windows\\System32\\schtasks.exe",
            command_line="schtasks /create /tn UpdateCheck /tr C:\\Windows\\Temp\\svc_update.exe /sc daily",
            description="Scheduled task created",
        ),
        # Additional network logon
        NormalizedEvent(
            timestamp=base_time + timedelta(minutes=90),
            hostname="WS-PC01.corp.test",
            username="backup_svc",
            event_id=4624,
            channel="Security",
            provider="Microsoft-Windows-Security-Auditing",
            source_ip="198.51.100.12",
            logon_type=3,
            description="Successful logon (Network)",
        ),
    ]

    findings = [
        Finding(
            rule_name="Audit Log Cleared",
            severity="critical",
            description="Security audit log was cleared, potential evidence destruction",
            events=[events[13]],
            mitre_tactics=["Defense Evasion"],
            mitre_techniques=["T1070.001"],
            timestamp=events[13].timestamp,
        ),
        Finding(
            rule_name="Suspicious Service Installation",
            severity="critical",
            description="New service installed from a temporary directory on a domain controller",
            events=[events[8], events[9]],
            mitre_tactics=["Persistence", "Privilege Escalation"],
            mitre_techniques=["T1543.003"],
            timestamp=events[8].timestamp,
        ),
        Finding(
            rule_name="Encoded PowerShell Execution",
            severity="high",
            description="PowerShell executed with encoded command, commonly used to evade detection",
            events=[events[7]],
            mitre_tactics=["Execution"],
            mitre_techniques=["T1059.001"],
            timestamp=events[7].timestamp,
        ),
        Finding(
            rule_name="Brute Force Logon Attempts",
            severity="high",
            description="Multiple failed logon attempts from a single source address",
            events=[events[2], events[3], events[4]],
            mitre_tactics=["Credential Access"],
            mitre_techniques=["T1110.001"],
            timestamp=events[2].timestamp,
        ),
        Finding(
            rule_name="Lateral Movement via RDP",
            severity="high",
            description="Remote desktop logon to domain controller from workstation",
            events=[events[10]],
            mitre_tactics=["Lateral Movement"],
            mitre_techniques=["T1021.001"],
            timestamp=events[10].timestamp,
        ),
        Finding(
            rule_name="Scheduled Task for Persistence",
            severity="high",
            description="Scheduled task created pointing to executable in temporary directory",
            events=[events[16]],
            mitre_tactics=["Persistence"],
            mitre_techniques=["T1053.005"],
            timestamp=events[16].timestamp,
        ),
        Finding(
            rule_name="Domain Reconnaissance Commands",
            severity="medium",
            description="Enumeration of domain users and domain controllers via net.exe and nltest.exe",
            events=[events[14], events[15]],
            mitre_tactics=["Discovery"],
            mitre_techniques=["T1087.002", "T1018"],
            timestamp=events[14].timestamp,
        ),
        Finding(
            rule_name="Privilege Escalation via Group Membership",
            severity="medium",
            description="User added to privileged security groups on domain controller",
            events=[events[11], events[12]],
            mitre_tactics=["Persistence", "Privilege Escalation"],
            mitre_techniques=["T1098"],
            timestamp=events[11].timestamp,
        ),
        Finding(
            rule_name="Suspicious Service Account Logon",
            severity="medium",
            description="Service account authenticated from external network range",
            events=[events[1]],
            mitre_tactics=["Initial Access"],
            mitre_techniques=["T1078"],
            timestamp=events[1].timestamp,
        ),
        Finding(
            rule_name="Local Privilege Check",
            severity="low",
            description="User executed whoami with privilege enumeration flag",
            events=[events[5]],
            mitre_tactics=["Discovery"],
            mitre_techniques=["T1033"],
            timestamp=events[5].timestamp,
        ),
        Finding(
            rule_name="Remote Interactive Logon",
            severity="low",
            description="Interactive logon from remote host to workstation",
            events=[events[0]],
            mitre_tactics=["Initial Access"],
            mitre_techniques=["T1078"],
            timestamp=events[0].timestamp,
        ),
        Finding(
            rule_name="Network Logon from Backup Service",
            severity="info",
            description="Backup service account authenticated over the network",
            events=[events[17]],
            mitre_tactics=["Valid Accounts"],
            mitre_techniques=["T1078"],
            timestamp=events[17].timestamp,
        ),
    ]

    end_time = base_time + timedelta(minutes=90)

    return TriageReport(
        source_path="demo (synthetic data)",
        start_time=base_time,
        end_time=end_time,
        total_events=len(events),
        files_processed=3,
        timeline=sorted(events, key=lambda e: e.timestamp),
        findings=findings,
    )


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    args = _parse_args(argv)
    _setup_logging(args.verbose)
    logger = logging.getLogger(__name__)

    if args.demo:
        logger.info("evtx-triage demo mode: generating synthetic report")
        report = _build_demo_data()
        html_content = generate_html_report(report)
        output_path = Path("demo-report.html")
        output_path.write_text(html_content, encoding="utf-8")
        logger.info("Demo report written to %s", output_path)
        return 0

    logger.info("evtx-triage starting")
    logger.info("Input: %s", args.input_dir)

    try:
        xml_records, json_events = walk_input_directory(args.input_dir)
    except FileNotFoundError as exc:
        logger.error(str(exc))
        return 1

    if not xml_records and not json_events:
        logger.warning("No events found in %s", args.input_dir)
        return 0

    events = normalize_all(xml_records, json_events)
    if not events:
        logger.warning("No events after normalisation")
        return 0

    logger.info("Normalised %d events", len(events))

    findings = []

    if not args.no_builtin:
        builtin_findings = run_all_detections(events)
        logger.info("Built-in detections: %d findings", len(builtin_findings))
        findings.extend(builtin_findings)

    if not args.no_sigma:
        sigma_dir = args.sigma_rules
        if sigma_dir is None:
            default_sigma = Path(__file__).resolve().parent.parent.parent / "sigma-rules"
            if default_sigma.is_dir():
                sigma_dir = str(default_sigma)

        if sigma_dir:
            rules = load_sigma_rules(sigma_dir)
            sigma_findings = match_events(events, rules)
            logger.info("Sigma matches: %d findings", len(sigma_findings))
            findings.extend(sigma_findings)
        else:
            logger.info("No Sigma rules directory found, skipping")

    if args.lateral_movement or not (args.no_builtin and args.no_sigma):
        lat_findings = detect_lateral_movement(events)
        logger.info("Lateral movement detections: %d findings", len(lat_findings))
        findings.extend(lat_findings)

    if args.persistence or not (args.no_builtin and args.no_sigma):
        persistence_items = detect_persistence(events)
        if persistence_items:
            persist_findings = persistence_to_findings(persistence_items)
            logger.info("Persistence detections: %d mechanisms", len(persistence_items))
            findings.extend(persist_findings)
            if args.persistence:
                print(f"\n{format_persistence_report(persistence_items)}")

    if args.process_tree:
        roots = build_process_tree(events)
        if roots:
            tree_text = format_process_tree(roots)
            print("\n--- Process Tree ---")
            print(tree_text)
            print("---")

            out_dir = Path(args.output)
            out_dir.mkdir(parents=True, exist_ok=True)
            svg_content = process_tree_svg(roots)
            if svg_content:
                svg_path = out_dir / "process-tree.svg"
                svg_path.write_text(svg_content, encoding="utf-8")
                logger.info("Process tree SVG: %s", svg_path)
        else:
            logger.info("No process creation events found for tree reconstruction")

    if args.ioc_extract:
        iocs = extract_iocs(events)
        print(f"\n{ioc_summary_text(iocs)}")

        out_dir = Path(args.output)
        out_dir.mkdir(parents=True, exist_ok=True)
        ioc_csv_path = out_dir / "extracted-iocs.csv"
        ioc_csv_path.write_text(export_iocs_csv(iocs), encoding="utf-8")
        logger.info("IOCs exported: %s (%d entries)", ioc_csv_path, len(iocs))

    if args.correlate:
        corr_report = correlate_events(events, time_window_minutes=10)
        print_correlation_report(corr_report)

    min_severity_idx = SEVERITY_LEVELS.index(args.severity)
    severity_order = {s: i for i, s in enumerate(SEVERITY_LEVELS)}
    findings = [
        f for f in findings
        if severity_order.get(f.severity.lower(), 5) <= min_severity_idx
    ]

    timeline = build_timeline(events)

    start_time = timeline[0].timestamp if timeline else datetime.min.replace(tzinfo=timezone.utc)
    end_time = timeline[-1].timestamp if timeline else datetime.min.replace(tzinfo=timezone.utc)

    report = TriageReport(
        source_path=args.input_dir,
        start_time=start_time,
        end_time=end_time,
        total_events=len(events),
        files_processed=len(xml_records) + len(json_events),
        timeline=timeline,
        findings=findings,
    )

    if args.summary:
        triage_summary = generate_triage_summary(report)
        print_triage_summary(triage_summary)

    formats = set(f.strip().lower() for f in args.format.split(","))
    written = write_reports(report, args.output, formats)

    for path in written:
        logger.info("Written: %s", path)

    logger.info(
        "Done: %d events, %d findings (%s)",
        len(events),
        len(findings),
        ", ".join(f"{k}: {v}" for k, v in report.severity_counts().items()),
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
