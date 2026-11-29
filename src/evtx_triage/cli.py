"""Command-line interface for evtx-triage."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

from evtx_triage.detections import run_all_detections
from evtx_triage.models import TriageReport
from evtx_triage.normalizer import normalize_all
from evtx_triage.parser import walk_input_directory
from evtx_triage.reporter import write_reports
from evtx_triage.sigma_matcher import load_sigma_rules, match_events
from evtx_triage.timeline import build_timeline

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
    )
    parser.add_argument(
        "input_dir",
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
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Entry point for the CLI."""
    args = _parse_args(argv)
    _setup_logging(args.verbose)
    logger = logging.getLogger(__name__)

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
