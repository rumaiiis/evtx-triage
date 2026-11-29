"""Parse .evtx files and JSON event files from a directory."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Generator

logger = logging.getLogger(__name__)


def parse_evtx_file(path: Path) -> Generator[str, None, None]:
    """Yield raw XML strings from a single .evtx file."""
    try:
        import Evtx.Evtx as evtx
    except ImportError:
        logger.error("python-evtx not installed; run: pip install python-evtx")
        return

    try:
        with evtx.Evtx(str(path)) as log:
            for record in log.records():
                try:
                    yield record.xml()
                except Exception as exc:
                    logger.warning("Skipping corrupt record in %s: %s", path.name, exc)
    except Exception as exc:
        logger.error("Failed to open %s: %s", path, exc)


def parse_json_file(path: Path) -> list[dict]:
    """Load events from a JSON file (list of event dicts)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, list):
            return data
        logger.warning("JSON file %s is not a list, skipping", path.name)
        return []
    except Exception as exc:
        logger.error("Failed to parse JSON %s: %s", path, exc)
        return []


def walk_input_directory(input_dir: str | Path) -> tuple[list[str], list[dict]]:
    """Walk a directory and return (evtx_xml_records, json_event_dicts)."""
    input_path = Path(input_dir)
    if not input_path.is_dir():
        raise FileNotFoundError(f"Input directory not found: {input_dir}")

    xml_records: list[str] = []
    json_events: list[dict] = []
    files_found = 0

    for path in sorted(input_path.rglob("*")):
        if path.suffix.lower() == ".evtx":
            files_found += 1
            logger.info("Parsing %s", path.name)
            xml_records.extend(parse_evtx_file(path))
        elif path.suffix.lower() == ".json":
            files_found += 1
            logger.info("Loading JSON events from %s", path.name)
            json_events.extend(parse_json_file(path))

    logger.info(
        "Processed %d files: %d XML records, %d JSON events",
        files_found,
        len(xml_records),
        len(json_events),
    )
    return xml_records, json_events
