"""Lightweight Sigma rule matcher for normalised events."""

from __future__ import annotations

import fnmatch
import logging
import re
from pathlib import Path
from typing import Any

import yaml

from evtx_triage.models import Finding, NormalizedEvent

logger = logging.getLogger(__name__)


class SigmaRule:
    """Parsed representation of a single Sigma rule."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.title: str = data.get("title", "Unknown Rule")
        self.rule_id: str = data.get("id", "")
        self.status: str = data.get("status", "")
        self.description: str = data.get("description", "")
        self.level: str = data.get("level", "medium")
        self.author: str = data.get("author", "")
        self.references: list[str] = data.get("references", [])

        self.logsource: dict[str, str] = data.get("logsource", {})
        self.detection: dict[str, Any] = data.get("detection", {})
        self.condition: str = self.detection.get("condition", "")

        self.tags: list[str] = data.get("tags", [])
        self.mitre_tactics: list[str] = []
        self.mitre_techniques: list[str] = []
        self._parse_tags()

    def _parse_tags(self) -> None:
        for tag in self.tags:
            if tag.startswith("attack.t") or tag.startswith("attack.T"):
                technique = tag.replace("attack.", "").upper()
                self.mitre_techniques.append(technique)
            elif tag.startswith("attack."):
                tactic = tag.replace("attack.", "").replace("_", " ").title()
                self.mitre_tactics.append(tactic)


def _event_field_value(event: NormalizedEvent, field_name: str) -> str:
    """Get a field value from a normalised event by Sigma field name."""
    field_map: dict[str, str] = {
        "CommandLine": "command_line",
        "Image": "process_name",
        "ParentImage": "parent_process",
        "NewProcessName": "process_name",
        "ParentProcessName": "parent_process",
        "User": "username",
        "TargetUserName": "username",
        "SubjectUserName": "username",
        "Computer": "hostname",
        "ComputerName": "hostname",
        "SourceIp": "source_ip",
        "IpAddress": "source_ip",
        "EventID": "event_id",
        "Channel": "channel",
        "Provider": "provider",
        "ProcessName": "process_name",
        "SourceHostname": "hostname",
        "LogonType": "logon_type",
        "ScriptBlockText": "command_line",
    }

    attr_name = field_map.get(field_name, field_name.lower())
    value = getattr(event, attr_name, None)
    if value is None:
        return ""
    return str(value)


def _match_value(event_value: str, pattern: Any) -> bool:
    """Check if an event value matches a Sigma pattern value."""
    if event_value == "" and pattern:
        return False

    pattern_str = str(pattern)
    ev_lower = event_value.lower()
    pat_lower = pattern_str.lower()

    if "*" in pattern_str or "?" in pattern_str:
        return fnmatch.fnmatch(ev_lower, pat_lower)

    return ev_lower == pat_lower


def _match_field(
    event: NormalizedEvent,
    field_name: str,
    patterns: Any,
) -> bool:
    """Match a single field with optional modifiers against an event."""
    parts = field_name.split("|")
    base_field = parts[0]
    modifiers = parts[1:] if len(parts) > 1 else []

    event_value = _event_field_value(event, base_field)

    if not isinstance(patterns, list):
        patterns = [patterns]

    for pattern in patterns:
        pattern_str = str(pattern)
        ev_lower = event_value.lower()
        pat_lower = pattern_str.lower()

        matched = False
        if "contains" in modifiers:
            matched = pat_lower in ev_lower
        elif "startswith" in modifiers:
            matched = ev_lower.startswith(pat_lower)
        elif "endswith" in modifiers:
            matched = ev_lower.endswith(pat_lower)
        elif "re" in modifiers:
            try:
                matched = bool(re.search(pattern_str, event_value, re.IGNORECASE))
            except re.error:
                matched = False
        elif "all" in modifiers:
            continue
        else:
            matched = _match_value(event_value, pattern)

        if matched:
            return True

    return False


def _evaluate_selection(
    event: NormalizedEvent, selection: dict[str, Any]
) -> bool:
    """Evaluate a single selection block: all fields must match (AND logic)."""
    if not selection:
        return False

    all_modifier_fields: list[tuple[str, list]] = []

    for field_name, patterns in selection.items():
        parts = field_name.split("|")
        modifiers = parts[1:] if len(parts) > 1 else []

        if "all" in modifiers:
            if not isinstance(patterns, list):
                patterns = [patterns]
            all_modifier_fields.append((field_name, patterns))
            continue

        if not _match_field(event, field_name, patterns):
            return False

    for field_name, patterns in all_modifier_fields:
        base_field = field_name.split("|")[0]
        event_value = _event_field_value(event, base_field).lower()
        for pat in patterns:
            if str(pat).lower() not in event_value:
                return False

    return True


def _evaluate_condition(
    event: NormalizedEvent, rule: SigmaRule
) -> bool:
    """Evaluate the Sigma condition string against an event."""
    condition = rule.condition.strip()
    detection = rule.detection

    selections = {
        k: v for k, v in detection.items()
        if k not in ("condition", "timeframe")
        and isinstance(v, dict)
    }

    if not selections:
        return False

    if condition == "selection" or condition == "all of selection*":
        for sel_name, sel_data in selections.items():
            if sel_name.startswith("selection") or sel_name == "selection":
                if not _evaluate_selection(event, sel_data):
                    return False
        return True

    if condition.startswith("1 of") or condition.startswith("any of"):
        for sel_name, sel_data in selections.items():
            if _evaluate_selection(event, sel_data):
                return True
        return False

    if " and not " in condition:
        parts = condition.split(" and not ", 1)
        pos_name = parts[0].strip()
        neg_name = parts[1].strip()

        pos_sel = detection.get(pos_name, {})
        neg_sel = detection.get(neg_name, {})

        if isinstance(pos_sel, dict) and _evaluate_selection(event, pos_sel):
            if isinstance(neg_sel, dict) and _evaluate_selection(event, neg_sel):
                return False
            return True
        return False

    if " or " in condition:
        parts = [p.strip() for p in condition.split(" or ")]
        for part in parts:
            sel = detection.get(part, {})
            if isinstance(sel, dict) and _evaluate_selection(event, sel):
                return True
        return False

    if " and " in condition:
        parts = [p.strip() for p in condition.split(" and ")]
        for part in parts:
            sel = detection.get(part, {})
            if not isinstance(sel, dict) or not _evaluate_selection(event, sel):
                return False
        return True

    sel = detection.get(condition, {})
    if isinstance(sel, dict):
        return _evaluate_selection(event, sel)

    return False


def load_sigma_rules(rules_dir: str | Path) -> list[SigmaRule]:
    """Load all YAML Sigma rules from a directory."""
    rules_path = Path(rules_dir)
    rules: list[SigmaRule] = []

    if not rules_path.is_dir():
        logger.warning("Sigma rules directory not found: %s", rules_dir)
        return rules

    for path in sorted(rules_path.rglob("*.yml")):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and "detection" in data:
                rules.append(SigmaRule(data))
                logger.debug("Loaded rule: %s", data.get("title", path.name))
        except Exception as exc:
            logger.warning("Failed to load %s: %s", path.name, exc)

    logger.info("Loaded %d Sigma rules", len(rules))
    return rules


def match_events(
    events: list[NormalizedEvent], rules: list[SigmaRule]
) -> list[Finding]:
    """Match normalised events against loaded Sigma rules."""
    findings: list[Finding] = []

    for rule in rules:
        matched_events: list[NormalizedEvent] = []
        for event in events:
            if _evaluate_condition(event, rule):
                matched_events.append(event)

        if matched_events:
            findings.append(Finding(
                rule_name=f"[Sigma] {rule.title}",
                severity=rule.level,
                description=rule.description,
                events=matched_events,
                mitre_tactics=rule.mitre_tactics,
                mitre_techniques=rule.mitre_techniques,
                timestamp=matched_events[0].timestamp,
            ))

    return findings
