"""IOC extraction from Windows event log data.

Pulls IPs, domains, hashes, and file paths from event fields
across the normalized event set.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

from evtx_triage.models import NormalizedEvent

_IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|info|biz|test|local|corp|internal)\b"
)
_HASH_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_HASH_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_FILE_PATH = re.compile(
    r"[A-Z]:\\(?:[^\s\\/:*?\"<>|]+\\)*[^\s\\/:*?\"<>|]+\.\w{1,6}"
)

_INTERNAL_RANGES = {"10.", "172.", "192.168.", "127.", "0.", "169.254."}
_IGNORE_DOMAINS = {"microsoft.com", "windows.com", "windowsupdate.com", "localhost"}


@dataclass
class ExtractedIOC:
    """An IOC pulled from event data."""

    ioc_type: str
    value: str
    source_field: str = ""
    count: int = 1


def extract_iocs(events: list[NormalizedEvent]) -> list[ExtractedIOC]:
    """Extract all IOCs from a set of normalized events."""
    ip_counter: Counter[str] = Counter()
    domain_counter: Counter[str] = Counter()
    hash_counter: Counter[str] = Counter()
    path_counter: Counter[str] = Counter()

    for event in events:
        text_fields = [
            event.source_ip,
            event.command_line,
            event.process_name,
            event.parent_process,
            event.description,
        ]

        combined = " ".join(f for f in text_fields if f)

        for match in _IP_PATTERN.finditer(combined):
            ip = match.group()
            if not any(ip.startswith(prefix) for prefix in _INTERNAL_RANGES):
                ip_counter[ip] += 1

        if event.source_ip:
            ip = event.source_ip.strip()
            if not any(ip.startswith(prefix) for prefix in _INTERNAL_RANGES):
                ip_counter[ip] += 1

        for match in _DOMAIN_PATTERN.finditer(combined):
            domain = match.group().lower()
            if domain not in _IGNORE_DOMAINS:
                domain_counter[domain] += 1

        for match in _HASH_SHA256.finditer(combined):
            hash_counter[match.group().lower()] += 1

        for match in _HASH_MD5.finditer(combined):
            val = match.group().lower()
            if len(val) == 32 and val not in hash_counter:
                hash_counter[val] += 1

        for match in _FILE_PATH.finditer(combined):
            path = match.group()
            suspicious_dirs = ("\\temp\\", "\\tmp\\", "\\appdata\\", "\\public\\", "\\downloads\\")
            if any(d in path.lower() for d in suspicious_dirs):
                path_counter[path] += 1

    iocs: list[ExtractedIOC] = []

    for ip, count in ip_counter.most_common():
        iocs.append(ExtractedIOC(ioc_type="ip", value=ip, source_field="event_data", count=count))

    for domain, count in domain_counter.most_common():
        iocs.append(ExtractedIOC(ioc_type="domain", value=domain, source_field="event_data", count=count))

    for h, count in hash_counter.most_common():
        hash_type = "sha256" if len(h) == 64 else "md5"
        iocs.append(ExtractedIOC(ioc_type=hash_type, value=h, source_field="event_data", count=count))

    for path, count in path_counter.most_common():
        iocs.append(ExtractedIOC(ioc_type="filepath", value=path, source_field="event_data", count=count))

    return iocs


def ioc_summary_text(iocs: list[ExtractedIOC]) -> str:
    """Generate a text summary of extracted IOCs."""
    if not iocs:
        return "No IOCs extracted."

    type_counts = Counter(i.ioc_type for i in iocs)
    lines = [f"Extracted {len(iocs)} IOCs:"]
    for itype, count in type_counts.most_common():
        lines.append(f"  {itype}: {count}")
    lines.append("")

    for ioc in iocs[:30]:
        lines.append(f"  [{ioc.ioc_type}] {ioc.value} (seen {ioc.count}x)")

    if len(iocs) > 30:
        lines.append(f"  ... and {len(iocs) - 30} more")

    return "\n".join(lines)


def export_iocs_csv(iocs: list[ExtractedIOC]) -> str:
    """Export IOCs as CSV text."""
    lines = ["type,value,count,source"]
    for ioc in iocs:
        lines.append(f"{ioc.ioc_type},{ioc.value},{ioc.count},{ioc.source_field}")
    return "\n".join(lines)
