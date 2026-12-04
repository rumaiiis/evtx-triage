"""Process tree reconstruction from Sysmon and Security events.

Builds parent-child relationships between processes to visualize
execution chains during an incident.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from evtx_triage.models import NormalizedEvent


@dataclass
class ProcessNode:
    """A node in the process tree."""

    process_name: str
    command_line: str = ""
    username: str = ""
    hostname: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.min)
    children: list[ProcessNode] = field(default_factory=list)
    depth: int = 0
    is_suspicious: bool = False


def build_process_tree(events: list[NormalizedEvent]) -> list[ProcessNode]:
    """Build process trees from creation events (EID 4688, Sysmon 1)."""
    process_events = [
        e for e in events
        if e.event_id in (4688, 1) and e.process_name
    ]

    process_events.sort(key=lambda e: e.timestamp)

    child_map: dict[str, list[ProcessNode]] = defaultdict(list)
    all_nodes: dict[str, ProcessNode] = {}
    roots: list[ProcessNode] = []

    for event in process_events:
        proc = _process_key(event.process_name)
        parent = _process_key(event.parent_process) if event.parent_process else None

        node = ProcessNode(
            process_name=event.process_name,
            command_line=event.command_line,
            username=event.username,
            hostname=event.hostname,
            timestamp=event.timestamp,
            is_suspicious=_is_suspicious(event),
        )

        all_nodes[proc] = node

        if parent and parent in all_nodes:
            all_nodes[parent].children.append(node)
            node.depth = all_nodes[parent].depth + 1
        elif parent:
            child_map[parent].append(node)
        else:
            roots.append(node)

    for proc_key, children in child_map.items():
        if proc_key in all_nodes:
            for child in children:
                all_nodes[proc_key].children.append(child)
                child.depth = all_nodes[proc_key].depth + 1
        else:
            roots.extend(children)

    return roots


def _process_key(path: str) -> str:
    """Normalize process path to a comparable key."""
    return path.lower().replace("\\", "/").strip()


def _is_suspicious(event: NormalizedEvent) -> bool:
    """Flag processes with suspicious characteristics."""
    cmd = (event.command_line or "").lower()
    proc = (event.process_name or "").lower()

    suspicious_markers = [
        "-enc ", "-encodedcommand", "-nop ", "-sta ",
        "invoke-", "iex ", "downloadstring",
        "certutil", "mshta", "regsvr32",
        "bitsadmin", "wmic process",
        "/c whoami", "net user", "net group",
        "nltest", "dsquery", "mimikatz",
        "procdump", "ntdsutil",
    ]

    return any(marker in cmd for marker in suspicious_markers)


def format_process_tree(roots: list[ProcessNode], max_depth: int = 10) -> str:
    """Format process trees as indented text."""
    lines: list[str] = []

    def _walk(node: ProcessNode, prefix: str = "") -> None:
        if node.depth > max_depth:
            return
        flag = "[!] " if node.is_suspicious else "    "
        name = node.process_name.rsplit("\\", 1)[-1] if "\\" in node.process_name else node.process_name
        ts = node.timestamp.strftime("%H:%M:%S") if node.timestamp.year > 1 else ""
        cmd_preview = node.command_line[:60] if node.command_line else ""
        lines.append(f"{flag}{prefix}{name} ({ts}) {cmd_preview}")

        for i, child in enumerate(node.children):
            is_last = i == len(node.children) - 1
            new_prefix = prefix + ("    " if is_last else "|   ")
            _walk(child, new_prefix)

    for root in roots:
        _walk(root)

    return "\n".join(lines)


def process_tree_svg(roots: list[ProcessNode], width: int = 700) -> str:
    """Render process tree as SVG."""
    if not roots:
        return ""

    flat: list[tuple[ProcessNode, int]] = []

    def _flatten(node: ProcessNode, depth: int) -> None:
        flat.append((node, depth))
        for child in node.children:
            _flatten(child, depth + 1)

    for root in roots:
        _flatten(root, 0)

    row_h = 24
    indent_w = 20
    total_h = len(flat) * row_h + 30

    lines = [
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{total_h}" rx="8" fill="#0d1117"/>',
        '<text x="12" y="18" fill="#58a6ff" font-size="12" font-family="monospace" font-weight="bold">Process Tree</text>',
    ]

    for i, (node, depth) in enumerate(flat):
        y = 32 + i * row_h
        x = 12 + depth * indent_w
        name = node.process_name.rsplit("\\", 1)[-1] if "\\" in node.process_name else node.process_name
        color = "#f85149" if node.is_suspicious else "#e6edf3"
        ts = node.timestamp.strftime("%H:%M:%S") if node.timestamp.year > 1 else ""

        if depth > 0:
            lines.append(
                f'<line x1="{x - 10}" y1="{y - 4}" x2="{x - 2}" y2="{y - 4}" '
                f'stroke="#30363d" stroke-width="1"/>'
            )

        lines.append(
            f'<text x="{x}" y="{y}" fill="{color}" font-size="10" font-family="monospace">'
            f'{name[:30]}</text>'
        )
        lines.append(
            f'<text x="{x + 200}" y="{y}" fill="#8b949e" font-size="9" font-family="monospace">'
            f'{ts} {node.username[:15]}</text>'
        )

    lines.append("</svg>")
    return "\n".join(lines)
