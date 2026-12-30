"""PowerShell Script Block Logging (event 4104), collected after Stop and
linked to Sample processes by process ID and time."""

from __future__ import annotations

import datetime as dt
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from localrun.run.events import NS, format_time, parse_time, to_int

CHANNELS = ["Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"]


@dataclass
class ScriptBlock:
    channel: str
    time: dt.datetime | None
    pid: int
    block_id: str
    part: int
    total: int
    text: str
    path: str = ""
    origin: str = ""
    process: str = ""
    process_guid: str = ""

    def to_dict(self) -> dict:
        return {"channel": self.channel, "time": format_time(self.time), "pid": self.pid, "block_id": self.block_id,
                "part": self.part, "total": self.total, "path": self.path, "origin": self.origin,
                "process": self.process, "text": self.text}


def parse_4104(xml_text: str, channel: str) -> ScriptBlock | None:
    root = ET.fromstring(xml_text)
    system = root.find(f"{NS}System")
    if system is None or to_int(system.findtext(f"{NS}EventID")) != 4104:
        return None
    ex = system.find(f"{NS}Execution")
    created = system.find(f"{NS}TimeCreated")
    data = {d.get("Name"): (d.text or "") for d in root.iter(f"{NS}Data") if d.get("Name")}
    return ScriptBlock(channel, parse_time(created.get("SystemTime", "") if created is not None else ""),
                       to_int(ex.get("ProcessID") if ex is not None else 0), data.get("ScriptBlockId", ""),
                       to_int(data.get("MessageNumber", "1")) or 1, to_int(data.get("MessageTotal", "1")) or 1,
                       data.get("ScriptBlockText", ""), data.get("Path", ""))


def join_parts(blocks: list[ScriptBlock]) -> list[ScriptBlock]:
    """Long scripts are split over several 4104 events with the same id."""
    groups: dict[tuple, list[ScriptBlock]] = {}
    order = []
    for b in blocks:
        key = (b.channel, b.pid, b.block_id or id(b))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(b)
    out = []
    for key in order:
        parts = sorted(groups[key], key=lambda b: b.part)
        first = parts[0]
        first.text = "".join(p.text for p in parts)
        first.part, first.total = 1, max(p.total for p in parts)
        out.append(first)
    return out


def link(blocks: list[ScriptBlock], procs: list, stop_time: dt.datetime | None) -> list[ScriptBlock]:
    """Keep blocks from Sample-side processes (same PID, inside its lifetime)."""
    tol = dt.timedelta(seconds=2)
    kept = []
    for b in blocks:
        for p in procs:
            start = p.injected_at or p.start
            end = p.end or stop_time
            if p.pid == b.pid and start and b.time and start - tol <= b.time <= ((end + tol) if end else b.time):
                b.origin, b.process, b.process_guid = "Sample", f"{p.name} ({p.pid})", p.guid
                kept.append(b)
                break
    return kept


def collect(since: dt.datetime, until: dt.datetime | None) -> tuple[list[ScriptBlock], list[str]]:  # pragma: no cover
    """Windows: read 4104 events of the run window from both channels."""
    import win32evtlog as ev

    start = since.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    query = f"*[System[(EventID=4104) and TimeCreated[@SystemTime>='{start}']]]"
    out: list[ScriptBlock] = []
    notes: list[str] = []
    for ch in CHANNELS:
        try:
            h = ev.EvtQuery(ch, ev.EvtQueryChannelPath | ev.EvtQueryForwardDirection, query)
        except Exception as exc:  # noqa: BLE001 - PowerShell 7 log is optional
            notes.append(f"{ch}: {exc}")
            continue
        while True:
            try:
                items = ev.EvtNext(h, 200, 2000, 0)
            except Exception:  # noqa: BLE001 - no more items / timeout
                items = ()
            if not items:
                break
            for it in items:
                b = parse_4104(ev.EvtRender(it, ev.EvtRenderEventXml), ch)
                if b is not None and (until is None or b.time is None or b.time <= until + dt.timedelta(seconds=5)):
                    out.append(b)
    return join_parts(out), notes
