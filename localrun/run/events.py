"""Sysmon events: parse the event XML and describe each event in one line.

Pure Python (no Windows APIs) so it is unit tested anywhere.
"""

from __future__ import annotations

import datetime as dt
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

EVENT_NAMES = {
    1: "Process started",
    2: "File time changed",
    3: "Network connection",
    4: "Sysmon state changed",
    5: "Process ended",
    6: "Driver loaded",
    7: "DLL loaded",
    8: "Remote thread created",
    9: "Raw disk read",
    10: "Process accessed",
    11: "File created",
    12: "Registry key created/deleted",
    13: "Registry value set",
    14: "Registry renamed",
    15: "Alternate data stream created",
    16: "Sysmon config changed",
    17: "Pipe created",
    18: "Pipe connected",
    19: "WMI filter",
    20: "WMI consumer",
    21: "WMI binding",
    22: "DNS query",
    23: "File deleted (copy archived)",
    24: "Clipboard changed",
    25: "Process tampering",
    26: "File deleted",
    255: "Sysmon error",
}

# Field that names the process that DID the action, per event ID.
ACTOR_GUID_FIELD = {8: "SourceProcessGuid", 10: "SourceProcessGUID"}
NO_ACTOR = {4, 6, 16, 19, 20, 21, 255}


@dataclass
class SysmonEvent:
    record_id: int
    event_id: int
    time: dt.datetime | None          # UtcTime of the action (naive UTC)
    data: dict[str, str] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return EVENT_NAMES.get(self.event_id, f"Event {self.event_id}")

    def get(self, key: str, default: str = "") -> str:
        return self.data.get(key, default) or default

    @property
    def actor_guid(self) -> str:
        if self.event_id in NO_ACTOR:
            return ""
        return norm_guid(self.get(ACTOR_GUID_FIELD.get(self.event_id, "ProcessGuid")))

    @property
    def actor_pid(self) -> int:
        key = {8: "SourceProcessId", 10: "SourceProcessId"}.get(self.event_id, "ProcessId")
        return to_int(self.get(key))

    @property
    def actor_image(self) -> str:
        key = {8: "SourceImage", 10: "SourceImage"}.get(self.event_id, "Image")
        return self.get(key)

    def to_dict(self) -> dict:
        return {"record_id": self.record_id, "event_id": self.event_id, "name": self.name,
                "time": format_time(self.time), "data": self.data}


def norm_guid(value: str) -> str:
    return (value or "").strip().strip("{}").upper()


def to_int(value, default: int = 0) -> int:
    try:
        text = str(value).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return default


def parse_time(value: str) -> dt.datetime | None:
    """Sysmon UtcTime ('2026-12-23 08:42:04.123') or System TimeCreated
    ('2026-12-23T08:42:04.1234567Z'). Returns naive UTC."""
    if not value:
        return None
    text = value.strip().replace("T", " ").rstrip("Z")
    if "." in text:
        head, frac = text.split(".", 1)
        frac = "".join(ch for ch in frac if ch.isdigit())[:6].ljust(6, "0")
        text = f"{head}.{frac}"
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def format_time(value: dt.datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if value else ""


def parse_event_xml(xml_text: str) -> SysmonEvent:
    """Parse one rendered event (<Event xmlns=...>)."""
    root = ET.fromstring(xml_text)
    system = root.find(f"{NS}System")
    if system is None:
        raise ValueError("Event XML has no System element")
    event_id = to_int((system.findtext(f"{NS}EventID") or "").strip())
    record_id = to_int((system.findtext(f"{NS}EventRecordID") or "").strip())
    created = system.find(f"{NS}TimeCreated")
    data: dict[str, str] = {}
    ed = root.find(f"{NS}EventData")
    if ed is not None:
        for d in ed.findall(f"{NS}Data"):
            name = d.get("Name")
            if name:
                data[name] = d.text or ""
    time = parse_time(data.get("UtcTime", "")) or parse_time(created.get("SystemTime", "") if created is not None
                                                             else "")
    return SysmonEvent(record_id=record_id, event_id=event_id, time=time, data=data)


def base_name(path: str) -> str:
    return (path or "").replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]


def describe(ev: SysmonEvent) -> str:
    """One readable line with the event's key fields."""
    g = ev.get
    i = ev.event_id
    if i == 1:
        return g("CommandLine") or g("Image")
    if i == 3:
        host = f" ({g('DestinationHostname')})" if g("DestinationHostname") not in ("", "-") else ""
        return (f"{g('Protocol')} {g('SourceIp')}:{g('SourcePort')} -> "
                f"{g('DestinationIp')}:{g('DestinationPort')}{host}")
    if i == 5:
        return g("Image")
    if i in (6, 7):
        signed = f" (signed: {g('Signed')}, {g('Signature')})" if g("Signed") else ""
        return g("ImageLoaded") + signed
    if i == 8:
        return f"{base_name(g('SourceImage'))} -> {g('TargetImage')} (PID {g('TargetProcessId')})"
    if i == 9:
        return g("Device")
    if i == 10:
        return (f"{base_name(g('SourceImage'))} -> {g('TargetImage')} (PID {g('TargetProcessId')}), "
                f"access {g('GrantedAccess')}")
    if i in (2, 11, 15, 23, 26):
        return g("TargetFilename")
    if i == 12:
        return f"{g('EventType')} {g('TargetObject')}"
    if i == 13:
        return f"{g('TargetObject')} = {g('Details')}"
    if i == 14:
        return f"{g('TargetObject')} -> {g('NewName')}"
    if i in (17, 18):
        return g("PipeName")
    if i == 19:
        return f"{g('Operation')} {g('Name')}: {g('Query')}"
    if i == 20:
        return f"{g('Operation')} {g('Name')} ({g('Type')}): {g('Destination')}"
    if i == 21:
        return f"{g('Operation')} {g('Consumer')} -> {g('Filter')}"
    if i == 22:
        return f"{g('QueryName')} -> {g('QueryResults')}"
    if i == 25:
        return f"{g('Type')}: {g('Image')}"
    if i == 255:
        return f"{g('ID')} {g('Description')}".strip()
    return "; ".join(f"{k}={v}" for k, v in ev.data.items() if k not in ("RuleName", "UtcTime"))[:300]


class RecordGaps:
    """Sysmon event record IDs are consecutive. A jump means events were lost
    (the log rolled over before LocalRun read them)."""

    def __init__(self, last_seen: int):
        self.last = last_seen
        self.lost: list[tuple[int, int]] = []   # (first missing, last missing)

    def feed(self, record_id: int) -> None:
        if record_id <= self.last:
            return
        if record_id > self.last + 1:
            self.lost.append((self.last + 1, record_id - 1))
        self.last = record_id

    def check_oldest(self, oldest_record: int) -> None:
        """The oldest record still in the log is newer than the next one we
        need: the log overwrote events we had not read yet."""
        if oldest_record > self.last + 1:
            self.lost.append((self.last + 1, oldest_record - 1))
            self.last = oldest_record - 1

    @property
    def lost_count(self) -> int:
        return sum(b - a + 1 for a, b in self.lost)
